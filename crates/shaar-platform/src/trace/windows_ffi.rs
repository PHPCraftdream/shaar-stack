//! Windows ICMP backend built on synchronous `IcmpSendEcho`.

use std::io::ErrorKind;
use std::net::Ipv4Addr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_NOT_SUPPORTED, HANDLE, INVALID_HANDLE_VALUE, GetLastError,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    IP_DEST_HOST_UNREACHABLE, IP_DEST_NET_UNREACHABLE, IP_DEST_PORT_UNREACHABLE,
    IP_DEST_PROT_UNREACHABLE, IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
};

use super::{HopReply, PROBE_PAYLOAD};

/// Payload size in bytes.
const PAYLOAD_LEN: u32 = 16;
/// Reply storage: 128 bytes, aligned to at least 8.
type ReplyStorage = [u64; 16];

/// Closes the ICMP handle on every exit path.
struct HandleGuard(HANDLE);

impl HandleGuard {
    fn new(handle: HANDLE) -> Option<Self> {
        // `IcmpCreateFile` documents failure as `INVALID_HANDLE_VALUE`; a null
        // handle is also treated as invalid defensively.
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(HandleGuard(handle))
        }
    }
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid ICMP handle opened by `IcmpCreateFile`
        // and not yet closed; `IcmpCloseHandle` is the documented way to
        // release it and is safe to call once from here.
        unsafe {
            IcmpCloseHandle(self.0);
        }
    }
}

/// Send one probe and map the native result into [`HopReply`].
pub(super) fn send_echo(destination: &Ipv4Addr, ttl: u8, timeout_millis: u32) -> HopReply {
    // SAFETY: `IcmpCreateFile` takes no arguments and returns either a valid
    // handle or `INVALID_HANDLE_VALUE`; the error code is captured
    // immediately after the call, before anything else runs.
    let handle = unsafe { IcmpCreateFile() };
    let guard = match HandleGuard::new(handle) {
        Some(g) => g,
        None => {
            // SAFETY: `GetLastError` is thread-local and must be read before
            // any other call on this thread; called directly after the
            // failed FFI.
            let err = unsafe { GetLastError() };
            return match err {
                ERROR_ACCESS_DENIED | ERROR_NOT_SUPPORTED => HopReply::Unsupported,
                _ => HopReply::Failed(ErrorKind::Other),
            };
        }
    };

    let mut storage = ReplyStorage::default();
    // `IcmpSendEcho` takes the reply buffer as `*mut c_void`.
    let reply_ptr = storage.as_mut_ptr().cast::<std::ffi::c_void>();
    let mut options = IP_OPTION_INFORMATION {
        Ttl: ttl,
        Tos: 0,
        Flags: 0,
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };

    // `IcmpSendEcho` takes the destination as an `IPAddr` value (see the
    // `in_addr` structure), which holds the address in network byte order;
    // the documented example passes `inet_addr`, so encode the octets
    // big-endian into the `u32` parameter.
    let dest_u32 = u32::from(*destination).to_be();
    // SAFETY: `guard.0` is a valid open ICMP handle kept alive by `guard`
    // for the whole call; `PROBE_PAYLOAD.as_ptr()` points to 16 bytes
    // matching `PAYLOAD_LEN`; `options` is a fully initialized
    // `IP_OPTION_INFORMATION`; `reply_ptr` covers the whole 128-byte
    // storage, which is at least `size_of::<ICMP_ECHO_REPLY>() + payload`
    // as documented; and the timeout is in 0..=1000 milliseconds. No
    // pointer outlives this call.
    let count = unsafe {
        IcmpSendEcho(
            guard.0,
            dest_u32,
            PROBE_PAYLOAD.as_ptr().cast::<std::ffi::c_void>(),
            PAYLOAD_LEN as u16,
            &mut options,
            reply_ptr,
            (std::mem::size_of::<ReplyStorage>()) as u32,
            timeout_millis,
        )
    };

    if count == 0 {
        // SAFETY: read immediately after the failed `IcmpSendEcho` call.
        let err = unsafe { GetLastError() };
        return match err {
            IP_REQ_TIMED_OUT => HopReply::Silent,
            ERROR_ACCESS_DENIED | ERROR_NOT_SUPPORTED => HopReply::Unsupported,
            _ => HopReply::Failed(ErrorKind::Other),
        };
    }
    if count != 1 {
        return HopReply::Failed(ErrorKind::InvalidData);
    }

    // SAFETY: `reply_ptr` covers `size_of::<ReplyStorage>()` bytes and
    // `IcmpSendEcho` reported exactly one reply, so one `ICMP_ECHO_REPLY`
    // fits entirely inside the storage; the pointer is aligned because it
    // derives from a `u64` array.
    let reply = unsafe { &*(reply_ptr as *const ICMP_ECHO_REPLY) };
    let data_size = reply.DataSize as usize;

    // Validate that `Data`..`Data` + `DataSize` lies entirely within the
    // reply storage the API wrote into; otherwise reject the reply.
    let storage_start = storage.as_ptr() as usize;
    let storage_end = storage_start + std::mem::size_of::<ReplyStorage>();
    let data_start = reply.Data as usize;
    let data_end = match data_start.checked_add(data_size) {
        Some(end) => end,
        None => return HopReply::Failed(ErrorKind::InvalidData),
    };
    if data_size != 0 && (reply.Data.is_null() || data_start < storage_start || data_end > storage_end)
    {
        return HopReply::Failed(ErrorKind::InvalidData);
    }

    let map = |status: u32, address: u32, data: &[u8]| {
        map_echo(status, address, data, *destination)
    };
    // SAFETY: `reply.Data` is non-null (or `data_size` is zero) and the
    // range `data_start..data_end` was validated above to lie within the
    // 128-byte reply storage that `IcmpSendEcho` wrote for this reply.
    let data: &[u8] = if data_size == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(reply.Data.cast::<u8>(), data_size) }
    };
    map(reply.Status, reply.Address, data)
}

/// Pure classification of one echo reply including the returned payload
/// check: a [`HopReply::Reached`] from [`map_status`] is only kept when the
/// echoed data is exactly [`PROBE_PAYLOAD`].
fn map_echo(status: u32, address: u32, data: &[u8], destination: Ipv4Addr) -> HopReply {
    match map_status(status, address, destination) {
        HopReply::Reached(addr) => {
            if data != PROBE_PAYLOAD.as_slice() {
                return HopReply::Failed(ErrorKind::InvalidData);
            }
            HopReply::Reached(addr)
        }
        other => other,
    }
}

/// Map a native ICMP status into a [`HopReply`] (pure, no system calls).
fn map_status(status: u32, address: u32, destination: Ipv4Addr) -> HopReply {
    // `ICMP_ECHO_REPLY::Address` is an `IPAddr` (`in_addr::S_un::S_addr`),
    // i.e. network byte order.
    let addr = Ipv4Addr::from(u32::from_be(address));
    match status {
        IP_SUCCESS => HopReply::Reached(addr),
        IP_TTL_EXPIRED_TRANSIT => HopReply::Expired(addr),
        IP_DEST_NET_UNREACHABLE | IP_DEST_HOST_UNREACHABLE | IP_DEST_PROT_UNREACHABLE
        | IP_DEST_PORT_UNREACHABLE => {
            if addr == destination {
                HopReply::Reached(addr)
            } else {
                HopReply::Unreachable(addr)
            }
        }
        IP_REQ_TIMED_OUT => HopReply::Silent,
        _ => HopReply::Failed(ErrorKind::Other),
    }
}

#[cfg(test)]
mod tests {
    use super::{map_echo, map_status};
    use crate::trace::{HopReply, PROBE_PAYLOAD};
    use std::io::ErrorKind;
    use std::net::Ipv4Addr;

    #[test]
    fn address_converts_from_network_byte_order() {
        let addr = Ipv4Addr::from(u32::from_be(u32::from_ne_bytes([192, 0, 2, 1])));
        assert_eq!(addr, Ipv4Addr::new(192, 0, 2, 1));
        assert!(PROBE_PAYLOAD.len() == 16);
    }

    #[test]
    fn status_mapping() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        let dest_u32 = u32::from_be(u32::from(dest));
        let other_u32 = u32::from_be(u32::from(Ipv4Addr::new(10, 0, 0, 1)));

        // Success maps to destination reached.
        assert_eq!(map_status(0, dest_u32, dest), HopReply::Reached(dest));

        // Each destination-unreachable status maps separately.
        assert_eq!(
            map_status(11002, other_u32, dest),
            HopReply::Unreachable(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            map_status(11003, other_u32, dest),
            HopReply::Unreachable(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            map_status(11004, other_u32, dest),
            HopReply::Unreachable(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            map_status(11005, other_u32, dest),
            HopReply::Unreachable(Ipv4Addr::new(10, 0, 0, 1))
        );

        // Unreachable reported by the destination itself is a reach.
        assert_eq!(
            map_status(11002, dest_u32, dest),
            HopReply::Reached(dest),
        );
        assert_eq!(
            map_status(11003, dest_u32, dest),
            HopReply::Reached(dest),
        );
        assert_eq!(
            map_status(11004, dest_u32, dest),
            HopReply::Reached(dest),
        );
        assert_eq!(
            map_status(11005, dest_u32, dest),
            HopReply::Reached(dest),
        );

        // Timeout is silence.
        assert_eq!(map_status(11010, dest_u32, dest), HopReply::Silent);

        // TTL expired in transit reports the reporting router.
        assert_eq!(
            map_status(11013, other_u32, dest),
            HopReply::Expired(Ipv4Addr::new(10, 0, 0, 1))
        );

        // Unknown status fails with `Other`.
        assert_eq!(
            map_status(99999, dest_u32, dest),
            HopReply::Failed(ErrorKind::Other)
        );
    }

    #[test]
    fn destination_unreachable_with_wrong_payload_fails() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        let dest_u32 = u32::from_be(u32::from(dest));
        // Port-unreachable reported by the destination maps to a reach, but
        // the echoed payload must match the probe exactly.
        let mut bad = PROBE_PAYLOAD;
        bad[0] ^= 0xff;
        assert_eq!(
            map_echo(11005, dest_u32, &bad, dest),
            HopReply::Failed(ErrorKind::InvalidData)
        );
        // The correct payload keeps the reach.
        assert_eq!(
            map_echo(11005, dest_u32, &PROBE_PAYLOAD, dest),
            HopReply::Reached(dest)
        );
        // A too-short payload is rejected as well.
        assert_eq!(
            map_echo(11005, dest_u32, &PROBE_PAYLOAD[..8], dest),
            HopReply::Failed(ErrorKind::InvalidData)
        );
    }
}
