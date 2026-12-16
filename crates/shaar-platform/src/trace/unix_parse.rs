//! Pure, safe parsing for the Linux/Android `IP_RECVERR` error queue.
//!
//! Everything here is free of `unsafe` code and system calls: ancillary
//! control bytes are parsed with plain integer/byte operations, and the
//! classification maps parsed fields onto [`HopReply`] values. The FFI
//! module (`unix_ffi`) feeds raw received bytes into [`parse_control`].

use std::io::ErrorKind;
use std::net::Ipv4Addr;

use super::{HopReply, PROBE_PAYLOAD};

/// `SO_EE_ORIGIN_ICMP` from the vendored libc (`u8` on both Linux and
/// Android; widened explicitly).
pub(super) const ORIGIN_ICMP: u32 = libc::SO_EE_ORIGIN_ICMP as u32;
/// `AF_INET` (`sockaddr_in::sin_family` value).
pub(super) const AF_INET: u16 = 2;
/// Ancillary message level for `IP_RECVERR` (`IPPROTO_IP`).
const CMSG_LEVEL_IP: i32 = 0;
/// Ancillary message type for `IP_RECVERR` (`IP_RECVERR`).
const CMSG_TYPE_RECVERR: i32 = 11;
/// `sizeof(sock_extended_err)` on Linux and Android (16 bytes).
const SOCK_EXTENDED_ERR_LEN: usize = 16;
/// `sizeof(sockaddr_in)` (16 bytes).
const SOCKADDR_IN_LEN: usize = 16;
/// Offender data bytes needed: `sock_extended_err` plus the offender
/// `sockaddr_in` that the kernel appends for `IP_RECVERR`.
const OFFENDER_NEED: usize = SOCK_EXTENDED_ERR_LEN + SOCKADDR_IN_LEN;

/// One parsed `IP_RECVERR` error-queue message.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct QueueError {
    /// `sock_extended_err::ee_origin` widened to `u32`.
    pub origin: u32,
    /// `sock_extended_err::ee_type` (the ICMP type).
    pub icmp_type: u8,
    /// Offender address: family plus 4 network-order octets from the
    /// `sockaddr_in` that follows `sock_extended_err`.
    pub offender: (u16, [u8; 4]),
}

/// Walk an ancillary control buffer (exactly the bytes written by the last
/// `recvmsg`) and parse the first `IPPROTO_IP`/`IP_RECVERR` message.
///
/// Every read is bounds-checked against both the current message's
/// `cmsg_len` and the received buffer extent; a short header, an out-of-range
/// length, or a missing/short offender record is [`ErrorKind::InvalidData`].
pub(super) fn parse_control(control: &[u8]) -> Result<QueueError, ErrorKind> {
    let invalid = || ErrorKind::InvalidData;
    // `CMSG_ALIGN` granularity on both glibc and musl is `sizeof(size_t)`.
    let align = std::mem::size_of::<usize>();
    // Header layout is derived from the actual vendored libc bindings, not
    // assumed. On non-musl targets `cmsghdr` is `cmsg_len` (`size_t`) +
    // `cmsg_level` + `cmsg_type` (two `int`s), so `cmsg_len` starts at 0
    // with width `size_of::<usize>()`, and `cmsg_data` is aligned to
    // `size_t` — the header size is therefore `align + 8` and already
    // `align`-aligned.
    #[cfg(not(target_env = "musl"))]
    let (len_off, len_width, level_off, type_off, hdr_len) = {
        let w = std::mem::size_of::<usize>();
        debug_assert_eq!(std::mem::size_of::<libc::cmsghdr>(), w + 8);
        (0, w, w, w + 4, w + 8)
    };
    // On musl, `cmsg_len` is a `socklen_t`, not a `size_t`: musl's vendored
    // `cmsghdr` is `{ __pad1: c_int, cmsg_len: socklen_t, cmsg_level: c_int,
    // cmsg_type: c_int }` where `__pad1` exists only on 64-bit big-endian
    // (placed before `cmsg_len`); on 64-bit little-endian the pad trails
    // `cmsg_len`, and on 32-bit there is no pad at all. Derive offsets from
    // `size_of::<libc::cmsghdr>()` and the fixed `socklen_t` width: the
    // trailing `cmsg_level` + `cmsg_type` always occupy the last 8 bytes, and
    // `cmsg_len` sits at offset 4 only on 64-bit big-endian, otherwise 0.
    #[cfg(target_env = "musl")]
    let (len_off, len_width, level_off, type_off, hdr_len) = {
        let hdr = std::mem::size_of::<libc::cmsghdr>();
        let w = std::mem::size_of::<libc::socklen_t>();
        debug_assert_eq!(w, 4);
        debug_assert!(hdr == 12 || hdr == 16);
        #[cfg(all(target_pointer_width = "64", target_endian = "big"))]
        let len_off = 4;
        #[cfg(not(all(target_pointer_width = "64", target_endian = "big")))]
        let len_off = 0;
        debug_assert_eq!(hdr - 8 + 8, hdr); // level_off + 8 == hdr
        debug_assert_eq!(hdr - 4 + 4, hdr); // type_off + 4 == hdr
        (len_off, w, hdr - 8, hdr - 4, hdr)
    };
    let mut off = 0usize;
    while off + hdr_len <= control.len() {
        // Read `cmsg_len` at its target-specific offset and width; the
        // `socklen_t` form is widened with a checked conversion.
        let len = if len_width == 4 {
            usize::try_from(u32::from_ne_bytes(
                control[off + len_off..off + len_off + 4]
                    .try_into()
                    .map_err(|_| invalid())?,
            ))
            .map_err(|_| invalid())?
        } else {
            usize::from_ne_bytes(
                control[off + len_off..off + len_off + len_width]
                    .try_into()
                    .map_err(|_| invalid())?,
            )
        };
        let level = i32::from_ne_bytes(
            control[off + level_off..off + level_off + 4]
                .try_into()
                .map_err(|_| invalid())?,
        );
        let ctype = i32::from_ne_bytes(
            control[off + type_off..off + type_off + 4]
                .try_into()
                .map_err(|_| invalid())?,
        );
        if len < hdr_len {
            return Err(invalid());
        }
        // The current message must end within the received extent.
        let msg_end = off.checked_add(len).ok_or_else(invalid)?;
        if msg_end > control.len() {
            return Err(invalid());
        }
        if level == CMSG_LEVEL_IP && ctype == CMSG_TYPE_RECVERR {
            let data_off = off + hdr_len;
            // `hdr_len` is already `CMSG_ALIGN`-aligned on every supported
            // target, so the data offset needs no further alignment.
            let data_end = data_off.checked_add(OFFENDER_NEED).ok_or_else(invalid)?;
            // The offender record is checked against this message's
            // `cmsg_len`, not merely the whole buffer.
            if data_end > msg_end {
                return Err(invalid());
            }
            let origin = u32::from(control[data_off + 4]);
            let icmp_type = control[data_off + 5];
            let family = u16::from_ne_bytes([control[data_off + 16], control[data_off + 17]]);
            let octets = [
                control[data_off + 20],
                control[data_off + 21],
                control[data_off + 22],
                control[data_off + 23],
            ];
            return Ok(QueueError {
                origin,
                icmp_type,
                offender: (family, octets),
            });
        }
        // Advance to the next header on the `CMSG_ALIGN` boundary.
        let aligned_len = match len.checked_add(align - 1) {
            Some(v) => v & !(align - 1),
            None => return Err(invalid()),
        };
        off = match off.checked_add(aligned_len) {
            Some(next) => next,
            None => return Err(invalid()),
        };
    }
    // No usable `IP_RECVERR` message was found.
    Err(invalid())
}

/// Pure validator for the kernel-reported source name (`msg_name`) of an
/// error-queue message or received datagram. `addr_octets` are the four
/// network-order octets of the `sockaddr_in` and `port_be` is its
/// big-endian `sin_port`; the caller must separately have checked that the
/// kernel returned at least a whole `sockaddr_in` (`msg_namelen`). An exact
/// match of family, original destination address, and original destination
/// port yields [`HopReply::Reached`]; any mismatched address, mismatched
/// port, or non-`AF_INET` family encodes
/// [`HopReply::Failed`]([`ErrorKind::InvalidData`]).
pub(super) fn original_destination_reply(
    family: u16,
    addr_octets: [u8; 4],
    port_be: u16,
    destination: Ipv4Addr,
    destination_port: u16,
) -> HopReply {
    if family == AF_INET
        && port_be == destination_port.to_be()
        && Ipv4Addr::new(
            addr_octets[0],
            addr_octets[1],
            addr_octets[2],
            addr_octets[3],
        ) == destination
    {
        HopReply::Reached(destination)
    } else {
        HopReply::Failed(ErrorKind::InvalidData)
    }
}

/// Full classification of one parsed `IP_RECVERR` message: the kernel
/// reported source name (`msg_name`) must be the exact original destination
/// (family, address, and port) the probe was sent to — see
/// [`original_destination_reply`] — otherwise the queued error does not
/// belong to this probe and is [`HopReply::Failed`]
/// ([`ErrorKind::InvalidData`]). On an exact match, the parsed origin,
/// ICMP type, and offender are classified by [`classify`].
pub(super) fn classify_queued_error(
    parsed: &QueueError,
    family: u16,
    addr_octets: [u8; 4],
    port_be: u16,
    destination: Ipv4Addr,
    destination_port: u16,
) -> HopReply {
    if original_destination_reply(family, addr_octets, port_be, destination, destination_port)
        != HopReply::Reached(destination)
    {
        return HopReply::Failed(ErrorKind::InvalidData);
    }
    classify(
        parsed.origin,
        parsed.icmp_type,
        Some(parsed.offender),
        destination,
    )
}

/// Check an error-queue payload: it must start with [`PROBE_PAYLOAD`] and
/// may be longer, but a shorter or non-prefix payload is invalid.
pub(super) fn payload_is_probe(data: &[u8]) -> bool {
    data.len() >= PROBE_PAYLOAD.len() && data[..PROBE_PAYLOAD.len()] == PROBE_PAYLOAD
}

/// Pure classifier: maps parsed error-queue fields into a [`HopReply`].
/// The offender is plain integers (family plus 4 network-order octets), or
/// `None` when no offender address was present.
pub(super) fn classify(
    origin: u32,
    icmp_type: u8,
    offender: Option<(u16, [u8; 4])>,
    destination: Ipv4Addr,
) -> HopReply {
    if origin != ORIGIN_ICMP {
        // Local errors and any other origin are never treated as a hop.
        return HopReply::Failed(ErrorKind::InvalidData);
    }
    let (offender_family, offender_octets) = match offender {
        Some(fields) => fields,
        None => return HopReply::Failed(ErrorKind::InvalidData),
    };
    if offender_family != AF_INET {
        return HopReply::Failed(ErrorKind::InvalidData);
    }
    let offender_addr = Ipv4Addr::new(
        offender_octets[0],
        offender_octets[1],
        offender_octets[2],
        offender_octets[3],
    );
    match icmp_type {
        // ICMP time exceeded: the reporting router expired our TTL.
        11 => HopReply::Expired(offender_addr),
        // ICMP destination unreachable.
        3 => {
            if offender_addr == destination {
                HopReply::Reached(offender_addr)
            } else {
                HopReply::Unreachable(offender_addr)
            }
        }
        _ => HopReply::Failed(ErrorKind::Other),
    }
}

#[cfg(test)]
mod tests {
    use super::{AF_INET, ORIGIN_ICMP, classify, parse_control, payload_is_probe};
    use crate::trace::{HopReply, PROBE_PAYLOAD};
    use std::io::ErrorKind;
    use std::net::Ipv4Addr;

    const ORIGIN_LOCAL: u32 = 1;
    const AF_INET6: u16 = 10;
    /// `IPPROTO_IP` and `IP_RECVERR` as ancillary level/type.
    const LEVEL_IP: i32 = 0;
    const TYPE_RECVERR: i32 = 11;

    /// Layout `(cmsg_len offset, cmsg_len byte width, header size)` used to
    /// build fixtures; mirrors `parse_control`'s target-specific reads.
    fn cmsg_layout() -> (usize, usize, usize) {
        #[cfg(target_env = "musl")]
        let (len_off, len_width, hdr) = {
            let hdr = std::mem::size_of::<libc::cmsghdr>();
            let w = std::mem::size_of::<libc::socklen_t>();
            // `cmsg_len` sits at offset 4 only on 64-bit big-endian musl.
            #[cfg(all(target_pointer_width = "64", target_endian = "big"))]
            let len_off = 4;
            #[cfg(not(all(target_pointer_width = "64", target_endian = "big")))]
            let len_off = 0;
            (len_off, w, hdr)
        };
        // glibc (and other non-musl targets): `cmsg_len` is a `size_t` at
        // offset 0, then `cmsg_level` + `cmsg_type` (two `int`s).
        #[cfg(not(target_env = "musl"))]
        let (len_off, len_width, hdr) = {
            let w = std::mem::size_of::<usize>();
            (0, w, w + 8)
        };
        (len_off, len_width, hdr)
    }

    /// Encode a small length at the target's `cmsg_len` width. When the
    /// field is pointer-sized, the native `usize` encoding is exact; otherwise
    /// (e.g. `socklen_t` on 64-bit big-endian musl) narrow to `u32`, safe for
    /// all fixture values, and encode at the field's own width so the first
    /// `len_width` bytes are meaningful on any endianness.
    fn encode_cmsg_len(length: usize, len_width: usize) -> [u8; std::mem::size_of::<usize>()] {
        let mut out = [0u8; std::mem::size_of::<usize>()];
        if len_width == std::mem::size_of::<usize>() {
            out = length.to_ne_bytes();
        } else {
            let narrow = (length as u32).to_ne_bytes();
            out[..narrow.len()].copy_from_slice(&narrow);
        }
        out
    }

    /// Build one `cmsghdr` carrying a full offender record, laid out the
    /// same way `parse_control` reads it for the current target (`cmsg_len`
    /// is `size_t` on glibc, `socklen_t` on musl, at its real offset).
    fn recverr_cmsg() -> Vec<u8> {
        let (len_off, len_width, hdr) = cmsg_layout();
        // Zero-fill the header so musl's 64-bit `__pad1` is defined.
        let mut msg = vec![0u8; hdr];
        // cmsg_len = header + sock_extended_err (16) + sockaddr_in (16);
        // encoded at the target's `cmsg_len` width and endianness.
        let encoded = encode_cmsg_len(hdr + 32, len_width);
        msg[len_off..len_off + len_width].copy_from_slice(&encoded[..len_width]);
        // `cmsg_level` and `cmsg_type` are the last two `int`s of the header
        // on every supported layout.
        msg[hdr - 8..hdr - 4].copy_from_slice(&LEVEL_IP.to_ne_bytes());
        msg[hdr - 4..hdr].copy_from_slice(&TYPE_RECVERR.to_ne_bytes());
        // sock_extended_err: errno, origin, type, code, ident, info, data.
        msg.extend_from_slice(&0u32.to_ne_bytes()); // ee_errno
        msg.push(ORIGIN_ICMP as u8); // ee_origin
        msg.push(11); // ee_type: time exceeded
        msg.push(0); // ee_code
        msg.push(0); // ee_ident
        msg.extend_from_slice(&0u32.to_ne_bytes()); // ee_info
        msg.extend_from_slice(&0u32.to_ne_bytes()); // ee_data
        // offender sockaddr_in: family (native), port (BE), addr (BE).
        msg.extend_from_slice(&AF_INET.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&[10, 0, 0, 1]);
        msg.extend_from_slice(&[0u8; 8]); // sin_zero: the record is 16 bytes
        msg
    }

    #[test]
    fn non_icmp_origin_is_invalid() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            classify(ORIGIN_LOCAL, 11, Some((AF_INET, [10, 0, 0, 1])), dest),
            HopReply::Failed(ErrorKind::InvalidData)
        );
    }

    #[test]
    fn missing_offender_is_invalid() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            classify(ORIGIN_ICMP, 11, None, dest),
            HopReply::Failed(ErrorKind::InvalidData)
        );
    }

    #[test]
    fn time_exceeded_reports_router() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        let router = Ipv4Addr::new(10, 0, 0, 1);
        assert_eq!(
            classify(ORIGIN_ICMP, 11, Some((AF_INET, [10, 0, 0, 1])), dest),
            HopReply::Expired(router)
        );
    }

    #[test]
    fn unreachable_from_destination_is_a_reach() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            classify(ORIGIN_ICMP, 3, Some((AF_INET, [192, 0, 2, 1])), dest),
            HopReply::Reached(dest)
        );
    }

    #[test]
    fn unreachable_from_router_is_unreachable() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            classify(ORIGIN_ICMP, 3, Some((AF_INET, [10, 0, 0, 1])), dest),
            HopReply::Unreachable(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn unknown_icmp_type_fails() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            classify(ORIGIN_ICMP, 5, Some((AF_INET, [10, 0, 0, 1])), dest),
            HopReply::Failed(ErrorKind::Other)
        );
    }

    #[test]
    fn wrong_offender_family_fails() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            classify(ORIGIN_ICMP, 11, Some((AF_INET6, [10, 0, 0, 1])), dest),
            HopReply::Failed(ErrorKind::InvalidData)
        );
    }

    #[test]
    fn offender_s_addr_ne_bytes_are_network_octets() {
        assert_eq!(
            u32::from(Ipv4Addr::new(192, 0, 2, 1)).to_be().to_ne_bytes(),
            [192, 0, 2, 1]
        );
    }

    #[test]
    fn parse_control_extracts_offender() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        let parsed = parse_control(&recverr_cmsg()).expect("parses");
        assert_eq!(parsed.origin, ORIGIN_ICMP);
        assert_eq!(parsed.icmp_type, 11);
        assert_eq!(parsed.offender, (AF_INET, [10, 0, 0, 1]));
        assert_eq!(
            classify(parsed.origin, parsed.icmp_type, Some(parsed.offender), dest),
            HopReply::Expired(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn message_shorter_than_header_is_invalid() {
        let mut msg = recverr_cmsg();
        let (_, _, hdr) = cmsg_layout();
        msg.truncate(hdr - 1);
        assert_eq!(parse_control(&msg), Err(ErrorKind::InvalidData));
        assert_eq!(parse_control(&[]), Err(ErrorKind::InvalidData));
    }

    #[test]
    fn cmsg_len_too_short_for_offender_is_invalid() {
        let (len_off, len_width, hdr) = cmsg_layout();
        let mut msg = recverr_cmsg();
        // Shrink cmsg_len (at its true offset and width) so it no longer
        // covers the offender record.
        let short = encode_cmsg_len(hdr + 16, len_width);
        msg[len_off..len_off + len_width].copy_from_slice(&short[..len_width]);
        assert_eq!(parse_control(&msg), Err(ErrorKind::InvalidData));
        // Even a length exceeding the buffer is rejected.
        let mut msg = recverr_cmsg();
        let huge = encode_cmsg_len(4096, len_width);
        msg[len_off..len_off + len_width].copy_from_slice(&huge[..len_width]);
        assert_eq!(parse_control(&msg), Err(ErrorKind::InvalidData));
    }

    #[test]
    fn error_queue_source_name_mismatches_fail_invalid_data() {
        let dest = Ipv4Addr::new(192, 0, 2, 1);
        let port = 33434u16;
        // Parse a valid queued control message so the scenario starts from a
        // real `IP_RECVERR` record, independently classified as a hop.
        let parsed = parse_control(&recverr_cmsg()).expect("parses");
        assert_eq!(
            classify(parsed.origin, parsed.icmp_type, Some(parsed.offender), dest),
            HopReply::Expired(Ipv4Addr::new(10, 0, 0, 1))
        );
        // A queued error whose original destination ADDRESS differs is
        // rejected before classification.
        assert_eq!(
            super::classify_queued_error(
                &parsed,
                AF_INET,
                [192, 0, 2, 2],
                port.to_be(),
                dest,
                port
            ),
            HopReply::Failed(ErrorKind::InvalidData)
        );
        // A queued error whose original destination PORT differs likewise.
        assert_eq!(
            super::classify_queued_error(
                &parsed,
                AF_INET,
                [192, 0, 2, 1],
                (port + 1).to_be(),
                dest,
                port
            ),
            HopReply::Failed(ErrorKind::InvalidData)
        );
        // Sanity: the exact original destination name yields the parsed
        // fixture's classification (ICMP time exceeded, offender 10.0.0.1).
        assert_eq!(
            super::classify_queued_error(
                &parsed,
                AF_INET,
                [192, 0, 2, 1],
                port.to_be(),
                dest,
                port
            ),
            HopReply::Expired(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn payload_prefix_rules() {
        let mut longer = PROBE_PAYLOAD.to_vec();
        longer.push(0xaa);
        assert!(payload_is_probe(&longer));
        assert!(payload_is_probe(&PROBE_PAYLOAD));
        assert!(!payload_is_probe(&PROBE_PAYLOAD[..15]));
        let mut wrong = PROBE_PAYLOAD;
        wrong[7] ^= 0x01;
        assert!(!payload_is_probe(&wrong));
        assert!(!payload_is_probe(&[]));
    }
}
