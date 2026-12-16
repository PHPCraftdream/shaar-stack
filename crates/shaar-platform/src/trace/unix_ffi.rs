//! Unix (Linux and Android) ICMP backend built on connected UDP sockets
//! with `IP_RECVERR` error-queue reception.
//!
//! Pure parsing of the ancillary data lives in the sibling `unix_parse`
//! module; only descriptor handling and kernel traversal remain here.

use std::io::ErrorKind;
use std::net::SocketAddrV4;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use libc::{
    AF_INET, EACCES, EAGAIN, EINTR, ENOPROTOOPT, EOPNOTSUPP, EPERM, IP_RECVERR, IP_TTL, IPPROTO_IP,
    MSG_CTRUNC, MSG_DONTWAIT, MSG_ERRQUEUE, POLLERR, POLLHUP, POLLIN, POLLNVAL, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_NONBLOCK, in_addr, iovec, msghdr, pollfd, sockaddr, sockaddr_in,
};

use super::unix_parse;
use super::{HopReply, PROBE_PAYLOAD};

/// Fixed payload size in bytes.
const PAYLOAD_LEN: usize = PROBE_PAYLOAD.len();
/// Error-queue data buffer size (payload plus slack, hard-bounded).
const DATA_BUF_LEN: usize = 64;
/// Control (ancillary) buffer size, hard-bounded.
const CONTROL_BUF_LEN: usize = 256;
/// A reply datagram buffer (payload plus slack, hard-bounded).
const RECV_BUF_LEN: usize = 64;

/// Owns the socket file descriptor and closes it on every exit path.
struct FdGuard(OwnedFd);

impl FdGuard {
    /// Creates a connected UDP socket with cloexec and nonblocking flags.
    fn new() -> std::io::Result<Self> {
        // SAFETY: plain `socket(2)` call with no pointers; a positive return
        // value is a freshly allocated, still-owned descriptor that is
        // immediately wrapped in `OwnedFd` before any fallible operation.
        let fd = unsafe {
            libc::socket(
                AF_INET,
                SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                0, // IPPROTO_IP
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid, exclusively owned descriptor returned by a
        // successful `socket(2)`; `OwnedFd` takes ownership and closes it on
        // drop, guaranteeing closure on every later path.
        Ok(FdGuard(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn raw(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

/// Send one probe and map the native result into [`HopReply`]. Expiry of
/// the shared deadline at any stage yields [`HopReply::Silent`], distinct
/// from a real error. A zero `timeout_millis` is an immediate nonblocking
/// attempt: exactly one send followed by one zero-time reception attempt,
/// with no retry, blocking, or looping.
pub(super) fn send_echo(destination: SocketAddrV4, ttl: u8, timeout_millis: u32) -> HopReply {
    let zero_wait = timeout_millis == 0;
    // One monotonic deadline governs the whole probe: send backpressure and
    // the response wait share it and never extend it. It is captured before
    // the socket is created so that setup syscalls cannot shorten the wait.
    // A zero-wait probe has no deadline at all.
    let deadline = if zero_wait {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(u64::from(timeout_millis)))
    };

    let socket = match FdGuard::new() {
        Ok(s) => s,
        Err(e) => return HopReply::Failed(e.kind()),
    };

    // Set the time-to-live before connecting.
    let ttl_c: libc::c_int = libc::c_int::from(ttl);
    if let Some(reply) = set_int_option(socket.raw(), IP_TTL as i32, ttl_c) {
        return reply;
    }
    // Ask the kernel to queue ICMP errors on the error queue.
    if let Some(reply) = set_int_option(socket.raw(), IP_RECVERR as i32, 1) {
        return reply;
    }

    // Connect the socket to the destination so `send` and the error queue
    // are scoped to this single hop.
    let dest_sockaddr = sockaddr_in {
        sin_family: AF_INET as libc::sa_family_t,
        sin_port: u16::to_be(destination.port()),
        sin_addr: in_addr {
            s_addr: u32::from(*destination.ip()).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: `dest_sockaddr` is a fully initialized `sockaddr_in` valid for
    // the whole `connect` call; the cast to `sockaddr` is the documented
    // usage for `connect(2)` and the length is its exact size.
    let connect_rc = unsafe {
        libc::connect(
            socket.raw(),
            &dest_sockaddr as *const sockaddr_in as *const sockaddr,
            std::mem::size_of::<sockaddr_in>() as libc::socklen_t,
        )
    };
    if connect_rc != 0 {
        let err = std::io::Error::last_os_error();
        return HopReply::Failed(err.kind());
    }

    // Send exactly the fixed payload; handle EINTR and transient fullness
    // with a bounded poll for writability until the shared deadline. An
    // expired deadline is silence, not an error. A zero-wait probe skips
    // the deadline entirely: one nonblocking send attempt, never rejected
    // by an expired-deadline guard and never retried.
    if zero_wait {
        match send_probe_once(&socket) {
            Ok(()) => {}
            // EINTR/EAGAIN and similar transient outcomes on the single
            // immediate attempt are silence, not errors.
            Err(ErrorKind::TimedOut) => return HopReply::Silent,
            Err(kind) => return HopReply::Failed(kind),
        }
    } else {
        // Infallible: `zero_wait` is false here, so the deadline captured at
        // entry is always `Some`; if it ever were not, fall back to the
        // zero-wait path rather than panicking.
        let Some(deadline) = deadline else {
            return wait_for_reply_zero(&socket, &destination);
        };
        match send_probe(&socket, deadline) {
            Ok(()) => {}
            Err(ErrorKind::TimedOut) => return HopReply::Silent,
            Err(kind) => return HopReply::Failed(kind),
        }
        return wait_for_reply(&socket, &destination, deadline);
    }

    wait_for_reply_zero(&socket, &destination)
}

/// Set an integer socket option; map documented unsupported errnos to
/// [`HopReply::Unsupported`], everything else to the raw error kind.
/// Returns `None` on success.
fn set_int_option(fd: RawFd, optname: i32, value: libc::c_int) -> Option<HopReply> {
    // SAFETY: `value` is a live `c_int` on this stack frame and the option
    // length matches its size exactly, as required by `setsockopt(2)`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            IPPROTO_IP as i32,
            optname,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return None;
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code)
            if code == EPERM || code == EACCES || code == ENOPROTOOPT || code == EOPNOTSUPP =>
        {
            return Some(HopReply::Unsupported);
        }
        Some(_) => {}
        None => return Some(HopReply::Failed(err.kind())),
    }
    Some(HopReply::Failed(err.kind()))
}

/// Send the fixed payload once, retrying on `EINTR` and waiting for
/// writability on `EAGAIN`/`EWOULDBLOCK` until the caller's deadline. The
/// deadline is rechecked after every interruption and every writable
/// wakeup before retrying.
fn send_probe(socket: &FdGuard, deadline: Instant) -> Result<(), ErrorKind> {
    // An already-expired deadline sends nothing.
    if Instant::now() >= deadline {
        return Err(ErrorKind::TimedOut);
    }
    loop {
        // SAFETY: the iovec points to the static `PROBE_PAYLOAD` slice which
        // outlives the `send` call; the socket is a valid open descriptor.
        let sent = unsafe {
            libc::send(
                socket.raw(),
                PROBE_PAYLOAD.as_ptr() as *const libc::c_void,
                PAYLOAD_LEN,
                0,
            )
        };
        if sent == PAYLOAD_LEN as isize {
            return Ok(());
        }
        if sent >= 0 {
            // A short send on a connected UDP socket is treated as failure.
            return Err(ErrorKind::InvalidData);
        }
        let err = std::io::Error::last_os_error();
        let code = match err.raw_os_error() {
            Some(code) => code,
            None => return Err(err.kind()),
        };
        if code == EINTR {
            // Recheck the shared deadline before retrying the send.
            if Instant::now() >= deadline {
                return Err(ErrorKind::TimedOut);
            }
            continue;
        }
        if code == EAGAIN {
            match poll_one(socket.raw(), libc::POLLOUT, deadline) {
                PollOutcome::Ready(revents) if revents & libc::POLLOUT != 0 => {
                    // Recheck the shared deadline before retrying the send.
                    if Instant::now() >= deadline {
                        return Err(ErrorKind::TimedOut);
                    }
                    continue;
                }
                PollOutcome::Failed(kind) => return Err(kind),
                // Not writable yet, timed out, or ready without POLLOUT
                // (e.g. error/hup): nothing more can be sent in time.
                _ => return Err(ErrorKind::TimedOut),
            }
        }
        return Err(err.kind());
    }
}

/// One immediate nonblocking send attempt for the zero-wait path. Any
/// transient failure (`EINTR`, `EAGAIN`) maps to `TimedOut` (silence at the
/// caller) with no retry and no loop.
fn send_probe_once(socket: &FdGuard) -> Result<(), ErrorKind> {
    // SAFETY: the iovec points to the static `PROBE_PAYLOAD` slice which
    // outlives the `send` call; the socket is a valid open descriptor.
    let sent = unsafe {
        libc::send(
            socket.raw(),
            PROBE_PAYLOAD.as_ptr() as *const libc::c_void,
            PAYLOAD_LEN,
            0,
        )
    };
    if sent == PAYLOAD_LEN as isize {
        return Ok(());
    }
    if sent >= 0 {
        // A short send on a connected UDP socket is treated as failure.
        return Err(ErrorKind::InvalidData);
    }
    let err = std::io::Error::last_os_error();
    if let Some(code) = err.raw_os_error() {
        if code == EINTR || code == EAGAIN {
            // No retry on the immediate attempt: transient inability to
            // send is silence for a zero wait.
            return Err(ErrorKind::TimedOut);
        }
    }
    Err(err.kind())
}

/// Zero-wait reception: one immediate zero-time poll of the error queue
/// (`POLLERR`, delivered via the regular readiness set) and `POLLIN`, then
/// at most one nonblocking reception attempt of each kind. No retry, no
/// loop, no blocking; no readiness means silence.
fn wait_for_reply_zero(socket: &FdGuard, destination: &SocketAddrV4) -> HopReply {
    let mut fds = pollfd {
        fd: socket.raw(),
        events: POLLERR | POLLIN,
        revents: 0,
    };
    // SAFETY: `fds` is a fully initialized single-element `pollfd` array
    // valid for the whole call; nfds is 1.
    let rc = unsafe { libc::poll(&mut fds, 1, 0) };
    if rc < 0 {
        // A single interrupted poll is not retried on the zero-wait path.
        let _ = std::io::Error::last_os_error();
        return HopReply::Silent;
    }
    if rc == 0 {
        return HopReply::Silent;
    }
    if fds.revents & POLLERR != 0 {
        if let Some(reply) = read_error_queue(socket, destination) {
            return reply;
        }
        // Error queue empty after all: still allow one datagram attempt.
    }
    if fds.revents & POLLIN != 0 {
        return read_datagram(socket, destination);
    }
    HopReply::Silent
}

/// Result of one bounded poll; `Ready` carries the returned `revents`.
enum PollOutcome {
    Ready(libc::c_short),
    TimedOut,
    Failed(ErrorKind),
}

/// Poll a single descriptor for `events` until `deadline` (monotonic, no
/// busy loop: each iteration sleeps for the remaining milliseconds, always
/// at least one so `poll` never sees a zero timeout for a positive wait).
fn poll_one(fd: RawFd, events: libc::c_short, deadline: Instant) -> PollOutcome {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return PollOutcome::TimedOut;
        }
        let remaining_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(1000) as libc::c_int;
        let timeout = remaining_ms.max(1);
        let mut fds = pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: `fds` is a fully initialized single-element `pollfd` array
        // valid for the whole call; nfds is 1.
        let rc = unsafe { libc::poll(&mut fds, 1, timeout) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                // Recheck the monotonic deadline before retrying.
                if Instant::now() >= deadline {
                    return PollOutcome::TimedOut;
                }
                continue;
            }
            return PollOutcome::Failed(err.kind());
        }
        if rc == 0 {
            // Loop back so the monotonic deadline decides.
            continue;
        }
        if fds.revents & (POLLHUP | POLLNVAL) != 0 {
            return PollOutcome::Failed(ErrorKind::ConnectionAborted);
        }
        return PollOutcome::Ready(fds.revents);
    }
}

/// Wait for the ICMP error (or a datagram echo) and classify it.
fn wait_for_reply(socket: &FdGuard, destination: &SocketAddrV4, deadline: Instant) -> HopReply {
    loop {
        let revents = match poll_one(socket.raw(), POLLERR | POLLIN, deadline) {
            PollOutcome::TimedOut => return HopReply::Silent,
            PollOutcome::Failed(kind) => return HopReply::Failed(kind),
            PollOutcome::Ready(revents) => revents,
        };
        if revents & POLLERR != 0 {
            match read_error_queue(socket, destination) {
                Some(reply) => return reply,
                // Queue momentarily empty: keep waiting inside the same
                // deadline; the next loop iteration re-enters `poll_one`, so
                // there is no busy spin. Silence only once it expires.
                None => {
                    if Instant::now() >= deadline {
                        return HopReply::Silent;
                    }
                    continue;
                }
            }
        }
        if revents & POLLIN != 0 {
            return read_datagram(socket, destination);
        }
        // Unrelated readiness bits: retry under the same deadline rather
        // than discarding the poll result as success or failure.
    }
}

/// Read one datagram. Because the socket is connected, any datagram the
/// kernel delivers from the verified original destination (address and
/// port checked via the kernel-reported source name) counts as the
/// destination being reached — no echo payload correlation is required.
fn read_datagram(socket: &FdGuard, destination: &SocketAddrV4) -> HopReply {
    let mut buf = [0u8; RECV_BUF_LEN];
    let mut name = zeroed_sockaddr_in();
    let mut iov = iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero `msghdr` is a valid initial state for
    // `recvmsg(2)`; the required fields are set explicitly below. Zeroing is
    // used because musl's `msghdr` has private padding fields that a struct
    // literal cannot initialize.
    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut name as *mut sockaddr_in as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<sockaddr_in>() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = std::ptr::null_mut();
    msg.msg_controllen = 0 as _;
    msg.msg_flags = 0;
    // SAFETY: `msg` and every buffer it references (`iov`, `name`, `buf`)
    // are fully initialized stack values that outlive the call; the null
    // control pointer with zero length is valid for `recvmsg(2)`.
    let n = unsafe { libc::recvmsg(socket.raw(), &mut msg, MSG_DONTWAIT as libc::c_int) };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        let code = match err.raw_os_error() {
            Some(code) => code,
            None => return HopReply::Failed(err.kind()),
        };
        if code == EAGAIN || code == EINTR {
            return HopReply::Silent;
        }
        return HopReply::Failed(err.kind());
    }
    // The kernel-reported source name is only meaningful if it carries a
    // whole `sockaddr_in` for an IPv4 peer; verify the full original
    // destination (address and port) before accepting anything.
    if (msg.msg_namelen as usize) < std::mem::size_of::<sockaddr_in>() {
        return HopReply::Failed(ErrorKind::InvalidData);
    }
    // `s_addr` holds the network-order octets as a native-endian integer
    // (populated via `to_be`), so `to_ne_bytes` recovers the octets exactly
    // as they are stored in memory on any endianness.
    if unix_parse::original_destination_reply(
        u16::from(name.sin_family),
        name.sin_addr.s_addr.to_ne_bytes(),
        name.sin_port,
        *destination.ip(),
        destination.port(),
    ) != HopReply::Reached(*destination.ip())
    {
        return HopReply::Failed(ErrorKind::InvalidData);
    }
    // A real reply from the connected peer means the destination answered.
    HopReply::Reached(*destination.ip())
}

/// Freshly zeroed `sockaddr_in` storage.
fn zeroed_sockaddr_in() -> sockaddr_in {
    sockaddr_in {
        sin_family: 0,
        sin_port: 0,
        sin_addr: in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    }
}

/// Receive and classify one ICMP error from the `IP_RECVERR` queue.
/// Returns `None` when the queue is (momentarily) empty.
fn read_error_queue(socket: &FdGuard, destination: &SocketAddrV4) -> Option<HopReply> {
    let mut data = [0u8; DATA_BUF_LEN];
    let mut control = ControlBuffer::zeroed();
    let mut name = zeroed_sockaddr_in();
    let mut iov = iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: an all-zero `msghdr` is a valid initial state for
    // `recvmsg(2)`; the required fields are set explicitly below. Zeroing is
    // used because musl's `msghdr` has private padding fields that a struct
    // literal cannot initialize.
    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut name as *mut sockaddr_in as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<sockaddr_in>() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = control.0.as_mut_ptr() as *mut libc::c_void;
    // `msg_controllen` is `size_t` on Linux and Android.
    msg.msg_controllen = control.0.len() as _;
    msg.msg_flags = 0;
    // SAFETY: `msg` plus all referenced buffers (`iov`, `data`, `control`,
    // `name`) are fully initialized stack values that outlive the call; the
    // control buffer is 8-byte aligned and sized exactly as announced in
    // `msg_controllen`, satisfying the `recvmsg(2)` contract for ancillary
    // data written by the kernel into it.
    let n = unsafe {
        libc::recvmsg(
            socket.raw(),
            &mut msg,
            (MSG_ERRQUEUE | MSG_DONTWAIT) as libc::c_int,
        )
    };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        let code = match err.raw_os_error() {
            Some(code) => code,
            None => return Some(HopReply::Failed(err.kind())),
        };
        if code == EAGAIN || code == EINTR {
            return None;
        }
        return Some(HopReply::Failed(err.kind()));
    }
    if msg.msg_flags & MSG_CTRUNC != 0 {
        return Some(HopReply::Failed(ErrorKind::InvalidData));
    }
    // On the error queue, `msg_name` is the original destination the failed
    // datagram was sent to, not the ICMP offender (which lives in the
    // ancillary data); require it to match the connected destination address
    // and port exactly before accepting anything.
    if (msg.msg_namelen as usize) < std::mem::size_of::<sockaddr_in>() {
        return Some(HopReply::Failed(ErrorKind::InvalidData));
    }
    // The error-queue payload must start with the probe payload; a longer
    // payload is accepted, a shorter or non-prefix one is not.
    let data_len = (n as usize).min(DATA_BUF_LEN);
    if !unix_parse::payload_is_probe(&data[..data_len]) {
        return Some(HopReply::Failed(ErrorKind::InvalidData));
    }
    // The kernel reports the actual control extent written; never walk past
    // it. Cap defensively at the advertised buffer size.
    // Normalize to `usize` before `min`: `msg_controllen` is `socklen_t` on
    // musl and `size_t` elsewhere, so compare in a single common type.
    let received = (msg.msg_controllen as usize).min(control.0.len());
    // Pure, safe parsing of the ancillary bytes followed by classification
    // of the queued error together with the kernel-reported original
    // destination name.
    let parsed = match unix_parse::parse_control(&control.0[..received]) {
        Ok(parsed) => parsed,
        Err(kind) => return Some(HopReply::Failed(kind)),
    };
    Some(unix_parse::classify_queued_error(
        &parsed,
        u16::from(name.sin_family),
        name.sin_addr.s_addr.to_ne_bytes(),
        name.sin_port,
        *destination.ip(),
        destination.port(),
    ))
}

/// 256-byte control buffer aligned for `cmsghdr` access.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct ControlBuffer([u8; CONTROL_BUF_LEN]);

impl ControlBuffer {
    fn zeroed() -> Self {
        ControlBuffer([0u8; CONTROL_BUF_LEN])
    }
}
