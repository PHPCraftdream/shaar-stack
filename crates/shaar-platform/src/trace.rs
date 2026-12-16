//! Safe IPv4 single-hop traceroute probing.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

/// Fixed 16-byte payload sent with every probe.
pub const PROBE_PAYLOAD: [u8; 16] = *b"shaar-trace-0001";

/// Upper bound for the caller-supplied wait.
pub const MAX_WAIT: Duration = Duration::from_secs(1);

/// Outcome of a single probe sent towards `destination` with a given TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopReply {
    /// Time-to-live expired at `address` (an intermediate router).
    Expired(Ipv4Addr),
    /// The destination replied (TTL large enough to reach it).
    Reached(Ipv4Addr),
    /// A router reported a unreachability for the probe.
    Unreachable(Ipv4Addr),
    /// No reply within the wait window.
    Silent,
    /// The platform does not support the operation.
    Unsupported,
    /// The operation failed locally or with an unrecognized remote status.
    Failed(std::io::ErrorKind),
}

/// Send one ICMP probe towards `destination` with the given `ttl`.
///
/// Blocks for at most `min(wait, MAX_WAIT)`. Sends exactly one probe and
/// performs no unbounded allocation. `ttl == 0` returns
/// [`HopReply::Failed`]`(`[`ErrorKind::InvalidInput`]`)` without any system
/// call. A zero wait dispatches to the backend as a zero
/// timeout: an immediate non-blocking attempt that sends the probe and makes
/// one immediate reception attempt without blocking. A positive wait shorter
/// than one millisecond is rounded up to one millisecond before the backend
/// runs, so no positive wait ever maps to a zero timeout.
pub fn probe_hop(destination: SocketAddrV4, ttl: u8, wait: Duration) -> HopReply {
    if ttl == 0 {
        return HopReply::Failed(ErrorKind::InvalidInput);
    }
    let clamped = wait.min(MAX_WAIT);
    // A zero wait dispatches as a zero timeout (immediate non-blocking
    // attempt); any positive wait is rounded up so the backend never
    // receives a zero timeout for a positive wait.
    let millis = if clamped.is_zero() {
        0
    } else {
        (clamped.as_millis().min(1000) as u32).max(1)
    };
    #[cfg(windows)]
    {
        windows_ffi::send_echo(destination.ip(), ttl, millis)
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        unix_ffi::send_echo(destination, ttl, millis)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_ffi;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[allow(unsafe_code)]
mod unix_ffi;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod unix_parse;
