//! The production adapter of the trace walk to the platform prober (leaf TRACE-1).
//!
//! [`SystemProber`] delegates every hop to [`shaar_platform::trace::probe_hop`]
//! on the targets where it exists, and reports [`super::Reply::Unsupported`]
//! everywhere else. [`trace_on_blocking_pool`] takes the gate's
//! [`super::TracePermit`] first, then runs the whole [`super::trace_chain`] in
//! one `tokio::task::spawn_blocking` closure holding the permit, so no probe
//! ever blocks an executor thread.

use std::net::SocketAddrV4;

use super::{ChainTrace, GateRefusal, HopProber, Reply, TraceEnd, TraceGate, trace_chain};

/// The socket-level prober backed by the platform.
// No caller yet: the caller wiring is a later leaf.
#[allow(dead_code)]
pub(crate) struct SystemProber;

#[cfg(any(windows, target_os = "linux", target_os = "android"))]
// No caller yet: the caller wiring is a later leaf.
#[allow(dead_code)]
impl SystemProber {
    /// Converts one platform hop reply into the walk's reply, one to one.
    fn hop_reply(reply: shaar_platform::trace::HopReply) -> Reply {
        match reply {
            shaar_platform::trace::HopReply::Expired(addr) => Reply::Expired(addr),
            shaar_platform::trace::HopReply::Reached(addr) => Reply::Reached(addr),
            shaar_platform::trace::HopReply::Unreachable(addr) => Reply::Unreachable(addr),
            shaar_platform::trace::HopReply::Silent => Reply::Silent,
            shaar_platform::trace::HopReply::Unsupported => Reply::Unsupported,
            shaar_platform::trace::HopReply::Failed(kind) => Reply::Failed(kind),
        }
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "android"))]
// No caller yet: the caller wiring is a later leaf.
#[allow(dead_code)]
impl HopProber for SystemProber {
    fn probe(&self, destination: SocketAddrV4, ttl: u8, wait: std::time::Duration) -> Reply {
        Self::hop_reply(shaar_platform::trace::probe_hop(destination, ttl, wait))
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
// Unsupported targets cannot probe; the walk then ends as [`Reply::Unsupported`].
// No caller yet: the caller wiring is a later leaf.
#[allow(dead_code)]
impl HopProber for SystemProber {
    fn probe(&self, _destination: SocketAddrV4, _ttl: u8, _wait: std::time::Duration) -> Reply {
        Reply::Unsupported
    }
}

/// Walks the trace toward `destination` inside one blocking closure.
///
/// The gate is asked first on the calling thread; on admission the whole
/// [`super::trace_chain`] runs on the blocking pool behind the permit, which is
/// dropped when the closure exits, panic or not.
// No caller yet: the caller wiring is a later leaf.
#[allow(dead_code)]
pub(crate) async fn trace_on_blocking_pool(
    destination: SocketAddrV4,
    gate: &TraceGate,
    generation: u64,
) -> Result<ChainTrace, GateRefusal> {
    let permit = gate.try_begin(generation)?;

    let joined = tokio::task::spawn_blocking(move || {
        let prober = SystemProber;
        let trace = trace_chain(&prober, destination);
        drop(permit);
        trace
    });

    // A cancelled or panicked blocking task ends the walk as a plain failure.
    match joined.await {
        Ok(trace) => Ok(trace),
        Err(_join_error) => Ok(ChainTrace {
            hops: Vec::new(),
            end: TraceEnd::Failed(std::io::ErrorKind::Other),
        }),
    }
}
