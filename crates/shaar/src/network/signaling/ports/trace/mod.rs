//! The bounded trace walk toward a peer (leaf TRACE-1, walk half).
//!
//! [`trace_chain`] walks from TTL 2 to TTL 5 toward one destination, keeping
//! only candidate routers. It is pure: every packet and every real wait belongs
//! to the prober behind [`HopProber`]. The walk never sleeps, never logs and
//! never renders an address. The walk's destination is a stable root-name-server
//! address chosen by the granted episode's generation (leaf TRACE-2, module
//! [`targets`]).

mod gate;
mod hop;
mod system;
mod targets;
#[cfg(test)]
mod tests;

pub(crate) use gate::{GateRefusal, TraceGate};
// Entry points of the later wiring leaf; no product caller exists yet.
#[allow(unused_imports)]
pub(crate) use gate::process_gate;
pub(crate) use hop::{HopClass, classify};
#[allow(unused_imports)]
pub(crate) use system::{SystemProber, trace_on_blocking_pool};
pub(crate) use targets::trace_destination;

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

/// The first hop the walk probes: TTL 1 is the own router, already known.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
pub(crate) const FIRST_TTL: u8 = 2;
/// The last hop the walk probes, whatever the budget says.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
pub(crate) const LAST_TTL: u8 = 5;
/// The wait the walk accounts for one probe.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
pub(crate) const HOP_WAIT: Duration = Duration::from_millis(250);
/// The whole budget of the walk: four probes of [`HOP_WAIT`], accounted, not slept.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
pub(crate) const TRACE_WAIT: Duration = Duration::from_secs(1);

/// The prober the walk asks for one probe. The walk owns the budget; the
/// prober owns the socket.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
pub(crate) trait HopProber {
    /// Sends one probe and reports what answered.
    fn probe(&self, destination: SocketAddrV4, ttl: u8, wait: Duration) -> Reply;
}

/// How one probe of the [`HopProber`] answered. Every variant other than
/// [`Reply::Expired`] ends the walk; only [`Reply::Expired`] can add a candidate.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// A router whose hop budget was spent answered with this source address.
    Expired(Ipv4Addr),
    /// The destination answered.
    Reached(Ipv4Addr),
    /// The probe reported the destination unreachable via this address.
    Unreachable(Ipv4Addr),
    /// No reply came back within the wait of the probe.
    Silent,
    /// The prober cannot probe at all.
    Unsupported,
    /// The probe failed with this error kind.
    Failed(std::io::ErrorKind),
}

/// One candidate hop the walk kept: the TTL it answered at and its classified
/// source address.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hop {
    /// The TTL of the probe the router answered.
    pub(crate) ttl: u8,
    /// The source address of the reply.
    pub(crate) addr: Ipv4Addr,
    /// The class the walk assigned to the source address.
    pub(crate) class: HopClass,
}

/// Why a finished walk stopped, other than running out of its budget.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TraceEnd {
    /// A globally routable router answered; the address is reported, not kept.
    PublicHop(Ipv4Addr),
    /// The destination itself answered from this address.
    DestinationReached(Ipv4Addr),
    /// No reply came back at this TTL.
    SilentAt(u8),
    /// The destination was reported unreachable at this TTL via this address.
    UnreachableAt(u8, Ipv4Addr),
    /// The budget ran out before any other end was reached.
    Exhausted,
    /// The prober cannot probe at all.
    Unsupported,
    /// The probe failed with this error kind.
    Failed(std::io::ErrorKind),
}

/// What a finished walk learned.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainTrace {
    /// The candidate hops the walk kept, in the order it probed them.
    pub(crate) hops: Vec<Hop>,
    /// Why the walk stopped.
    pub(crate) end: TraceEnd,
}

/// Walks from [`FIRST_TTL`] to [`LAST_TTL`] toward `destination`, asking
/// `prober` for every hop. Each probe is asked with a wait of [`HOP_WAIT`] or
/// the remaining [`TRACE_WAIT`], whichever is shorter; the full selected wait is
/// debited and a wait is never zero. The walk errors as
/// [`TraceEnd::Failed`] with [`io::ErrorKind::InvalidData`] when a reply's
/// source classifies as other-class or when two consecutive candidate hops
/// answer from the same address.
// Caller wiring is a later leaf; unused until then.
#[allow(dead_code)]
#[must_use]
pub(crate) fn trace_chain<P: HopProber>(prober: &P, destination: SocketAddrV4) -> ChainTrace {
    let mut hops = Vec::with_capacity(usize::from(LAST_TTL - FIRST_TTL) + 1);
    let mut remaining = TRACE_WAIT;
    let mut last_candidate: Option<Ipv4Addr> = None;
    let mut end: Option<TraceEnd> = None;

    for ttl in FIRST_TTL..=LAST_TTL {
        if remaining.is_zero() {
            break;
        }
        let wait = HOP_WAIT.min(remaining);
        remaining = remaining
            .checked_sub(wait)
            .expect("the remaining budget was just checked against a non-zero wait");

        match prober.probe(destination, ttl, wait) {
            Reply::Expired(addr) => {
                let class = classify(addr);
                match class {
                    HopClass::Private | HopClass::Shared | HopClass::LinkLocal => {
                        if last_candidate == Some(addr) {
                            end = Some(TraceEnd::Failed(io::ErrorKind::InvalidData));
                            break;
                        }
                        hops.push(Hop { ttl, addr, class });
                        last_candidate = Some(addr);
                    }
                    // A globally routable router: reported, never kept.
                    HopClass::Public => {
                        end = Some(TraceEnd::PublicHop(addr));
                        break;
                    }
                    // Other-class sources are an error; the address is not reported.
                    HopClass::Other => {
                        end = Some(TraceEnd::Failed(io::ErrorKind::InvalidData));
                        break;
                    }
                }
            }
            // The destination's own answer cannot repeat the previous hop either.
            Reply::Reached(addr) => {
                if last_candidate == Some(addr) {
                    end = Some(TraceEnd::Failed(io::ErrorKind::InvalidData));
                } else {
                    end = Some(TraceEnd::DestinationReached(addr));
                }
                break;
            }
            Reply::Unreachable(addr) => {
                if last_candidate == Some(addr) {
                    end = Some(TraceEnd::Failed(io::ErrorKind::InvalidData));
                } else {
                    end = Some(TraceEnd::UnreachableAt(ttl, addr));
                }
                break;
            }
            Reply::Silent => {
                end = Some(TraceEnd::SilentAt(ttl));
                break;
            }
            Reply::Unsupported => {
                end = Some(TraceEnd::Unsupported);
                break;
            }
            Reply::Failed(kind) => {
                end = Some(TraceEnd::Failed(kind));
                break;
            }
        }
    }

    ChainTrace {
        hops,
        end: end.unwrap_or(TraceEnd::Exhausted),
    }
}
