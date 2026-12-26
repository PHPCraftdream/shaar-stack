//! The parked inbound handshakes and the rule of which attempt may take a place.
//!
//! A place is held before the peer has authenticated, so it must cost a sender more than one
//! packet: from half of the places upward an unproven IP source gets a QUIC Retry and no
//! place, and one proven IP source holds a few places at most.

use std::{
    future::Future,
    net::{IpAddr, Ipv6Addr},
    pin::Pin,
};

use futures::{StreamExt, stream::FuturesUnordered};
use iroh::endpoint::{Incoming, IncomingAddr};

use super::super::HANDSHAKE_TIMEOUT;
use crate::network::{NetworkError, Offer, OfferFailure};

/// A failed inbound handshake parked in the pending set.
pub(in crate::network::admission) enum HandshakeFailure {
    Deadline,
    /// No data slot was free when the attempt arrived and the peer asked for data.
    NoDataSlot,
    Handshake(iroh::endpoint::ConnectingError),
}

impl From<HandshakeFailure> for NetworkError {
    fn from(failure: HandshakeFailure) -> Self {
        match failure {
            HandshakeFailure::Deadline => Self::Deadline,
            HandshakeFailure::NoDataSlot => Self::Capacity,
            HandshakeFailure::Handshake(error) => Self::from_handshake(error),
        }
    }
}

/// Outcome of one parked inbound handshake.
pub(in crate::network::admission) struct HandshakeOutcome {
    pub(in crate::network::admission) source: IncomingAddr,
    /// The proven IP source that this handshake was counted under.
    held: Option<IpAddr>,
    pub(in crate::network::admission) connection:
        Result<iroh::endpoint::Connection, HandshakeFailure>,
}

/// One concurrently driven inbound handshake, bounded by the endpoint's pending cap.
pub(in crate::network::admission) type PendingHandshake =
    Pin<Box<dyn Future<Output = HandshakeOutcome> + Send>>;

/// The IP source that the per-source limit counts: an IPv4 address or an IPv6 /64. `None` for
/// every other transport, where a Retry and the limit do not apply.
fn ip_source(source: &IncomingAddr) -> Option<IpAddr> {
    let IncomingAddr::Ip(address) = source else {
        return None;
    };
    Some(match address.ip().to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64))),
        ip => ip,
    })
}

/// What the pending set knows of the source of one attempt.
#[derive(Clone, Copy)]
enum Source {
    /// A transport without address validation.
    Other,
    /// An IP source that has not proven that it receives at its address.
    Unproven,
    /// A proven IP source and the places that it holds.
    Proven { held: usize },
}

/// What happens to one inbound attempt.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::network::admission) enum Verdict {
    Park,
    /// Answer with a QUIC Retry: stateless, takes no place.
    Retry,
    Refuse,
}

/// The places that one proven IP source may hold: a quarter of the set and at least 2 (8 of
/// 32, the dial candidates of two Clients behind one NAT), but never all of a larger set.
fn per_source(cap: usize) -> usize {
    (cap / 4).max(2).min(cap.saturating_sub(1)).max(1)
}

fn verdict(cap: usize, parked: usize, source: Source) -> Verdict {
    match source {
        Source::Unproven if parked >= cap.div_ceil(2) => Verdict::Retry,
        Source::Proven { held } if held >= per_source(cap) => Verdict::Refuse,
        _ if parked >= cap => Verdict::Refuse,
        _ => Verdict::Park,
    }
}

/// Parks one accepted transport attempt; its 10 s deadline starts at insertion.
/// Dropping the parked future abandons only that one handshake.
pub(in crate::network::admission) fn park_handshake(
    incoming: Incoming,
    offer: Offer,
) -> PendingHandshake {
    counted_handshake(incoming, offer).1
}

/// [`park_handshake`] and the source to count it under.
fn counted_handshake(incoming: Incoming, offer: Offer) -> (Option<IpAddr>, PendingHandshake) {
    let source = incoming.remote_addr();
    let held = ip_source(&source).filter(|_| incoming.remote_addr_validated());
    let handshake: PendingHandshake = Box::pin(async move {
        let connection =
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, offer.handshake(incoming)).await {
                Ok(connection) => connection.map_err(|failure| match failure {
                    OfferFailure::NoDataSlot => HandshakeFailure::NoDataSlot,
                    OfferFailure::Handshake(error) => HandshakeFailure::Handshake(error),
                }),
                Err(_elapsed) => Err(HandshakeFailure::Deadline),
            };
        HandshakeOutcome {
            source,
            held,
            connection,
        }
    });
    (held, handshake)
}

/// Names one attempt of a peer, the same for every packet of its first flight.
type AttemptId = [u8; 21];

/// How an attempt that got no place was answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    Refused,
    Retried,
}

/// The last answers without a place. A first flight has two datagrams (the hybrid key does not
/// fit into one), and the second may arrive after the answer to the first: the engine then
/// reports a new attempt that can never complete and would hold a place for the deadline.
pub(in crate::network::admission) struct Answered {
    last: [Option<(AttemptId, Answer)>; Self::KEPT],
    next: usize,
}

impl Answered {
    /// Two full sets of places; an older answer is forgotten, which costs one place at most.
    const KEPT: usize = 64;

    pub(in crate::network::admission) const fn new() -> Self {
        Self {
            last: [None; Self::KEPT],
            next: 0,
        }
    }

    fn note(&mut self, id: AttemptId, answer: Answer) {
        self.last[self.next] = Some((id, answer));
        self.next = (self.next + 1) % Self::KEPT;
    }

    /// Refuse once and remember the answer for later accepts on this endpoint.
    pub(in crate::network::admission) fn refuse(&mut self, incoming: Incoming) {
        self.note(incoming.attempt_id(), Answer::Refused);
        incoming.refuse();
    }

    /// Repeat a previous answer without consuming a new handshake place.
    pub(in crate::network::admission) fn fresh(&self, incoming: Incoming) -> Option<Incoming> {
        match self.covers(incoming.attempt_id(), incoming.remote_addr_validated()) {
            None => return Some(incoming),
            Some(Answer::Refused) => incoming.refuse(),
            Some(Answer::Retried) => {
                if let Err(error) = incoming.retry() {
                    error.into_incoming().refuse();
                }
            }
        }
        None
    }

    /// The answer that covers this attempt. A proven source has followed its Retry, so only a
    /// refusal covers it.
    fn covers(&self, id: AttemptId, proven: bool) -> Option<Answer> {
        self.last
            .iter()
            .flatten()
            .find(|(known, answer)| *known == id && !(proven && *answer == Answer::Retried))
            .map(|(_, answer)| *answer)
    }
}

/// Parked inbound handshakes. The `Mutex` is only a `Sync` adapter for the boxed
/// futures: every access goes through `&mut self` and `get_mut`, so it is never
/// locked, never contended and never held across an await.
pub(in crate::network::admission) struct Pending {
    handshakes: std::sync::Mutex<FuturesUnordered<PendingHandshake>>,
    /// The proven IP source of each parked handshake that has one, at most one per place.
    held: Vec<IpAddr>,
    answered: Answered,
}

impl Pending {
    pub(in crate::network::admission) fn new() -> Self {
        Self {
            handshakes: std::sync::Mutex::new(FuturesUnordered::new()),
            held: Vec::new(),
            answered: Answered::new(),
        }
    }

    fn set(&mut self) -> &mut FuturesUnordered<PendingHandshake> {
        self.handshakes
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(in crate::network::admission) fn len(&mut self) -> usize {
        self.set().len()
    }

    pub(in crate::network::admission) fn is_empty(&mut self) -> bool {
        self.set().is_empty()
    }

    /// Adds a handshake without a counted source (a custom-only endpoint).
    pub(in crate::network::admission) fn push(&mut self, handshake: PendingHandshake) {
        self.set().push(handshake);
    }

    /// Refuses an attempt and what is left of its first flight.
    pub(in crate::network::admission) fn refuse(&mut self, incoming: Incoming) {
        self.answered.refuse(incoming);
    }

    /// Asks an attempt to prove its source; one that has proven it is refused.
    pub(in crate::network::admission) fn retry(&mut self, incoming: Incoming) {
        let id = incoming.attempt_id();
        match incoming.retry() {
            Ok(()) => self.answered.note(id, Answer::Retried),
            Err(error) => self.refuse(error.into_incoming()),
        }
    }

    /// `None` for the rest of an attempt that was answered already. It gets the same answer
    /// again, in case the first was lost; a peer that follows a Retry discards a second one.
    pub(in crate::network::admission) fn fresh(&self, incoming: Incoming) -> Option<Incoming> {
        self.answered.fresh(incoming)
    }

    /// Whether `incoming` may take one of `cap` places. One scan of at most `cap` entries.
    pub(in crate::network::admission) fn verdict(
        &mut self,
        cap: usize,
        incoming: &Incoming,
    ) -> Verdict {
        let source = match ip_source(&incoming.remote_addr()) {
            None => Source::Other,
            Some(_) if !incoming.remote_addr_validated() => Source::Unproven,
            Some(ip) => Source::Proven {
                held: self.held.iter().filter(|held| **held == ip).count(),
            },
        };
        verdict(cap, self.len(), source)
    }

    /// Parks an attempt that [`Self::verdict`] let in, counting its proven source.
    pub(in crate::network::admission) fn park(&mut self, incoming: Incoming, offer: Offer) {
        let (held, handshake) = counted_handshake(incoming, offer);
        self.held.extend(held);
        self.push(handshake);
    }

    /// Drops every parked handshake (used when an endpoint closes).
    pub(in crate::network::admission) fn clear(&mut self) {
        self.set().clear();
        self.held.clear();
    }

    /// cancel-safe: yes — a completed handshake is taken only in the poll that returns it.
    pub(in crate::network::admission) async fn next(&mut self) -> Option<HandshakeOutcome> {
        let outcome = self.set().next().await?;
        if let Some(ip) = outcome.held
            && let Some(at) = self.held.iter().position(|held| *held == ip)
        {
            self.held.swap_remove(at);
        }
        Some(outcome)
    }
}

#[cfg(test)]
#[path = "pending_tests.rs"]
mod tests;
