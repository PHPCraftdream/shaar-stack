//! The parked inbound handshakes and the rule of which attempt may take a place.
//!
//! A place is held before the peer has authenticated, so it must cost a sender more than one
//! packet: from half of the places upward an unproven IP source gets a QUIC Retry and no
//! place, and one proven IP source holds a few places at most.

use std::{
    future::Future,
    net::{IpAddr, Ipv6Addr},
    pin::Pin,
    sync::{Arc, Weak},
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
    /// The carrier-bound key that this handshake was counted under, if any.
    held_key: Option<[u8; 32]>,
    pub(in crate::network::admission) connection:
        Result<iroh::endpoint::Connection, HandshakeFailure>,
    /// The admission token that was installed while this handshake was polled.
    pub(in crate::network::admission) token: Weak<()>,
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

/// The places that one proven source may hold: a quarter of the set and at least 2 (8 of
/// 32, the dial candidates of two Clients behind one NAT), but never all of a larger set.
/// Shared with the carrier-key counting of the custom-only endpoints.
pub(in crate::network::admission) fn per_source(cap: usize) -> usize {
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

/// Parks one accepted transport attempt counted under the carrier-bound
/// `key`: the key is released when the parked future completes and no
/// admission token clone of its connection remains.
pub(in crate::network::admission) fn park_keyed_handshake(
    incoming: Incoming,
    offer: Offer,
    key: [u8; 32],
) -> PendingHandshake {
    counted_handshake(incoming, offer, Some(key)).1
}

/// The source to count a parked handshake under.
fn counted_handshake(
    incoming: Incoming,
    offer: Offer,
    held_key: Option<[u8; 32]>,
) -> (Option<IpAddr>, PendingHandshake) {
    let source = incoming.remote_addr();
    let held = ip_source(&source).filter(|_| incoming.remote_addr_validated());
    let token = Arc::new(());
    let handshake: PendingHandshake = Box::pin(async move {
        let mut inner = std::pin::pin!(offer.handshake(incoming));
        let connection = match tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            std::future::poll_fn(|cx| {
                iroh::shaar_with_admission(&token, || inner.as_mut().poll(cx))
            }),
        )
        .await
        {
            Ok(connection) => connection.map_err(|failure| match failure {
                OfferFailure::NoDataSlot => HandshakeFailure::NoDataSlot,
                OfferFailure::Handshake(error) => HandshakeFailure::Handshake(error),
            }),
            Err(_elapsed) => Err(HandshakeFailure::Deadline),
        };
        HandshakeOutcome {
            source,
            held,
            held_key,
            connection,
            token: Arc::downgrade(&token),
        }
    });
    (held, handshake)
}

/// Parked inbound handshakes. The `Mutex` is only a `Sync` adapter for the boxed
/// futures: every access goes through `&mut self` and `get_mut`, so it is never
/// locked, never contended and never held across an await.
pub(in crate::network::admission) struct Pending {
    handshakes: std::sync::Mutex<FuturesUnordered<PendingHandshake>>,
    /// The proven IP source of each parked handshake that has one, at most one per place.
    held: Vec<IpAddr>,
    /// The carrier-bound key of each parked handshake that has one.
    held_keys: Vec<[u8; 32]>,
    /// Failed handshakes whose connection still carries its admission token: their
    /// places stay counted until the last token clone is dropped. The endpoint's
    /// pending cap bounds the total, so this vec needs no bound of its own.
    draining: Vec<Draining>,
}

/// A failed handshake kept only through its admission token.
struct Draining {
    token: Weak<()>,
    held: Option<IpAddr>,
    held_key: Option<[u8; 32]>,
}

impl Pending {
    pub(in crate::network::admission) fn new() -> Self {
        Self {
            handshakes: std::sync::Mutex::new(FuturesUnordered::new()),
            held: Vec::new(),
            held_keys: Vec::new(),
            draining: Vec::new(),
        }
    }

    fn set(&mut self) -> &mut FuturesUnordered<PendingHandshake> {
        self.handshakes
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Drops one counted place and one counted key, each if present.
    fn release(&mut self, held: Option<IpAddr>, held_key: Option<[u8; 32]>) {
        if let Some(ip) = held
            && let Some(at) = self.held.iter().position(|held| *held == ip)
        {
            self.held.swap_remove(at);
        }
        if let Some(key) = held_key
            && let Some(at) = self.held_keys.iter().position(|held| *held == key)
        {
            self.held_keys.swap_remove(at);
        }
    }

    /// Removes the drained entries whose admission token has died, releasing the
    /// places that they held.
    fn reap(&mut self) {
        let mut i = 0;
        while i < self.draining.len() {
            if self.draining[i].token.strong_count() > 0 {
                i += 1;
            } else {
                let drained = self.draining.swap_remove(i);
                self.release(drained.held, drained.held_key);
            }
        }
    }

    pub(in crate::network::admission) fn len(&mut self) -> usize {
        self.reap();
        self.set().len() + self.draining.len()
    }

    /// No handshake is being polled; drained ones may still hold places.
    pub(in crate::network::admission) fn none_running(&mut self) -> bool {
        self.set().is_empty()
    }

    /// Adds a handshake without a counted source (a custom-only endpoint).
    pub(in crate::network::admission) fn push(&mut self, handshake: PendingHandshake) {
        self.set().push(handshake);
    }

    /// How many places the carrier-bound `key` holds among the parked set.
    pub(in crate::network::admission) fn holds(&mut self, key: [u8; 32]) -> usize {
        self.reap();
        self.held_keys.iter().filter(|held| **held == key).count()
    }

    /// Parks an attempt whose carrier-bound key was counted by the caller.
    pub(in crate::network::admission) fn push_keyed(
        &mut self,
        handshake: PendingHandshake,
        key: [u8; 32],
    ) {
        self.held_keys.push(key);
        self.push(handshake);
    }

    /// Whether `incoming` may take one of `cap` places. One scan of at most `cap` entries.
    pub(in crate::network::admission) fn verdict(
        &mut self,
        cap: usize,
        incoming: &Incoming,
    ) -> Verdict {
        let parked = self.len();
        let source = match ip_source(&incoming.remote_addr()) {
            None => Source::Other,
            Some(_) if !incoming.remote_addr_validated() => Source::Unproven,
            Some(ip) => Source::Proven {
                held: self.held.iter().filter(|held| **held == ip).count(),
            },
        };
        verdict(cap, parked, source)
    }

    /// Parks an attempt that [`Self::verdict`] let in, counting its proven source.
    pub(in crate::network::admission) fn park(&mut self, incoming: Incoming, offer: Offer) {
        let (held, handshake) = counted_handshake(incoming, offer, None);
        self.held.extend(held);
        self.push(handshake);
    }

    /// Drops every parked handshake (used when an endpoint closes).
    pub(in crate::network::admission) fn clear(&mut self) {
        self.set().clear();
        self.held.clear();
        self.held_keys.clear();
        self.draining.clear();
    }

    /// cancel-safe: yes — a completed handshake is taken only in the poll that returns it.
    pub(in crate::network::admission) async fn next(&mut self) -> Option<HandshakeOutcome> {
        let outcome = self.set().next().await?;
        if outcome.connection.is_err() && outcome.token.strong_count() > 0 {
            // The peer's connection still carries its admission token: the place
            // stays counted until that token dies, then `reap` releases it.
            self.draining.push(Draining {
                token: outcome.token.clone(),
                held: outcome.held,
                held_key: outcome.held_key,
            });
        } else {
            self.release(outcome.held, outcome.held_key);
        }
        self.reap();
        Some(outcome)
    }
}

#[cfg(test)]
#[path = "pending_tests.rs"]
mod tests;
