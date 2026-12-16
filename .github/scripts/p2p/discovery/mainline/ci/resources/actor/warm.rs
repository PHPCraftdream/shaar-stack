// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! Warm-start surface of the owned DHT: the candidate admission filter, the typed
//! export entry and the handle/owner methods that carry verified responders to the
//! caller. The ledger itself lives in the owned actor.

use std::io;
use std::net::SocketAddrV4;
use std::time::Duration;
use tokio::sync::oneshot;

use crate::actor::ActorMessage;
use crate::resource::ResourceError;

use super::{OwnedDht, OwnedDhtHandle};

/// At most this many verified endpoints leave the actor, and at most this many warm
/// candidates are kept from the constructor list (first-round room included).
pub const WARM_EXPORT_MAX: usize = 16;
/// At most this many verified responder endpoints are kept in the ledger.
pub const WARM_LEDGER_MAX: usize = 64;

/// One verified responder endpoint and how long ago its last valid reply was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarmEndpoint {
    /// The IPv4 endpoint that sent a valid reply with a secure node id.
    pub address: SocketAddrV4,
    /// How long ago that reply was verified (saturating).
    pub age: Duration,
}

/// The constructor admission filter: keeps the given order, drops port 0, the
/// unspecified address, multicast, broadcast and any address equal to a configured
/// bootstrap address; keeps at most `WARM_EXPORT_MAX` entries. Loopback and private
/// addresses stay allowed (the recipe stays testable on loopback; the product
/// persistence filters public addresses itself).
pub(crate) fn admitted_warm(
    warm: &[SocketAddrV4],
    bootstrap: &[SocketAddrV4],
) -> Vec<SocketAddrV4> {
    warm.iter()
        .copied()
        .filter(|address| {
            address.port() != 0
                && !address.ip().is_unspecified()
                && !address.ip().is_multicast()
                && !address.ip().is_broadcast()
                && !bootstrap.contains(address)
        })
        .take(WARM_EXPORT_MAX)
        .collect()
}

impl OwnedDhtHandle {
    /// Export the most recently verified responder endpoints, newest first, at most
    /// `WARM_EXPORT_MAX` entries. The actor computes the ages on its own clock domain;
    /// this method only carries the command like the neighboring handle methods.
    pub async fn warm_export(&self) -> Result<Vec<WarmEndpoint>, ResourceError> {
        if let Some(error) = self.failure.get() {
            return Err(*error);
        }
        let (sender, receiver) = oneshot::channel();
        self.sender
            .send(ActorMessage::OwnedWarmExport(sender))
            .await
            .map_err(|_| self.failure())?;
        receiver.await.map_err(|_| self.failure())?
    }
}

impl OwnedDht {
    /// Export the verified responders of this actor (see `OwnedDhtHandle::warm_export`).
    pub async fn warm_export(&self) -> Result<Vec<WarmEndpoint>, ResourceError> {
        self.handle.warm_export().await
    }

    /// `new` with warm candidates. The list is filtered once here and is fixed for the
    /// actor's lifetime; nothing ever waits for it.
    pub fn new_warm(
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        warm: &[SocketAddrV4],
    ) -> io::Result<Self> {
        Self::numeric_actor_warm(bind, bootstrap, warm).map(Self::from_actor)
    }

    /// `new_traced` with warm candidates; see `new_warm`.
    pub fn new_traced_warm(
        dispatch: &tracing::Dispatch,
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        warm: &[SocketAddrV4],
    ) -> io::Result<Self> {
        // The library logs while the actor is built: construct it under the dispatch too.
        tracing::dispatcher::with_default(dispatch, || {
            Self::numeric_actor_warm(bind, bootstrap, warm)
                .map(|actor| Self::from_actor_scoped(actor, Some(dispatch.clone())))
        })
    }

    fn numeric_actor_warm(
        bind: SocketAddrV4,
        bootstrap: &[SocketAddrV4],
        warm: &[SocketAddrV4],
    ) -> io::Result<crate::actor::Actor> {
        let mut actor = Self::numeric_actor(bind, bootstrap)?;
        actor.owned_set_warm_candidates(admitted_warm(warm, bootstrap));
        Ok(actor)
    }
}
