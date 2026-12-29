//! Production [`Dialer`] implementations for the composed client role.
//!
//! Native priority is fixed: direct candidates first — public/reflexive-scope
//! candidates ahead of private/local-scope ones, every private/local connect
//! bounded by a fixed slice (R1) — then punch coordination (leaf L4, only
//! when the relay-less composition carries a punch channel), then
//! key-directed relay negotiation, which
//! exists only when the signaling settings pin a relay (L0), and
//! Yggdrasil only ever on the standby owner's fallback side. All dials are
//! bounded by the caller-supplied attempt deadline; a link completed after
//! the deadline is abandoned, never returned.
//!
//! This module holds [`NativeDialer`] and its construction; `resolve` fills its candidate
//! list from the record lookup and `dial` implements [`Dialer`] for it.

use std::net::SocketAddr;
use std::sync::Arc;

use iroh_base::PublicKey;
use shaar_p2p::{RelayAddr, RelayLease};

use crate::native_discovery::runtime::owner::ResolvedAddresses;
use crate::network::SignaledEndpoint;
use crate::network::observe::{ResolveObservation, RoutePath, client_route, emit};
use crate::network::signaling::punch::ScanEpoch;
use crate::network::signaling::{RelayOperations, punch, spray};
use crate::startup::resources::{HeldLookup, SharedResources};
use crate::startup::role::server_close::DeskLink;

use super::client::route_link::{Denial, DialLink};
pub(crate) use super::client::route_link::{
    ErasedClientOwner, LaneAddresses, LaneDial, LaneYgg, MissingYggDialer, NativePort, RouteLink,
    YggDialer,
};

// Names the child test modules reach through `super`.
#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
use tokio::time::Instant;

#[cfg(any(test, doc))]
use crate::path::Dialer;

#[cfg(test)]
use crate::network::observe::native_resume_line;
#[cfg(test)]
use crate::network::{NetworkError, Session};
#[cfg(test)]
use crate::path::DialError;

#[cfg(test)]
use super::client::candidates::{candidate_is_local, dial_candidate_list};
#[cfg(test)]
use super::client::route_link::{negotiated, negotiation_target, punch_round};
#[cfg(test)]
use resolve::resolve_budget;

mod dial;
mod resolve;

#[cfg(test)]
#[path = "../../tests/dial_order_tests.rs"]
mod dial_order_tests;

#[cfg(test)]
#[path = "../client/spray_tests/birthday_handover_tests.rs"]
mod birthday_handover_tests;
#[cfg(test)]
#[path = "../client/route_link/denial_tests.rs"]
mod denial_tests;
#[cfg(test)]
#[path = "../../tests/lease_tests.rs"]
mod lease_tests;
#[cfg(test)]
#[path = "../client/spray_tests/pending_lookup_cases.rs"]
mod pending_lookup_cases;
#[cfg(test)]
mod place_tests;
#[cfg(test)]
#[path = "../client/spray_tests/resume_dial_cases.rs"]
mod resume_dial_cases;

/// Direct-then-relay native dialer over a [`NativePort`]. The relay phase exists only when a relay
/// is configured (L0); the Client owns its punch scan epochs here, a lane its desk. The Client role
/// keeps its endpoint behind an [`Arc`] because dialing uses `&self` methods, and never accepts
/// native sessions; the attached role dials over the handle its Server lends. The punch phase
/// exists only when a punch link is present, which only the relay-less composition has.
pub(crate) struct NativeDialer<P: NativePort = Arc<SignaledEndpoint>> {
    endpoint: P,
    peer: PublicKey,
    resources: SharedResources,
    candidates: Vec<SocketAddr>,
    /// Direct candidates that timed out or were refused for the current record (leaf BDAY-6):
    /// a newer signed sequence or a lost native link makes them eligible again.
    failed: Vec<SocketAddr>,
    failed_sequence: Option<i64>,
    /// A public candidate was already cut for the punch since the last lost link.
    punch_cut: bool,
    refresh_after_loss: bool,
    /// What the lost hit session left for a resume, with the time of the loss (leaf RESUME-1).
    resume: Option<(crate::network::HitResume, std::time::Instant)>,
    /// The record lookup an attempt stopped waiting for; the lookup task itself reports the
    /// existing-format line once it finishes (leaf LOOKUP-LATE-1) and the next attempt collects
    /// the answer from it.
    pending_resolve: Option<HeldLookup<ResolvedAddresses>>,
    /// Configured relay pair (pinned address, retained ops handle); present
    /// only when the signaling settings carry `relay`/`relay_address` (L0).
    /// The reserved lease is owned here and released in [`Dialer::close`].
    relay: Option<(RelayAddr, RelayOperations)>,
    /// NAT hole-punch link (leaf L4); present only for the relay-less
    /// composition over a retained Yggdrasil bridge.
    punch: Option<DialLink>,
    /// Punch over the carrier link's side channel (leaf L4b); present only when a relay is pinned.
    carrier_punch: Option<punch::CarrierPunch>,
    /// Wrapping epoch distinguishing successive punch attempts.
    punch_epoch: u32,
    scan_epoch: ScanEpoch,
    /// The birthday trial offered after the honest punch rounds failed (leaf BDAY-1b);
    /// a lane has one over a punch link (PDN-4).
    spray: Option<super::client::spray::SprayDial<super::client::spray::Real>>,
    lease: Option<RelayLease>,
    /// Shared OBS-1 resolve observation written after every route decision.
    note: tokio::sync::watch::Sender<Option<ResolveObservation>>,
    /// The configured hint candidates: they split the cached observation by source and
    /// come back with a new round.
    hints: Vec<SocketAddr>,
    /// Set only for the attached role.
    lane: Option<LaneDial>,
    /// A denial that a dial of any phase, a trial's handover or a link received.
    denial: Denial,
    /// Signed-record Ygg peers are usable only by a Client with a standby.
    record_peer_standby: bool,
    /// The question for our outer address that a new link starts; dropped with the dialer.
    outer: tokio::task::JoinSet<()>,
    #[cfg(test)]
    events: Option<super::RoleEventLog>,
}

impl NativeDialer {
    // The test build adds the event log; the production signature stays at eight.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        endpoint: Arc<SignaledEndpoint>,
        peer: PublicKey,
        resources: SharedResources,
        candidates: Vec<SocketAddr>,
        relay: Option<(RelayAddr, RelayOperations)>,
        note: tokio::sync::watch::Sender<Option<ResolveObservation>>,
        punch: Option<punch::PunchChannel>,
        nodes: spray::KnownNodes,
        #[cfg(test)] events: Option<super::RoleEventLog>,
    ) -> Self {
        let mut dialer = Self::over(
            endpoint,
            peer,
            resources,
            note,
            Some(nodes),
            #[cfg(test)]
            events,
        );
        dialer.hints.clone_from(&candidates);
        dialer.candidates = candidates;
        dialer.relay = relay;
        dialer.punch = punch.map(DialLink::Own);
        dialer
    }
}

impl<P: NativePort> NativeDialer<P> {
    /// The attached role's dialer over the port its Server lends: the lane's addresses, its
    /// punch link and the birthday trial that rides it, with no relay.
    pub(in crate::startup::role) fn attached(
        dial: P,
        peer: PublicKey,
        resources: SharedResources,
        lane: LaneDial,
        punch: Option<DeskLink>,
    ) -> Self {
        let mut dialer = Self::over(
            dial,
            peer,
            resources,
            tokio::sync::watch::channel(None).0,
            None,
            #[cfg(test)]
            None,
        );
        dialer.lane = Some(lane);
        dialer.punch = punch.map(DialLink::Desk);
        dialer.spray = dialer.punch.as_ref().and_then(|l| l.lane_spray(peer));
        dialer
    }

    #[cfg(test)]
    pub(in crate::startup::role) fn trial(
        &self,
    ) -> Option<&super::client::spray::SprayDial<super::client::spray::Real>> {
        self.spray.as_ref()
    }

    /// Says that a session was adopted with no search: the native route.
    fn adopted_route(&self) {
        let line = || {
            let observed = ResolveObservation::from_answer(None);
            client_route(RoutePath::Native, observed, 0)
        };
        emit(line());
        #[cfg(test)]
        if let Some(events) = &self.events {
            events.record_trace("route", Some(line()));
        }
    }

    /// A dialer with no candidate and no phase beyond the direct one.
    fn over(
        endpoint: P,
        peer: PublicKey,
        resources: SharedResources,
        note: tokio::sync::watch::Sender<Option<ResolveObservation>>,
        nodes: Option<spray::KnownNodes>,
        #[cfg(test)] events: Option<super::RoleEventLog>,
    ) -> Self {
        let spray = nodes.map(|nodes| {
            super::client::spray::SprayDial::new(super::client::spray::Real {
                nodes,
                resources: resources.clone(),
                sink: None,
            })
        });
        Self {
            endpoint,
            peer,
            resources,
            candidates: Vec::new(),
            failed: Vec::new(),
            failed_sequence: None,
            punch_cut: false,
            refresh_after_loss: false,
            resume: None,
            pending_resolve: None,
            relay: None,
            punch: None,
            carrier_punch: None,
            punch_epoch: 0,
            scan_epoch: punch::ScanEpoch::new(),
            spray,
            lease: None,
            note,
            hints: Vec::new(),
            lane: None,
            denial: Denial::default(),
            record_peer_standby: false,
            outer: tokio::task::JoinSet::new(),
            #[cfg(test)]
            events,
        }
    }

    /// Enables signed-record Ygg peer reconciliation only when a standby is present.
    pub(crate) fn with_record_peer_standby(mut self, present: bool) -> Self {
        self.record_peer_standby = present;
        self
    }

    /// Enables the handover of a birthday-trial hit into a session that the next dial returns
    /// (leaf BDAY-2c-3): the dial keeps the Server's key to dial over the hit socket.
    pub(crate) fn with_hit_handover(mut self, handover: crate::network::Handover) -> Self {
        let peer = self.peer;
        if let Some(spray) = &mut self.spray {
            spray.set_handover(handover, peer);
        }
        self
    }

    /// Enables the punch exchange over the carrier link (leaf L4b).
    pub(crate) fn with_carrier_punch(mut self, link: Option<punch::CarrierPunch>) -> Self {
        self.carrier_punch = link;
        self
    }
}
