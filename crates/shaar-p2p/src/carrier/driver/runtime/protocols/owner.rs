use super::super::*;
use crate::discovery::roles::{DiscoveryEpoch, Role};
use libp2p::kad;
use tokio::time::Instant;

pub(in super::super) struct Operation {
    pub(in super::super) epoch: DiscoveryEpoch,
    pub(in super::super) deadline: Instant,
    query: Option<kad::QueryId>,
    /// The persisted FIND_NODE target: set exactly once when the query is
    /// started. Repeat Identify callbacks reuse the saved target instead of
    /// starting a second query.
    query_target: Option<PeerId>,
    /// Collection only: the throwaway query target `PeerId` generated exactly
    /// once by `start_collection` from an ephemeral locally generated key. The
    /// key itself is discarded there and never retained, authenticated or
    /// logged; ordinary discovery keeps the local peer id as target.
    collection_target: Option<PeerId>,
    query_done: bool,
    delivered: bool,
    next_seed: usize,
    reply: Option<Reply<Vec<DiscoveredRelay>>>,
    collection: Option<Reply<Vec<crate::discovery::Referral>>>,
    /// Collected tuples retained across the one-shot close phase so they are
    /// sent only after every infrastructure entry for the epoch has fully
    /// dropped (not merely marked Closing).
    collected: Vec<crate::discovery::Referral>,
}

impl Operation {
    pub(in super::super) fn handoff_epoch(&self, now: Instant) -> Option<DiscoveryEpoch> {
        (self.delivered && now < self.deadline).then_some(self.epoch)
    }

    /// cancel-safe: yes — observes receiver cancellation without mutating admission.
    pub(in super::super) async fn waiter_closed(&mut self) {
        if let Some(reply) = &mut self.reply {
            reply.closed().await;
        } else if let Some(reply) = &mut self.collection {
            reply.closed().await;
        } else {
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Clone, Copy)]
pub(in super::super) struct Control {
    pub(in super::super) key: AttemptKey,
    pub(in super::super) live: bool,
    pub(in super::super) pending: bool,
    pub(in super::super) identified: bool,
    pub(in super::super) protocols: u8,
}

impl Core {
    pub(in super::super) fn start_discovery(&mut self, reply: Reply<Vec<DiscoveredRelay>>) {
        if reply.is_closed() {
            return;
        }
        if self.discovery.is_none() {
            let _ = reply.send(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "discovery is not configured",
            )));
            return;
        }
        if self.discovery_operation.is_some() || !self.infrastructure_empty() {
            let _ = reply.send(Err(capacity()));
            return;
        }
        let now = Instant::now();
        let deadline = now + DEADLINE;
        let local = *self.swarm.local_peer_id();
        let epoch = self
            .swarm
            .behaviour_mut()
            .inner
            .admission
            .discovery_owner()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "discovery authority unavailable",
                )
            })
            .and_then(|owner| owner.begin_discovery_epoch(local, deadline, now));
        let epoch = match epoch {
            Ok(epoch) => epoch,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        self.discovery_operation = Some(Operation {
            epoch,
            deadline,
            query: None,
            query_target: None,
            collection_target: None,
            query_done: false,
            delivered: false,
            next_seed: 0,
            reply: Some(reply),
            collection: None,
            collected: Vec::new(),
        });
        self.discovery_tick(now);
    }

    /// Explicit referral collection: one authenticated seed, one query, at most
    /// two typed tuples. The pre-retention predicate denies every referral, so no
    /// referred peer is ever dialed or retained as an ordinary discovery claim.
    pub(in super::super) fn start_collection(
        &mut self,
        reply: Reply<Vec<crate::discovery::Referral>>,
    ) {
        if reply.is_closed() {
            return;
        }
        let Some(discovery) = &self.discovery else {
            let _ = reply.send(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "discovery is not configured",
            )));
            return;
        };
        if discovery.seed_count() != 1 {
            let _ = reply.send(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "collection requires exactly one configured seed",
            )));
            return;
        }
        if self.discovery_operation.is_some() || !self.infrastructure_empty() {
            let _ = reply.send(Err(capacity()));
            return;
        }
        // Fail closed: without a published local listener endpoint the
        // self-exclusion predicate cannot be enforced, so refuse the epoch.
        let Some(listening) = self.listening.borrow().as_ref().copied() else {
            let _ = reply.send(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "collection requires a published local listener endpoint",
            )));
            return;
        };
        let excluded_peers: Vec<PeerId> = discovery.seed_peers().collect();
        let excluded_endpoints = vec![listening];
        let now = Instant::now();
        let deadline = now + DEADLINE;
        let local = *self.swarm.local_peer_id();
        let epoch = self
            .swarm
            .behaviour_mut()
            .inner
            .admission
            .discovery_owner()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "discovery authority unavailable",
                )
            })
            .and_then(|owner| {
                owner.begin_collection_epoch(
                    local,
                    &excluded_peers,
                    &excluded_endpoints,
                    deadline,
                    now,
                )
            });
        let epoch = match epoch {
            Ok(epoch) => epoch,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        self.discovery_operation = Some(Operation {
            epoch,
            deadline,
            query: None,
            query_target: None,
            collection_target: Some(
                libp2p::identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id(),
            ),
            query_done: false,
            delivered: false,
            next_seed: 0,
            reply: None,
            collection: Some(reply),
            collected: Vec::new(),
        });
        self.discovery_tick(now);
    }

    pub(in super::super) fn discovery_deadline(&self) -> Option<Instant> {
        self.discovery_operation
            .as_ref()
            .map(|operation| operation.deadline)
    }

    /// The bound FIND_NODE query id, if the query has started.
    #[cfg(test)]
    pub(in super::super) fn discovery_query_id(&self) -> Option<kad::QueryId> {
        self.discovery_operation
            .as_ref()
            .and_then(|operation| operation.query)
    }

    /// The persisted FIND_NODE target for the current operation, if any.
    #[cfg(test)]
    pub(in super::super) fn discovery_query_target(&self) -> Option<PeerId> {
        self.discovery_operation
            .as_ref()
            .and_then(|operation| operation.query_target)
    }

    /// The collection's pre-generated throwaway target, fixed before any
    /// callback can re-enter; ordinary discovery returns `None` here.
    #[cfg(test)]
    pub(in super::super) fn discovery_collection_target(&self) -> Option<PeerId> {
        self.discovery_operation
            .as_ref()
            .and_then(|operation| operation.collection_target)
    }

    fn stop_discovery(&mut self, error: io::Error) {
        let Some(mut operation) = self.discovery_operation.take() else {
            return;
        };
        let kind = error.kind();
        let message = error.to_string();
        if let Some(owner) = self.swarm.behaviour_mut().inner.admission.discovery_owner() {
            owner.retire_discovery_epoch(operation.epoch);
        }
        if let Some(query) = operation.query {
            super::finish_query(&mut self.swarm.behaviour_mut().inner.protocols, query);
        }
        for control in self
            .discovery_owned_controls(operation.epoch)
            .into_iter()
            .flatten()
        {
            self.close_infrastructure(control.key, Instant::now());
        }
        if let Some(reply) = operation.reply.take() {
            let _ = reply.send(Err(io::Error::new(kind, message.clone())));
        }
        if let Some(reply) = operation.collection.take() {
            let _ = reply.send(Err(io::Error::new(kind, message)));
        }
    }

    pub(in super::super) fn retire_discovery_on_drop(&mut self) {
        self.stop_discovery(io::Error::new(
            io::ErrorKind::Interrupted,
            "discovery owner stopped",
        ));
    }

    pub(in super::super) fn discovery_tick(&mut self, now: Instant) {
        let Some(operation) = &self.discovery_operation else {
            return;
        };
        if now >= operation.deadline {
            self.stop_discovery(io::Error::new(
                io::ErrorKind::TimedOut,
                "discovery deadline",
            ));
            return;
        }
        if operation.reply.as_ref().is_some_and(oneshot_closed)
            || operation.collection.as_ref().is_some_and(oneshot_closed)
        {
            self.stop_discovery(io::Error::new(
                io::ErrorKind::Interrupted,
                "discovery waiter cancelled",
            ));
            return;
        }
        if operation.delivered {
            if operation.collection.is_some() && self.infrastructure_empty() {
                self.finish_collection();
            }
            return;
        }
        let epoch = operation.epoch;
        let deadline = operation.deadline;
        if operation.query.is_none()
            && self
                .discovery_owned_controls(epoch)
                .iter()
                .all(Option::is_none)
        {
            // At most four configured descriptors; synchronous failures need no new wake.
            // Collection is budgeted to a single seed dial attempt and fails closed.
            let attempts = if operation.collection.is_some() { 1 } else { 4 };
            for _ in 0..attempts {
                let Some(operation) = &mut self.discovery_operation else {
                    return;
                };
                let selected = self
                    .discovery
                    .as_ref()
                    .and_then(|state| state.seed_at(operation.next_seed));
                let Some((peer, address)) = selected else {
                    self.stop_discovery(io::Error::new(
                        io::ErrorKind::NotFound,
                        "no authenticated DHT seed",
                    ));
                    return;
                };
                operation.next_seed += 1;
                let options = DialOpts::peer_id(peer)
                    .addresses(vec![address.clone()])
                    .allocate_new_port()
                    .build();
                if let Ok(key) = self.stage_discovery_dial(&options, &address, epoch, deadline)
                    && self.submit_native(options, Some(key)).is_ok()
                {
                    break;
                }
            }
            if self
                .discovery_owned_controls(epoch)
                .iter()
                .all(Option::is_none)
            {
                self.stop_discovery(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no admitted discovery seed",
                ));
                return;
            }
        }
        self.complete_discovery_if_ready();
    }

    pub(in super::super) fn discovery_identified_control(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
    ) {
        let Some(operation) = &self.discovery_operation else {
            return;
        };
        if operation.delivered || operation.query_done {
            self.complete_discovery_if_ready();
            return;
        }
        let epoch = operation.epoch;
        let Some(control) = self.discovery_matching_control(epoch, peer, connection) else {
            return;
        };
        if !control.live || !control.identified {
            return;
        }
        if control.protocols & super::DHT == 0 {
            if self
                .swarm
                .behaviour()
                .inner
                .admission
                .roles_view()
                .is_some_and(|view| view.discovery_source(epoch, control.key))
            {
                self.stop_discovery(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "discovery source withdrew DHT",
                ));
            } else if control.protocols & super::HOP == 0 {
                self.close_infrastructure(control.key, Instant::now());
            } else {
                self.complete_discovery_if_ready();
            }
            return;
        }
        let bound = self
            .swarm
            .behaviour_mut()
            .inner
            .admission
            .discovery_owner()
            .ok_or_else(|| io::Error::other("discovery owner unavailable"))
            .and_then(|owner| owner.bind_discovery_source(epoch, control.key, Instant::now()));
        if bound.is_err() {
            self.stop_discovery(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "discovery source generation rejected",
            ));
            return;
        }
        // Persisted state decides: one target, one FIND_NODE. A repeated
        // Identify callback for the same seed (protocol update, DHT/HOP
        // dispatch) never reaches the query start below once `query` is set.
        let Some(operation) = self
            .discovery_operation
            .as_ref()
            .filter(|operation| operation.query.is_none())
        else {
            return;
        };
        let target = operation
            .collection_target
            .unwrap_or_else(|| *self.swarm.local_peer_id());
        let Some(query) =
            super::start_query(&mut self.swarm.behaviour_mut().inner.protocols, target)
        else {
            self.stop_discovery(io::Error::other("discovery protocol unavailable"));
            return;
        };
        let bound = self
            .swarm
            .behaviour_mut()
            .inner
            .admission
            .discovery_owner()
            .ok_or_else(|| io::Error::other("discovery owner unavailable"))
            .and_then(|owner| owner.bind_discovery_query(epoch, query, Instant::now()));
        if bound.is_err() {
            super::finish_query(&mut self.swarm.behaviour_mut().inner.protocols, query);
            self.stop_discovery(io::Error::other("discovery query binding rejected"));
            return;
        }
        if let Some(operation) = &mut self.discovery_operation {
            operation.query = Some(query);
            operation.query_target = Some(target);
        }
    }

    pub(in super::super) fn discovery_lost_control(&mut self, key: AttemptKey) {
        let Some(operation) = &self.discovery_operation else {
            return;
        };
        if !operation.delivered
            && self
                .swarm
                .behaviour()
                .inner
                .admission
                .roles_view()
                .is_some_and(|view| view.discovery_source(operation.epoch, key))
        {
            self.stop_discovery(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "discovery source control lost",
            ));
        }
    }

    pub(in super::super) fn discovery_dependency_dial(&mut self, options: DialOpts) {
        // Fail closed: a candidate dial observed while collecting must never reach
        // the swarm, even if upstream predicate behavior regresses.
        if self
            .discovery_operation
            .as_ref()
            .is_some_and(|operation| operation.collection.is_some())
        {
            self.stop_discovery(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "referral dial denied during collection",
            ));
            return;
        }
        let selected = self
            .discovery_operation
            .as_ref()
            .filter(|operation| {
                !operation.delivered && !operation.query_done && operation.query.is_some()
            })
            .and_then(|operation| {
                let peer = options.get_peer_id()?;
                let view = self.swarm.behaviour().inner.admission.roles_view()?;
                if !view.discovery_epoch_active(operation.epoch, Instant::now()) {
                    return None;
                }
                let root = view.discovery_referral_root(operation.epoch, peer, Instant::now())?;
                Some((operation.epoch, operation.deadline, peer, root))
            });
        if let Some((epoch, deadline, peer, root)) = selected {
            let eligible = self
                .swarm
                .behaviour()
                .inner
                .admission
                .roles_view()
                .is_some_and(|view| {
                    view.role(peer)
                        .is_none_or(|role| role == Role::Infrastructure)
                });
            if eligible && let Ok(key) = self.stage_discovery_dial(&options, &root, epoch, deadline)
            {
                let _ = self.submit_native(options, Some(key));
                return;
            }
        }
        // Original options must reach Swarm so every child observes synchronous rejection.
        let _ = self.swarm.dial(options);
    }

    pub(in super::super) fn discovery_query_event(&mut self, event: kad::Event) {
        let kad::Event::OutboundQueryProgressed {
            id,
            step,
            result,
            stats,
            ..
        } = &event
        else {
            return;
        };
        let owned = self.discovery_operation.as_ref().is_some_and(|operation| {
            !operation.delivered
                && operation.query == Some(*id)
                && self
                    .swarm
                    .behaviour()
                    .inner
                    .admission
                    .roles_view()
                    .is_some_and(|view| {
                        view.discovery_epoch_active(operation.epoch, Instant::now())
                    })
        });
        if !owned {
            super::reject_unowned_query(&mut self.swarm.behaviour_mut().inner.protocols, event);
            return;
        }
        // Only a successfully answered FIND_NODE query completes the epoch; an
        // error result means the seed RPC never answered. A collection epoch
        // additionally requires one answered seed RPC; an empty list is fine.
        let collecting = self
            .discovery_operation
            .as_ref()
            .is_some_and(|operation| operation.collection.is_some());
        let answered = matches!(result, kad::QueryResult::GetClosestPeers(Ok(_)))
            && (!collecting || stats.num_successes() == 1);
        if step.last {
            if !answered {
                self.stop_discovery(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "discovery seed RPC did not answer",
                ));
                return;
            }
            let operation = self.discovery_operation.as_mut().expect("same owner");
            operation.query_done = true;
            if let Some(owner) = self.swarm.behaviour_mut().inner.admission.discovery_owner() {
                owner.retire_discovery_epoch(operation.epoch);
            }
            self.complete_discovery_if_ready();
        }
    }

    fn complete_discovery_if_ready(&mut self) {
        let Some(operation) = &self.discovery_operation else {
            return;
        };
        if Instant::now() >= operation.deadline {
            self.stop_discovery(io::Error::new(
                io::ErrorKind::TimedOut,
                "discovery deadline",
            ));
            return;
        }
        if operation.delivered {
            return;
        }
        if operation.reply.is_none() {
            self.complete_collection();
            return;
        }
        let epoch = operation.epoch;
        let controls = self.discovery_owned_controls(epoch);
        let ready = controls.map(|control| {
            control
                .filter(|control| {
                    control.live && control.identified && control.protocols & super::HOP != 0
                })
                .map(|control| control.key)
        });
        let has_ready = ready.iter().any(Option::is_some);
        let settled = controls
            .iter()
            .flatten()
            .all(|control| !control.pending && (control.identified || !control.live));
        if !operation.query_done && !(operation.query.is_none() && has_ready && settled) {
            return;
        }
        if !has_ready
            && controls
                .iter()
                .flatten()
                .any(|control| control.pending || (control.live && !control.identified))
        {
            return;
        }
        if let Some(owner) = self.swarm.behaviour_mut().inner.admission.discovery_owner() {
            owner.retire_discovery_epoch(epoch);
        }
        let Some(operation) = &mut self.discovery_operation else {
            return;
        };
        operation.delivered = true;
        if let Some(query) = operation.query {
            super::finish_query(&mut self.swarm.behaviour_mut().inner.protocols, query);
        }
        let reply = operation.reply.take();
        let result = ready
            .iter()
            .flatten()
            .copied()
            .map(|key| DiscoveredRelay { key })
            .collect();
        for control in controls
            .into_iter()
            .flatten()
            .filter(|control| !ready.contains(&Some(control.key)))
        {
            self.close_infrastructure(control.key, Instant::now());
        }
        if reply.is_some_and(|reply| reply.send(Ok(result)).is_err()) {
            self.stop_discovery(io::Error::new(
                io::ErrorKind::Interrupted,
                "discovery result cancelled",
            ));
        }
    }

    /// Collection delivers only the bounded typed tuples; every owned control,
    /// including the authenticated seed, is closed without any candidate claim.
    fn complete_collection(&mut self) {
        let Some(operation) = &self.discovery_operation else {
            return;
        };
        if !operation.query_done {
            return;
        }
        let epoch = operation.epoch;
        let controls = self.discovery_owned_controls(epoch);
        if controls
            .iter()
            .flatten()
            .any(|control| control.pending || (control.live && !control.identified))
        {
            return;
        }
        if let Some(owner) = self.swarm.behaviour_mut().inner.admission.discovery_owner() {
            owner.retire_discovery_epoch(epoch);
        }
        let collected = self
            .swarm
            .behaviour()
            .inner
            .admission
            .roles_view()
            .and_then(|view| view.discovery_collected(epoch))
            .unwrap_or_default();
        let Some(operation) = &mut self.discovery_operation else {
            return;
        };
        operation.delivered = true;
        operation.collected = collected;
        if let Some(query) = operation.query {
            super::finish_query(&mut self.swarm.behaviour_mut().inner.protocols, query);
        }
        // One-shot close phase: close every owned control but keep the reply and
        // the operation alive; the result is sent by finish_collection once the
        // close has fully completed (no remaining infrastructure entries).
        for control in controls.into_iter().flatten() {
            self.close_infrastructure(control.key, Instant::now());
        }
    }

    /// Send the retained collection result and clear the operation. Called only
    /// once the epoch has no remaining infrastructure entries; deadline and
    /// cancellation cleanup in `discovery_tick`/`stop_discovery` still apply
    /// while the close is in flight.
    fn finish_collection(&mut self) {
        let Some(mut operation) = self.discovery_operation.take() else {
            return;
        };
        if let Some(owner) = self.swarm.behaviour_mut().inner.admission.discovery_owner() {
            owner.retire_discovery_epoch(operation.epoch);
        }
        if let Some(reply) = operation.collection.take() {
            let _ = reply.send(Ok(std::mem::take(&mut operation.collected)));
        }
    }
}

#[cfg(test)]
#[path = "owner_tests.rs"]
mod tests;

fn oneshot_closed<T>(reply: &Reply<T>) -> bool {
    reply.is_closed()
}
