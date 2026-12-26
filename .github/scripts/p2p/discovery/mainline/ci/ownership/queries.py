# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Reversible edits wiring iterative GET/PUT queries to their actual owner."""
from __future__ import annotations


def edits() -> dict[str, list[tuple[str, str]]]:
    return {
        "src/core/handle_response.rs": [
            (
                "            if let Some(nodes) = message.get_closer_nodes() {\n",
                "            if let Some(nodes) = message.get_closer_nodes() {\n                query.owned_note_named(from, nodes);\n",
            ),
            (
                "                    // Mark storage at that node as a success.\n                    query.success();\n",
                "                    // Mark storage at that node as a success.\n                    query.success();\n                    crate::resource::overlap_put_ack(query.target.as_bytes(), from);\n",
            ),
        ],
        "src/common/mutable.rs": [
            ("    // === Getters ===\n", "    pub(crate) fn into_owned_put(self) -> Result<Self, MutableError> {\n        let Self { target, key, value, seq, signature, salt } = self;\n        Self::from_dht_message(target, &key, value, seq, &signature, salt)\n    }\n\n    // === Getters ===\n"),
        ],
        "src/core/iterative_query.rs": [
            ("use std::collections::HashSet;\n", "use std::collections::HashSet;\nuse std::sync::Arc;\n"),
            ("use crate::core::Response;\n", "use crate::core::Response;\nuse crate::resource::{OperationId, ResourceError, StoreBudget, VisitedStore};\nmod early_record;\nmod silent_round;\n"),
            ("    visited: HashSet<SocketAddrV4>,\n", "    visited: HashSet<SocketAddrV4>,\n    owned_visited: Option<VisitedStore>,\n    silent: silent_round::SilentRounds,\n    operation: Option<OperationId>,\n    owner_budget: Option<Arc<StoreBudget>> ,\n    owner_error: Option<ResourceError>,\n    owned_network_completed: bool,\n    owned_network_error: bool,\n    owned_entry: tokio::time::Instant,\n    owned_rounds: u8,\n    owned_next_round: Option<tokio::time::Instant>,\n"),
            ("            visited: HashSet::new(),\n", "            visited: HashSet::new(),\n            owned_visited: None,\n            silent: Default::default(),\n            operation: None,\n            owner_budget: None,\n            owner_error: None,\n            owned_network_completed: false,\n            owned_network_error: false,\n            owned_entry: tokio::time::Instant::now(),\n            owned_rounds: 0,\n            owned_next_round: None,\n"),
            ("    // === Getters ===\n", "    pub(crate) fn owned_next_round(&self) -> Option<tokio::time::Instant> { self.owned_next_round }\n    pub(crate) fn owned_note_network_response(&mut self) { self.owned_network_completed = true; }\n    pub(crate) fn owned_network_completed(&self) -> bool { self.owned_network_completed }\n    pub(crate) fn owned_note_network_error(&mut self) { self.owned_network_error = true; }\n    pub(crate) fn owned_had_network_error(&self) -> bool { self.owned_network_error }\n    pub(crate) fn owned_entry(&self) -> tokio::time::Instant { self.owned_entry }\n\n    pub(crate) fn enable_owned(&mut self, operation: OperationId, budget: Arc<StoreBudget>) {\n        self.closest.enable_owner_budget(Arc::clone(&budget));\n        self.closest.cap_owned(MAX_BUCKET_SIZE_K);\n        self.responders.enable_owner_budget(Arc::clone(&budget));\n        self.owned_visited = Some(VisitedStore::new(Arc::clone(&budget)));\n        self.owner_budget = Some(budget);\n        self.operation = Some(operation);\n    }\n\n    pub(crate) fn owner_error(&self) -> Option<ResourceError> { self.owner_error }\n    pub(crate) fn operation(&self) -> Option<OperationId> { self.operation }\n    pub(crate) fn take_owned_responses(&mut self) -> Vec<Response> { std::mem::take(&mut self.responses) }\n\n    // === Getters ===\n"),
            ("        self.closest.add(node);\n", "        self.closest.add(node);\n        if self.owner_error.is_none() { self.owner_error = self.closest.owner_error(); }\n"),
            ("        self.responders.add(node)\n", "        self.responders.add(node);\n        if self.owner_error.is_none() { self.owner_error = self.responders.owner_error(); }\n"),
            ("        let tid = socket.request(address, self.request.clone());\n        self.inflight_requests.push(tid);\n        self.visited.insert(address);\n", "        if self.owner_error.is_some() { return; }\n        if let Some(operation) = self.operation {\n            if self.owned_rounds == 0 { self.owned_rounds = 1; }\n            let visited = self.owned_visited.as_mut().expect(\"owned query visited store\");\n            match visited.insert(address) {\n                Ok(false) => return,\n                Err(error) => { self.owner_error = Some(error); return; }\n                Ok(true) => (),\n            }\n            match socket.request_owned(address, self.request.clone(), operation) {\n                Ok(tid) => { self.inflight_requests.retain(|tid| socket.inflight(tid)); self.inflight_requests.push(tid); self.silent.sent(address); }\n                Err(error) => self.owner_error = Some(error),\n            }\n        } else {\n            let tid = socket.request(address, self.request.clone());\n            self.inflight_requests.push(tid);\n            self.visited.insert(address);\n        }\n"),
            ("        let to_visit = self.closest_candidates();\n\n        for address in to_visit {\n            self.visit(socket, address);\n        }\n", "        self.visit_closest_at(socket, tokio::time::Instant::now());\n    }\n\n    pub(crate) fn visit_closest_at(&mut self, socket: &mut KrpcSocket, now: tokio::time::Instant) {\n        if self.owner_error.is_some() { return; }\n        let candidates = self.closest_candidates();\n        if let Some(operation) = self.operation {\n            if socket.owned_deadline(operation).is_some_and(|deadline| deadline <= now) { self.owner_error = Some(ResourceError::DeadlineExceeded); return; }\n            if self.inflight_requests.iter().any(|tid| socket.inflight(tid)) { return; }\n            if socket.owned_rpc_room(operation) == 0 { return; }\n            if candidates.is_empty() || self.owned_rounds >= socket.owned_round_cap(self.request.requester_id == self.target()) { self.owned_next_round = None; return; }\n            if self.owned_rounds > 0 {\n                if self.owned_next_round.is_none() {\n                    let cap: u8 = if self.owned_rounds == 1 { 100 } else { 200 };\n                    let mut jitter = rand::random::<u8>();\n                    while jitter > cap { jitter = rand::random::<u8>(); }\n                    self.owned_next_round = Some(now + std::time::Duration::from_millis(jitter as u64));\n                }\n                if now < self.owned_next_round.expect(\"scheduled owned round\") { return; }\n            }\n            self.owned_rounds += 1;\n            self.owned_next_round = None;\n        }\n        let room = self.operation.map_or(usize::MAX, |operation| socket.owned_rpc_room(operation));\n        for address in candidates.into_iter().take(room) {\n            if self.owner_error.is_some() { break; }\n            self.visit(socket, address);\n        }\n"),
            ("            .filter(|node| !self.visited.contains(&node.address()))\n", "            .filter(|node| !self.visited.contains(&node.address()) && !self.owned_visited.as_ref().is_some_and(|visited| visited.contains(&node.address())))\n"),
            ("        self.responses.push(response.to_owned());\n", "        if self.operation.is_some() {\n            if let Response::Mutable(item) = &response {\n                // Keep the first 32 record answers; ignore further records\n                // without failing the owned walk.\n                if self.responses.len() >= 32 {\n                    return;\n                }\n                if item.value().len() > 1000 || item.salt().is_some() {\n                    self.owner_error=Some(ResourceError::ResultLimit);\n                    return;\n                }\n            } else {\n                return;\n            }\n        }\n        self.responses.push(response.to_owned());\n"),
            ("    pub fn is_done(&self, socket: &KrpcSocket) -> bool {\n", "    pub fn is_done(&self, socket: &KrpcSocket) -> bool {\n        if self.owner_error.is_some(){return true;}\n        if self.owned_repeat_due(socket, tokio::time::Instant::now()) { return false; }\n        if self.operation.is_some() && self.owned_rounds < self.owned_effective_round_cap(socket) && (!self.closest_candidates().is_empty() || self.owned_next_round.is_some()) { return false; }\n"),
            ("    owned_next_round: Option<tokio::time::Instant>,\n", "    owned_next_round: Option<tokio::time::Instant>,\n    #[cfg(test)]\n    owned_next_jitter: Option<u8>,\n"),
            ("            owned_next_round: None,\n", "            owned_next_round: None,\n            #[cfg(test)]\n            owned_next_jitter: None,\n"),
            ("                    let mut jitter = rand::random::<u8>();\n                    while jitter > cap { jitter = rand::random::<u8>(); }\n                    self.owned_next_round = Some(now + std::time::Duration::from_millis(jitter as u64));\n", "                    let jitter = self.sample_owned_jitter(cap);\n                    self.owned_next_round = Some(now + std::time::Duration::from_millis(jitter as u64));\n"),
            ("            if self.owned_rounds == 0 { self.owned_rounds = 1; }\n", "            if self.owned_rounds == 0 {\n                match socket.admit_owned_get_round(operation) {\n                    Ok(round) => { self.owned_rounds = round; self.silent.begin(socket.owned_get_answers(operation)); }\n                    Err(error) => { self.owner_error = Some(error); return; }\n                }\n            }\n"),
            ("    pub(crate) fn owned_next_round(&self)", '''    fn sample_owned_jitter(&mut self, cap: u8) -> u8 {
        #[cfg(test)]
        if let Some(value) = self.owned_next_jitter.take() { assert!(value <= cap, "injected jitter exceeds retry cap"); return value; }
        let mut jitter = rand::random::<u8>();
        while jitter > cap { jitter = rand::random::<u8>(); }
        jitter
    }
    #[cfg(test)]
    pub(crate) fn set_owned_next_jitter(&mut self, value: u8) { self.owned_next_jitter = Some(value); }

    pub(crate) fn owned_next_round(&self)'''),
            ("            self.owned_rounds += 1;\n", "            {\n                let admitted_round = socket.admit_owned_get_round(operation);\n                match admitted_round {\n                    Ok(round) => { self.owned_rounds = round; self.silent.begin(socket.owned_get_answers(operation)); }\n                    Err(error) => { self.owner_error = Some(error); return; }\n                }\n            }\n"),
            ("            if candidates.is_empty() || self.owned_rounds >= socket.owned_round_cap(self.request.requester_id == self.target()) { self.owned_next_round = None; return; }\n", "            if self.owned_rounds > 0 { self.owned_rounds = socket.owned_get_rounds(operation); }\n            if self.visit_silent_round(socket, now) { return; }\n            if candidates.is_empty() || self.owned_rounds >= self.owned_effective_round_cap(socket) { self.owned_next_round = None; return; }\n"),
            ('            debug!(id=?self.target(), closest = ?self.closest.len(), visited = ?self.visited.len(), responders = ?self.responders.len(), "Done query");\n', '            debug!(id=?self.target(), closest = ?self.closest.len(), visited = ?(self.visited.len() + self.owned_visited.as_ref().map_or(0, |store| store.len())), responders = ?self.responders.len(), voted = ?self.public_address_votes.values().sum::<u32>(), voted_addresses = ?self.public_address_votes.len(), voted_ports = ?self.public_address_votes.keys().map(|address| address.port()).collect::<HashSet<_>>().len(), "Done query");\n'),
            ("            self.owned_next_round = None;\n        }\n        let room = self.operation.map_or(usize::MAX, |operation| socket.owned_rpc_room(operation));\n",
             "            self.owned_next_round = None;\n            debug!(round = ?self.owned_rounds, "
             "candidates = ?candidates.len(), room = ?socket.owned_rpc_room(operation), "
             "timeout_ms = ?socket.owned_request_timeout(&self.request).as_millis(), "
             "\"Owned GET round\");\n"
             "        }\n"
             "        let room = self.operation.map_or(usize::MAX, |operation| "
             "socket.owned_rpc_room(operation));\n"),
            ("            if socket.owned_deadline(operation).is_some_and(|deadline| deadline <= now) { self.owner_error = Some(ResourceError::DeadlineExceeded); return; }\n",
             "            if socket.owned_deadline(operation).is_some_and(|deadline| deadline <= now) {\n                debug!(round = ?self.owned_rounds, closest = ?self.closest.len(), candidates = ?candidates.len(), visited = ?(self.visited.len() + self.owned_visited.as_ref().map_or(0, |store| store.len())), inflight = ?self.inflight_requests.iter().filter(|tid| socket.inflight(tid)).count(), room = ?socket.owned_rpc_room(operation), \"Owned GET deadline\");\n                self.owner_error = Some(ResourceError::DeadlineExceeded);\n                return;\n            }\n"),
            ("    owned_next_round: Option<tokio::time::Instant>,\n", "    owned_next_round: Option<tokio::time::Instant>,\n    owned_fresh_hint: Option<crate::resource::FreshnessHint>,\n    first_fresh_round: Option<u8>,\n    early: early_record::EarlyRecord,\n"),
            ("            #[cfg(test)]\n            owned_next_jitter: None,\n", "            #[cfg(test)]\n            owned_next_jitter: None,\n            owned_fresh_hint: None,\n            first_fresh_round: None,\n            early: Default::default(),\n"),
            ("    owned_network_completed: bool,\n", "    owned_network_completed: bool,\n    owned_reseed_eligible: bool,\n"),
            ("            owned_network_completed: false,\n", "            owned_network_completed: false,\n            owned_reseed_eligible: false,\n"),
            ("    pub(crate) fn owner_error(&self) -> Option<ResourceError> { self.owner_error }", "    // G2: one effective cap feeds both round scheduling and is_done. Only a live hint\n    // with a recorded first fresh round lowers the present cap, to one round after the\n    // round that stored the first accepted item; every other walk keeps the present cap,\n    // and the admission cap of the socket is never changed. Maintenance always keeps its\n    // three-round present cap, even if a caller's hint targets its own ID.\n    const FOUND_EXTRA_ROUNDS: u8 = 1;\n\n    pub(crate) fn owned_effective_round_cap(&self, socket: &KrpcSocket) -> u8 {\n        let maintenance = self.request.requester_id == self.target();\n        let cap = socket.owned_round_cap(maintenance);\n        if maintenance { return cap; }\n        match (self.owned_fresh_hint.as_ref(), self.first_fresh_round) {\n            (Some(_), Some(found)) => cap.min(found.saturating_add(Self::FOUND_EXTRA_ROUNDS)),\n            _ => cap,\n        }\n    }\n    pub(crate) fn set_fresh_hint(&mut self, hint: Option<crate::resource::FreshnessHint>) { self.owned_fresh_hint = hint; }\n\n    // Join rule: a walk keeps an early-stop hint only while every consumer joined with the\n    // identical hint (same Arc); a joiner with no hint or a different hint clears it, so a\n    // shared walk never carries one consumer's hint.\n    pub(crate) fn join_fresh_hint(&mut self, hint: Option<&crate::resource::FreshnessHint>) {\n        self.owned_fresh_hint = match (&self.owned_fresh_hint, hint) {\n            (Some(existing), Some(hint)) if existing.same(hint) => self.owned_fresh_hint.clone(),\n            _ => None,\n        };\n    }\n    #[cfg(test)]\n    pub(crate) fn fresh_hint_is_present(&self) -> bool { self.owned_fresh_hint.is_some() }\n    #[cfg(test)]\n    pub(crate) fn first_fresh_round(&self) -> Option<u8> { self.first_fresh_round }\n\n    pub(crate) fn owner_error(&self) -> Option<ResourceError> { self.owner_error }"),
            ("        self.responses.push(response.to_owned());\n", "        self.responses.push(response.to_owned());\n        if let Some(hint) = &self.owned_fresh_hint {\n            if let Response::Mutable(item) = &response {\n                let fresh = hint.accepts(item);\n                if fresh && self.first_fresh_round.is_none() {\n                    self.first_fresh_round = Some(self.owned_rounds);\n                }\n                self.early.note(hint, item, &self.responses);\n            }\n        }\n"),
            ("    #[cfg(test)]\n    pub(crate) fn fresh_hint_is_present(&self) -> bool { self.owned_fresh_hint.is_some() }", '''    // Read-only eligibility of a supplied ordinary routing-table address for this walk:
    // it is neither already in the candidate set (`closest.nodes()`) nor visited
    // (the regular `visited` set or the owned `VisitedStore`). Never mutates anything.
    pub(crate) fn owned_table_candidate_eligible(&self, address: &SocketAddrV4) -> bool {
        if self.closest.nodes().iter().any(|node| node.address() == *address) { return false; }
        if self.visited.contains(address) { return false; }
        if self.owned_visited.as_ref().is_some_and(|visited| visited.contains(address)) { return false; }
        true
    }
    #[cfg(test)]
    pub(crate) fn fresh_hint_is_present(&self) -> bool { self.owned_fresh_hint.is_some() }'''),
            ("    pub(crate) fn set_fresh_hint(&mut self, hint: Option<crate::resource::FreshnessHint>) { self.owned_fresh_hint = hint; }\n", '''    pub(crate) fn set_fresh_hint(&mut self, hint: Option<crate::resource::FreshnessHint>) { self.owned_fresh_hint = hint; }

    // Reseed eligibility is immutable per query: it is set only at walk creation from
    // the explicit re-seed admission mode; no joining waiter and no freshness hint can
    // promote an ordinary walk into a parked one.
    pub(crate) fn set_owned_reseed_eligible(&mut self, eligible: bool) { self.owned_reseed_eligible = eligible; }
    pub(crate) fn owned_reseed_eligible(&self) -> bool { self.owned_reseed_eligible }
'''),
            ("mod silent_round;\n", "mod silent_round;\nmod steady_walk;\n"),
            ("    silent: silent_round::SilentRounds,\n", "    silent: silent_round::SilentRounds,\n    steady: steady_walk::SteadyWalk,\n"),
            ("            silent: Default::default(),\n", "            silent: Default::default(),\n            steady: Default::default(),\n"),
            # LOOKUP-NO-ROUNDS: a steady walk takes its visit before the wait for a whole round.
            ("            if self.inflight_requests.iter().any(|tid| socket.inflight(tid)) { return; }\n", "            if self.visit_steady(socket, now) { return; }\n            if self.inflight_requests.iter().any(|tid| socket.inflight(tid)) { return; }\n"),
            ("            let visited = self.owned_visited.as_mut().expect(\"owned query visited store\");\n", "            if self.steady_full(socket) { return; }\n            let visited = self.owned_visited.as_mut().expect(\"owned query visited store\");\n"),
            ("            match socket.request_owned(address, self.request.clone(), operation) {\n", "            match self.request_walk(socket, address, operation) {\n"),
            ("        if self.operation.is_some() && self.owned_rounds < self.owned_effective_round_cap(socket) && ", "        if self.steady_has_work() { return false; }\n        if self.operation.is_some() && self.owned_rounds < self.owned_effective_round_cap(socket) && "),
        ],
        "src/core/put_query.rs": [
            ("use tracing::{debug, trace};\n", "use tracing::{debug, trace};\nuse std::collections::HashSet;\nuse std::sync::Arc;\nuse crate::resource::{HolderLease, OperationId, ResourceError, StoreBudget, VisitedStore};\n"),
            ("    extra_nodes: Box<[Node]>,\n", "    extra_nodes: Box<[Node]>,\n    operation: Option<OperationId>,\n    owner_budget: Option<Arc<StoreBudget>> ,\n    extra_node_leases: Vec<HolderLease>,\n    owned_visited: Option<VisitedStore>,\n    owner_error: Option<ResourceError>,\n    owned_attempts: u8,\n    owned_retry_at: Option<tokio::time::Instant>,\n    #[cfg(test)]\n    owned_next_jitter: Option<u8>,\n"),
            ("            extra_nodes: extra_nodes.unwrap_or(Box::new([])),\n", "            extra_nodes: extra_nodes.unwrap_or(Box::new([])),\n            operation: None,\n            owner_budget: None,\n            extra_node_leases: Vec::new(),\n            owned_visited: None,\n            owner_error: None,\n            owned_attempts: 0,\n            owned_retry_at: None,\n            #[cfg(test)]\n            owned_next_jitter: None,\n"),
            ("    pub fn start(\n", '''    pub(crate) fn new_owned(
        request: PutRequestSpecific,
        extra_nodes: Option<Box<[Node]>>,
        operation: OperationId,
        budget: Arc<StoreBudget>,
    ) -> Result<Self, ResourceError> {
        let nodes = extra_nodes.unwrap_or_default();
        let mut leases = Vec::new();
        for _ in nodes.iter() { leases.push(budget.reserve_holder()?); }
        let mut query = Self::new(request, Some(nodes));
        query.operation = Some(operation);
        query.owner_budget = Some(Arc::clone(&budget));
        query.extra_node_leases = leases;
        query.owned_visited = Some(VisitedStore::new(budget));
        Ok(query)
    }

    pub(crate) fn owner_error(&self) -> Option<ResourceError> { self.owner_error }
    fn sample_owned_jitter(&mut self, cap: u8) -> u8 {
        #[cfg(test)]
        if let Some(value) = self.owned_next_jitter.take() { assert!(value <= cap, "injected jitter exceeds retry cap"); return value; }
        let mut jitter = rand::random::<u8>();
        while jitter > cap { jitter = rand::random::<u8>(); }
        jitter
    }
    #[cfg(test)]
    pub(crate) fn set_owned_next_jitter(&mut self, value: u8) { self.owned_next_jitter = Some(value); }
    pub(crate) fn owned_retry_at(&self) -> Option<tokio::time::Instant> { self.owned_retry_at }
    pub(crate) fn owned_attempts(&self) -> u8 { self.owned_attempts }

    pub(crate) fn schedule_owned_retry(&mut self, socket: &KrpcSocket, now: tokio::time::Instant) -> bool {
        if self.owned_retry_at.is_some() { return true; }
        if self.operation.is_none() || !(1..=2).contains(&self.owned_attempts)
            || !matches!(self.check(socket), Err(PutError::Query(PutQueryError::Timeout)))
        {
            return false;
        }
        let Some(operation) = self.operation else { return false; };
        let Some(deadline) = socket.owned_deadline(operation) else { return false; };
        if now >= deadline { return false; }
        let cap: u8 = if self.owned_attempts == 1 { 100 } else { 200 };
        let jitter = self.sample_owned_jitter(cap);
        let retry_at = now + std::time::Duration::from_millis(jitter as u64);
        if retry_at >= deadline { return false; }
        self.owned_retry_at = Some(retry_at);
        true
    }

    pub(crate) fn operation(&self) -> Option<OperationId> { self.operation }
    pub(crate) fn transaction_ids(&self) -> &[u32] { &self.inflight_requests }

    pub(crate) fn retry_owned_at(&mut self, socket: &mut KrpcSocket, now: tokio::time::Instant) -> Result<(), PutError> {
        let Some(retry_at) = self.owned_retry_at else { return Ok(()); };
        if now < retry_at { return Ok(()); }
        let Some(operation) = self.operation else { return Ok(()); };
        if socket.owned_deadline(operation).is_some_and(|deadline| now >= deadline) {
            return Err(PutQueryError::Resource(ResourceError::DeadlineExceeded).into());
        }
        if self.owned_attempts >= 3 { self.owned_retry_at = None; return Ok(()); }
        socket.cancel_owned_transactions(&self.inflight_requests);
        self.inflight_requests.clear();
        self.owned_attempts += 1;
        self.owned_retry_at = None;
        let mut seen = HashSet::new();
        for node in &self.extra_nodes {
            if !seen.insert(node.address()) { continue; }
            if let Some(token) = node.token() {
                let retry_request = RequestSpecific {
                    requester_id: Id::random(),
                    request_type: RequestTypeSpecific::Put(PutRequest {
                        token,
                        put_request_type: self.request.clone(),
                    }),
                };
                let tid = socket.request_owned(node.address(), retry_request, operation)
                    .map_err(PutQueryError::Resource)?;
                self.inflight_requests.push(tid);
            }
        }
        Ok(())
    }

    pub fn start(
'''),
            ("        let target = self.target;\n        debug!(?target, closest_secure_nodes = ?closest_nodes.len(), \"PutQuery start\");", '''        let target = self.target;
        debug!(?target, closest_secure_nodes = ?closest_nodes.len(), "PutQuery start");
        if self.operation.is_some() && self.owned_attempts == 0 {
            let budget = Arc::clone(self.owner_budget.as_ref().expect("owned PUT budget"));
            if self.operation.is_some_and(|operation| socket.owned_deadline(operation).is_some_and(|deadline| deadline <= tokio::time::Instant::now())) {
                self.owner_error = Some(ResourceError::DeadlineExceeded);
                return Err(PutQueryError::Resource(ResourceError::DeadlineExceeded).into());
            }
            let mut retained = std::mem::take(&mut self.extra_nodes).into_vec();
            for node in closest_nodes {
                match budget.reserve_holder() {
                    Ok(lease) => {
                        retained.push(node.clone());
                        self.extra_node_leases.push(lease);
                    }
                    Err(error) => {
                        self.extra_nodes = retained.into_boxed_slice();
                        self.owner_error = Some(error);
                        return Err(PutQueryError::Resource(error).into());
                    }
                }
            }
            self.extra_nodes = retained.into_boxed_slice();
        }'''),
            ("            // Set correct values to the request placeholders\n            if let Some(token) = node.token() {\n", "            // Set correct values to the request placeholders\n            if let Some(token) = node.token() {\n                if let Some(visited) = self.owned_visited.as_mut() {\n                    match visited.insert(node.address()) {\n                        Ok(false) => continue,\n                        Ok(true) => (),\n                        Err(error) => { self.owner_error = Some(error); return Err(PutQueryError::Resource(error).into()); }\n                    }\n                }\n"),
            ("                let tid = socket.request(\n                    node.address(),\n                    RequestSpecific {\n", "                let request = RequestSpecific {\n"),
            ("                    },\n                );\n\n                self.inflight_requests.push(tid);\n", "                    };\n                let result = if let Some(operation) = self.operation {\n                    socket.request_owned(node.address(), request, operation)\n                } else {\n                    Ok(socket.request(node.address(), request))\n                };\n                match result {\n                    Ok(tid) => { if self.operation.is_some() && self.owned_attempts == 0 { self.owned_attempts = 1; } self.inflight_requests.push(tid); },\n                    // The store reaches the closest nodes the operation has RPC room for, not all of them.\n                    Err(ResourceError::RpcLimit) if !self.inflight_requests.is_empty() => break,\n                    Err(error) => { self.owner_error = Some(error); return Err(PutQueryError::Resource(error).into()); }\n                }\n"),
            (
                "                302 => Some((*count, PutError::from(ConcurrencyError::NotMostRecent))),\n                _ => None,\n",
                "                302 => Some((*count, PutError::from(ConcurrencyError::NotMostRecent))),\n                _ if self.operation.is_some() => Some((*count, PutQueryError::ErrorResponse(error.clone()).into())),\n                _ => None,\n",
            ),
            ("    #[error(\"DHT actor task has shut down\")]\n    Shutdown,\n", "    #[error(\"DHT actor task has shut down\")]\n    Shutdown,\n\n    /// The bounded owner could not admit or complete a resource-backed query.\n    #[error(\"Mainline resource admission failed\")]\n    Resource(ResourceError),\n"),
        ],
    }
