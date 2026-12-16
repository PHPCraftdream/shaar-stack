//! The role-admission entry points of the activation cell ([`super`]): the
//! stage, commit, unstage and retire critical sections, moved out of the
//! budget module file by the per-file line cap. Routing by the role's OWN
//! peer key lives here: a keyed Client shares the single account of a live
//! same-key explicit-weight Server, otherwise it joins the shared
//! Client-class account, and a keyed Server names its account so same-key
//! Clients can find it. Every method holds the gate lock only
//! synchronously; wakers are delivered after unlock by `with_dispatch`.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::task::Waker;

use super::{ActivationCell, WorkGate};
use super::super::super::{MAX_WORK_ACCOUNTS, BudgetError, Owner, RouteLease, WorkRoute};

impl ActivationCell {
    /// Stages one Client route. The stage is a COUNT, not a flag: each
    /// Client boot adds one, so a later failed boot's unstage can never
    /// erase the evidence of another still-staged (or already committed)
    /// Client. The boot-acceptance `commit(Owner::Client)` makes the
    /// account routable. Route resolution happens HERE: a keyed Client
    /// whose own key names a committed same-key Server routes onto that
    /// Server's single account (never creating or charging a second,
    /// Client-class account); every other Client routes onto the shared
    /// Client-class account (weight 1 unless a Client-class weight is
    /// installed).
    pub(crate) fn stage_client(self: &Arc<Self>, key: Option<[u8; 32]>) -> WorkRoute {
        let owner = self.run(|gate| {
            gate.staged_clients = gate.staged_clients.saturating_add(1);
            if gate.active {
                if let Some(key) = key
                    && let Some(owner) = gate.committed_server_owner_of_key(key)
                {
                    return owner;
                }
                gate.ensure_client_locked();
            }
            Owner::Client
        });
        WorkRoute {
            cell: Arc::clone(self),
            owner,
            client: true,
            key,
            lease: None,
        }
    }

    /// Stages one explicit-weight Server route; activates the gate.
    /// Test-only: production boots use the keyed
    /// [`Self::stage_server_keyed`].
    #[cfg(test)]
    pub(crate) fn stage_server(
        self: &Arc<Self>,
        instance: u64,
        weight: NonZeroU32,
    ) -> Result<WorkRoute, BudgetError> {
        self.stage_server_keyed(None, instance, weight)
    }

    /// Stages one explicit-weight Server route under the Server's own peer
    /// key; activates the gate. The key names the account for same-key
    /// Client matching and is unique among live and staged Server accounts.
    pub(crate) fn stage_server_keyed(
        self: &Arc<Self>,
        key: Option<[u8; 32]>,
        instance: u64,
        weight: NonZeroU32,
    ) -> Result<WorkRoute, BudgetError> {
        let owner = Owner::Server(instance);
        let staged = self.run(|gate| {
            // Capacity: live Server records (never a tombstone) + staged.
            let servers = gate
                .accounts
                .iter()
                .filter(|a| matches!(a.owner, Owner::Server(_)) && gate.live(a))
                .count()
                + gate.staged_servers.len();
            if servers >= MAX_WORK_ACCOUNTS - 1 {
                return Err(BudgetError::WorkAccountCapacity);
            }
            // A Server instance is unique: never stage a duplicate route.
            if gate.staged_servers.iter().any(|(o, _, _)| *o == owner)
                || gate
                    .accounts
                    .iter()
                    .any(|a| a.owner == owner && gate.live(a))
            {
                return Err(BudgetError::WorkAccountCapacity);
            }
            // A Server key is unique the same way, so a same-key Client can
            // only ever resolve one live account.
            if key.is_some()
                && (gate
                    .staged_servers
                    .iter()
                    .any(|(_, _, staged)| *staged == key)
                    || gate
                        .accounts
                        .iter()
                        .any(|a| a.key == key && gate.live(a)))
            {
                return Err(BudgetError::WorkAccountCapacity);
            }
            gate.staged_servers.push((owner, weight.get(), key));
            gate.activate_locked();
            Ok(())
        });
        // The ROUTE's `key` stays `None` even for a keyed Server: it marks a
        // CLIENT route's own key (task migration matching). A Server task
        // must never carry a route_key, or its own settlement would treat it
        // as a keyed Client and migrate it.
        let keyed = key.is_some();
        staged.map(|()| WorkRoute {
            cell: Arc::clone(self),
            owner,
            client: false,
            key: None,
            // ONLY a keyed Server route carries the retirement lease: the
            // final clone's drop retires the account. An UNKEYED Server
            // route stays lease-free — `Running`'s own retirement
            // construction (the unkeyed `WorkRole::Server` match) owns its
            // retirement — and no Client route ever carries one.
            lease: keyed.then(|| Arc::new(RouteLease::new(Arc::clone(self), owner))),
        })
    }

    /// Kind-aware unstage (DECISION C): a failed SERVER boot releases its
    /// staged slot/cap; a failed CLIENT boot only releases its own stage
    /// count — it never retires the shared Client account nor clears the
    /// staging of another (or a committed) Client boot. A keyed Client
    /// routed onto a same-key Server's account is still a CLIENT boot: its
    /// failure must never retire that Server account.
    pub(crate) fn unstage_route(self: &Arc<Self>, route: &WorkRoute) {
        if route.client {
            self.run(|gate| {
                gate.staged_clients = gate.staged_clients.saturating_sub(1);
            });
        } else {
            self.unstage(route.owner);
        }
    }

    /// Kind-aware unstage (DECISION C): a failed SERVER boot releases its
    /// staged slot/cap; a failed CLIENT boot only releases its own stage
    /// count — it never retires the shared Client account nor clears the
    /// staging of another (or a committed) Client boot.
    pub(crate) fn unstage(self: &Arc<Self>, owner: Owner) {
        match owner {
            Owner::Server(_) => {
                self.run(|gate| {
                    gate.staged_servers.retain(|(o, _, _)| *o != owner)
                });
                self.retire(owner);
            }
            Owner::Client => self.run(|gate| {
                gate.staged_clients = gate.staged_clients.saturating_sub(1);
            }),
        }
    }

    /// The single boot commit point: the caller accepted the boot message.
    /// A keyed Server's acceptance is a live route change: matching
    /// Client-keyed tasks migrate onto its account under this one lock.
    pub(crate) fn commit(self: &Arc<Self>, owner: Owner) {
        self.with_dispatch(|gate: &mut WorkGate| {
            let mut notify = Vec::new();
            // The acceptance is remembered for the WHOLE generation: with no
            // Client account yet, the account created later inherits it.
            if owner == Owner::Client {
                gate.client_committed = true;
            }
            if let Some(slot) = gate.account_slot_by_owner(owner) {
                gate.accounts[slot].committed = true;
                if let Some(key) = gate.accounts[slot].key {
                    gate.migrate_clients_locked(key, slot, &mut notify);
                }
            }
            ((), notify, Vec::new())
        });
    }

    /// Retires an account: closes routing, refunds selected-unstarted
    /// grants and forwards its tasks' retained wakers. A keyed Server's
    /// retirement is a live route change: matching Client-keyed tasks
    /// migrate back to the shared Client-class account BEFORE the account
    /// closes, so only the Server's own work terminates; a task already in
    /// `Polling` keeps its old-account grant through settlement.
    pub(crate) fn retire(self: &Arc<Self>, owner: Owner) {
        self.with_dispatch(|gate: &mut WorkGate| {
            let (mut notify, mut stale) = (Vec::new(), Vec::new());
            if let Some(slot) = gate.account_slot_by_owner(owner) {
                if let Some(key) = gate.accounts[slot].key {
                    gate.migrate_clients_home_locked(key, &mut notify);
                }
                gate.retire_locked(slot, &mut notify, &mut stale);
            }
            ((), notify, stale)
        });
    }
}
