//! A thin table of the Servers one program runs, each under its own key.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::super::control::{ServerControl, ServingState};
use super::{AddressError, lease};
use crate::identity::PeerKey;
use crate::startup::facade::{ProgramBudget, RunningServer, SdkError, ServerBuilder};

/// Live addresses of a registry made with [`AddressRegistry::new`].
pub const DEFAULT_LIVE_LIMIT: u32 = 8;
/// Largest live limit a registry accepts.
pub const HARD_LIVE_LIMIT: u32 = 32;

/// The application's own name of an address; the registry gives it no meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressId(u64);

impl AddressId {
    /// Wraps a number the application chose.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The number.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// One address as [`AddressRegistry::list`] shows it.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AddressInfo {
    /// The application's id.
    pub id: AddressId,
    /// The address clients use.
    pub key: PeerKey,
    /// The lifecycle state; `Stopped` stays listed until the id is taken away or reused.
    pub state: ServingState,
    /// The share of the program's budget.
    pub weight: NonZeroU32,
    /// The native socket address; `None` while starting.
    pub local_addr: Option<SocketAddr>,
}

impl fmt::Debug for AddressInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressInfo")
            .field("id", &self.id)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Holds the Servers (addresses) of one program: starts them under one budget, lists them,
/// stops one or all.
///
/// Pause, resume, live keys, status and events of an address are the methods of the
/// [`ServerControl`] that [`AddressRegistry::control`] returns. The registry keeps no seed
/// and no application state. Dropping it asks every Server to stop without waiting.
pub struct AddressRegistry {
    budget: ProgramBudget,
    limit: u32,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    slots: BTreeMap<AddressId, Slot>,
    closed: bool,
    next_start: u64,
}

impl Table {
    /// Bounds the ended entries that nobody has taken away: the lowest ids go first.
    fn forget_old_ends(&mut self) {
        let ended = |(id, slot): (&AddressId, &Slot)| {
            (slot.state() == ServingState::Stopped).then_some(*id)
        };
        let ended: Vec<_> = self.slots.iter().filter_map(ended).collect();
        let surplus = ended.len().saturating_sub(HARD_LIVE_LIMIT as usize);
        for id in &ended[..surplus] {
            self.slots.remove(id);
        }
    }
}

struct Slot {
    key: PeerKey,
    weight: NonZeroU32,
    phase: Phase,
}

enum Phase {
    /// A `start` call owns the Server; it stops it again when `stop` was asked meanwhile.
    Starting {
        start: u64,
        stop: bool,
    },
    Live(Live),
}

/// A started Server. The async mutex is the turn to wait for its end: only waiters take it,
/// a stop goes through `control`, and waiting is all that happens under it.
#[derive(Clone)]
struct Live {
    control: ServerControl,
    local_addr: Option<SocketAddr>,
    running: Arc<tokio::sync::Mutex<Option<RunningServer>>>,
}

impl Live {
    /// Waits for the end of the Server; its failure goes to the first caller that sees it.
    /// cancel-safe: YES, the next caller goes on waiting.
    async fn join(&self) -> Result<(), SdkError> {
        let mut turn = self.running.lock().await;
        let Some(running) = turn.as_mut() else {
            return Ok(());
        };
        let outcome = running.wait().await;
        *turn = None;
        outcome
    }
}

impl Slot {
    fn state(&self) -> ServingState {
        match &self.phase {
            Phase::Starting { .. } => ServingState::Starting,
            Phase::Live(live) => live.control.state(),
        }
    }
}

impl AddressRegistry {
    /// A registry of at most [`DEFAULT_LIVE_LIMIT`] live addresses that share `budget`.
    pub fn new(budget: ProgramBudget) -> Self {
        Self::of(budget, DEFAULT_LIVE_LIMIT)
    }

    /// A registry of at most `limit` live addresses, `1..=HARD_LIVE_LIMIT`.
    pub fn with_live_limit(budget: ProgramBudget, limit: u32) -> Result<Self, AddressError> {
        if !(1..=HARD_LIVE_LIMIT).contains(&limit) {
            return Err(AddressError::InvalidLimit { limit });
        }
        Ok(Self::of(budget, limit))
    }

    fn of(budget: ProgramBudget, limit: u32) -> Self {
        Self {
            budget,
            limit,
            table: Mutex::new(Table::default()),
        }
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Builds and starts a Server under `id` with this share of the registry's budget (a
    /// budget set on the builder is replaced). An id whose Server has ended may be reused:
    /// its entry is gone from then on, with a failure that nobody has waited for.
    ///
    /// Before anything is built or bound it refuses, in this order, with
    /// [`AddressError::RegistryClosed`], `IdInUse`, `LiveLimit` and `KeyInUse`; every other
    /// failure is the one of [`ServerBuilder::build`] or of the start. A stop of this id or
    /// a shutdown that comes meanwhile stops the new Server again before this call returns
    /// [`AddressError::Stopped`].
    ///
    /// cancel-safe: NO: a dropped call gives the id and the place back and asks the Server
    /// to stop, but its key may stay in use for a moment.
    pub async fn start(
        &self,
        id: AddressId,
        builder: ServerBuilder,
        weight: NonZeroU32,
    ) -> Result<ServerControl, SdkError> {
        let (place, ended) = self.reserve(id, builder.key(), weight)?;
        if let Some(ended) = ended {
            // Its key is free only after the join; the outcome was offered while listed.
            let _ = ended.join().await;
            if !place.wanted() {
                return Err(AddressError::Stopped.into());
            }
        }
        let running = builder
            .budget(self.budget.clone(), weight.get())
            .build()?
            .start()
            .await?;
        let control = running.control();
        match place.fill(running) {
            None => Ok(control),
            Some(unwanted) => {
                let _ = unwanted.shutdown().await;
                // The id and the place are free only after the end.
                drop(place);
                Err(AddressError::Stopped.into())
            }
        }
    }

    /// Takes the id and a place, and hands out the ended Server that had the id.
    fn reserve(
        &self,
        id: AddressId,
        key: PeerKey,
        weight: NonZeroU32,
    ) -> Result<(Place<'_>, Option<Live>), AddressError> {
        let mut table = self.table();
        if table.closed {
            return Err(AddressError::RegistryClosed);
        }
        let live = |slot: &Slot| slot.state() != ServingState::Stopped;
        if table.slots.get(&id).is_some_and(live) {
            return Err(AddressError::IdInUse);
        }
        if table.slots.values().filter(|slot| live(slot)).count() >= self.limit as usize {
            return Err(AddressError::LiveLimit { limit: self.limit });
        }
        let (ended, same_key) = match table.slots.get(&id) {
            Some(Slot {
                key: old,
                phase: Phase::Live(ended),
                ..
            }) => (Some(ended.clone()), *old == key),
            _ => (None, false),
        };
        // Only an early answer; `Server::start` decides. A starting address may not hold its
        // lease yet, and the ended Server of this id may still be giving the same key back.
        let taken = |slot: &Slot| live(slot) && slot.key == key;
        if table.slots.values().any(taken) || (!same_key && lease::is_held(&key)) {
            return Err(AddressError::KeyInUse);
        }
        let start = table.next_start;
        table.next_start += 1;
        let phase = Phase::Starting { start, stop: false };
        table.slots.insert(id, Slot { key, weight, phase });
        table.forget_old_ends();
        let place = Place {
            registry: self,
            id,
            start,
        };
        Ok((place, ended))
    }

    /// The control of a started address; `None` for an unknown id and while it starts.
    pub fn control(&self, id: AddressId) -> Option<ServerControl> {
        match &self.table().slots.get(&id)?.phase {
            Phase::Starting { .. } => None,
            Phase::Live(live) => Some(live.control.clone()),
        }
    }

    /// Every address in the order of the ids.
    pub fn list(&self) -> Vec<AddressInfo> {
        self.table()
            .slots
            .iter()
            .map(|(id, slot)| AddressInfo {
                id: *id,
                key: slot.key,
                state: slot.state(),
                weight: slot.weight,
                local_addr: match &slot.phase {
                    Phase::Starting { .. } => None,
                    Phase::Live(live) => live.local_addr,
                },
            })
            .collect()
    }

    /// Asks the Server of `id` to stop, without waiting; repeated calls change nothing.
    pub fn stop(&self, id: AddressId) -> Result<(), AddressError> {
        self.ask_stop(id).map(|_| ())
    }

    fn ask_stop(&self, id: AddressId) -> Result<Option<Live>, AddressError> {
        let mut table = self.table();
        let slot = table.slots.get_mut(&id).ok_or(AddressError::UnknownId)?;
        match &mut slot.phase {
            Phase::Starting { stop, .. } => {
                *stop = true;
                Ok(None)
            }
            Phase::Live(live) => {
                live.control.request_stop();
                Ok(Some(live.clone()))
            }
        }
    }

    /// Stops the Server of `id`, waits for its ordered end and forgets the id; its key and
    /// its budget share are free then. A failure of the Server goes to the first caller.
    /// An address that is still starting is only marked, and this returns at once: its
    /// `start` call ends it, so await that call to know that it is gone.
    ///
    /// cancel-safe: YES: the stop goes on and the id stays listed for a later call.
    pub async fn stop_and_wait(&self, id: AddressId) -> Result<(), SdkError> {
        let Some(live) = self.ask_stop(id)? else {
            return Ok(());
        };
        let outcome = live.join().await;
        self.forget(id, &live);
        outcome
    }

    /// Stops every started Server at once and waits for them; returns the failures with their
    /// ids. The registry accepts no start anymore. A `start` in progress is NOT waited for:
    /// it ends its Server itself and returns [`AddressError::Stopped`], so await those calls
    /// too before the program ends.
    ///
    /// cancel-safe: YES: every stop goes on, and a later call waits for the rest; failures
    /// that the dropped call had collected are lost.
    pub async fn shutdown(&self) -> Vec<(AddressId, SdkError)> {
        let live: Vec<_> = {
            let mut table = self.table();
            table.closed = true;
            let live = table
                .slots
                .iter()
                .filter_map(|(id, slot)| match &slot.phase {
                    Phase::Starting { .. } => None,
                    Phase::Live(live) => Some((*id, live.clone())),
                });
            live.collect()
        };
        for (_, live) in &live {
            live.control.request_stop();
        }
        let mut failures = Vec::new();
        for (id, live) in live {
            if let Err(error) = live.join().await {
                failures.push((id, error));
            }
            self.forget(id, &live);
        }
        failures
    }

    /// Removes `id` if it still names this very Server.
    fn forget(&self, id: AddressId, ended: &Live) {
        let mut table = self.table();
        let same = matches!(
            table.slots.get(&id).map(|slot| &slot.phase),
            Some(Phase::Live(live)) if Arc::ptr_eq(&live.running, &ended.running)
        );
        if same {
            table.slots.remove(&id);
        }
    }
}

impl fmt::Debug for AddressRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressRegistry")
            .field("limit", &self.limit)
            .field("addresses", &self.list())
            .finish_non_exhaustive()
    }
}

/// The id and the place of one `start` call; its drop gives both back unless filled.
struct Place<'a> {
    registry: &'a AddressRegistry,
    id: AddressId,
    start: u64,
}

impl Place<'_> {
    /// Whether neither a stop of this id nor a shutdown came meanwhile.
    fn wanted(&self) -> bool {
        let table = self.registry.table();
        !table.closed
            && matches!(
                table.slots.get(&self.id).map(|slot| &slot.phase),
                Some(Phase::Starting { start, stop: false }) if *start == self.start
            )
    }

    /// Puts the started Server in, or returns it when it is not wanted anymore.
    fn fill(&self, running: RunningServer) -> Option<RunningServer> {
        let mut table = self.registry.table();
        let closed = table.closed;
        let slot = match table.slots.get_mut(&self.id) {
            Some(slot) if !closed && !matches!(slot.phase, Phase::Starting { stop: true, .. }) => {
                slot
            }
            _ => return Some(running),
        };
        slot.phase = Phase::Live(Live {
            control: running.control(),
            local_addr: running.local_addr(),
            running: Arc::new(tokio::sync::Mutex::new(Some(running))),
        });
        None
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut table = self.registry.table();
        let mine = matches!(
            table.slots.get(&self.id).map(|slot| &slot.phase),
            Some(Phase::Starting { start, .. }) if *start == self.start
        );
        if mine {
            table.slots.remove(&self.id);
        }
    }
}
