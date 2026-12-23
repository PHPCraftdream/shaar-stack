//! The view of a `Rotator` and the state it is made of. `Debug` prints no key and
//! no id.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::watch;

use super::super::desk::Clock;
use super::super::run::{Journal, RotationId, Status};
use super::RotationHost;
use crate::identity::PeerKey;
use crate::{AccessError, ControlError, ServerControl, ServingState};

/// Every rotation of the journal, by id.
#[non_exhaustive]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RotationView {
    /// The rotations that were not forgotten.
    pub rotations: Vec<RotationStatus>,
}

impl fmt::Debug for RotationView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotationView")
            .field("rotations", &self.rotations)
            .finish()
    }
}

/// One rotation.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct RotationStatus {
    /// The id that [`Rotator::begin`](crate::Rotator::begin) gave.
    pub id: [u8; 16],
    /// The key the contacts move away from.
    pub source: PeerKey,
    /// No Server of the source is known to be serving.
    pub source_down: bool,
    /// The Unix second at which the offers close.
    pub window_end: u64,
    /// Where the rotation stands.
    pub stage: RotationStage,
    /// The groups, in the order of the plan.
    pub groups: Vec<GroupStatus>,
}

impl fmt::Debug for RotationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotationStatus")
            .field("source_down", &self.source_down)
            .field("window_end", &self.window_end)
            .field("stage", &self.stage)
            .field("groups", &self.groups)
            .finish_non_exhaustive()
    }
}

/// Where a rotation stands.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationStage {
    /// A contact was not offered yet: advance it, or cancel the contact.
    Planned,
    /// An offer is open.
    Offered,
    /// Nothing is planned and no offer is open.
    Finished,
}

/// One group of a rotation: the contacts that move to one key.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct GroupStatus {
    /// The new key, once it was offered or when the plan named it.
    pub target: Option<PeerKey>,
    /// The target is known and no Server of it is known to be serving.
    pub target_down: bool,
    /// Why the last advance could not serve the target.
    pub failure: Option<GroupFailure>,
    /// The contacts of the group and where each stands.
    pub contacts: Vec<(PeerKey, ContactProgress)>,
}

impl fmt::Debug for GroupStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let progress: Vec<ContactProgress> = self
            .contacts
            .iter()
            .map(|&(_, progress)| progress)
            .collect();
        f.debug_struct("GroupStatus")
            .field("target_down", &self.target_down)
            .field("failure", &self.failure)
            .field("contacts", &progress)
            .finish_non_exhaustive()
    }
}

/// Why a target was not served.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupFailure {
    /// The program answered [`TargetFailure`](crate::TargetFailure).
    Host,
    /// The Server has another key than the expected one or than the one named with
    /// it, or a key that no target may have: the source, a contact or the key of
    /// another group.
    WrongKey,
    /// The Server did not take a contact into its allow list.
    Access(AccessError),
    /// The Server holds a contact as refused, or the program removed it there while the
    /// advance ran.
    Refused,
    /// The publish gate failed: the Server could not be resumed or its record was
    /// not published. `State(Paused)`: a call of `pause` holds the Server.
    Gate(ControlError),
    /// The program or the publish gate did not answer within its bound.
    Timeout,
}

/// Where one contact stands.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactProgress {
    /// Not offered yet.
    Planned,
    /// Offered and not accepted: it works on the old key.
    Offered,
    /// The window of its offer ended without an acceptance.
    WindowClosed,
    /// It accepted the move.
    Moved,
    /// Withdrawn by the program: it stays on the old key.
    Cancelled,
    /// Removed from the old key by the program while it was only offered.
    Cut,
    /// It accepted the move and the program then removed it from the old key.
    MovedCut,
}

impl From<Status> for ContactProgress {
    fn from(status: Status) -> Self {
        match status {
            Status::Planned => Self::Planned,
            Status::Offered => Self::Offered,
            Status::WindowClosed => Self::WindowClosed,
            Status::Moved => Self::Moved,
            Status::Cancelled => Self::Cancelled,
            Status::Cut => Self::Cut,
            Status::MovedCut => Self::MovedCut,
        }
    }
}

/// What the advances of this process learned of one group.
#[derive(Default)]
struct Learned {
    failure: Option<GroupFailure>,
    server: Option<ServerControl>,
}

#[derive(Default)]
struct Known {
    journal: Arc<Journal>,
    groups: HashMap<(RotationId, usize), Learned>,
    advancing: HashSet<RotationId>,
}

/// The state the `Rotator` and the journal's owner share. Its lock is held for no
/// await.
pub(super) struct Board {
    pub(super) host: Arc<dyn RotationHost>,
    pub(super) clock: Clock,
    known: Mutex<Known>,
    view: watch::Sender<Arc<RotationView>>,
}

impl Board {
    pub(super) fn new(host: Arc<dyn RotationHost>, clock: Clock) -> Self {
        Self {
            host,
            clock,
            known: Mutex::default(),
            view: watch::Sender::new(Arc::default()),
        }
    }

    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the record as last written.
    pub(super) fn written(&self, journal: &Arc<Journal>) {
        let mut known = self.known();
        known.journal = Arc::clone(journal);
        known.groups.retain(|&(id, _), _| journal.holds(id));
        self.publish(&known);
    }

    /// The only advance of `id` until the claim is dropped; `None` while one runs.
    pub(super) fn claim(&self, id: RotationId) -> Option<Claim<'_>> {
        // The claim must not be made, and dropped, when the id is taken.
        let free = self.known().advancing.insert(id);
        free.then(|| Claim { board: self, id })
    }

    /// Replaces what is known of the groups of `id` by the outcomes of an advance.
    pub(super) fn learned(
        &self,
        id: RotationId,
        outcomes: impl Iterator<Item = (usize, Result<ServerControl, GroupFailure>)>,
    ) {
        let mut known = self.known();
        for (&(held, _), learned) in &mut known.groups {
            if held == id {
                learned.failure = None;
            }
        }
        for (group, outcome) in outcomes {
            let learned = known.groups.entry((id, group)).or_default();
            match outcome {
                Ok(server) => learned.server = Some(server),
                Err(failure) => learned.failure = Some(failure),
            }
        }
        self.publish(&known);
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<Arc<RotationView>> {
        self.publish(&self.known());
        self.view.subscribe()
    }

    /// Published under the lock of `known`, so that an older view never follows a
    /// newer one; an equal view wakes nobody.
    fn publish(&self, known: &Known) {
        let next = render(known, self.host.as_ref(), (self.clock)());
        self.view.send_if_modified(|current| {
            let changed = **current != next;
            if changed {
                *current = Arc::new(next);
            }
            changed
        });
    }
}

/// The running advance of one rotation.
pub(super) struct Claim<'a> {
    board: &'a Board,
    id: RotationId,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.board.known().advancing.remove(&self.id);
    }
}

fn render(known: &Known, host: &dyn RotationHost, now: u64) -> RotationView {
    let journal = &known.journal;
    // The host's running Server of a key, else the one an advance was given.
    let down = |key: PeerKey, given: Option<&ServerControl>| {
        host.source(key)
            .or_else(|| given.cloned())
            .is_none_or(|server| server.state() != ServingState::Serving)
    };
    let rotations = journal
        .ids()
        .filter_map(|id| {
            let outline = journal.outline(id)?;
            let mut groups: Vec<GroupStatus> = outline
                .groups
                .iter()
                .enumerate()
                .map(|(index, group)| {
                    let learned = known.groups.get(&(id, index));
                    let given = learned.and_then(|learned| learned.server.as_ref());
                    let target = group.target.or(group.expected);
                    GroupStatus {
                        target,
                        target_down: target.is_some_and(|key| down(key, given)),
                        failure: learned.and_then(|learned| learned.failure),
                        contacts: Vec::new(),
                    }
                })
                .collect();
            let mut planned = false;
            for (group, contact, status) in journal.statuses(id, now) {
                planned |= status == Status::Planned;
                if let Some(group) = groups.get_mut(group) {
                    group.contacts.push((contact, status.into()));
                }
            }
            let stage = if planned {
                RotationStage::Planned
            } else if journal.is_finished(id, now) == Some(true) {
                RotationStage::Finished
            } else {
                RotationStage::Offered
            };
            Some(RotationStatus {
                id,
                source: outline.source,
                source_down: down(outline.source, None),
                window_end: outline.not_after,
                stage,
                groups,
            })
        })
        .collect();
    RotationView { rotations }
}
