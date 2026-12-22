//! Keeping the key changes in line with the model: the view of the journal is read, what the
//! pure rules then ask of the model is applied at once, and what they ask of the journal is
//! made on spawned calls, one batch at a time and in order. An unfinished rotation is
//! advanced after its source or a target opens, and again after a failure.
//!
//! The owner awaits no call of the journal. A call that failed is not made again, and a
//! failed advance is not repeated, before a pause that doubles up to five minutes. When the
//! journal cannot be opened, or is missing although the model expects one, nothing is read
//! or reconciled, the hosts admit by the model alone and the commands are refused.

use std::collections::HashMap;
use std::time::Duration;

use shaar::{PeerKey, RotationPlan, RotatorError};
use tokio::time::Instant;

use super::super::{Env, Owner};
use crate::bridge::ErrorCode;
use crate::core::contacts::{Contact, ContactId};
use crate::core::rotation::{Admission, Call, RotationFacts, reconcile};
use crate::core::state::{AddressId, Change, Command, Model};
use crate::runtime::net::{Net, RotationId, Rotations, ViewChanges};

/// How long the contacts have to accept a move.
pub(super) const WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// The pause before a failed call or advance is repeated: the first and the longest.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(5 * 60);
/// The longest sleep towards the end of a window: the longest window there is.
const WINDOW_SLEEP: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The advances of one rotation.
#[derive(Default)]
struct Advance {
    running: bool,
    /// Asked for while one ran: run once more after it.
    again: bool,
    due: Option<Instant>,
    delay: Duration,
}

/// What the owner keeps about key changes.
#[derive(Default)]
pub(in crate::runtime::owner) struct KeyChanges {
    /// `None` when the network keeps none or this one cannot be used.
    pub(in crate::runtime::owner) journal: Option<Rotations>,
    /// The journal did not open, or is gone.
    lost: bool,
    /// The journal as it was last read.
    facts: Vec<RotationFacts>,
    /// A start is under way; its target keys, once made, while no address has them yet.
    pub(super) start: Option<Vec<PeerKey>>,
    advances: HashMap<RotationId, Advance>,
    /// A batch of calls runs.
    calling: bool,
    /// Calls that failed: not made again before `call_due`.
    failed: Vec<Call>,
    call_delay: Duration,
    call_due: Option<Instant>,
    /// When the next window of an unfinished rotation ends.
    window_due: Option<Instant>,
    /// The shutdown has begun: no call is made any more.
    pub(super) stopped: bool,
}

impl KeyChanges {
    /// Whether there is a journal to follow.
    pub(in crate::runtime::owner) fn open(&self) -> bool {
        self.journal.is_some()
    }

    /// The journal as it was last read.
    pub(super) fn facts(&self) -> &[RotationFacts] {
        &self.facts
    }

    /// Why a command on a key change is refused when there is no journal.
    pub(super) fn refusal(&self) -> ErrorCode {
        if self.lost {
            ErrorCode::RotationRefused
        } else {
            ErrorCode::Unsupported
        }
    }

    /// Whom the hosts admit, by the model and the journal as last read.
    pub(super) fn admission<'a>(&'a self, model: &'a Model) -> Admission<'a> {
        if self.lost {
            Admission::without_view(model)
        } else {
            Admission::new(model, &self.facts)
        }
    }

    /// The changes of the journal from now on.
    pub(in crate::runtime::owner) fn watch(&self) -> Option<ViewChanges> {
        self.journal.as_ref().map(Rotations::changes)
    }

    /// When the owner has to look at the key changes again by itself.
    pub(in crate::runtime::owner) fn next_due(&self) -> Option<Instant> {
        let advances = self.advances.values().filter_map(|advance| advance.due);
        advances.chain(self.call_due).chain(self.window_due).min()
    }

    /// For the shutdown: every call in flight, and every later one, ends at once.
    pub(in crate::runtime::owner) fn stop(&mut self) {
        self.stopped = true;
        if let Some(journal) = &self.journal {
            journal.stop();
        }
    }

    fn unfinished(&self, id: RotationId) -> bool {
        self.facts
            .iter()
            .any(|found| found.id == id && found.unfinished())
    }
}

/// Doubles `delay`, within its bounds, and gives the time that far away.
fn later(delay: &mut Duration) -> Instant {
    *delay = (*delay * 2).clamp(RETRY_FIRST, RETRY_MAX);
    Instant::now() + *delay
}

/// One call of the journal, with what it takes.
enum Work {
    Cancel(RotationId, Vec<PeerKey>),
    Cut(RotationId, PeerKey),
    Forget(RotationId),
    Reoffer(RotationPlan, Vec<(RotationId, PeerKey)>),
}

/// Makes the calls in their order; gives the ones that failed and the rotations begun.
async fn run(journal: Rotations, work: Vec<(Call, Work)>) -> (Vec<Call>, Vec<RotationId>) {
    let mut failed = Vec::new();
    let mut begun = Vec::new();
    for (call, work) in work {
        let done = match work {
            Work::Cancel(id, contacts) => journal.cancel(id, &contacts).await.map(drop),
            Work::Cut(id, contact) => journal.cut(id, contact).await,
            Work::Forget(id) => journal.forget(id).await,
            Work::Reoffer(plan, replaces) => match journal.begin(plan, WINDOW).await {
                Ok(id) => {
                    begun.push(id);
                    let mut done = Ok(());
                    for (replaced, contact) in replaces {
                        done = done.and(journal.cancel(replaced, &[contact]).await.map(drop));
                    }
                    done
                }
                Err(error) => Err(error),
            },
        };
        if done.is_err() {
            failed.push(call);
        }
    }
    (failed, begun)
}

impl<E: Env> Owner<E> {
    /// Opens the journal of the network, once and before the first start. One that cannot
    /// be opened, or is missing although the model expects one, is reported once and never
    /// taken for an empty one.
    pub(in crate::runtime::owner) async fn open_rotations(&mut self, expected: bool) {
        match self.lifecycle.net.open_rotations().await {
            Some(Ok(journal)) if journal.found() || !expected => {
                self.changes.journal = Some(journal);
                return;
            }
            Some(Ok(journal)) => journal.close().await,
            Some(Err(_)) => {}
            None if expected => {}
            None => return,
        }
        self.changes.lost = true;
        self.output.error(ErrorCode::Internal);
    }

    /// The journal changed, or the model did in a way it cares about.
    pub(in crate::runtime::owner) fn rotations_changed(&mut self) {
        self.read_rotations();
        self.reconcile_keys();
    }

    /// Copies the view of the journal, for the rules and the page.
    pub(super) fn read_rotations(&mut self) {
        let Some(journal) = &self.changes.journal else {
            return;
        };
        let view = journal.view();
        let now = self.messages.now();
        let facts: Vec<RotationFacts> = view.iter().map(|found| found.facts(now)).collect();
        let open = view.iter().zip(&facts);
        let end = open
            .filter(|(_, facts)| !facts.lapsed && facts.unfinished())
            .map(|(found, _)| found.window_end)
            .min();
        self.changes.window_due = end.map(|end| {
            let left = Duration::from_secs(end.saturating_sub(now));
            Instant::now() + left.min(WINDOW_SLEEP)
        });
        self.changes.facts = facts;
        let facts = &self.changes.facts;
        self.changes.advances.retain(|&id, advance| {
            advance.running
                || facts
                    .iter()
                    .any(|found| found.id == id && found.unfinished())
        });
        self.output.set_rotations(view);
    }

    /// Brings the model and the journal in line: what they ask of the model is done now,
    /// what they ask of the journal is called, and the hosts follow.
    pub(super) fn reconcile_keys(&mut self) {
        // A state that was not read is no model to cancel rotations by.
        if !self.loaded || !self.changes.open() {
            return;
        }
        let starting = self.changes.start.as_deref().unwrap_or_default();
        let mut steps = reconcile(&self.model, &self.changes.facts, starting);
        self.apply_steps(steps.commands);
        steps
            .calls
            .retain(|call| !self.changes.failed.contains(call));
        if !steps.calls.is_empty() && !self.changes.calling && !self.changes.stopped {
            self.make_calls(steps.calls);
        }
        self.sync_hosts();
    }

    fn apply_steps(&mut self, commands: Vec<Command>) {
        let mut moved = Vec::new();
        let mut changed = false;
        for command in commands {
            let changes = match self.model.apply(command) {
                Ok(changes) => changes,
                Err(error) => {
                    self.output.error((&error).into());
                    continue;
                }
            };
            for change in changes {
                changed = true;
                match change {
                    Change::ContactMoved { contact, from, to } => moved.push((contact, from, to)),
                    Change::ContactPhase { contact, .. } => self.show_contact(contact),
                    _ => {}
                }
            }
        }
        if changed {
            self.commit();
        }
        for (contact, from, to) in moved {
            self.output.contacts.extend([from, to]);
            self.move_talk(contact, from, to);
        }
    }

    /// Tells the page about the list that `contact` is on.
    fn show_contact(&mut self, contact: ContactId) {
        let address = self.model.contact(contact).map(Contact::address);
        self.output.contacts.extend(address);
    }

    fn make_calls(&mut self, calls: Vec<Call>) {
        let Some(journal) = self.changes.journal.clone() else {
            return;
        };
        let mut work = Vec::with_capacity(calls.len());
        for call in calls {
            match self.work(&call) {
                Some(found) => work.push((call, found)),
                None => {
                    self.changes.failed.push(call);
                    self.changes.call_due = Some(later(&mut self.changes.call_delay));
                }
            }
        }
        if work.is_empty() {
            return;
        }
        self.changes.calling = true;
        self.spawn_or(
            async move { Some(run(journal, work).await) },
            || None,
            Self::calls_made,
        );
    }

    /// What `call` takes; `None` when no plan can be made for a new offer.
    fn work(&self, call: &Call) -> Option<Work> {
        Some(match call {
            Call::Cancel { rotation, contacts } => Work::Cancel(*rotation, contacts.clone()),
            Call::Cut { rotation, contact } => Work::Cut(*rotation, *contact),
            Call::Forget { rotation } => Work::Forget(*rotation),
            Call::Reoffer {
                contact,
                target,
                replaces,
            } => Work::Reoffer(self.reoffer_plan(*contact, *target)?, replaces.clone()),
        })
    }

    fn calls_made(&mut self, done: Option<(Vec<Call>, Vec<RotationId>)>) {
        self.changes.calling = false;
        let Some((failed, begun)) = done else {
            // The batch panicked: looked at again after a pause, not at once.
            self.changes.call_due = Some(later(&mut self.changes.call_delay));
            return self.output.error(ErrorCode::Internal);
        };
        if failed.is_empty() {
            self.changes.call_delay = Duration::ZERO;
        } else {
            self.changes.failed.extend(failed);
            self.changes.call_due = Some(later(&mut self.changes.call_delay));
        }
        self.rotations_changed();
        for id in begun {
            self.advance_rotation(id);
        }
    }

    /// The host of an address has opened: the unfinished rotations that it is the source or
    /// a target of are advanced at once.
    pub(in crate::runtime::owner) fn advance_address(&mut self, address: AddressId) {
        let Some(key) = self.model.address(address).map(|found| found.key()) else {
            return;
        };
        let here: Vec<RotationId> = self
            .changes
            .facts
            .iter()
            .filter(|found| found.unfinished())
            .filter(|found| {
                found.source == key || found.groups.iter().any(|group| group.target == Some(key))
            })
            .map(|found| found.id)
            .collect();
        for id in here {
            if let Some(advance) = self.changes.advances.get_mut(&id) {
                advance.delay = Duration::ZERO;
            }
            self.advance_rotation(id);
        }
    }

    fn advance_rotation(&mut self, id: RotationId) {
        let Some(journal) = self.changes.journal.clone() else {
            return;
        };
        if self.changes.stopped || !self.changes.unfinished(id) {
            if let Some(advance) = self.changes.advances.get_mut(&id) {
                advance.due = None;
            }
            return;
        }
        let advance = self.changes.advances.entry(id).or_default();
        advance.due = None;
        if advance.running {
            advance.again = true;
            return;
        }
        advance.running = true;
        self.spawn_or(
            async move { journal.advance(id).await },
            || Err(RotatorError::Busy),
            move |owner: &mut Self, done| owner.advanced(id, done),
        );
    }

    fn advanced(&mut self, id: RotationId, done: Result<(), RotatorError>) {
        let again = self.changes.advances.get_mut(&id).is_some_and(|advance| {
            advance.running = false;
            std::mem::take(&mut advance.again)
        });
        self.read_rotations();
        self.note_admitted(id);
        // Also takes back what the advance admitted and the model does not allow.
        self.reconcile_keys();
        // The offers are made now: the contacts that are here are told.
        self.signal_offers();
        let unfinished = self.changes.unfinished(id);
        if let Some(advance) = self.changes.advances.get_mut(&id) {
            match done {
                Ok(()) => advance.delay = Duration::ZERO,
                // Nothing to repeat: the window or the journal is closed, or it is gone.
                Err(
                    RotatorError::Window | RotatorError::Closed | RotatorError::UnknownRotation,
                ) => {}
                Err(_) if unfinished => advance.due = Some(later(&mut advance.delay)),
                Err(_) => {}
            }
        }
        if again {
            self.advance_rotation(id);
        }
    }

    /// The journal admits the contacts of a rotation on its targets by itself. Those the
    /// model does not allow there are noted as given, so that the next look takes them back.
    fn note_admitted(&mut self, id: RotationId) {
        let Some(found) = self.changes.facts.iter().find(|found| found.id == id) else {
            return;
        };
        for group in &found.groups {
            let target = group.target.and_then(|key| {
                let mut addresses = self.model.addresses();
                addresses.find(|address| address.key() == key)
            });
            let Some(target) = target.map(|address| address.id()) else {
                continue;
            };
            let allowed = self.admitted(target);
            if let Some(given) = self.lifecycle.given.get_mut(&target) {
                let keys = group.contacts.iter().map(|&(contact, _)| contact);
                given.extend(keys.filter(|key| !allowed.contains(key)));
            }
        }
    }

    /// The time of `KeyChanges::next_due` has come.
    pub(in crate::runtime::owner) fn on_key_due(&mut self) {
        let now = Instant::now();
        let past = |due: Option<Instant>| due.is_some_and(|due| due <= now);
        if past(self.changes.call_due) {
            self.changes.call_due = None;
            self.changes.failed.clear();
            self.reconcile_keys();
        }
        if past(self.changes.window_due) {
            self.changes.window_due = None;
            self.rotations_changed();
        }
        let advances = self.changes.advances.iter();
        let due: Vec<RotationId> = advances
            .filter(|(_, advance)| past(advance.due))
            .map(|(&id, _)| id)
            .collect();
        for id in due {
            self.advance_rotation(id);
        }
    }
}
