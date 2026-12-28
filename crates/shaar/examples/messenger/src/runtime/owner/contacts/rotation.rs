//! Keeping the key changes in line with the model: the view of the journal is read, what the
//! pure rules then ask of the model is applied at once, and what they ask of the journal is
//! made on spawned calls, one batch at a time and in order. An unfinished rotation is
//! advanced after its source or a target opens, and again after a failure.
//!
//! The owner awaits no call of the journal. A call that failed is not made again, and a
//! failed advance is not repeated, before a pause that doubles up to five minutes. When the
//! journal cannot be opened, or is missing although the model expects one, nothing is read
//! or reconciled, the hosts admit by the model alone and the commands are refused.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use shaar::{PeerKey, RotationPlan, RotatorError};
use tokio::time::Instant;

use super::super::{Env, Owner};
use crate::bridge::ErrorCode;
use crate::core::contacts::{Contact, ContactId};
use crate::core::rotation::{Admission, Call, Progress, RotationFacts, reconcile};
use crate::core::state::{AddressId, Change, Command, CutState, Model};
use crate::runtime::net::{Net, RotationId, Rotations, ViewChanges};

/// How long the contacts have to accept a move.
pub(super) const WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// The pause before a failed call or advance is repeated: the first and the longest.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(5 * 60);
/// The longest sleep towards the end of a window: the longest window there is.
const WINDOW_SLEEP: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The target key and the contacts of each group of a rotation.
type Served = Vec<(PeerKey, Vec<PeerKey>)>;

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
    pub(in crate::runtime::owner) lost: bool,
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

    /// Whether an advance of `id` was started and its end is not applied yet.
    #[cfg(test)]
    pub(super) fn advancing(&self, id: RotationId) -> bool {
        self.advances
            .get(&id)
            .is_some_and(|advance| advance.running)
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
    pub(in crate::runtime::owner) fn admission<'a>(&'a self, model: &'a Model) -> Admission<'a> {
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

/// The contact accepted its move.
fn has_moved(progress: Progress) -> bool {
    matches!(progress, Progress::Moved | Progress::MovedCut)
}

/// The journal records the contact as cut from the source.
fn was_cut(progress: Progress) -> bool {
    matches!(progress, Progress::Cut | Progress::MovedCut)
}

/// What the journal as last read says of keys.
impl KeyChanges {
    /// The rotation of `id`, if the journal has it.
    pub(super) fn find(&self, id: RotationId) -> Option<&RotationFacts> {
        self.facts.iter().find(|found| found.id == id)
    }

    /// The source and contact key of every entry that `picked` takes.
    fn entries(&self, picked: fn(Progress) -> bool) -> impl Iterator<Item = (PeerKey, PeerKey)> {
        self.facts.iter().flat_map(move |found| {
            let entries = found.groups.iter().flat_map(|group| &group.contacts);
            let taken = entries.filter(move |entry| picked(entry.1));
            taken.map(move |&(key, _)| (found.source, key))
        })
    }

    /// Whether the contact of `key` accepted a move away from the key `source`.
    pub(in crate::runtime::owner) fn moved_from(&self, source: PeerKey, key: PeerKey) -> bool {
        self.entries(has_moved).any(|entry| entry == (source, key))
    }

    /// The source and key of the accepted moves of `keys` that are moves of the record on
    /// `here`: begun there and still to be applied, or leading there. Another contact of an
    /// address may hold one of the keys; its moves are not these.
    fn moves_of(&self, here: PeerKey, keys: &[PeerKey]) -> Vec<(PeerKey, PeerKey)> {
        let mut moves = Vec::new();
        for found in &self.facts {
            for group in &found.groups {
                let Some(target) = group.target else {
                    continue;
                };
                let taken = group.contacts.iter();
                let taken =
                    taken.filter(|(key, progress)| has_moved(*progress) && keys.contains(key));
                moves.extend(taken.map(|&(key, _)| (found.source, target, key)));
            }
        }
        let mut leading = BTreeSet::from([here]);
        loop {
            let before = leading.len();
            for &(source, target, _) in &moves {
                if leading.contains(&target) {
                    leading.insert(source);
                }
            }
            if leading.len() == before {
                break;
            }
        }
        let own = moves
            .into_iter()
            .filter(|&(source, target, _)| source == here || leading.contains(&target));
        own.map(|(source, _, key)| (source, key)).collect()
    }

    /// Whether the rotation `id` has an entry whose cut the user lifted.
    fn lifts(&self, id: RotationId, model: &Model) -> bool {
        self.find(id).is_some_and(|found| {
            let source = model
                .addresses()
                .find(|address| address.key() == found.source);
            source.is_some_and(|source| {
                let mut entries = found.groups.iter().flat_map(|group| &group.contacts);
                entries
                    .any(|&(key, _)| model.cut_state(source.id(), key) == Some(CutState::LetBack))
            })
        })
    }

    /// The keys that the journal records as cut from `source`: its attach leaves them out
    /// of a start.
    pub(super) fn recorded_cuts(&self, source: PeerKey) -> Vec<PeerKey> {
        self.entries(was_cut)
            .filter(|entry| entry.0 == source)
            .map(|entry| entry.1)
            .collect()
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
    /// With the address of the source, when the model has it.
    Cut(RotationId, PeerKey, Option<AddressId>),
    Lift(RotationId, PeerKey),
    Forget(RotationId),
    Reoffer(RotationPlan, Vec<(RotationId, PeerKey)>),
}

/// What a batch of calls did.
#[derive(Default)]
struct Ran {
    failed: Vec<Call>,
    begun: Vec<RotationId>,
    /// The cuts that were asked, each with its source address.
    cut: Vec<(AddressId, PeerKey)>,
}

/// Makes the calls in their order.
async fn run(journal: Rotations, work: Vec<(Call, Work)>) -> Ran {
    let mut ran = Ran::default();
    for (call, work) in work {
        let done = match work {
            Work::Cancel(id, contacts) => journal.cancel(id, &contacts).await.map(drop),
            Work::Cut(id, contact, source) => {
                ran.cut.extend(source.map(|source| (source, contact)));
                journal.cut(id, contact).await
            }
            Work::Lift(id, contact) => journal.lift_cut(id, contact).await,
            Work::Forget(id) => journal.forget(id).await,
            Work::Reoffer(plan, replaces) => match journal.begin(plan, WINDOW).await {
                Ok(id) => {
                    ran.begun.push(id);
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
            ran.failed.push(call);
        }
    }
    ran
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
        // The pending snapshot owns a slot and key absent from the live model.
        // Recipient settlement reconciles again on success or failure; keep cuts,
        // unrelated moves and host updates live in the meantime.
        if let Some(address) = self.requests.accepting {
            steps.commands.retain(
                |cmd| !matches!(cmd, Command::ConfirmRotation { target, .. } if *target == address),
            );
        }
        self.apply_steps(steps.commands);
        steps
            .calls
            .retain(|call| !self.changes.failed.contains(call));
        // A cut is asked of the journal only once its mark is saved, and a let back is
        // lifted there, or its rotation dropped, only once that is saved: without it the
        // mark would stand and nothing would be left to lift it by.
        if self.revision > self.saved {
            let count = steps.calls.len();
            steps.calls.retain(|call| match call {
                Call::Cut { .. } | Call::Lift { .. } => false,
                Call::Forget { rotation } => !self.changes.lifts(*rotation, &self.model),
                _ => true,
            });
            if steps.calls.len() < count {
                self.after_durable(self.revision, |owner: &mut Self, saved| {
                    if saved {
                        owner.reconcile_keys();
                    }
                });
            }
        }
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
                    Change::CutMarked { address } => self.hush_cut(address),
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

    /// Ends what runs towards the contacts that are cut from `address`.
    fn hush_cut(&mut self, address: AddressId) {
        self.output.rotations = true;
        self.output.contacts.insert(address);
        let cut: Vec<ContactId> = self
            .model
            .contacts_of(address)
            .filter(|contact| {
                let mut keys = contact.keys().keys().iter();
                keys.any(|&key| self.model.is_cut(address, key))
            })
            .map(Contact::id)
            .collect();
        for contact in cut {
            self.hush_talk(contact);
        }
    }

    /// Before a block or a removal: the addresses that the contact moved away from are
    /// marked as cut for it; `true` when a mark changed. The command's own record saves the
    /// marks, and the journal is asked after that.
    pub(super) fn cut_moved(&mut self, contact: ContactId) -> bool {
        self.read_rotations();
        let keys = self.model.contact(contact).map(Contact::keys);
        let Some(keys) = keys else {
            return false;
        };
        let here = self.model.contact(contact).map(Contact::address);
        let Some(here) = here.and_then(|here| self.model.address(here)) else {
            return false;
        };
        let moves = self.changes.moves_of(here.key(), keys.keys());
        let left: Vec<(AddressId, PeerKey)> = moves
            .into_iter()
            .filter_map(|(source, key)| {
                let mut addresses = self.model.addresses();
                let address = addresses.find(|address| address.key() == source)?;
                Some((address.id(), key))
            })
            .collect();
        let mut changed = false;
        for (address, key) in left {
            match self.model.apply(Command::CutKey { address, key }) {
                Ok(changes) => {
                    changed |= !changes.is_empty();
                    self.output.contacts.insert(address);
                }
                // The block or removal still works; the old address is not cut.
                Err(error) => self.output.error((&error).into()),
            }
        }
        self.output.rotations |= changed;
        changed
    }

    /// A cut of the journal reaches the host of its source whenever it is made, also when
    /// the user lifted it meanwhile: such a key is taken as not given, so that the next
    /// look admits it anew.
    pub(super) fn after_cuts(&mut self, source: AddressId, keys: &[PeerKey]) {
        let lifted: Vec<PeerKey> = keys
            .iter()
            .copied()
            .filter(|&key| !self.model.is_cut(source, key))
            .collect();
        self.shut_out(source, &lifted);
    }

    /// The journal's attach left the keys it records as cut out of the start of the host of
    /// `address`: they are taken as not given, so that whatever the model allows of them
    /// again, after the user let it back, is admitted anew.
    pub(super) fn drop_recorded_cuts(&mut self, address: AddressId) {
        if let Some(found) = self.model.address(address) {
            let cut = self.changes.recorded_cuts(found.key());
            self.shut_out(address, &cut);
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
            Call::Cut { rotation, contact } => {
                let source = self.changes.find(*rotation).and_then(|found| {
                    let mut addresses = self.model.addresses();
                    addresses.find(|address| address.key() == found.source)
                });
                Work::Cut(*rotation, *contact, source.map(|source| source.id()))
            }
            Call::Lift { rotation, contact } => Work::Lift(*rotation, *contact),
            Call::Forget { rotation } => Work::Forget(*rotation),
            Call::Reoffer {
                contact,
                target,
                replaces,
            } => Work::Reoffer(self.reoffer_plan(*contact, *target)?, replaces.clone()),
        })
    }

    fn calls_made(&mut self, done: Option<Ran>) {
        self.changes.calling = false;
        let Some(Ran { failed, begun, cut }) = done else {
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
        for (address, key) in cut {
            self.after_cuts(address, &[key]);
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

    pub(super) fn advance_rotation(&mut self, id: RotationId) {
        let Some(journal) = self.changes.journal.clone() else {
            return;
        };
        if self.changes.stopped || !self.changes.unfinished(id) {
            if let Some(advance) = self.changes.advances.get_mut(&id) {
                advance.due = None;
            }
            return;
        }
        let starting = self.changes.start.as_deref().unwrap_or_default();
        let waits = reconcile(&self.model, &self.changes.facts, starting).keeps_out(id);
        let advance = self.changes.advances.entry(id).or_default();
        advance.due = None;
        if advance.running {
            advance.again = true;
            return;
        }
        // A block or a removal that the journal does not have yet goes there first.
        if waits {
            advance.due = Some(later(&mut advance.delay));
            return;
        }
        advance.running = true;
        // What it may admit where, kept from now: the rotation may be forgotten meanwhile.
        let served: Served = self.changes.find(id).map_or_else(Vec::new, |found| {
            let groups = found.groups.iter().filter_map(|group| {
                let contacts = group.contacts.iter().map(|&(contact, _)| contact);
                Some((group.target?, contacts.collect()))
            });
            groups.collect()
        });
        self.spawn_or(
            async move { journal.advance(id).await },
            || Err(RotatorError::Busy),
            move |owner: &mut Self, done| owner.advanced(id, served, done),
        );
    }

    fn advanced(&mut self, id: RotationId, served: Served, done: Result<(), RotatorError>) {
        let again = self.changes.advances.get_mut(&id).is_some_and(|advance| {
            advance.running = false;
            std::mem::take(&mut advance.again)
        });
        self.read_rotations();
        self.note_admitted(served);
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
    fn note_admitted(&mut self, served: Served) {
        let extra: Vec<(AddressId, Vec<PeerKey>)> = {
            let admission = self.changes.admission(&self.model);
            let groups = served.into_iter().filter_map(|(target, mut contacts)| {
                let mut addresses = self.model.addresses();
                let target = addresses.find(|address| address.key() == target)?.id();
                let allowed = admission.admitted(target, |_| true);
                contacts.retain(|key| !allowed.contains(key));
                Some((target, contacts))
            });
            groups.collect()
        };
        for (address, keys) in extra {
            if let Some(given) = self.lifecycle.given.get_mut(&address) {
                given.extend(keys);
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
