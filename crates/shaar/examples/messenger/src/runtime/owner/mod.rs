//! The owner task: the only writer of the model, the history and the output queue.
//!
//! It never awaits a send: a text leaves only into a free place of the window's channel. A
//! spawned call comes back as a closure that the owner applies itself, and an effect that
//! must follow a durable record waits in a queue for the journal. Each other module of this
//! directory keeps its own state and handles its own commands.
//!
//! While the journal is far behind nothing new is taken on: a command that would add to it
//! is refused and the sessions pass no event on. A stop, a pause, a block and a removal are
//! never refused, and a lost journal is not waited for.
//!
//! Sessions stop short of that: they leave the last `OWN_UNSAVED` revisions to the user's
//! commands, and each contact passes on only a few texts that are not yet durable.

mod addresses;
mod contacts;
mod messages;
mod output;
mod sessions;
mod share;

#[cfg(test)]
pub(super) use contacts::probe;

use std::collections::VecDeque;
use std::sync::Arc;

use tokio::sync::{mpsc, watch};
use tokio::task::{JoinError, JoinSet};
use tokio::time::{Instant, sleep_until};

use shaar::PeerKey;

use self::addresses::{Lifecycle, requests};
use self::contacts::{ContactsState, Follows, KeyChanges};
use self::messages::MessagesState;
use self::output::{Output, Reply, Ticket};
use self::sessions::{GOODBYE_BOUND, SessionsState};
use self::share::ShareState;
use super::data::{
    Clock, History, Journal, KeyStore, PicturePicker, Record, Revision, Saved, StoreError,
};
use super::link::Note;
use super::net::{Inbound, Net, ViewChanges};
use super::{
    INBOUND_QUEUE, KeysRequest, MAX_GATED_EFFECTS, MAX_UNSAVED, NOTES_QUEUE, OWN_UNSAVED, QrKeys,
    RequestAction,
};
use crate::bridge::{Action, ErrorCode, EventBody, decode_command};
use crate::core::Language;
use crate::core::state::{AddressId, Command, Model};

/// The types of the seams under one owner.
trait Env: 'static {
    type Net: Net;
    type Keys: KeyStore;
    type Journal: Journal;
    type Picker: PicturePicker;
    type Clock: Clock;
}

impl<N: Net, K: KeyStore, J: Journal, P: PicturePicker, C: Clock> Env for (N, K, J, P, C) {
    type Net = N;
    type Keys = K;
    type Journal = J;
    type Picker = P;
    type Clock = C;
}

/// What the session tasks report on.
type Notes = mpsc::Receiver<Note>;
/// What the owner does with the result of a finished call.
type Apply<E> = Box<dyn FnOnce(&mut Owner<E>) + Send>;
/// What waits for a revision; `false` when the journal can no longer save it.
type Effect<E> = Box<dyn FnOnce(&mut Owner<E>, bool) + Send>;

struct Owner<E: Env> {
    model: Model,
    requests: requests::State,
    history: History,
    output: Output,
    keys: Arc<E::Keys>,
    qr: watch::Sender<QrKeys>,
    journal: E::Journal,
    /// The newest revision appended.
    revision: Revision,
    /// The newest revision known to be durable.
    saved: Revision,
    journal_lost: bool,
    /// False when the saved state could not be read: then nothing is changed or saved.
    loaded: bool,
    /// Spawned calls; each one is waited for at shutdown.
    calls: JoinSet<Apply<E>>,
    exports: JoinSet<Apply<E>>,
    /// Effects in the order of their revisions.
    gate: VecDeque<(Revision, Effect<E>)>,
    lifecycle: Lifecycle<E::Net>,
    changes: KeyChanges,
    follows: Follows,
    contacts: ContactsState,
    share: ShareState<E::Picker>,
    messages: MessagesState<E::Clock>,
    sessions: SessionsState<<E::Net as Net>::Stream>,
    #[cfg(test)]
    side: super::net::trace::Side,
}

/// Runs the owner until the window's side is dropped, then shuts down.
pub(super) async fn run<N: Net, K: KeyStore, J: Journal, P: PicturePicker, C: Clock>(
    (net, keys, journal, picker, clock): (N, K, J, P, C),
    mut input: mpsc::Receiver<String>,
    sink: mpsc::Sender<String>,
    qr: watch::Sender<QrKeys>,
    mut keys_requests: mpsc::Receiver<KeysRequest>,
    mut recipient: mpsc::Receiver<super::Recipient>,
) {
    let (inbound_sender, mut inbound) = mpsc::channel(INBOUND_QUEUE);
    let (note_sender, mut notes) = mpsc::channel(NOTES_QUEUE);
    let mut durable = journal.durable();
    let saved = tokio::select! {
        () = sink.closed() => None,
        saved = journal.load() => Some(saved),
    };
    let Some(saved) = saved else {
        return journal.finish().await;
    };
    let seams = (net, keys, journal, picker, clock);
    let mut owner = Owner::new(seams, inbound_sender, note_sender, qr);
    // Before the loaded model starts any host; with no saved state none is started.
    if let Ok(found) = &saved {
        let model = found.model.as_ref();
        let expected = model.is_some_and(|model| model.rotations_expected);
        owner.open_rotations(expected).await;
    }
    // Watched before the load reads the view, so that no change is missed.
    let mut views = owner.changes.watch();
    owner.load(saved);
    let mut drain = tokio::time::interval(std::time::Duration::from_millis(250));
    drain.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        if !owner.requests.accepting.is_empty() && sink.is_closed() {
            break;
        }
        let saved = *durable.borrow();
        owner.release_gate(saved);
        let sessions: Option<Instant> = owner.sessions.next_due();
        let due = [
            sessions,
            owner.changes.next_due(),
            owner.follows.next_due(),
            owner.lifecycle.next_start_due(),
        ]
        .into_iter()
        .flatten()
        .min();
        // Not stopped by the journal: a block or a removal is always read.
        let reads = owner.output.accepts_input();
        tokio::select! {
            () = sink.closed() => break,
            permit = sink.reserve(), if owner.output.has_work() => {
                let Ok(permit) = permit else { break };
                if let Some(text) = owner.output.render(&owner.model, &owner.history) {
                    permit.send(text);
                }
            }
            changed = durable.changed(), if !owner.journal_lost => {
                if changed.is_err() {
                    owner.lose_journal();
                }
            }
            Some(done) = owner.exports.join_next() => owner.finish(done),
            Some(done) = owner.calls.join_next(), if !owner.calls.is_empty() => {
                owner.finish(done);
            }
            Some(request) = recipient.recv() => owner.recipient(request),
            _ = drain.tick(), if !owner.lifecycle.hosts.is_empty() => owner.drain_requests(),
            Some(arrived) = inbound.recv() => owner.admit(arrived),
            Some(note) = notes.recv() => owner.on_note(note),
            Some(request) = keys_requests.recv() => owner.on_keys(request),
            changed = next_view(&mut views), if views.is_some() => {
                if changed {
                    owner.rotations_changed();
                } else {
                    owner.changes.lost = true;
                    views = None;
                }
            }
            () = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                owner.on_due();
                owner.on_key_due();
                owner.on_follow_due();
                owner.on_start_due();
            }
            command = input.recv(), if reads => match command {
                Some(text) if !sink.is_closed() => owner.command(&text),
                _ => break,
            },
        }
    }
    drop(sink);
    drop(input);
    drop(inbound);
    drop(keys_requests);
    drop(recipient);
    // The rest of the owner, its key store among it, is gone by now.
    let journal = owner.close(durable, notes).await;
    journal.finish().await;
}

/// The next change of the rotations; `false` when no further one can come.
///
/// cancel-safe: YES.
async fn next_view(views: &mut Option<ViewChanges>) -> bool {
    match views {
        Some(views) => views.changed().await,
        None => std::future::pending().await,
    }
}

/// Whether a command takes on something new to save. A stop, a pause, a block, a removal
/// and what only reads or marks are never refused.
fn adds(action: &Action) -> bool {
    matches!(
        action,
        Action::AddressCreate { .. }
            | Action::AddressStart { .. }
            | Action::AddressResume { .. }
            | Action::AddressRename { .. }
            | Action::RouterMappingSet { enabled: true }
            | Action::LanguageSet { .. }
            | Action::ContactAdd { .. }
            | Action::ContactRename { .. }
            | Action::ContactAccept { .. }
            | Action::SendText { .. }
            | Action::RotationStart { .. }
            | Action::RotationLetBack { .. }
    )
}

/// The saved state as a model and its history.
fn restored(saved: Result<Saved, StoreError>) -> Result<(Model, History), ErrorCode> {
    let saved = saved.map_err(|error| ErrorCode::from(&error))?;
    let model = match saved.model {
        Some(snapshot) => Model::from_snapshot(snapshot).map_err(|_| ErrorCode::Internal)?,
        None => Model::empty(),
    };
    Ok((model, saved.history))
}

impl<N: Net, K: KeyStore, J: Journal, P: PicturePicker, C: Clock> Owner<(N, K, J, P, C)> {
    /// An owner with nothing loaded yet.
    fn new(
        (net, keys, journal, picker, clock): (N, K, J, P, C),
        inbound: mpsc::Sender<Inbound<N::Stream>>,
        notes: mpsc::Sender<Note>,
        qr: watch::Sender<QrKeys>,
    ) -> Self {
        let contacts = ContactsState::new(net.key_capacity());
        Self {
            model: Model::empty(),
            requests: requests::State::default(),
            history: History::default(),
            output: Output::default(),
            keys: Arc::new(keys),
            qr,
            journal,
            revision: 0,
            saved: 0,
            journal_lost: false,
            loaded: false,
            calls: JoinSet::new(),
            exports: JoinSet::new(),
            gate: VecDeque::new(),
            lifecycle: Lifecycle::new(net, inbound),
            changes: KeyChanges::default(),
            follows: Follows::default(),
            contacts,
            share: ShareState::new(picker),
            messages: MessagesState::new(clock),
            sessions: SessionsState::new(notes),
            #[cfg(test)]
            side: super::net::trace::Side::next(),
        }
    }
}

impl<E: Env> Owner<E> {
    /// Tells the report of a failed case what was decided; does nothing outside the tests.
    fn trace(&self, what: impl FnOnce() -> String) {
        #[cfg(test)]
        self.side.note(what);
        #[cfg(not(test))]
        let _ = what;
    }

    fn load(&mut self, saved: Result<Saved, StoreError>) {
        let (model, history) = match restored(saved) {
            Ok(restored) => restored,
            Err(code) => return self.output.error(code),
        };
        self.model = model;
        self.requests.index(&self.model);
        self.history = history;
        self.loaded = true;
        self.lifecycle.load(&self.model);
        self.contacts.load(&self.model);
        self.messages.load(&self.model);
        let keys = self.model.addresses();
        self.qr
            .send_modify(|qr| qr.extend(keys.map(|address| (address.id(), address.key()))));
        // Before any host starts: what the journal says moved or was cut is applied.
        self.rotations_changed();
        self.resume_addresses();
    }

    fn command(&mut self, text: &str) {
        let command = match decode_command(text) {
            Ok(command) => command,
            Err(code) => return self.output.error(code),
        };
        if matches!(command.action, Action::PageReady) {
            self.output.new_page();
        }
        let ticket = self.output.ticket(command.request_id);
        if !self.loaded {
            return self.output.fail(ticket, ErrorCode::Internal);
        }
        if self.behind() && adds(&command.action) {
            return self.output.fail(ticket, ErrorCode::LimitExceeded);
        }
        match command.action {
            Action::PageReady => self.page_ready(ticket),
            Action::AddressCreate { name } => self.create_address(ticket, name),
            Action::AddressStart { address_id } => self.start_address(ticket, &address_id),
            Action::AddressPause { address_id } => self.pause_address(ticket, &address_id),
            Action::AddressResume { address_id } => self.resume_address(ticket, &address_id),
            Action::AddressStop { address_id } => self.stop_address(ticket, &address_id),
            Action::AddressRemove { address_id } => self.remove_address(ticket, &address_id),
            Action::AddressRename { address_id, name } => {
                self.rename_address(ticket, &address_id, name);
            }
            Action::RouterMappingSet { enabled } => self.set_router_mapping(ticket, enabled),
            Action::LanguageSet { language } => self.set_language(ticket, language),
            Action::ShareExport { address_id } => self.export_share(ticket, &address_id),
            Action::ShareImport { code } => self.import_share(ticket, code),
            Action::SharePickPicture => self.pick_share_picture(ticket),
            Action::ShareScanFrame { frame } => self.scan_share_frame(ticket, frame),
            Action::ShareSavePicture { address_id } => {
                self.save_share_picture(ticket, &address_id);
            }
            Action::ContactAdd {
                address_id,
                code,
                name,
            } => self.add_contact(ticket, &address_id, code, name),
            Action::ContactRename {
                address_id,
                contact_id,
                name,
            } => {
                let address_id = self.meant(address_id, &contact_id);
                self.rename_contact(ticket, &address_id, &contact_id, name);
            }
            Action::ContactAccept {
                address_id,
                contact_id,
            } => self.accept_contact(ticket, &address_id, &contact_id),
            Action::ContactBlock {
                address_id,
                contact_id,
            } => {
                let address_id = self.meant(address_id, &contact_id);
                self.block_contact(ticket, &address_id, &contact_id);
            }
            Action::ContactRemove {
                address_id,
                contact_id,
            } => {
                let address_id = self.meant(address_id, &contact_id);
                self.remove_contact(ticket, &address_id, &contact_id);
            }
            Action::ConversationPage {
                address_id,
                contact_id,
                before,
            } => {
                let address_id = self.meant(address_id, &contact_id);
                self.conversation_page(ticket, &address_id, &contact_id, before);
            }
            Action::ConversationRead {
                address_id,
                contact_id,
                message_id,
            } => {
                let address_id = self.meant(address_id, &contact_id);
                self.conversation_read(ticket, &address_id, &contact_id, &message_id);
            }
            Action::SendText {
                address_id,
                contact_id,
                message_id,
                text,
            } => {
                let address_id = self.meant(address_id, &contact_id);
                self.send_text(ticket, &address_id, &contact_id, &message_id, text);
            }
            Action::RotationPreview {
                address_id,
                chosen,
                grouping,
            } => self.preview_rotation(ticket, &address_id, chosen, grouping),
            Action::RotationStart {
                address_id,
                chosen,
                grouping,
            } => self.start_rotation(ticket, &address_id, chosen, grouping),
            Action::RotationCancel {
                rotation_id,
                contact_ids,
            } => self.cancel_rotation(ticket, &rotation_id, &contact_ids),
            Action::RotationRetire {
                rotation_id,
                contact_id,
            } => self.retire_contact(ticket, &rotation_id, &contact_id),
            Action::RotationLetBack {
                address_id,
                contact_id,
            } => self.let_back(ticket, &address_id, &contact_id),
            Action::RequestsRead { address_id } => {
                self.requests_command(ticket, &address_id, RequestAction::Read);
            }
            Action::RequestsSwitch { address_id, on } => {
                self.requests_command(ticket, &address_id, RequestAction::Switch(on));
            }
            Action::RequestsAccept {
                address_id,
                key,
                name,
            } => match key
                .bytes()
                .and_then(|bytes| PeerKey::from_bytes(bytes).ok())
            {
                Some(key) => {
                    self.requests_command(ticket, &address_id, RequestAction::Accept(key, name));
                }
                None => self.output.fail(ticket, ErrorCode::InvalidField),
            },
            Action::RequestsRefuse { address_id, key } => {
                match key
                    .bytes()
                    .and_then(|bytes| PeerKey::from_bytes(bytes).ok())
                {
                    Some(key) => {
                        self.requests_command(ticket, &address_id, RequestAction::Refuse(key));
                    }
                    None => self.output.fail(ticket, ErrorCode::InvalidField),
                }
            }
        }
    }

    /// A page command about the inbox of one address: it rides the same
    /// recipient path the window's `handle.requests().apply` uses, so the
    /// retire drain, the atomic acceptance and the uncertain saves behave
    /// alike on both roads. The answer may wait for a save or for a retiring
    /// host; parking the ticket keeps the queue bound honest until it settles.
    fn requests_command(
        &mut self,
        ticket: Ticket,
        id: &crate::bridge::AddressId,
        action: RequestAction,
    ) {
        let address = match AddressId::try_from(id) {
            Ok(address) => address,
            Err(code) => return self.output.fail(ticket, code),
        };
        let ticket = self.output.park(ticket);
        self.recipient((address, action, ticket));
    }

    /// Saves the language the user chose on the page.
    fn set_language(&mut self, ticket: Ticket, language: Language) {
        match self.model.apply(Command::SetLanguage { language }) {
            Ok(changes) => {
                if !changes.is_empty() {
                    self.commit();
                }
                let body = EventBody::Language(language);
                self.output.reply(ticket, Reply::Body(body));
                self.tell_unsaved();
            }
            Err(error) => self.output.fail(ticket, (&error).into()),
        }
    }

    /// The saved language, then the addresses as the answer, then the contacts of every
    /// address, empty ones too.
    fn page_ready(&mut self, ticket: Ticket) {
        self.output.language = self.model.language();
        let addresses = self.model.addresses().map(|address| address.id());
        self.output.contacts.extend(addresses);
        self.output.rotations = self.changes.open();
        self.output.reply(ticket, Reply::Addresses);
        self.tell_unsaved();
    }

    /// Says beside an answer, and to a page that is loaded again, that nothing is saved.
    fn tell_unsaved(&mut self) {
        if !self.can_save() {
            self.output.error(ErrorCode::NotSaved);
        }
    }

    /// False once a change could no longer be saved.
    fn can_save(&self) -> bool {
        !self.journal_lost
    }

    /// Hands records to the journal, in order.
    fn append(&mut self, records: Vec<Record>) -> Revision {
        if records
            .iter()
            .any(|record| matches!(record, Record::Model(_) | Record::Import(_)))
        {
            self.requests.index(&self.model);
        }
        self.revision = self.journal.append(records);
        self.revision
    }

    /// Saves the model as it is now.
    fn commit(&mut self) -> Revision {
        let snapshot = self.model.snapshot();
        self.append(vec![Record::Model(snapshot)])
    }

    /// Runs `call` on its own task and `then` here with its result.
    fn spawn<T: Send + 'static>(
        &mut self,
        call: impl Future<Output = T> + Send + 'static,
        then: impl FnOnce(&mut Self, T) + Send + 'static,
    ) {
        self.calls.spawn(async move {
            let value = call.await;
            let apply: Apply<E> = Box::new(move |owner: &mut Self| then(owner, value));
            apply
        });
    }

    /// [`Owner::spawn`] for a call whose handler must run even when the call panics: it
    /// then gets `lost`.
    fn spawn_or<T: Send + 'static>(
        &mut self,
        call: impl Future<Output = T> + Send + 'static,
        lost: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&mut Self, T) + Send + 'static,
    ) {
        let guarded = async move { tokio::spawn(call).await.unwrap_or_else(|_| lost()) };
        self.spawn(guarded, then);
    }

    /// Runs `effect` once `revision`, the newest appended, is durable.
    fn after_durable(
        &mut self,
        revision: Revision,
        effect: impl FnOnce(&mut Self, bool) + Send + 'static,
    ) {
        self.gate.push_back((revision, Box::new(effect)));
    }

    /// Whether the journal is so far behind that nothing new is taken on.
    fn behind(&self) -> bool {
        self.lags(MAX_UNSAVED)
    }

    fn lags(&self, unsaved: Revision) -> bool {
        !self.journal_lost
            && (self.revision.saturating_sub(self.saved) >= unsaved
                || self.gate.len() >= MAX_GATED_EFFECTS)
    }

    fn release_gate(&mut self, saved: Revision) {
        self.saved = saved;
        while self
            .gate
            .front()
            .is_some_and(|held| held.0 <= saved || self.journal_lost)
        {
            let Some((revision, effect)) = self.gate.pop_front() else {
                break;
            };
            effect(self, revision <= saved);
        }
        self.confirm_saved(saved);
        self.sessions.set_hold(self.lags(MAX_UNSAVED - OWN_UNSAVED));
    }

    fn lose_journal(&mut self) {
        self.journal_lost = true;
        self.sessions.free_places();
        self.output.error(ErrorCode::NotSaved);
    }

    fn finish(&mut self, done: Result<Apply<E>, JoinError>) {
        match done {
            Ok(apply) => apply(self),
            // The call panicked: its command stays unanswered.
            Err(_) => self.output.error(ErrorCode::Internal),
        }
    }

    /// Asks everything that waits to end, then finishes the calls in flight and the saving.
    /// No call is aborted. Gives back the journal and drops the rest.
    async fn close(
        mut self,
        mut durable: watch::Receiver<Revision>,
        mut notes: Notes,
    ) -> E::Journal {
        self.share.stop();
        // Quiesce hosts even while an acceptance is waiting for storage.
        self.requests.closing = true;
        while let Some(done) = self.exports.join_next().await {
            self.finish(done);
        }
        self.sessions.stop();
        self.changes.stop();
        self.stop_addresses();
        let mut cut_at = Some(Instant::now() + GOODBYE_BOUND);
        loop {
            self.finish_calls(&mut notes, &mut cut_at).await;
            let revision = self.revision;
            let lost = durable.wait_for(|saved| *saved >= revision).await.is_err();
            if lost {
                self.lose_journal();
            }
            let saved = *durable.borrow();
            self.release_gate(saved);
            if self.calls.is_empty() && self.gate.is_empty() && self.revision == revision {
                break;
            }
        }
        // Every call and host is gone. The rotation journal lets go of its files, and of
        // the state folder, before the store's journal ends.
        if let Some(rotations) = self.changes.journal.take() {
            rotations.close().await;
        }
        self.journal
    }

    /// Finishes every call, the session tasks among them, and takes what those report.
    /// Sessions that have not ended at `cut_at` are cut.
    async fn finish_calls(&mut self, notes: &mut Notes, cut_at: &mut Option<Instant>) {
        loop {
            while let Ok(note) = notes.try_recv() {
                self.on_note(note);
            }
            if self.calls.is_empty() {
                break;
            }
            tokio::select! {
                Some(done) = self.calls.join_next() => self.finish(done),
                Some(note) = notes.recv() => self.on_note(note),
                () = sleep_until(cut_at.unwrap_or_else(Instant::now)), if cut_at.is_some() => {
                    *cut_at = None;
                    self.sessions.cut_all();
                }
            }
        }
    }
}
