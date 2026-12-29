//! Export and import of the keys through the runtime: from one installation to another, what
//! refuses, and that a refusal or a failed save leaves the installation as it was.

mod pending;

use std::collections::VecDeque;
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use shaar::PeerKey;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::{named, page_id, save, saved_addresses};
use crate::bridge::{Action, ContactId as PageContact};
use crate::core::contacts::{ContactId, ConversationId, TrustState};
use crate::core::state::{self, Command, Model, RunState};
use crate::runtime::data::{KeyStore, MemoryClock, PicturePicker, SaveError};
use crate::runtime::tests::scripted::ScriptNet;
use crate::runtime::tests::{App, TestJournal, TestKeys, lock, settle, within};
use crate::runtime::{ImportReport, KeysError, KeysSender, Runtime};

/// The file dialogs: what was saved, and what the next open dialogs choose.
struct KeyPicker {
    saved: Mutex<Vec<Vec<u8>>>,
    choices: Mutex<VecDeque<Vec<u8>>>,
    /// Open dialogs wait while this is false.
    open: watch::Sender<bool>,
    /// Deterministic save barriers: 1 waits before push; 3 waits after push.
    save_barrier: watch::Sender<u8>,
}

impl Default for KeyPicker {
    fn default() -> Self {
        Self {
            saved: Mutex::default(),
            choices: Mutex::default(),
            open: watch::Sender::new(true),
            save_barrier: watch::Sender::new(4),
        }
    }
}

impl PicturePicker for Arc<KeyPicker> {
    async fn pick(&self) -> Option<Box<dyn Read + Send>> {
        None
    }

    async fn pick_keys(&self) -> Option<Box<dyn Read + Send>> {
        let mut open = self.open.subscribe();
        open.wait_for(|open| *open).await.map(drop).ok()?;
        let file = lock(&self.choices).pop_front()?;
        Some(Box::new(Cursor::new(file)))
    }

    async fn save_keys(&self, file: Vec<u8>, writing: Arc<AtomicBool>) -> Result<(), SaveError> {
        let mut barrier = self.save_barrier.subscribe();
        if *barrier.borrow() < 4 {
            self.save_barrier.send_replace(1);
            barrier
                .wait_for(|step| *step >= 2)
                .await
                .map(drop)
                .map_err(|_| SaveError::Failed)?;
            writing.store(true, SeqCst);
            lock(&self.saved).push(file);
            self.save_barrier.send_replace(3);
            barrier
                .wait_for(|step| *step >= 4)
                .await
                .map(drop)
                .map_err(|_| SaveError::Failed)?;
        } else {
            lock(&self.saved).push(file);
        }
        Ok(())
    }
}

struct Installation {
    app: App,
    picker: Arc<KeyPicker>,
    net: ScriptNet,
}

impl Installation {
    async fn over(keys: Arc<TestKeys>, journal: Arc<TestJournal>) -> Self {
        let picker = Arc::<KeyPicker>::default();
        let net = ScriptNet::default();
        let handle = Runtime::start(
            net.clone(),
            Arc::clone(&keys),
            Arc::clone(&journal),
            Arc::clone(&picker),
            MemoryClock::default(),
        );
        let mut app = App {
            handle,
            keys,
            journal,
            sent: 0,
        };
        app.ask(Action::PageReady).await;
        Self { app, picker, net }
    }

    async fn empty() -> Self {
        Self::over(Arc::default(), Arc::default()).await
    }

    fn keys(&self) -> KeysSender {
        self.app.handle.keys()
    }

    async fn export(&self, password: &str) -> Result<(), KeysError> {
        within(self.keys().export(secret(password))).await
    }

    async fn import(&self, file: &[u8], password: &str) -> Result<ImportReport, KeysError> {
        lock(&self.picker.choices).push_back(file.to_vec());
        within(self.keys().import(secret(password))).await
    }

    async fn model(&self) -> Model {
        let saved = self.app.journal.saved().await.model;
        saved.map_or_else(Model::empty, |snapshot| {
            Model::from_snapshot(snapshot).expect("a valid model")
        })
    }
}

fn secret(password: &str) -> Zeroizing<String> {
    Zeroizing::new(password.to_owned())
}

/// One address with an accepted contact, and the file it exports under `pw`.
async fn source() -> (Installation, Vec<u8>, PeerKey) {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Stopped)]).await;
    let (_, friend) = keys.memory.create().await.expect("the key is made");
    let friend = PeerKey::of(&friend);
    let contact = ContactId::new(1);
    for command in [
        Command::AddContact {
            id: contact,
            address: state::AddressId::new(1),
            conversation: ConversationId::new(1),
            name: named("Bob"),
            key: friend,
        },
        Command::SetTrust {
            contact,
            trust: TrustState::Accepted,
        },
    ] {
        model.apply(command).expect("the command is taken");
    }
    save(&journal, &model);
    let installation = Installation::over(keys, journal).await;
    assert_eq!(installation.export("pw").await, Ok(()));
    let file = lock(&installation.picker.saved)[0].clone();
    (installation, file, friend)
}

const ADDED: ImportReport = ImportReport {
    addresses: 1,
    contacts: 1,
    skipped: 0,
};

#[tokio::test(start_paused = true)]
async fn keys_and_contacts_move_to_another_installation_and_a_second_import_adds_nothing() {
    let (first, file, friend) = source().await;
    let mut second = Installation::empty().await;
    assert_eq!(second.import(&file, "pw").await, Ok(ADDED));
    assert!(!second.app.quiet().await.is_empty(), "the page is told");

    let (sent, got) = (first.model().await, second.model().await);
    let own = |model: &Model| model.addresses().map(|a| a.key()).collect::<Vec<_>>();
    assert_eq!(own(&got), own(&sent));
    let address = got.addresses().next().expect("an address");
    assert_eq!(address.label().as_str(), "Home");
    assert_eq!(address.wanted(), RunState::Stopped);
    let contact = got.contacts_of(address.id()).next().expect("a contact");
    assert_eq!(contact.name().as_str(), "Bob");
    assert_eq!(contact.keys().current(), friend);
    assert_eq!(contact.trust(), TrustState::Accepted);
    let stored = second.app.keys.load(address.key_label()).await;
    let stored = stored.expect("the secret key is stored");
    assert_eq!(PeerKey::of(&stored), address.key());

    let revision = second.app.journal.revision();
    let nothing = ImportReport {
        addresses: 0,
        contacts: 0,
        skipped: 1,
    };
    assert_eq!(second.import(&file, "pw").await, Ok(nothing));
    assert_eq!(second.app.journal.revision(), revision, "nothing changed");
}

#[tokio::test(start_paused = true)]
async fn a_removed_contact_that_a_file_brings_back_is_admitted_only_after_an_accept() {
    let (mut first, file, friend) = source().await;
    let own = first.model().await.addresses().next().map(|own| own.key());
    let own = own.expect("an address");
    let start = Action::AddressStart {
        address_id: page_id("1"),
    };
    first.app.ask(start).await;
    assert_eq!(first.net.allowed(own), [friend]);
    let remove = Action::ContactRemove {
        address_id: page_id("1"),
        contact_id: PageContact::new("1").expect("the id is valid"),
    };
    first.app.ask(remove).await;
    assert!(first.net.allowed(own).is_empty());

    let back = ImportReport {
        addresses: 0,
        contacts: 1,
        skipped: 0,
    };
    assert_eq!(first.import(&file, "pw").await, Ok(back));
    first.app.quiet().await;
    let model = first.model().await;
    let contact = model.contact(ContactId::new(2)).expect("it is back");
    assert_eq!(contact.keys().current(), friend);
    assert_eq!(contact.trust(), TrustState::Pending);
    assert!(first.net.allowed(own).is_empty());

    let accept = Action::ContactAccept {
        address_id: page_id("1"),
        contact_id: PageContact::new("2").expect("the id is valid"),
    };
    first.app.ask(accept).await;
    assert_eq!(first.net.allowed(own), [friend]);
}

#[tokio::test(start_paused = true)]
async fn a_wrong_password_a_damaged_file_and_an_empty_password_change_nothing() {
    let (first, file, _) = source().await;
    assert_eq!(first.export("").await, Err(KeysError::EmptyPassword));
    assert_eq!(lock(&first.picker.saved).len(), 1);

    let second = Installation::empty().await;
    let refused = Err(KeysError::WrongOrDamaged);
    assert_eq!(second.import(&file, "other").await, refused);
    assert_eq!(second.import(&file[..100], "pw").await, refused);
    lock(&second.picker.choices).clear();
    let empty = within(second.keys().import(secret(""))).await;
    assert_eq!(empty, Err(KeysError::EmptyPassword));
    let closed = within(second.keys().import(secret("pw"))).await;
    assert_eq!(closed, Err(KeysError::Cancelled));
    assert_eq!(second.app.journal.revision(), 0);
    assert_eq!(second.app.keys.created.load(SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn one_dialog_at_a_time_and_the_shutdown_ends_a_waiting_one() {
    let second = Installation::empty().await;
    second.picker.open.send_replace(false);
    let keys = second.keys();
    let waiting = tokio::spawn(async move { keys.import(secret("pw")).await });
    settle().await;
    let busy = within(second.keys().export(secret("pw"))).await;
    assert_eq!(busy, Err(KeysError::Busy));
    let keys = second.keys();
    within(second.app.handle.shutdown()).await;
    let ended = within(waiting).await.expect("the task ends");
    assert_eq!(ended, Err(KeysError::Cancelled));
    let gone = within(keys.export(secret("pw"))).await;
    assert_eq!(gone, Err(KeysError::Unavailable));
}

#[tokio::test(start_paused = true)]
async fn a_failing_key_store_and_a_passed_bound_leave_no_key_and_no_address() {
    let (_, file, _) = source().await;
    let second = Installation::empty().await;
    second.app.keys.failing.store(true, SeqCst);
    assert_eq!(second.import(&file, "pw").await, Err(KeysError::Failed));
    assert_eq!(second.app.journal.revision(), 0);

    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let held: Vec<_> = (1..=state::MAX_ADDRESSES as u64)
        .map(|id| (id, "Held", RunState::Stopped))
        .collect();
    let model = saved_addresses(&keys, &held).await;
    save(&journal, &model);
    let full = Installation::over(keys, journal).await;
    let revision = full.app.journal.revision();
    assert_eq!(full.import(&file, "pw").await, Err(KeysError::Limit));
    assert_eq!(full.app.journal.revision(), revision);
    settle().await;
    assert_eq!(lock(&full.app.keys.deleted).len(), 1, "the new key is gone");
}

#[tokio::test(start_paused = true)]
async fn an_import_is_answered_only_once_it_is_saved() {
    let (_, file, _) = source().await;
    let second = Installation::empty().await;
    second.app.journal.held.store(true, SeqCst);
    lock(&second.picker.choices).push_back(file.clone());
    let keys = second.keys();
    let waiting = tokio::spawn(async move { keys.import(secret("pw")).await });
    settle().await;
    assert!(!waiting.is_finished());
    second.app.journal.release();
    let done = within(waiting).await.expect("the task ends");
    assert_eq!(done, Ok(ADDED));

    let third = Installation::empty().await;
    third.app.journal.held.store(true, SeqCst);
    lock(&third.picker.choices).push_back(file);
    let keys = third.keys();
    let waiting = tokio::spawn(async move { keys.import(secret("pw")).await });
    settle().await;
    third.app.journal.lose();
    let done = within(waiting).await.expect("the task ends");
    assert_eq!(done, Err(KeysError::SaveUnconfirmed));
    assert!(lock(&third.app.keys.deleted).is_empty(), "it may be saved");

    let keys = Arc::clone(&third.app.keys);
    let journal = Arc::clone(&third.app.journal);
    within(third.app.handle.shutdown()).await;
    let reopened = Installation::over(keys, journal).await;
    let model = reopened.model().await;
    let address = model
        .addresses()
        .next()
        .expect("committed address on reopen");
    assert_eq!(address.label().as_str(), "Home");
    let contact = model
        .contacts_of(address.id())
        .next()
        .expect("committed contact on reopen");
    assert_eq!(contact.name().as_str(), "Bob");
    let identity = reopened
        .app
        .keys
        .load(address.key_label())
        .await
        .expect("committed key on reopen");
    assert_eq!(PeerKey::of(&identity), address.key());
}

#[tokio::test(start_paused = true)]
async fn an_import_with_a_missing_ack_and_no_persisted_record_reopens_empty() {
    let (_, file, _) = source().await;
    let third = Installation::empty().await;
    third.app.journal.held.store(true, SeqCst);
    third.app.journal.set_write_records(false);
    lock(&third.picker.choices).push_back(file);
    let keys = third.keys();
    let waiting = tokio::spawn(async move { keys.import(secret("pw")).await });
    settle().await;
    third.app.journal.lose();
    let done = within(waiting).await.expect("the task ends");
    assert_eq!(done, Err(KeysError::SaveUnconfirmed));
    assert!(
        lock(&third.app.keys.deleted).is_empty(),
        "the acknowledgement is ambiguous"
    );

    let keys = Arc::clone(&third.app.keys);
    let journal = Arc::clone(&third.app.journal);
    within(third.app.handle.shutdown()).await;
    let reopened = Installation::over(keys, journal).await;
    let model = reopened.model().await;
    assert_eq!(model.addresses().count(), 0);
    assert!(model.contact(ContactId::new(1)).is_none());
}

/// The file that an installation over `keys` and `model` exports under `pw`.
async fn exported(keys: &Arc<TestKeys>, model: &Model) -> Vec<u8> {
    let journal = Arc::<TestJournal>::default();
    save(&journal, model);
    let installation = Installation::over(Arc::clone(keys), journal).await;
    assert_eq!(installation.export("pw").await, Ok(()));
    lock(&installation.picker.saved)[0].clone()
}

#[tokio::test(start_paused = true)]
async fn an_import_that_only_adds_a_cut_mark_is_saved() {
    let keys = Arc::<TestKeys>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Stopped)]).await;
    let plain = exported(&keys, &model).await;
    let (_, gone) = keys.memory.create().await.expect("the key is made");
    let gone = PeerKey::of(&gone);
    let cut = Command::CutKey {
        address: state::AddressId::new(1),
        key: gone,
    };
    model.apply(cut).expect("the command is taken");
    let marked = exported(&keys, &model).await;

    let second = Installation::empty().await;
    let one_address = ImportReport {
        addresses: 1,
        contacts: 0,
        skipped: 0,
    };
    assert_eq!(second.import(&plain, "pw").await, Ok(one_address));
    let nothing_new = ImportReport {
        addresses: 0,
        contacts: 0,
        skipped: 0,
    };
    assert_eq!(second.import(&marked, "pw").await, Ok(nothing_new));
    let got = second.model().await;
    let address = got.addresses().next().expect("an address").id();
    assert!(got.cut_state(address, gone).is_some(), "the mark is saved");
}

#[tokio::test(start_paused = true)]
async fn delayed_maximum_model_flood_leaves_the_user_reserve() {
    use crate::core::contacts::{ContactPhase, ContactSnapshot, MAX_CONTACTS_PER_ADDRESS};
    use crate::runtime::data::{Journal, Record};
    use crate::runtime::tests::key;
    use crate::runtime::{MAX_UNSAVED, OWN_UNSAVED, RequestAction};
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let addresses: Vec<_> = (1..=state::MAX_ADDRESSES as u64)
        .map(|id| {
            let wanted = if id <= 2 {
                RunState::Running
            } else {
                RunState::Stopped
            };
            (id, "Home", wanted)
        })
        .collect();
    let mut snapshot = saved_addresses(&keys, &addresses).await.snapshot();
    let hosts = [snapshot.addresses[0].key, snapshot.addresses[1].key];
    let peers: Vec<_> = (0..MAX_CONTACTS_PER_ADDRESS)
        .map(|i| key(192, i as u8))
        .collect();
    for own in &snapshot.addresses {
        for &current in &peers {
            let id = snapshot.contacts.len() as u64 + 1;
            snapshot.contacts.push(ContactSnapshot {
                id: ContactId::new(id),
                conversation: ConversationId::new(id),
                address: own.id,
                name: named("Pending"),
                keys: vec![current],
                current,
                trust: TrustState::Pending,
                phase: ContactPhase::Active,
                spent: Vec::new(),
                offered: None,
            });
        }
    }
    journal.append(vec![Record::Model(snapshot)]);
    let source = Installation::over(keys, journal.clone()).await;
    let requests = source.app.handle.requests();
    let before = journal.revision();
    journal.held.store(true, SeqCst);
    let first = state::AddressId::new(1);
    for (case, host) in [
        (193, hosts[0]),
        (194, hosts[0]),
        (195, hosts[1]),
        (196, hosts[1]),
    ] {
        let rows = (0..32).map(|i| (key(case, i), 42)).collect();
        source.net.knocks(host, rows, 7);
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        settle().await;
    }
    let full = requests.apply(first, RequestAction::Read).await.unwrap();
    assert_eq!((full.rows.len(), full.full, full.overflow), (32, 32, 14));
    let other = requests
        .apply(state::AddressId::new(2), RequestAction::Read)
        .await
        .unwrap();
    assert_eq!((other.rows.len(), other.overflow), (16, 62));
    assert_eq!(journal.revision() - before, MAX_UNSAVED - OWN_UNSAVED);
    assert_eq!(journal.request_puts.load(SeqCst), 48);
    let off = requests
        .apply(first, RequestAction::Switch(false))
        .await
        .unwrap();
    assert!(!off.on);
    assert_eq!(off.rows, full.rows);
    let forgotten = requests
        .apply(first, RequestAction::Refuse(full.rows[0].key))
        .await
        .unwrap();
    assert_eq!(forgotten.rows, full.rows[1..]);
    journal.release();
    within(source.app.handle.shutdown()).await;
}

#[tokio::test(start_paused = true)]
async fn live_request_admission_follows_durability_and_never_starts_on_shutdown() {
    use crate::runtime::RequestAction::{Accept, Read};
    use crate::runtime::tests::scripted::Call;

    for closing in [false, true] {
        let keys = Arc::<TestKeys>::default();
        let journal = Arc::<TestJournal>::default();
        let model = saved_addresses(&keys, &[(1, "Home", RunState::Running)]).await;
        let address = state::AddressId::new(1);
        let host = model.address(address).unwrap().key();
        let key = crate::runtime::tests::key(197, 1);
        save(&journal, &model);
        journal.release();
        let source = Installation::over(keys, journal.clone()).await;
        let requests = source.app.handle.requests();
        source.net.knocks(host, vec![(key, 23)], 0);
        within(async {
            while requests.apply(address, Read).await.unwrap().rows.is_empty() {
                tokio::time::advance(std::time::Duration::from_millis(250)).await;
            }
        })
        .await;
        journal.held.store(true, SeqCst);
        let sender = requests.clone();
        let accept =
            tokio::spawn(async move { sender.apply(address, Accept(key, named("New"))).await });
        within(async {
            while !requests.apply(address, Read).await.unwrap().accepting {
                assert!(!accept.is_finished());
                settle().await;
            }
        })
        .await;
        let allowed = Call::Allow { host, key };
        assert!(!source.net.calls().contains(&allowed));
        let shutdown = source.app.handle.shutdown();
        tokio::pin!(shutdown);
        if closing {
            tokio::select! {
                biased;
                () = &mut shutdown => panic!("shutdown must wait for the journal"),
                () = std::future::ready(()) => {}
            }
        }
        journal.release();
        let view = within(accept).await.unwrap().unwrap();
        assert!(!view.accepting && view.rows.is_empty());
        let saved = journal.saved().await.model.unwrap();
        assert!(saved.requests.is_empty());
        assert_eq!(saved.contacts.len(), 1);
        assert_eq!(saved.contacts[0].current, key);
        assert_eq!(saved.contacts[0].trust, TrustState::Accepted);
        if !closing {
            assert!(source.net.allowed(host).contains(&key));
        }
        within(shutdown).await;
        assert_eq!(source.net.calls().contains(&allowed), !closing);
        if closing {
            assert!(!source.net.calls().contains(&Call::Open { host, key }));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn held_acceptance_does_not_delay_revocation_or_stop_or_replace_newer_edits() {
    use crate::runtime::RequestAction::{Accept, Read};
    use crate::runtime::tests::key;
    use crate::runtime::tests::scripted::Call;

    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(
        &keys,
        &[
            (1, "Home", RunState::Running),
            (2, "Other", RunState::Stopped),
        ],
    )
    .await;
    let address = state::AddressId::new(1);
    let host = model.address(address).unwrap().key();
    let new = key(198, 3);
    for id in 1..=2 {
        let contact = ContactId::new(id);
        model
            .apply(Command::AddContact {
                id: contact,
                address,
                conversation: ConversationId::new(id),
                name: named("Existing"),
                key: key(198, id as u8),
            })
            .unwrap();
        model
            .apply(Command::SetTrust {
                contact,
                trust: TrustState::Accepted,
            })
            .unwrap();
    }
    model
        .apply(Command::ObserveRequest {
            address,
            key: new,
            first: 23,
        })
        .unwrap();
    save(&journal, &model);
    journal.release();
    let mut source = Installation::over(keys, journal.clone()).await;
    assert_eq!(source.net.allowed(host).len(), 2);
    journal.held.store(true, SeqCst);
    let requests = source.app.handle.requests();
    let sender = requests.clone();
    let accept =
        tokio::spawn(async move { sender.apply(address, Accept(new, named("New"))).await });
    within(async {
        while !requests.apply(address, Read).await.unwrap().accepting {
            assert!(!accept.is_finished());
            settle().await;
        }
    })
    .await;
    let other = key(198, 4);
    source
        .app
        .ask(Action::ContactAdd {
            address_id: page_id("2"),
            code: crate::bridge::ShareCodeText::new(&other.to_share_code()).unwrap(),
            name: named("Other"),
        })
        .await;
    source
        .app
        .ask(Action::ContactBlock {
            address_id: page_id("1"),
            contact_id: PageContact::new("1").unwrap(),
        })
        .await;
    assert_eq!(source.net.allowed(host), [key(198, 2)]);
    source
        .app
        .ask(Action::ContactRemove {
            address_id: page_id("1"),
            contact_id: PageContact::new("2").unwrap(),
        })
        .await;
    assert!(source.net.allowed(host).is_empty());
    source
        .app
        .ask(Action::AddressStop {
            address_id: page_id("1"),
        })
        .await;
    assert!(source.net.calls().contains(&Call::Join(host)));
    assert!(!source.net.calls().contains(&Call::Allow { host, key: new }));
    assert!(!accept.is_finished());
    let saved = journal.saved().await.model.unwrap();
    assert_eq!(saved.addresses[0].wanted, RunState::Stopped);
    assert!(saved.requests.is_empty());
    assert_eq!(saved.contacts.len(), 3);
    assert_eq!(saved.contacts[2].current, other);
    assert_ne!(saved.contacts[1].id, saved.contacts[2].id);
    assert_ne!(
        saved.contacts[1].conversation,
        saved.contacts[2].conversation
    );
    assert_eq!(saved.contacts[0].trust, TrustState::Blocked);
    assert_eq!(saved.contacts[1].current, new);
    journal.release();
    assert!(within(accept).await.unwrap().unwrap().rows.is_empty());
    // The rename writes the whole model, so the saved snapshot is fresh.
    source.app.ask(super::rename("1", "Renamed")).await;
    let published = journal.saved().await.model.unwrap();
    assert_eq!(published.contacts, saved.contacts);
    assert_eq!(published.addresses[0].wanted, RunState::Stopped);
    within(source.app.handle.shutdown()).await;
}
