//! Conflicts while a live request's acceptance waits for durability.

use super::super::{create, refused, remove};
use super::*;
use crate::bridge::{ErrorCode, Grouping, ShareCodeText};
use crate::runtime::RequestAction::{Accept, Read as ReadRequests};
use crate::runtime::tests::{identity, key};

async fn home() -> Installation {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let address = state::AddressId::new(1);
    let mut model = saved_addresses(
        &keys,
        &[
            (1, "Home", RunState::Running),
            (2, "Away", RunState::Running),
        ],
    )
    .await;
    for id in 1..=2 {
        model
            .apply(Command::AddContact {
                id: ContactId::new(id),
                address: state::AddressId::new(id),
                conversation: ConversationId::new(id),
                name: named("Friend"),
                key: key(199, id as u8),
            })
            .unwrap();
    }
    model
        .apply(Command::SetTrust {
            contact: ContactId::new(2),
            trust: TrustState::Accepted,
        })
        .unwrap();
    model
        .apply(Command::ObserveRequest {
            address,
            key: key(199, 3),
            first: 23,
        })
        .unwrap();
    save(&journal, &model);
    journal.release();
    let home = Installation::over(keys, journal).await;
    assert!(
        home.net
            .places(model.address(address).unwrap().key())
            .is_some()
    );
    assert_eq!(
        home.net
            .allowed(model.address(state::AddressId::new(2)).unwrap().key()),
        [key(199, 2)]
    );
    home
}

async fn hold(home: &Installation) -> tokio::task::JoinHandle<()> {
    home.app.journal.held.store(true, SeqCst);
    let address = state::AddressId::new(1);
    let requests = home.app.handle.requests();
    let sender = requests.clone();
    let accept = tokio::spawn(async move {
        let done = sender
            .apply(address, Accept(key(199, 3), named("New")))
            .await
            .unwrap();
        assert!(!done.accepting && done.rows.is_empty());
    });
    within(async {
        while !requests
            .apply(address, ReadRequests)
            .await
            .unwrap()
            .accepting
        {
            assert!(!accept.is_finished());
            settle().await;
        }
    })
    .await;
    accept
}

async fn release(home: &Installation, accept: tokio::task::JoinHandle<()>) {
    assert!(!accept.is_finished());
    home.app.journal.release();
    within(accept).await.unwrap();
    let model = home.model().await;
    assert_eq!(model.addresses().count(), 2);
    let host = model.address(state::AddressId::new(1)).unwrap().key();
    assert_eq!(home.net.allowed(host), [key(199, 3)]);
}

#[tokio::test(start_paused = true)]
async fn held_acceptance_refuses_local_edits_and_even_rotation_elsewhere() {
    let mut home = home().await;
    let accept = hold(&home).await;
    let staged = home.model().await;
    assert_eq!(
        staged.contact(ContactId::new(1)).unwrap().trust(),
        TrustState::Pending
    );
    for action in [
        remove("1"),
        Action::ContactAdd {
            address_id: page_id("1"),
            code: ShareCodeText::new(&key(199, 4).to_share_code()).unwrap(),
            name: named("Other"),
        },
        Action::ContactAccept {
            address_id: page_id("1"),
            contact_id: PageContact::new("1").unwrap(),
        },
        Action::RotationStart {
            address_id: page_id("2"),
            chosen: vec![PageContact::new("2").unwrap()],
            grouping: Grouping::PerContact,
        },
    ] {
        let (id, events) = home.app.ask(action).await;
        assert!(
            events.contains(&refused(id, ErrorCode::ContactBusy)),
            "{events:?}"
        );
    }
    assert_eq!(home.app.keys.created.load(SeqCst), 0);
    assert_eq!(home.model().await, staged);
    release(&home, accept).await;
}

#[tokio::test(start_paused = true)]
async fn import_already_in_picker_discards_stored_key_during_acceptance() {
    let (origin, file, _) = source().await;
    let label = origin
        .model()
        .await
        .addresses()
        .next()
        .unwrap()
        .key_label()
        .clone();
    let home = home().await;
    home.picker.open.send_replace(false);
    lock(&home.picker.choices).push_back(file.clone());
    let keys = home.keys();
    let import = tokio::spawn(async move { keys.import(secret("pw")).await });
    within(async {
        while home.picker.open.receiver_count() == 0 {
            assert!(!import.is_finished());
            settle().await;
        }
    })
    .await;
    let accept = hold(&home).await;
    home.picker.open.send_replace(true);
    assert_eq!(within(import).await.unwrap(), Err(KeysError::Busy));
    // Only completion after put_all has a label to discard.
    within(async {
        while lock(&home.app.keys.deleted).is_empty() {
            settle().await;
        }
        // TestKeys logs the deletion before awaiting the backing store.
        while home.app.keys.memory.load(&label).await.is_ok() {
            settle().await;
        }
    })
    .await;
    assert_eq!(*lock(&home.app.keys.deleted), [label.as_str()]);
    assert!(home.app.keys.memory.load(&label).await.is_err());
    release(&home, accept).await;
    assert_eq!(home.import(&file, "pw").await, Ok(ADDED));
}

#[tokio::test(start_paused = true)]
async fn create_already_in_store_discards_the_reserved_request_key() {
    let mut home = home().await;
    let keys = Arc::clone(&home.app.keys);
    // Repeat the requester's identity, not either existing address.
    *lock(&keys.first) = Some(identity(199, 3));
    keys.repeating.store(true, SeqCst);
    keys.open.send_replace(false);
    let id = home.app.send(create("Collision"));
    within(async {
        while keys.open.receiver_count() == 0 {
            settle().await;
        }
    })
    .await;
    assert_eq!(keys.created.load(SeqCst), 1);
    let accept = hold(&home).await;
    keys.open.send_replace(true);
    let events = home.app.quiet().await;
    assert!(
        events.contains(&refused(id, ErrorCode::ContactBusy)),
        "{events:?}"
    );
    within(async {
        while lock(&keys.deleted).is_empty() {
            settle().await;
        }
    })
    .await;
    assert_eq!(*lock(&keys.deleted), ["repeat-0"]);
    release(&home, accept).await;
}
