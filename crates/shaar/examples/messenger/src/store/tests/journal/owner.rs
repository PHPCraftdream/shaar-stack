//! The owner of the runtime over the file stores, spoken to as the page does.

use super::*;
use crate::bridge::{
    Action, AddressId as PageAddressId, AddressState, Command as PageCommand, ErrorCode, Event,
    EventBody, RequestId, decode_event, encode_command,
};
use crate::runtime::data::{MemoryClock, MemoryPicker};
use crate::runtime::net::{Directory, SdkNet};
use crate::runtime::{Runtime, RuntimeHandle};

/// A runtime over the file stores, spoken to as the page does.
struct Page {
    handle: RuntimeHandle,
    sent: u64,
}

impl Page {
    /// Starts it with a ready page.
    async fn start<D: Disk>(store: &Store<D>) -> Self
    where
        D::File: 'static,
    {
        let handle = Runtime::start(
            SdkNet::direct(Directory::default()),
            store.keys(),
            store.journal().unwrap(),
            MemoryPicker::default(),
            MemoryClock::default(),
        );
        let mut page = Self { handle, sent: 0 };
        page.ask(Action::PageReady).await;
        page
    }

    fn send(&mut self, action: Action) -> RequestId {
        self.sent += 1;
        let request_id = RequestId::new(&format!("r{}", self.sent)).unwrap();
        let command = PageCommand {
            request_id: request_id.clone(),
            action,
        };
        self.handle
            .submit(encode_command(&command).unwrap())
            .unwrap();
        request_id
    }

    /// Takes events up to the first that is `wanted`.
    async fn until(&mut self, wanted: impl Fn(&Event) -> bool) -> Event {
        within(async {
            loop {
                let text = self.handle.recv().await.expect("the runtime is up");
                let event = decode_event(&text).unwrap();
                if wanted(&event) {
                    return event;
                }
            }
        })
        .await
    }

    /// Sends a command and takes its answer.
    async fn ask(&mut self, action: Action) -> EventBody {
        let id = self.send(action);
        let answer = |event: &Event| event.request_id.as_ref() == Some(&id);
        self.until(answer).await.body
    }
}

fn add_address(text: &str) -> Action {
    Action::AddressCreate { name: name(text) }
}

fn remove_first() -> Action {
    Action::AddressRemove {
        address_id: PageAddressId::new("1").unwrap(),
    }
}

#[tokio::test]
async fn the_owner_keeps_a_key_until_its_removal_is_saved_and_shuts_down_after_it() {
    let gated = Gated::new();
    let disk = gated.disk.clone();
    let store = create(&gated);
    let mut page = Page::start(&store).await;
    page.ask(add_address("Home")).await;
    assert!(!disk.keys_empty().unwrap());
    // What is still unsaved of the creation is held too.
    gated.gate.hold();
    let removed = page.ask(remove_first()).await;
    assert!(matches!(removed, EventBody::Addresses(view) if view.addresses.is_empty()));
    gated.gate.arrival(1).await;
    assert!(!disk.keys_empty().unwrap(), "kept until it is saved");

    let shutdown = tokio::spawn(page.handle.shutdown());
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(!shutdown.is_finished());
    gated.gate.open();
    within(shutdown).await.unwrap();
    assert!(disk.keys_empty().unwrap());
    // The folder is free as soon as the shutdown has returned.
    drop(store);
    let journal = reopen(&gated).journal().unwrap();
    let loaded = journal.load().await.unwrap();
    assert!(loaded.model.is_some_and(|model| model.addresses.is_empty()));
}

#[tokio::test]
async fn the_owner_reports_a_lost_journal_and_loses_no_key() {
    let disk = MemoryDisk::new();
    let store = create(&disk);
    let mut page = Page::start(&store).await;
    page.ask(add_address("Home")).await;
    // The next write of the journal fails, whether it is of the creation or of the rename.
    // A removal of the key file would succeed, and so be seen.
    disk.fail_nth(1, ErrorKind::StorageFull);
    page.send(Action::AddressRename {
        address_id: PageAddressId::new("1").unwrap(),
        name: name("Work"),
    });
    let lost = Event::push_error(ErrorCode::NotSaved);
    page.until(|event| *event == lost).await;
    assert_eq!(
        page.ask(add_address("Other")).await,
        EventBody::Error(ErrorCode::NotSaved)
    );

    let renamed = page
        .ask(Action::AddressRename {
            address_id: PageAddressId::new("1").unwrap(),
            name: name("Office"),
        })
        .await;
    assert!(matches!(
        renamed,
        EventBody::Addresses(view)
            if view.addresses.len() == 1 && view.addresses[0].name == name("Office")
    ));
    page.until(|event| *event == lost).await;

    let stopped = page
        .ask(Action::AddressStop {
            address_id: PageAddressId::new("1").unwrap(),
        })
        .await;
    assert!(matches!(
        stopped,
        EventBody::Addresses(view)
            if view.addresses.len() == 1
                && view.addresses[0].name == name("Office")
                && view.addresses[0].state == AddressState::Stopped
    ));

    page.until(|event| *event == lost).await;
    let removed = page.ask(remove_first()).await;
    assert!(matches!(removed, EventBody::Addresses(view) if view.addresses.is_empty()));
    page.until(|event| *event == lost).await;
    within(page.handle.shutdown()).await;
    assert!(!disk.keys_empty().unwrap(), "the removal is not saved");
}
