//! Acceptance: two runtimes on the SDK's loopback network, driven by bridge texts only,
//! exchange one text each way to `delivered` and shut down. The clock runs.

use std::sync::Arc;

use shaar::identity::Identity;
use shaar::{AllowList, SdkError};
use tokio::sync::mpsc;

use super::{App, TestJournal, TestKeys, within};
use crate::bridge::{
    Action, AddressId, AddressState, ContactId, ContactPath, ConversationPage, DisplayName,
    ErrorCode, Event, EventBody, MessageDirection, MessageId, MessageState, MessageText,
    ShareCodeText, decode_event,
};
use crate::core::{proto, state};
use crate::runtime::Runtime;
use crate::runtime::data::{MemoryClock, MemoryPicker};
use crate::runtime::net::{Directory, Inbox, Net, SdkNet};

use MessageDirection::{Incoming, Outgoing};

/// Who accepts first.
#[derive(Clone, Copy)]
enum Order {
    FirstThenSecond,
    SecondThenFirst,
    Together,
}

fn address() -> AddressId {
    AddressId::new("1").expect("the id is valid")
}

fn contact() -> ContactId {
    ContactId::new("1").expect("the id is valid")
}

fn message(number: u8) -> MessageId {
    proto::MessageId::from_bytes([number; 16]).into()
}

fn accept() -> Action {
    Action::ContactAccept {
        address_id: address(),
        contact_id: contact(),
    }
}

fn open() -> Action {
    Action::ConversationPage {
        address_id: address(),
        contact_id: contact(),
        before: None,
    }
}

fn send(number: u8) -> Action {
    Action::SendText {
        address_id: address(),
        contact_id: contact(),
        message_id: message(number),
        text: MessageText::new(&format!("text {number}")).expect("the text is valid"),
    }
}

fn boot(directory: &Directory) -> App {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let handle = Runtime::start(
        SdkNet::direct(directory.clone()),
        Arc::clone(&keys),
        Arc::clone(&journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    App {
        handle,
        keys,
        journal,
        sent: 0,
    }
}

/// Takes events until one satisfies `wanted`, each within the bound of a step.
async fn until(app: &mut App, wanted: impl Fn(&EventBody) -> bool) -> Event {
    within(async {
        loop {
            let text = app.handle.recv().await.expect("the runtime is up");
            let event = decode_event(&text).expect("a bridge event");
            if wanted(&event.body) {
                return event;
            }
        }
    })
    .await
}

/// A runtime with one serving address, and the code of it.
async fn serving(directory: &Directory) -> (App, ShareCodeText) {
    let mut app = boot(directory);
    app.send(Action::PageReady);
    app.send(Action::AddressCreate {
        name: DisplayName::new("Home").expect("the name is valid"),
    });
    // The key is made on a call: the address exists once it is listed.
    until(
        &mut app,
        |body| matches!(body, EventBody::Addresses(view) if !view.addresses.is_empty()),
    )
    .await;
    app.send(Action::ShareExport {
        address_id: address(),
    });
    let shared = until(&mut app, |body| matches!(body, EventBody::ShareCode(_))).await;
    let EventBody::ShareCode(view) = shared.body else {
        unreachable!("the event was chosen for it");
    };
    app.send(Action::AddressStart {
        address_id: address(),
    });
    until(&mut app, |body| {
        matches!(body, EventBody::Addresses(view)
            if view.addresses.iter().all(|found| found.state == AddressState::Serving))
    })
    .await;
    (app, view.code)
}

/// The mark of the one contact, as a reloaded page gets it.
async fn mark(app: &mut App) -> Option<ContactPath> {
    let request = app.send(Action::PageReady);
    within(async {
        let mut answered = false;
        loop {
            let text = app.handle.recv().await.expect("the runtime is up");
            let event = decode_event(&text).expect("a bridge event");
            answered |= event.request_id.as_ref() == Some(&request);
            if answered && let EventBody::Contacts(view) = event.body {
                return view.contacts[0].path;
            }
        }
    })
    .await
}

/// Whether a page holds the message of `number` in this direction and state.
fn holds(
    page: &ConversationPage,
    number: u8,
    direction: MessageDirection,
    state: MessageState,
) -> bool {
    page.messages.iter().any(|view| {
        view.id == message(number) && view.direction == direction && view.state == state
    })
}

/// Waits until our text of `number` is shown as delivered.
async fn delivered(app: &mut App, number: u8) {
    until(app, |body| match body {
        EventBody::MessageState(view) => {
            view.message_id == message(number) && view.state == MessageState::Delivered
        }
        EventBody::Conversation(page) => holds(page, number, Outgoing, MessageState::Delivered),
        _ => false,
    })
    .await;
}

/// The newest page, asked for now.
async fn newest(app: &mut App) -> ConversationPage {
    let request = app.send(open());
    let answer = within(async {
        loop {
            let text = app.handle.recv().await.expect("the runtime is up");
            let event = decode_event(&text).expect("a bridge event");
            if event.request_id.as_ref() == Some(&request) {
                return event;
            }
        }
    })
    .await;
    match answer.body {
        EventBody::Conversation(page) => page,
        other => panic!("not a page: {other:?}"),
    }
}

async fn exchange(order: Order) {
    let directory = Directory::default();
    let (mut a, code_a) = serving(&directory).await;
    let (mut b, code_b) = serving(&directory).await;
    for (app, code) in [(&mut a, code_b), (&mut b, code_a)] {
        let request = app.send(Action::ContactAdd {
            address_id: address(),
            code,
            name: DisplayName::new("Peer").expect("the name is valid"),
        });
        let added = until(
            app,
            |body| matches!(body, EventBody::Contacts(view) if !view.contacts.is_empty()),
        )
        .await;
        assert_eq!(added.request_id, Some(request));
    }
    // The marks of `a` and `b` where the order settles who dials: the later one does.
    let direct = Some(ContactPath::Direct);
    let marked = match order {
        Order::FirstThenSecond => {
            a.ask(accept()).await;
            b.ask(accept()).await;
            Some((None, direct))
        }
        Order::SecondThenFirst => {
            b.ask(accept()).await;
            a.ask(accept()).await;
            Some((direct, None))
        }
        Order::Together => {
            a.send(accept());
            b.send(accept());
            None
        }
    };
    // Both watch their conversations before anything is sent.
    newest(&mut a).await;
    newest(&mut b).await;

    a.send(send(1));
    delivered(&mut a, 1).await;
    b.send(send(2));
    delivered(&mut b, 2).await;

    for (app, ours, theirs) in [(&mut a, 1, 2), (&mut b, 2, 1)] {
        let page = newest(app).await;
        assert_eq!(page.messages.len(), 2, "each text once");
        assert!(holds(&page, ours, Outgoing, MessageState::Delivered));
        assert!(holds(&page, theirs, Incoming, MessageState::Delivered));
    }
    if let Some(marked) = marked {
        assert_eq!((mark(&mut a).await, mark(&mut b).await), marked);
    }
    within(a.handle.shutdown()).await;
    within(b.handle.shutdown()).await;
}

#[tokio::test]
async fn two_runtimes_exchange_texts_when_the_first_accepts_first() {
    exchange(Order::FirstThenSecond).await;
}

#[tokio::test]
async fn two_runtimes_exchange_texts_when_the_second_accepts_first() {
    exchange(Order::SecondThenFirst).await;
}

#[tokio::test]
async fn two_runtimes_exchange_texts_when_both_accept_together() {
    exchange(Order::Together).await;
}

/// The builder refuses router mapping without a network, which shows that it was asked for
/// and that no router is touched.
#[tokio::test]
async fn a_direct_host_asked_to_map_a_port_is_refused() {
    let net = SdkNet::direct(Directory::default());
    let (sender, _inbound) = mpsc::channel(1);
    let inbox = Inbox::new(state::AddressId::new(1), sender);
    let start = net.start(
        Identity::from_seed([0x5A; 32]),
        AllowList::empty(),
        Vec::new(),
        false,
        true,
        inbox,
    );
    assert!(matches!(
        within(start).await,
        Err(SdkError::Setup("router_mapping needs a network"))
    ));
}

#[tokio::test]
async fn the_router_mapping_setting_is_shown_and_reaches_the_next_start() {
    let mut app = boot(&Directory::default());
    let request = app.send(Action::PageReady);
    let first = until(&mut app, |body| matches!(body, EventBody::Addresses(_))).await;
    assert_eq!(first.request_id, Some(request));
    assert!(matches!(first.body, EventBody::Addresses(view) if !view.router_mapping));

    let request = app.send(Action::RouterMappingSet { enabled: true });
    let set = until(&mut app, |body| matches!(body, EventBody::Addresses(_))).await;
    assert_eq!(set.request_id, Some(request));
    assert!(matches!(set.body, EventBody::Addresses(view) if view.router_mapping));

    app.send(Action::AddressCreate {
        name: DisplayName::new("Home").expect("the name is valid"),
    });
    until(
        &mut app,
        |body| matches!(body, EventBody::Addresses(view) if !view.addresses.is_empty()),
    )
    .await;
    app.send(Action::AddressStart {
        address_id: address(),
    });
    until(&mut app, |body| {
        matches!(body, EventBody::Error(ErrorCode::StartFailed))
    })
    .await;
    within(app.handle.shutdown()).await;
}
