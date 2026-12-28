//! Acceptance: two runtimes on the SDK's loopback network, driven by bridge texts only,
//! exchange one text each way to `delivered` and shut down. The clock runs.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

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
use crate::runtime::{CommandSender, KeysSender, Pictures, Requests, RuntimeHandle};

use MessageDirection::{Incoming, Outgoing};

/// Who adds the other first.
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

fn addition(code: ShareCodeText) -> Action {
    Action::ContactAdd {
        address_id: address(),
        code,
        name: DisplayName::new("Peer").expect("the name is valid"),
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
async fn serve(mut app: App) -> (App, ShareCodeText) {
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

async fn serving(directory: &Directory) -> (App, ShareCodeText) {
    serve(boot(directory)).await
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
    // The marks of `a` and `b` where the order settles who dials: the later one does, and
    // the other is not told the path.
    let direct = Some(ContactPath::Direct);
    let open = Some(ContactPath::Open);
    let marked = match order {
        Order::FirstThenSecond => {
            a.ask(addition(code_b)).await;
            b.ask(addition(code_a)).await;
            Some((open, direct))
        }
        Order::SecondThenFirst => {
            b.ask(addition(code_a)).await;
            a.ask(addition(code_b)).await;
            Some((direct, open))
        }
        Order::Together => {
            a.send(addition(code_b));
            b.send(addition(code_a));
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
async fn two_runtimes_exchange_texts_when_the_first_adds_first() {
    exchange(Order::FirstThenSecond).await;
}

#[tokio::test]
async fn two_runtimes_exchange_texts_when_the_second_adds_first() {
    exchange(Order::SecondThenFirst).await;
}

#[tokio::test]
async fn two_runtimes_exchange_texts_when_both_add_together() {
    exchange(Order::Together).await;
}

async fn paused_owner_app(
    directory: Directory,
) -> (
    App,
    ShareCodeText,
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let (input, commands) = tokio::sync::mpsc::channel(crate::runtime::INPUT_QUEUE);
    let (events, output) = tokio::sync::mpsc::channel(crate::runtime::OUTPUT_QUEUE);
    let (qr, qr_keys) = tokio::sync::watch::channel(crate::runtime::QrKeys::new());
    let (keys_sender, keys_requests) = tokio::sync::mpsc::channel(1);
    let (requests, recipient) = tokio::sync::mpsc::channel(crate::runtime::INPUT_QUEUE);
    let (pause_tx, pause_rx) = tokio::sync::oneshot::channel();
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    let owner_keys = Arc::clone(&keys);
    let owner_journal = Arc::clone(&journal);
    let owner = tokio::spawn(async move {
        let run = crate::runtime::owner::run(
            (
                SdkNet::direct(directory),
                owner_keys,
                owner_journal,
                MemoryPicker::default(),
                MemoryClock::default(),
            ),
            commands,
            events,
            qr,
            keys_requests,
            recipient,
        );
        tokio::pin!(run);
        tokio::select! {
            () = &mut run => return,
            _ = pause_rx => {}
        }
        parked_tx.send(()).expect("test waits for parked owner");
        let _ = resume_rx.await;
        run.await;
    });
    let app = App {
        handle: RuntimeHandle {
            input: CommandSender(input),
            output,
            pictures: Pictures(qr_keys),
            keys: KeysSender(keys_sender),
            requests: Requests(requests),
            owner,
        },
        keys,
        journal,
        sent: 0,
    };
    let (app, code) = serve(app).await;
    (app, code, pause_tx, parked_rx, resume_tx)
}

#[tokio::test]
async fn loopback_denials_are_observed_while_the_owner_and_journal_are_held() {
    use crate::runtime::RequestAction::Read;

    let directory = Directory::default();
    let (app, code, pause, parked, resume) = paused_owner_app(directory.clone()).await;
    let target = shaar::PeerKey::from_share_code(code.as_str()).expect("a share code");
    let first = super::start(&SdkNet::direct(directory.clone()), 214, 1, &[target]).await;
    let second = super::start(&SdkNet::direct(directory), 215, 1, &[target]).await;
    let address = state::AddressId::new(1);
    let requests = app.handle.requests();
    let durable = <Arc<TestJournal> as crate::runtime::data::Journal>::durable(&app.journal);
    let durable_before = *durable.borrow();

    pause.send(()).expect("owner pause is sent");
    within(parked).await.expect("owner stopped polling");
    first.refused(target).await;
    assert_eq!(
        app.journal.request_puts.load(SeqCst),
        0,
        "the parked owner cannot append the observed refusal"
    );

    app.journal.held.store(true, SeqCst);
    resume.send(()).expect("resume owner after first refusal");
    let first_rows = within(async {
        loop {
            let view = requests.apply(address, Read).await.unwrap();
            if !view.rows.is_empty() {
                return view.rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(first_rows.len(), 1);
    assert_eq!(first_rows[0].key, first.key);
    assert_eq!(app.journal.request_puts.load(SeqCst), 1);
    assert_eq!(
        *durable.borrow(),
        durable_before,
        "held durability did not advance"
    );
    let before_second = app.journal.revision();
    assert!(
        durable_before < before_second,
        "the first request put is unsaved"
    );

    second.refused(target).await;
    let rows = within(async {
        loop {
            let view = requests.apply(address, Read).await.unwrap();
            if view.rows.len() == 2 {
                return view.rows;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(rows.iter().any(|row| row.key == first.key));
    assert!(rows.iter().any(|row| row.key == second.key));
    assert_eq!(
        app.journal.request_puts.load(SeqCst),
        2,
        "the second denial was appended before the inbox read returned"
    );
    assert_eq!(
        *durable.borrow(),
        durable_before,
        "second denial remains unsaved"
    );

    app.journal.release();
    first.join().await;
    second.join().await;
    within(app.handle.shutdown()).await;
}

#[tokio::test]
async fn a_denied_data_key_reaches_the_request_inbox_without_gaining_access() {
    use crate::runtime::RequestAction::Read;

    let directory = Directory::default();
    let (app, code) = serving(&directory).await;
    let target = shaar::PeerKey::from_share_code(code.as_str()).expect("a share code");
    let stranger = super::start(&SdkNet::direct(directory), 213, 1, &[target]).await;
    let address = state::AddressId::new(1);
    let requests = app.handle.requests();
    let before = within(requests.apply(address, Read)).await.unwrap();
    assert!(before.on && before.rows.is_empty());

    stranger.refused(target).await;
    // The owner drains the SDK observer on a timer, independently of reads.
    let rows = within(async {
        loop {
            let view = requests.apply(address, Read).await.unwrap();
            if !view.rows.is_empty() {
                return view.rows;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].address, address);
    assert_eq!(rows[0].key, stranger.key);

    // The first refusal released the dial lane. A fresh open must still be denied.
    stranger.refused(target).await;
    stranger.join().await;
    within(app.handle.shutdown()).await;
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
