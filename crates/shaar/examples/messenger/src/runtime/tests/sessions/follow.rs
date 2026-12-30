//! The contact follows a changed key: two runtimes on the SDK's loopback network, driven by
//! bridge texts only. `follow_asked` drives the changing side by hand.

use std::fs;
use std::panic::Location;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use shaar::{JournalSeal, PeerKey};
use tokio::time::timeout;

use super::super::{App, TestJournal, TestKeys, WAIT, within};
use crate::bridge::{
    Action, AddressId, AddressState, ContactFollowedView, ContactId, ContactState,
    ConversationPage, DisplayName, EventBody, FollowResult, Grouping, MessageDirection, MessageId,
    MessageState, MessageText, RotationProgress, ShareCodeText, decode_event,
};
use crate::core::contacts;
use crate::core::proto;
use crate::core::state::{self, Model};
use crate::runtime::Runtime;
use crate::runtime::data::{Journal, MemoryClock, MemoryPicker, Record};
use crate::runtime::net::trace::Report;
use crate::runtime::net::{Directory, SdkNet};

pub(super) fn address(id: u64) -> AddressId {
    AddressId::new(&id.to_string()).expect("the id is valid")
}

pub(super) fn contact(id: u64) -> ContactId {
    ContactId::new(&id.to_string()).expect("the id is valid")
}

fn message(number: u8) -> MessageId {
    proto::MessageId::from_bytes([number; 16]).into()
}

/// A rotation journal seal that keeps the bytes as they are.
struct Plain;

impl JournalSeal for Plain {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

/// What one runtime of a case keeps over a restart.
pub(super) struct Home {
    net: SdkNet,
    folder: PathBuf,
    keys: Arc<TestKeys>,
    journal: Arc<TestJournal>,
}

impl Home {
    /// On the loopback network of `directory`.
    pub(super) fn new(directory: &Directory) -> Self {
        Self::over(SdkNet::direct(directory.clone()))
    }

    /// On `net`.
    pub(super) fn over(net: SdkNet) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let number = NEXT.fetch_add(1, SeqCst);
        let name = format!("shaar-messenger-follow-{}-{number}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).expect("a new temporary folder");
        Self {
            net,
            folder,
            keys: Arc::default(),
            journal: Arc::default(),
        }
    }

    pub(super) fn boot(&self) -> App {
        self.boot_sealed(Plain)
    }

    /// With `seal` on the rotation journal.
    pub(super) fn boot_sealed(&self, seal: impl JournalSeal) -> App {
        let file = self.folder.join("rotations");
        let net = self.net.clone().with_rotations(file, seal);
        let handle = Runtime::start(
            net,
            Arc::clone(&self.keys),
            Arc::clone(&self.journal),
            MemoryPicker::default(),
            MemoryClock::default(),
        );
        App {
            handle,
            keys: Arc::clone(&self.keys),
            journal: Arc::clone(&self.journal),
            sent: 0,
        }
    }

    /// The saved model.
    pub(super) async fn model(&self) -> Model {
        let saved = self.journal.saved().await.model.expect("a saved model");
        Model::from_snapshot(saved).expect("the model is valid")
    }

    /// Changes the saved model of a runtime that is down.
    pub(super) async fn edit(&self, commands: impl IntoIterator<Item = state::Command>) {
        let mut model = self.model().await;
        for command in commands {
            model.apply(command).expect("the command applies");
        }
        let records = vec![Record::Model(model.snapshot())];
        self.journal.memory.append(records);
    }

    /// The keys of contact "1" and the current one of them.
    pub(super) async fn keys_of_contact(&self) -> (Vec<PeerKey>, PeerKey) {
        let model = self.model().await;
        let found = model.contact(contacts::ContactId::new(1));
        let keys = found.expect("the contact is saved").keys();
        (keys.keys().to_vec(), keys.current())
    }

    /// The saved offered key of contact `id`.
    pub(super) async fn offered_to(&self, id: u64) -> Option<PeerKey> {
        let model = self.model().await;
        let found = model.contact(contacts::ContactId::new(id));
        let offered = found.expect("the contact is saved").offered();
        offered.map(|offered| offered.target)
    }

    pub(super) async fn own_key(&self, id: u64) -> PeerKey {
        let model = self.model().await;
        let found = model.address(state::AddressId::new(id));
        found.expect("the address is saved").key()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// Takes events, none of them an error, until `done` has what it waits for. A late wait names the
/// line that started it and the events it saw.
#[track_caller]
pub(super) fn until<'a>(
    app: &'a mut App,
    mut done: impl FnMut(&EventBody) -> bool + 'a,
) -> impl Future<Output = ()> + 'a {
    let at = Location::caller();
    async move {
        let mut seen = Vec::new();
        let waited = timeout(WAIT, async {
            loop {
                let text = app.handle.recv().await.expect("the runtime is up");
                let body = decode_event(&text).expect("a bridge event").body;
                assert!(!matches!(body, EventBody::Error(_)), "{body:?}");
                let ended = done(&body);
                seen.push(body);
                if ended {
                    return;
                }
            }
        })
        .await;
        waited.unwrap_or_else(|late| {
            panic!("the wait at {at} did not end in time: {late}; events: {seen:#?}")
        });
    }
}

/// The next word on a followed or refused key change.
pub(super) async fn followed(app: &mut App) -> ContactFollowedView {
    let mut found = None;
    until(app, |body| {
        if let EventBody::ContactFollowed(view) = body {
            found = Some(view.clone());
        }
        found.is_some()
    })
    .await;
    found.expect("the notice was waited for")
}

/// The runtime has nothing to say about a key change.
pub(super) async fn no_word(app: &mut App) {
    for event in app.quiet().await {
        let body = event.body;
        assert!(
            !matches!(body, EventBody::ContactFollowed(_) | EventBody::Error(_)),
            "{body:?}"
        );
    }
}

/// The one contact of address "1" was followed.
pub(super) fn followed_first() -> ContactFollowedView {
    ContactFollowedView {
        address_id: address(1),
        contact_id: contact(1),
        result: FollowResult::Followed,
    }
}

/// A runtime with one serving address, "1", and its share code.
pub(super) async fn served(home: &Home) -> (App, ShareCodeText) {
    serving(home.boot()).await
}

pub(super) async fn serving(mut app: App) -> (App, ShareCodeText) {
    app.send(Action::PageReady);
    app.send(Action::AddressCreate {
        name: DisplayName::new("Home").expect("the name is valid"),
    });
    until(
        &mut app,
        |body| matches!(body, EventBody::Addresses(view) if !view.addresses.is_empty()),
    )
    .await;
    app.send(Action::ShareExport {
        address_id: address(1),
    });
    let mut code = None;
    until(&mut app, |body| {
        if let EventBody::ShareCode(view) = body {
            code = Some(view.code.clone());
        }
        code.is_some()
    })
    .await;
    app.send(Action::AddressStart {
        address_id: address(1),
    });
    until(&mut app, |body| {
        matches!(body, EventBody::Addresses(view)
            if view.addresses.iter().all(|found| found.state == AddressState::Serving))
    })
    .await;
    (app, code.expect("the code was waited for"))
}

/// Adds the contact number `id` of address "1", accepted with it.
pub(super) async fn add(app: &mut App, id: u64, code: ShareCodeText) {
    app.send(Action::ContactAdd {
        address_id: address(1),
        code,
        name: DisplayName::new("Peer").expect("the name is valid"),
    });
    until(app, |body| {
        matches!(body, EventBody::Contacts(view)
            if view.contacts.iter().any(|found| found.id == contact(id)))
    })
    .await;
}

pub(super) async fn accept(app: &mut App, id: u64) {
    app.send(Action::ContactAccept {
        address_id: address(1),
        contact_id: contact(id),
    });
    until(app, |body| {
        matches!(body, EventBody::Contacts(view) if view.contacts.iter()
            .any(|found| found.id == contact(id) && found.state == ContactState::Active))
    })
    .await;
}

/// The newest page of contact "1" on address `at`, which is watched from now on.
async fn page_of(app: &mut App, at: u64) -> ConversationPage {
    let request = app.send(Action::ConversationPage {
        address_id: address(at),
        contact_id: contact(1),
        before: None,
    });
    within(async {
        loop {
            let text = app.handle.recv().await.expect("the runtime is up");
            let event = decode_event(&text).expect("a bridge event");
            if event.request_id.as_ref() == Some(&request) {
                match event.body {
                    EventBody::Conversation(page) => return page,
                    other => panic!("not a page: {other:?}"),
                }
            }
        }
    })
    .await
}

fn send(at: u64, number: u8) -> Action {
    Action::SendText {
        address_id: address(at),
        contact_id: contact(1),
        message_id: message(number),
        text: MessageText::new(&format!("text {number}")).expect("the text is valid"),
    }
}

/// Whether the event says that our text of `number` arrived.
fn is_delivered(body: &EventBody, number: u8) -> bool {
    match body {
        EventBody::MessageState(view) => {
            view.message_id == message(number) && view.state == MessageState::Delivered
        }
        EventBody::Conversation(page) => page.messages.iter().any(|view| {
            view.id == message(number)
                && view.direction == MessageDirection::Outgoing
                && view.state == MessageState::Delivered
        }),
        _ => false,
    }
}

async fn delivered(app: &mut App, number: u8) {
    until(app, |body| is_delivered(body, number)).await;
}

/// Sends a text on the conversation at `at` and waits until it has arrived.
pub(super) async fn said(app: &mut App, at: u64, number: u8) {
    page_of(app, at).await;
    app.send(send(at, number));
    delivered(app, number).await;
}

/// The conversation at `at` holds exactly the texts of `numbers`, each once and arrived.
pub(super) async fn each_once(app: &mut App, at: u64, numbers: &[u8]) {
    let page = page_of(app, at).await;
    assert_eq!(page.messages.len(), numbers.len(), "{page:?}");
    for &number in numbers {
        let held = page
            .messages
            .iter()
            .filter(|view| view.id == message(number) && view.state == MessageState::Delivered);
        assert_eq!(held.count(), 1, "text {number}: {page:?}");
    }
}

pub(super) fn change() -> Action {
    Action::RotationStart {
        address_id: address(1),
        chosen: vec![contact(1)],
        grouping: Grouping::PerContact,
    }
}

/// Whether the contact moved from address "1" to the new address "2".
pub(super) fn is_moved(body: &EventBody) -> bool {
    matches!(body, EventBody::ContactMoved(view)
        if view.from_address_id == address(1) && view.to_address_id == address(2))
}

/// Two runtimes, accepted by each other, with texts "1" and "2" exchanged.
async fn connected() -> ((Home, App), (Home, App)) {
    let directory = Directory::default();
    let (home_a, home_b) = (Home::new(&directory), Home::new(&directory));
    let (mut a, code_a) = served(&home_a).await;
    let (mut b, code_b) = served(&home_b).await;
    add(&mut a, 1, code_b).await;
    add(&mut b, 1, code_a).await;
    accept(&mut a, 1).await;
    accept(&mut b, 1).await;
    said(&mut a, 1, 1).await;
    said(&mut b, 1, 2).await;
    ((home_a, a), (home_b, b))
}

async fn shutdown(a: App, b: App) {
    within(a.handle.shutdown()).await;
    within(b.handle.shutdown()).await;
}

#[tokio::test]
async fn a_contact_goes_over_to_a_changed_key_without_a_command() {
    let _report = Report::begin();
    let ((home_a, mut a), (home_b, mut b)) = connected().await;
    a.send(change());
    until(&mut a, is_moved).await;
    assert_eq!(followed(&mut b).await, followed_first());

    said(&mut b, 1, 3).await;
    said(&mut a, 2, 4).await;
    each_once(&mut a, 2, &[1, 2, 3, 4]).await;
    each_once(&mut b, 1, &[1, 2, 3, 4]).await;
    shutdown(a, b).await;
    // The new key has proven itself: the old one is gone.
    let new = home_a.own_key(2).await;
    assert_eq!(home_b.keys_of_contact().await, (vec![new], new));
}

#[tokio::test]
async fn a_contact_that_was_offline_follows_when_it_is_back() {
    let _report = Report::begin();
    let ((home_a, mut a), (home_b, b)) = connected().await;
    within(b.handle.shutdown()).await;
    // It waits for the contact, on the old address first.
    a.send(send(1, 3));
    until(&mut a, |body| {
        matches!(body, EventBody::Conversation(page)
            if page.messages.iter().any(|view| view.id == message(3)))
    })
    .await;
    a.send(change());
    until(&mut a, |body| {
        matches!(body, EventBody::Rotations(view) if view.items.iter()
            .flat_map(|item| &item.groups)
            .flat_map(|group| &group.contacts)
            .any(|member| member.progress == RotationProgress::Offered))
    })
    .await;

    let mut b = home_b.boot();
    b.send(Action::PageReady);
    assert_eq!(followed(&mut b).await, followed_first());
    let (mut moved, mut arrived) = (false, false);
    until(&mut a, |body| {
        moved |= is_moved(body);
        arrived |= is_delivered(body, 3);
        moved && arrived
    })
    .await;
    said(&mut b, 1, 4).await;
    each_once(&mut a, 2, &[1, 2, 3, 4]).await;
    each_once(&mut b, 1, &[1, 2, 3, 4]).await;
    shutdown(a, b).await;
    let (_, current) = home_b.keys_of_contact().await;
    assert_eq!(current, home_a.own_key(2).await);
}

/// The acceptance was recorded by the other side and the switch was not saved here, as
/// after a crash or a lost answer: the offered key is saved beside the old one, which refuses.
#[tokio::test]
async fn a_restart_between_the_acceptance_and_the_switch_ends_on_the_new_key() {
    let _report = Report::begin();
    let ((home_a, mut a), (home_b, mut b)) = connected().await;
    let (_, old) = home_b.keys_of_contact().await;
    a.send(change());
    until(&mut a, is_moved).await;
    followed(&mut b).await;
    said(&mut b, 1, 3).await;
    within(b.handle.shutdown()).await;
    let new = home_a.own_key(2).await;
    let first = contacts::ContactId::new(1);
    let offered = contacts::Offered {
        target: new,
        asker: state::AddressId::new(1),
    };
    home_b
        .edit([
            state::Command::AddKey {
                contact: first,
                key: old,
            },
            state::Command::SetCurrentKey {
                contact: first,
                key: old,
            },
            state::Command::RemoveKey {
                contact: first,
                key: new,
            },
            state::Command::SetOffered {
                contact: first,
                offered: Some(offered),
            },
        ])
        .await;

    let mut b = home_b.boot();
    b.send(Action::PageReady);
    assert_eq!(followed(&mut b).await, followed_first());
    said(&mut b, 1, 4).await;
    each_once(&mut b, 1, &[1, 2, 3, 4]).await;
    shutdown(a, b).await;
    assert_eq!(home_b.keys_of_contact().await, (vec![new], new));
    assert_eq!(home_b.offered_to(1).await, None);
}

/// Waits until the contact of this side has moved and this side has followed the other. What
/// it saw is given back either way: a late side is explained by the events of the other one.
async fn changed(app: &mut App) -> (bool, bool, Vec<(Duration, EventBody)>) {
    let started = Instant::now();
    let (mut moved, mut followed, mut seen) = (false, false, Vec::new());
    let _ = timeout(WAIT, async {
        while !(moved && followed) {
            let text = app.handle.recv().await.expect("the runtime is up");
            let body = decode_event(&text).expect("a bridge event").body;
            moved |= is_moved(&body);
            followed |= matches!(&body, EventBody::ContactFollowed(view)
                if view.result == FollowResult::Followed);
            let failed = matches!(body, EventBody::Error(_));
            seen.push((started.elapsed(), body));
            if failed {
                return;
            }
        }
    })
    .await;
    (moved, followed, seen)
}

#[tokio::test]
async fn two_sides_that_change_at_once_end_with_both_changes_made() {
    let report = Report::begin();
    let ((home_a, mut a), (home_b, mut b)) = connected().await;
    a.send(change());
    b.send(change());
    let (seen_a, seen_b) = tokio::join!(changed(&mut a), changed(&mut b));
    if !(seen_a.0 && seen_a.1 && seen_b.0 && seen_b.1) {
        // Whether a side saved the offer of the other tells a lost question from a lost answer.
        let saved = (home_a.offered_to(1).await, home_b.offered_to(1).await);
        panic!(
            "a change did not end: offers saved by a and b: {}, {}; a (moved, followed, events): \
             {seen_a:#?}; b: {seen_b:#?}",
            saved.0.is_some(),
            saved.1.is_some()
        );
    }

    said(&mut a, 2, 3).await;
    said(&mut b, 2, 4).await;
    each_once(&mut a, 2, &[1, 2, 3, 4]).await;
    each_once(&mut b, 2, &[1, 2, 3, 4]).await;
    shutdown(a, b).await;
    assert_eq!(home_a.keys_of_contact().await.1, home_b.own_key(2).await);
    assert_eq!(home_b.keys_of_contact().await.1, home_a.own_key(2).await);
    // What a failure of this case would tell is there, of both sides.
    let told = report.text();
    for owner in ["owner 1", "owner 2"] {
        for step in [
            "answer: an offer",
            "goes by its offered key",
            "ended: by_us=",
        ] {
            let found = told
                .lines()
                .any(|line| line.contains(owner) && line.contains(step));
            assert!(found, "{owner} did not tell {step:?}: {told}");
        }
    }
}
