//! The changing side driven by hand: a raw SDK Server under each of its keys, which the
//! runtime dials, and a conversation of the case on the stream it admits.
mod reservation;

use std::net::{Ipv4Addr, SocketAddr};
use std::panic::Location;
use std::time::{SystemTime, UNIX_EPOCH};

use shaar::identity::Identity;
use shaar::{
    AllowList, FrameReader, Peer, PeerKey, PeerTarget, RotationOffer, SdkError, Server,
    ServiceStream,
};
use tokio::sync::{mpsc, watch};

use super::super::{App, identity, key, within};
use super::follow::{Home, accept, add, address, contact, followed, followed_first, served, until};
use crate::bridge::{
    Action, AddressState, ContactFollowedView, ContactState, EventBody, FollowResult, ShareCodeText,
};
use crate::core::DisplayName;
use crate::core::contacts::{self, ConversationId, Offered, TrustState};
use crate::core::proto::{
    Conversation, ConversationEvent, DriverCommand, MAX_FRAME_BYTES, MessageId, MessageText,
    TimestampHint, drive,
};
use crate::core::state;
use crate::runtime::net::Directory;

/// One key of the contact, served.
struct Raw {
    identity: Identity,
    key: PeerKey,
    peer: Peer,
    /// The streams the runtime dialed to it.
    streams: mpsc::UnboundedReceiver<ServiceStream>,
    /// What it answers an acceptance; `None` holds the answer back.
    answers: watch::Sender<Option<bool>>,
    /// Tells of each acceptance that arrived.
    asked: mpsc::UnboundedReceiver<()>,
}

impl Raw {
    /// Served and listed, admitting `admits`.
    async fn start(directory: &Directory, case: u8, index: u8, admits: PeerKey) -> Self {
        let raw = Self::unlisted(case, index, admits).await;
        let at = raw.peer.local_addr().expect("a bound address");
        directory.insert(raw.key, at);
        raw
    }

    /// Served and not listed: it can dial and nobody can dial it.
    async fn unlisted(case: u8, index: u8, admits: PeerKey) -> Self {
        let (sender, streams) = mpsc::unbounded_channel();
        let (arrived, asked) = mpsc::unbounded_channel();
        let (answers, answer) = watch::channel(Some(true));
        let server = Server::builder(identity(case, index))
            .allow(AllowList::new([admits]).expect("the list is valid"))
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .rotation_confirm(move |_: PeerKey, _: RotationOffer| {
                let mut answer = answer.clone();
                let _ = arrived.send(());
                async move {
                    let given = answer.wait_for(Option::is_some).await;
                    given.is_ok_and(|given| *given == Some(true))
                }
            })
            .handler(move |_: PeerKey, stream: ServiceStream| {
                let _ = sender.send(stream);
                std::future::ready(())
            })
            .build()
            .expect("the Server builds");
        let peer = within(Peer::start(server)).await.expect("the Peer starts");
        Self {
            identity: identity(case, index),
            key: key(case, index),
            peer,
            streams,
            answers,
            asked,
        }
    }

    /// Offers `contact` a move to `target`.
    fn offer(&self, contact: PeerKey, target: PeerKey) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let offer = RotationOffer {
            rotation_id: [1; 16],
            target,
            window_end: now.expect("after 1970").as_secs() + 3600,
        };
        let control = self.peer.server_control();
        control.offer_rotation(contact, offer).expect("offered");
    }

    /// Waits until an acceptance arrives.
    async fn asked(&mut self) {
        within(self.asked.recv()).await.expect("an acceptance");
    }

    /// The runtime, listed under `own`, answers a stream of this key with the typed denial.
    /// A failure names the calling line and what came instead, which is not always an admission.
    #[track_caller]
    fn refused(&self, directory: &Directory, own: PeerKey) -> impl Future<Output = ()> {
        let caller = Location::caller();
        async move {
            let at = directory.get(own).expect("the runtime is listed");
            let opened = within(self.peer.connect(PeerTarget::direct(own, at))).await;
            let got = opened.map(|opened| opened.path());
            assert!(
                matches!(got, Err(SdkError::AccessDenied)),
                "no denial at {caller}: {got:?}"
            );
        }
    }

    /// A conversation on the next stream the runtime dials to this key.
    async fn talk(&mut self, contact: PeerKey) -> Talk {
        let stream = within(self.streams.recv()).await.expect("dialed");
        let name = DisplayName::new("Raw").expect("the name is valid");
        let mut conversation = Conversation::new(&self.identity, name, contact);
        let (commands, mut inbox) = mpsc::channel(8);
        let (events, reported) = mpsc::channel(8);
        tokio::spawn(async move {
            // It ends with the session.
            let _ = drive(&mut conversation, stream, &mut inbox, &events).await;
        });
        Talk {
            commands,
            reported,
            texts: 0,
        }
    }

    async fn gone(mut self) {
        self.peer.request_stop();
        within(self.peer.wait()).await.expect("the Peer stops");
    }
}

struct Talk {
    commands: mpsc::Sender<DriverCommand>,
    reported: mpsc::Receiver<ConversationEvent>,
    texts: u8,
}

impl Talk {
    async fn command(&self, command: DriverCommand) {
        let sent = self.commands.send(command).await;
        sent.expect("the session takes it");
    }

    /// Says that an offer waits.
    async fn signal(&self) {
        self.command(DriverCommand::KeyChange).await;
    }

    /// Waits until the runtime has taken everything said so far: a text goes after it and
    /// is acknowledged.
    async fn heard(&mut self) {
        self.texts += 1;
        let id = MessageId::from_bytes([self.texts; 16]);
        self.command(DriverCommand::Text {
            id,
            time: TimestampHint::from_unix_seconds(0),
            text: MessageText::new("after it").expect("the text is valid"),
        })
        .await;
        within(async {
            loop {
                let event = self.reported.recv().await.expect("the session goes on");
                if event == ConversationEvent::Received(id) {
                    return;
                }
            }
        })
        .await;
    }
}

/// A runtime with a serving address, and the key of it.
async fn asked(directory: &Directory) -> (Home, App, PeerKey) {
    let home = Home::new(directory);
    let (app, code) = served(&home).await;
    let own = PeerKey::from_share_code(code.as_str()).expect("a share code");
    (home, app, own)
}

fn code(key: PeerKey) -> ShareCodeText {
    ShareCodeText::new(&key.to_share_code()).expect("the code is valid")
}

/// Adds and accepts contact "1", known by `key`.
async fn befriend(app: &mut App, key: PeerKey) {
    add(app, 1, code(key)).await;
    accept(app, 1).await;
}

/// The runtime has nothing to say about a key change.
async fn no_word(app: &mut App) {
    for event in app.quiet().await {
        let body = event.body;
        assert!(
            !matches!(body, EventBody::ContactFollowed(_) | EventBody::Error(_)),
            "{body:?}"
        );
    }
}

#[tokio::test]
async fn a_signal_without_an_offer_changes_nothing_and_a_later_offer_is_followed() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 121, 1, own).await;
    let mut new = Raw::start(&directory, 121, 2, own).await;
    befriend(&mut app, old.key).await;
    let mut talk = old.talk(own).await;
    talk.signal().await;
    talk.heard().await;
    no_word(&mut app).await;

    old.offer(own, new.key);
    talk.signal().await;
    assert_eq!(followed(&mut app).await, followed_first());
    // A session by the new key, greeted, proves it.
    let mut next = new.talk(own).await;
    next.heard().await;
    old.refused(&directory, own).await;
    within(app.handle.shutdown()).await;
    let keys = (vec![new.key], new.key);
    assert_eq!(home.keys_of_contact().await, keys);
    old.gone().await;
    new.gone().await;
}

#[tokio::test]
async fn an_offer_of_a_key_that_is_not_current_is_ignored() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 122, 1, own).await;
    let new = Raw::start(&directory, 122, 2, own).await;
    // Served by nobody, so the old key is dialed after it, and it does not refuse.
    let current = key(122, 3);
    add(&mut app, 1, code(current)).await;
    within(app.handle.shutdown()).await;
    let first = contacts::ContactId::new(1);
    home.edit([
        state::Command::AddKey {
            contact: first,
            key: old.key,
        },
        state::Command::SetTrust {
            contact: first,
            trust: TrustState::Accepted,
        },
    ])
    .await;
    let mut app = home.boot();
    app.send(Action::PageReady);
    let mut talk = old.talk(own).await;
    old.offer(own, new.key);
    talk.signal().await;
    talk.heard().await;
    no_word(&mut app).await;
    within(app.handle.shutdown()).await;
    let keys = (vec![current, old.key], current);
    assert_eq!(home.keys_of_contact().await, keys);
    old.gone().await;
    new.gone().await;
}

#[tokio::test]
async fn a_target_of_another_contact_is_refused_and_told_once() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 123, 1, own).await;
    let other = key(123, 2);
    befriend(&mut app, old.key).await;
    let mut talk = old.talk(own).await;
    add(&mut app, 2, code(other)).await;
    old.offer(own, other);
    talk.signal().await;
    let refused = ContactFollowedView {
        address_id: address(1),
        contact_id: contact(1),
        result: FollowResult::RefusedOtherContact,
    };
    assert_eq!(followed(&mut app).await, refused);
    talk.signal().await;
    talk.heard().await;
    no_word(&mut app).await;
    within(app.handle.shutdown()).await;
    let keys = (vec![old.key], old.key);
    assert_eq!(home.keys_of_contact().await, keys);
    old.gone().await;
}

#[tokio::test]
async fn a_paused_address_follows_only_once_it_is_resumed() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 124, 1, own).await;
    let new = Raw::start(&directory, 124, 2, own).await;
    befriend(&mut app, old.key).await;
    let mut talk = old.talk(own).await;
    // The session is the runtime's too: a pause calls off a walk that has not ended.
    talk.heard().await;
    app.send(Action::AddressPause {
        address_id: address(1),
    });
    until(&mut app, |body| {
        matches!(body, EventBody::Addresses(view)
            if view.addresses.iter().all(|found| found.state == AddressState::Paused))
    })
    .await;
    old.offer(own, new.key);
    talk.signal().await;
    talk.heard().await;
    no_word(&mut app).await;

    app.send(Action::AddressResume {
        address_id: address(1),
    });
    assert_eq!(followed(&mut app).await, followed_first());
    within(app.handle.shutdown()).await;
    assert_eq!(home.keys_of_contact().await.1, new.key);
    old.gone().await;
    new.gone().await;
}

/// The notice of a move that did not happen.
fn failed() -> ContactFollowedView {
    ContactFollowedView {
        address_id: address(1),
        contact_id: contact(1),
        result: FollowResult::Failed,
    }
}

#[tokio::test]
async fn a_target_that_denies_us_leaves_nothing_admitted() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 125, 1, own).await;
    // It admits someone else only.
    let denying = Raw::start(&directory, 125, 2, key(125, 9)).await;
    befriend(&mut app, old.key).await;
    let talk = old.talk(own).await;
    old.offer(own, denying.key);
    talk.signal().await;
    assert_eq!(followed(&mut app).await, failed());
    // The target's side says nothing of an acceptance sent before: the offer stays.
    assert_eq!(home.offered_to(1).await, Some(denying.key));
    denying.refused(&directory, own).await;

    let control = denying.peer.server_control();
    control.allow_key(own).expect("admitted now");
    talk.signal().await;
    assert_eq!(followed(&mut app).await, followed_first());
    within(app.handle.shutdown()).await;
    assert_eq!(home.keys_of_contact().await.1, denying.key);
    assert_eq!(home.offered_to(1).await, None);
    old.gone().await;
    denying.gone().await;
}

#[tokio::test]
async fn a_target_that_is_not_reached_is_kept_and_not_admitted() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 126, 1, own).await;
    let unreached = Raw::unlisted(126, 2, own).await;
    befriend(&mut app, old.key).await;
    let mut talk = old.talk(own).await;
    old.offer(own, unreached.key);
    talk.signal().await;
    talk.heard().await;
    no_word(&mut app).await;
    unreached.refused(&directory, own).await;
    within(app.handle.shutdown()).await;
    let keys = (vec![old.key], old.key);
    assert_eq!(home.keys_of_contact().await, keys);
    assert_eq!(home.offered_to(1).await, Some(unreached.key));
    old.gone().await;
    unreached.gone().await;
}

#[tokio::test]
async fn a_removed_contacts_key_offered_by_another_is_not_admitted() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut removed = Raw::start(&directory, 127, 1, own).await;
    let mut old = Raw::start(&directory, 127, 2, own).await;
    befriend(&mut app, removed.key).await;
    let _first = removed.talk(own).await;
    app.send(Action::ContactRemove {
        address_id: address(1),
        contact_id: contact(1),
    });
    until(
        &mut app,
        |body| matches!(body, EventBody::Contacts(view) if view.contacts.is_empty()),
    )
    .await;
    add(&mut app, 2, code(old.key)).await;
    accept(&mut app, 2).await;
    let talk = old.talk(own).await;
    old.answers.send_replace(Some(false));
    old.offer(own, removed.key);
    talk.signal().await;
    // The acceptance is under way, and then refused.
    old.asked().await;
    removed.refused(&directory, own).await;
    no_word(&mut app).await;
    removed.refused(&directory, own).await;
    within(app.handle.shutdown()).await;
    let model = home.model().await;
    let kept = model.contact(contacts::ContactId::new(2)).expect("saved");
    assert_eq!(kept.keys().keys(), [old.key]);
    old.gone().await;
    removed.gone().await;
}

#[tokio::test]
async fn a_refused_acceptance_is_made_again_and_nothing_is_admitted_before() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 128, 1, own).await;
    let new = Raw::start(&directory, 128, 2, own).await;
    befriend(&mut app, old.key).await;
    let talk = old.talk(own).await;
    old.answers.send_replace(Some(false));
    old.offer(own, new.key);
    talk.signal().await;
    old.asked().await;
    new.refused(&directory, own).await;
    old.answers.send_replace(Some(true));
    talk.signal().await;
    assert_eq!(followed(&mut app).await, followed_first());
    within(app.handle.shutdown()).await;
    assert_eq!(home.keys_of_contact().await.1, new.key);
    assert_eq!(home.offered_to(1).await, None);
    old.gone().await;
    new.gone().await;
}

#[tokio::test]
async fn a_block_while_the_acceptance_is_under_way_does_not_switch() {
    let directory = Directory::default();
    let (home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 129, 1, own).await;
    let new = Raw::start(&directory, 129, 2, own).await;
    befriend(&mut app, old.key).await;
    let talk = old.talk(own).await;
    old.answers.send_replace(None);
    old.offer(own, new.key);
    talk.signal().await;
    old.asked().await;
    app.send(Action::ContactBlock {
        address_id: address(1),
        contact_id: contact(1),
    });
    until(&mut app, |body| {
        matches!(body, EventBody::Contacts(view) if view.contacts.iter()
            .any(|found| found.state == ContactState::Blocked))
    })
    .await;
    old.answers.send_replace(Some(true));
    no_word(&mut app).await;
    new.refused(&directory, own).await;
    within(app.handle.shutdown()).await;
    let keys = (vec![old.key], old.key);
    assert_eq!(home.keys_of_contact().await, keys);
    old.gone().await;
    new.gone().await;
}

/// Leaves a runtime that is down with accepted contact "1", known by `old`, and a saved
/// offer of `target`: what a lost answer or a crash leaves.
async fn left_waiting(home: &Home, old: PeerKey, target: PeerKey) {
    let first = contacts::ContactId::new(1);
    let offered = Offered {
        target,
        asker: state::AddressId::new(1),
    };
    // Saved by hand: an add from the page would dial `old` at once.
    home.edit([
        state::Command::AddContact {
            id: first,
            address: state::AddressId::new(1),
            conversation: ConversationId::new(1),
            name: DisplayName::new("Peer").expect("the name is valid"),
            key: old,
        },
        state::Command::SetTrust {
            contact: first,
            trust: TrustState::Accepted,
        },
        state::Command::SetOffered {
            contact: first,
            offered: Some(offered),
        },
    ])
    .await;
}

#[tokio::test]
async fn a_saved_offer_is_taken_once_the_offered_key_greets() {
    let directory = Directory::default();
    let (home, app, own) = asked(&directory).await;
    within(app.handle.shutdown()).await;
    // Served by nobody: the old key cannot be asked, so the walk alone finds the move.
    let old = key(130, 1);
    let mut new = Raw::start(&directory, 130, 2, own).await;
    left_waiting(&home, old, new.key).await;

    let mut app = home.boot();
    app.send(Action::PageReady);
    let _greeted = new.talk(own).await;
    assert_eq!(followed(&mut app).await, followed_first());
    let mut talk = new.talk(own).await;
    talk.heard().await;
    within(app.handle.shutdown()).await;
    let keys = (vec![new.key], new.key);
    assert_eq!(home.keys_of_contact().await, keys);
    new.gone().await;
}

/// The offered key admits us as soon as the move is offered, so that it opens says nothing.
#[tokio::test]
async fn an_offered_key_that_opens_and_does_not_greet_is_not_taken() {
    let directory = Directory::default();
    let (home, app, own) = asked(&directory).await;
    within(app.handle.shutdown()).await;
    let old = key(132, 1);
    let mut new = Raw::start(&directory, 132, 2, own).await;
    left_waiting(&home, old, new.key).await;

    let mut app = home.boot();
    app.send(Action::PageReady);
    drop(within(new.streams.recv()).await.expect("dialed"));
    no_word(&mut app).await;
    within(app.handle.shutdown()).await;
    assert_eq!(home.keys_of_contact().await, (vec![old], old));
    assert_eq!(home.offered_to(1).await, Some(new.key));
    new.gone().await;
}

/// The old key admits us and drops the stream, as an address does for a contact that has
/// moved away from it.
#[tokio::test]
async fn an_offered_key_is_tried_when_the_current_one_opens_and_never_greets() {
    let directory = Directory::default();
    let (home, app, own) = asked(&directory).await;
    within(app.handle.shutdown()).await;
    let mut old = Raw::start(&directory, 133, 1, own).await;
    let mut new = Raw::start(&directory, 133, 2, own).await;
    // Asked by a stopped address: the old key's "nothing offered" is not of it.
    left_waiting(&home, old.key, new.key).await;
    let asker = state::AddressId::new(9);
    home.edit([
        state::Command::AddAddress {
            id: asker,
            label: DisplayName::new("Asker").expect("valid name"),
            key: key(246, 3),
            key_label: contacts::KeyLabel::new("asker").expect("valid label"),
        },
        state::Command::SetOffered {
            contact: contacts::ContactId::new(1),
            offered: Some(Offered {
                target: new.key,
                asker,
            }),
        },
    ])
    .await;

    let mut app = home.boot();
    app.send(Action::PageReady);
    // Dropped once the runtime has greeted on it, so that its open has ended.
    let stream = within(old.streams.recv()).await.expect("dialed");
    let mut greeted = FrameReader::with_max(stream, MAX_FRAME_BYTES);
    let read = within(greeted.recv_into(&mut Vec::new())).await;
    assert!(matches!(read, Ok(true)), "no greeting: {read:?}");
    drop(greeted);
    let _greeted = new.talk(own).await;
    assert_eq!(followed(&mut app).await, followed_first());
    within(app.handle.shutdown()).await;
    assert_eq!(home.keys_of_contact().await.1, new.key);
    old.gone().await;
    new.gone().await;
}

/// The offered key became another contact's since it was saved.
#[tokio::test]
async fn an_offered_key_that_is_another_contacts_by_now_is_not_dialed() {
    let directory = Directory::default();
    let (home, app, own) = asked(&directory).await;
    within(app.handle.shutdown()).await;
    let old = key(134, 1);
    let mut other = Raw::start(&directory, 134, 2, own).await;
    left_waiting(&home, old, other.key).await;
    // Pending, so that nothing dials it for itself.
    home.edit([state::Command::AddContact {
        id: contacts::ContactId::new(2),
        address: state::AddressId::new(1),
        conversation: ConversationId::new(2),
        name: DisplayName::new("Other").expect("the name is valid"),
        key: other.key,
    }])
    .await;

    let mut app = home.boot();
    app.send(Action::PageReady);
    no_word(&mut app).await;
    assert!(other.streams.try_recv().is_err(), "it was dialed");
    within(app.handle.shutdown()).await;
    other.gone().await;
}

/// The address dials only so many quiet contacts when it opens: this one it does not, and
/// its saved offer is asked about all the same.
#[tokio::test]
async fn a_saved_offer_is_asked_about_when_the_address_opens() {
    const QUIET: u8 = 16;
    let directory = Directory::default();
    let (home, app, own) = asked(&directory).await;
    within(app.handle.shutdown()).await;
    let old = Raw::start(&directory, 135, 1, own).await;
    let new = Raw::start(&directory, 135, 2, own).await;
    let home_address = state::AddressId::new(1);
    let mut commands = Vec::new();
    for number in 1..=QUIET + 1 {
        let id = contacts::ContactId::new(u64::from(number));
        let served = number > QUIET;
        commands.push(state::Command::AddContact {
            id,
            address: home_address,
            conversation: ConversationId::new(u64::from(number)),
            name: DisplayName::new("Peer").expect("the name is valid"),
            key: if served {
                old.key
            } else {
                key(135, 10 + number)
            },
        });
        commands.push(state::Command::SetTrust {
            contact: id,
            trust: TrustState::Accepted,
        });
    }
    let last = contacts::ContactId::new(u64::from(QUIET + 1));
    commands.push(state::Command::SetOffered {
        contact: last,
        offered: Some(Offered {
            target: new.key,
            asker: home_address,
        }),
    });
    home.edit(commands).await;
    old.offer(own, new.key);

    let mut app = home.boot();
    app.send(Action::PageReady);
    let notice = ContactFollowedView {
        address_id: address(1),
        contact_id: contact(u64::from(QUIET + 1)),
        result: FollowResult::Followed,
    };
    assert_eq!(followed(&mut app).await, notice);
    within(app.handle.shutdown()).await;
    let model = home.model().await;
    let moved = model.contact(last).expect("saved");
    assert_eq!(moved.keys().current(), new.key);
    old.gone().await;
    new.gone().await;
}

#[tokio::test]
async fn a_saved_offer_is_not_taken_while_the_old_key_answers_and_does_not_confirm() {
    let directory = Directory::default();
    let (home, app, own) = asked(&directory).await;
    within(app.handle.shutdown()).await;
    let old = Raw::start(&directory, 131, 1, own).await;
    // The offered key would admit us.
    let new = Raw::start(&directory, 131, 2, own).await;
    left_waiting(&home, old.key, new.key).await;

    let mut app = home.boot();
    app.send(Action::PageReady);
    assert_eq!(followed(&mut app).await, failed());
    new.refused(&directory, own).await;
    within(app.handle.shutdown()).await;
    let keys = (vec![old.key], old.key);
    assert_eq!(home.keys_of_contact().await, keys);
    assert_eq!(home.offered_to(1).await, None);
    old.gone().await;
    new.gone().await;
}
