//! The changing side driven by hand: a raw SDK Server under each of its keys, which the
//! runtime dials, and a conversation of the case on the stream it admits.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use shaar::identity::Identity;
use shaar::{AllowList, Peer, PeerKey, RotationOffer, Server, ServiceStream};
use tokio::sync::mpsc;

use super::super::{App, identity, key, within};
use super::follow::{Home, accept, add, address, contact, followed, followed_first, served, until};
use crate::bridge::{
    Action, AddressState, ContactFollowedView, EventBody, FollowResult, ShareCodeText,
};
use crate::core::DisplayName;
use crate::core::contacts::{self, TrustState};
use crate::core::proto::{
    Conversation, ConversationEvent, DriverCommand, MessageId, MessageText, TimestampHint, drive,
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
}

impl Raw {
    async fn start(directory: &Directory, case: u8, index: u8, admits: PeerKey) -> Self {
        let (sender, streams) = mpsc::unbounded_channel();
        let server = Server::builder(identity(case, index))
            .allow(AllowList::new([admits]).expect("the list is valid"))
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .rotation_confirm(|_: PeerKey, _: RotationOffer| std::future::ready(true))
            .handler(move |_: PeerKey, stream: ServiceStream| {
                let _ = sender.send(stream);
                std::future::ready(())
            })
            .build()
            .expect("the Server builds");
        let peer = within(Peer::start(server)).await.expect("the Peer starts");
        let key = key(case, index);
        directory.insert(key, peer.local_addr().expect("a bound address"));
        Self {
            identity: identity(case, index),
            key,
            peer,
            streams,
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
    within(new.streams.recv())
        .await
        .expect("the new key is dialed");
    within(app.handle.shutdown()).await;
    let keys = (vec![old.key, new.key], new.key);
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
