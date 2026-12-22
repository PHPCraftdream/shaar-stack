//! Loopback acceptance for the conversation protocol over the public SDK API.
//!
//! This is a library test so the package's CI library selection runs it.

use std::net::SocketAddr;
use std::time::Duration;

use shaar::identity::Identity;
use shaar::network::NetworkError;
use shaar::startup::facade::{Peer, PeerError, PeerTarget};
use shaar::{AllowList, Framed, OpenedStream, PeerKey, SdkError, Server, ServiceStream};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

use crate::core::DisplayName;
use crate::core::proto::{
    Conversation, ConversationEvent, Dialer, DriverCommand, Frame, MAX_FRAME_BYTES, MessageId,
    MessageText, SessionEnd, TimestampHint, connect_contact, drive,
};

const WAIT: Duration = Duration::from_secs(20);
const CHANNEL: usize = 16;

fn marked_identity(prefix: [u8; 4], tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(&prefix);
    seed[4] = tag;
    Identity::from_seed(seed)
}

fn message_text(value: &str) -> MessageText {
    MessageText::new(value).expect("valid message text")
}

async fn start_peer(
    identity: Identity,
    allow: Vec<PeerKey>,
    accepted: mpsc::Sender<ServiceStream>,
) -> Peer {
    let server = Server::builder(identity)
        .allow(AllowList::new(allow).expect("test allowlist"))
        .bind("127.0.0.1:0".parse().expect("loopback address"))
        .handler(move |_peer: PeerKey, stream: ServiceStream| {
            let accepted = accepted.clone();
            async move {
                let _ = accepted.send(stream).await;
            }
        })
        .build()
        .expect("test Server builds");
    timeout(WAIT, Peer::start(server))
        .await
        .expect("Peer starts in time")
        .expect("Peer starts")
}

fn direct_target(peer: &Peer) -> PeerTarget {
    let address = peer
        .local_addr()
        .expect("a Direct Peer has a bound loopback address");
    PeerTarget::direct(peer.address(), address)
}

#[tokio::test]
async fn two_peers_exchange_hello_multilingual_text_and_resend_without_duplicates() {
    let identity_a = marked_identity(*b"mPoA", 1);
    let identity_b = marked_identity(*b"mPoB", 2);
    let key_a = PeerKey::of(&identity_a);
    let key_b = PeerKey::of(&identity_b);
    let name_a = DisplayName::new("Алиса 🚀").expect("display name A");
    let name_b = DisplayName::new("דנה").expect("display name B");

    let (accepted_a_tx, _accepted_a_rx) = mpsc::channel(CHANNEL);
    let (accepted_b_tx, mut accepted_b_rx) = mpsc::channel(CHANNEL);
    let mut peer_a = start_peer(identity_a.clone(), vec![key_b], accepted_a_tx).await;
    let mut peer_b = start_peer(identity_b.clone(), vec![key_a], accepted_b_tx).await;
    let target_b = direct_target(&peer_b);

    let mut conversation_a = Conversation::new(&identity_a, name_a.clone(), key_b);
    let mut conversation_b = Conversation::new(&identity_b, name_b.clone(), key_a);

    let id_ru = MessageId::from_bytes([0x11; 16]);
    let id_he = MessageId::from_bytes([0x22; 16]);
    let id_emoji = MessageId::from_bytes([0x33; 16]);
    let msg_ru = "Привет, мир";
    let msg_he = "שלום עולם";
    let msg_emoji = "Привет 🚀 שלום 🌟";
    let time_hint = TimestampHint::from_unix_seconds(1_700_000_000);
    conversation_a
        .enqueue_text(id_ru, time_hint, message_text(msg_ru))
        .expect("first queued text fits");
    conversation_a
        .enqueue_text(id_he, time_hint, message_text(msg_he))
        .expect("second queued text fits");
    conversation_a
        .enqueue_text(id_emoji, time_hint, message_text(msg_emoji))
        .expect("third queued text fits");

    // Session 1: A runs the driver; B is driven by hand and withholds every ack.
    let opened = timeout(WAIT, peer_a.connect(target_b))
        .await
        .expect("connect resolves in time")
        .expect("first stream opens");
    let stream_a1 = opened.into_stream();
    let stream_b1 = timeout(WAIT, accepted_b_rx.recv())
        .await
        .expect("accepted stream arrives in time")
        .expect("B's handler delivers the stream");

    let (_a_cmd_tx1, mut a_cmd_rx1) = mpsc::channel(CHANNEL);
    let (a_evt_tx1, mut a_evt_rx1) = mpsc::channel(CHANNEL);
    let a_task1 = tokio::spawn(async move {
        let result = drive(&mut conversation_a, stream_a1, &mut a_cmd_rx1, &a_evt_tx1).await;
        (conversation_a, result)
    });

    let mut framed_b1 = Framed::with_max(stream_b1, MAX_FRAME_BYTES);
    conversation_b.connect().expect("B connects");
    let hello_b = conversation_b.next_outbound().expect("B queues its hello");
    assert!(matches!(&hello_b, Frame::Hello(_)));
    let hello_b_bytes = hello_b.encode().expect("B hello encodes");
    timeout(WAIT, framed_b1.send(&hello_b_bytes))
        .await
        .expect("B hello send is bounded")
        .expect("B hello sends");

    let mut inbound = Vec::new();
    let mut received_b = Vec::new();
    let mut hello_seen_b = None;
    for _ in 0..4 {
        let got = timeout(WAIT, framed_b1.recv_into(&mut inbound))
            .await
            .expect("A's frame arrives in time")
            .expect("A's frame reads");
        assert!(got, "A sends its hello and three texts before B closes");
        let frame = Frame::decode(&inbound)
            .expect("A's frame decodes")
            .expect("A's frame is known");
        match conversation_b.receive(frame).expect("B accepts A's frame") {
            Some(ConversationEvent::PeerHello(hello)) => hello_seen_b = Some(hello),
            Some(ConversationEvent::Text(message)) => received_b.push(message),
            other => panic!("unexpected first-session B event: {other:?}"),
        }
    }
    let hello_a = hello_seen_b.expect("B sees A's hello");
    assert_eq!(hello_a.display_name(), &name_a);
    assert_eq!(hello_a.card().key(), key_a);
    assert!(
        hello_a.card().verify(key_b),
        "A's card verifies for B, its bound receiver"
    );
    assert_eq!(received_b.len(), 3);
    assert_eq!(received_b[0].id(), id_ru);
    assert_eq!(received_b[0].text().as_str(), msg_ru);
    assert_eq!(received_b[1].id(), id_he);
    assert_eq!(received_b[1].text().as_str(), msg_he);
    assert_eq!(received_b[2].id(), id_emoji);
    assert_eq!(received_b[2].text().as_str(), msg_emoji);
    conversation_b
        .mark_read(id_ru)
        .expect("B queues the read receipt");

    let mut stream_b1 = framed_b1.into_inner();
    timeout(WAIT, stream_b1.shutdown())
        .await
        .expect("B shutdown is bounded")
        .expect("B finishes its sending side");
    drop(stream_b1);
    conversation_b.disconnect();
    // B keeps the texts now, so it acknowledges them when A sends them again.
    for id in [id_ru, id_he, id_emoji] {
        conversation_b
            .confirm_stored(id)
            .expect("B stores the text");
    }

    let (mut conversation_a, result_a1) = timeout(WAIT, a_task1)
        .await
        .expect("A's driver task joins in time")
        .expect("A's driver task does not panic");
    assert!(
        matches!(&result_a1, Ok(SessionEnd::Eof)),
        "A must see a clean frame-boundary EOF, not an acknowledgement: {result_a1:?}"
    );
    assert_eq!(
        conversation_a.outbox_len(),
        3,
        "no acknowledgement arrived in the first session"
    );
    let hello_b_seen = match timeout(WAIT, a_evt_rx1.recv())
        .await
        .expect("A's first-session event arrives in time")
    {
        Some(ConversationEvent::PeerHello(hello)) => hello,
        Some(other) => panic!("unexpected first-session A event: {other:?}"),
        None => panic!("A's event channel closed before the peer hello"),
    };
    assert_eq!(hello_b_seen.display_name(), &name_b);
    assert_eq!(hello_b_seen.card().key(), key_b);
    assert!(hello_b_seen.card().verify(key_a));

    // Session 2: both drivers reconnect; A resends, B de-duplicates and acks.
    let opened2 = timeout(WAIT, peer_a.connect(target_b))
        .await
        .expect("reconnect resolves in time")
        .expect("second stream opens");
    let stream_a2 = opened2.into_stream();
    let stream_b2 = timeout(WAIT, accepted_b_rx.recv())
        .await
        .expect("second accepted stream arrives in time")
        .expect("B's handler delivers the second stream");

    let (_a_cmd_tx2, mut a_cmd_rx2) = mpsc::channel(CHANNEL);
    let (b_cmd_tx2, mut b_cmd_rx2) = mpsc::channel(CHANNEL);
    let (a_evt_tx2, mut a_evt_rx2) = mpsc::channel(CHANNEL);
    let (b_evt_tx2, mut b_evt_rx2) = mpsc::channel(CHANNEL);
    let a_task2 = tokio::spawn(async move {
        let result = drive(&mut conversation_a, stream_a2, &mut a_cmd_rx2, &a_evt_tx2).await;
        (conversation_a, result)
    });
    let b_task2 = tokio::spawn(async move {
        let result = drive(&mut conversation_b, stream_b2, &mut b_cmd_rx2, &b_evt_tx2).await;
        (conversation_b, result)
    });

    let mut a_peer_hello = false;
    let mut a_received = 0usize;
    let mut a_read = false;
    while !a_peer_hello || a_received < 3 || !a_read {
        let event = timeout(WAIT, a_evt_rx2.recv())
            .await
            .expect("A's second-session event arrives in bounded time")
            .expect("A's event channel stays open");
        match event {
            ConversationEvent::PeerHello(hello) => {
                assert_eq!(hello.display_name(), &name_b);
                assert_eq!(hello.card().key(), key_b);
                assert!(hello.card().verify(key_a));
                a_peer_hello = true;
            }
            ConversationEvent::Received(message_id) => {
                assert!(
                    [id_ru, id_he, id_emoji].contains(&message_id),
                    "unexpected acknowledgement id"
                );
                a_received += 1;
            }
            ConversationEvent::Read(message_id) => {
                assert_eq!(message_id, id_ru);
                assert!(!a_read, "the Read ack is reported once");
                a_read = true;
            }
            ConversationEvent::Text(_) => panic!("A received an unexpected text"),
            ConversationEvent::PeerBye => panic!("A received an unexpected Bye"),
            ConversationEvent::KeyChange => panic!("A received an unexpected KeyChange"),
            ConversationEvent::NotQueued { .. } => panic!("A command was refused unexpectedly"),
        }
    }

    let b_hello = timeout(WAIT, b_evt_rx2.recv())
        .await
        .expect("B's second-session hello event arrives in bounded time")
        .expect("B's event channel stays open");
    let ConversationEvent::PeerHello(b_hello) = b_hello else {
        panic!("B's first second-session event must be the peer hello");
    };
    assert_eq!(b_hello.display_name(), &name_a);
    assert_eq!(b_hello.card().key(), key_a);
    assert!(b_hello.card().verify(key_b));

    timeout(WAIT, b_cmd_tx2.send(DriverCommand::Bye))
        .await
        .expect("Bye command send is bounded")
        .expect("B's command channel is open");
    let (conversation_b, result_b2) = timeout(WAIT, b_task2)
        .await
        .expect("B's driver task joins in time")
        .expect("B's driver task does not panic");
    assert!(
        matches!(&result_b2, Ok(SessionEnd::Closed)),
        "B finished with Closed: {result_b2:?}"
    );
    let (conversation_a, result_a2) = timeout(WAIT, a_task2)
        .await
        .expect("A's driver task joins in time")
        .expect("A's driver task does not panic");
    assert!(
        matches!(&result_a2, Ok(SessionEnd::PeerBye)),
        "A finished with PeerBye: {result_a2:?}"
    );
    assert_eq!(conversation_a.outbox_len(), 0);
    assert_eq!(conversation_a.outbox_bytes(), 0);
    assert_eq!(conversation_b.outbox_len(), 0);

    while let Ok(event) = a_evt_rx2.try_recv() {
        assert!(
            matches!(&event, ConversationEvent::PeerBye),
            "no duplicate or late A event after convergence: {event:?}"
        );
    }
    if let Ok(event) = b_evt_rx2.try_recv() {
        panic!("B received a duplicate text or unexpected event: {event:?}");
    }
    drop(conversation_b);

    peer_a.request_stop();
    peer_b.request_stop();
    timeout(WAIT, peer_a.wait())
        .await
        .expect("A Peer joins in time")
        .expect("A Peer joins cleanly");
    timeout(WAIT, peer_b.wait())
        .await
        .expect("B Peer joins in time")
        .expect("B Peer joins cleanly");
}

/// Direct targets behind the [`Dialer`]: by-key targets need a composed Peer.
struct ByAddress<'a> {
    peer: &'a Peer,
    addresses: [(PeerKey, SocketAddr); 2],
}

impl Dialer for ByAddress<'_> {
    type Stream = OpenedStream;

    async fn open(&self, key: PeerKey) -> Result<OpenedStream, SdkError> {
        let (_, address) = self
            .addresses
            .iter()
            .find(|(known, _)| *known == key)
            .expect("a dialed key has an address");
        self.peer.connect(PeerTarget::direct(key, *address)).await
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        self.peer.forget(key).await.map(|_| ())
    }
}

#[tokio::test]
async fn a_contact_with_a_dead_first_key_is_reached_by_the_second_and_gets_the_queued_text() {
    let identity_a = marked_identity(*b"mPoC", 3);
    let identity_b = marked_identity(*b"mPoD", 4);
    let key_a = PeerKey::of(&identity_a);
    let key_b = PeerKey::of(&identity_b);
    // Nobody holds this key: its address answers with another one.
    let dead = PeerKey::of(&marked_identity(*b"mPoE", 5));
    let name_a = DisplayName::new("Ada").expect("display name A");
    let name_b = DisplayName::new("Dana").expect("display name B");

    let (accepted_a_tx, _accepted_a_rx) = mpsc::channel(CHANNEL);
    let (accepted_b_tx, mut accepted_b_rx) = mpsc::channel(CHANNEL);
    let mut peer_a = start_peer(identity_a.clone(), vec![key_b], accepted_a_tx).await;
    let mut peer_b = start_peer(identity_b.clone(), vec![key_a], accepted_b_tx).await;
    let address_b = peer_b
        .local_addr()
        .expect("a Direct Peer has a bound loopback address");

    let mut conversation_a = Conversation::new(&identity_a, name_a, dead);
    let mut conversation_b = Conversation::new(&identity_b, name_b, key_a);
    let id = MessageId::from_bytes([0x44; 16]);
    let time_hint = TimestampHint::from_unix_seconds(1_700_000_000);
    conversation_a
        .enqueue_text(id, time_hint, message_text("queued before the walk"))
        .expect("the queued text fits");

    let dialer = ByAddress {
        peer: &peer_a,
        addresses: [(dead, address_b), (key_b, address_b)],
    };
    let (_keep, stop) = oneshot::channel();
    // The dead dial may spend the Client's three attempts.
    let connected = timeout(WAIT * 3, connect_contact(&dialer, &[dead, key_b], stop))
        .await
        .expect("the walk ends in time")
        .expect("the second key answers");
    assert_eq!(connected.key, key_b);
    assert_eq!(connected.failed.len(), 1);
    assert_eq!(connected.failed[0].key, dead);
    assert!(
        matches!(
            connected.failed[0].error,
            SdkError::Peer(PeerError::PeerDown) | SdkError::Network(NetworkError::PeerMismatch)
        ),
        "unexpected failure of the dead key: {}",
        connected.failed[0].error
    );
    let stream_a = connected.stream.into_stream();
    let stream_b = timeout(WAIT, accepted_b_rx.recv())
        .await
        .expect("accepted stream arrives in time")
        .expect("B's handler delivers the stream");

    conversation_a
        .retarget(&identity_a, connected.key)
        .expect("the conversation is offline");
    let (a_cmd_tx, mut a_cmd_rx) = mpsc::channel(CHANNEL);
    let (b_cmd_tx, mut b_cmd_rx) = mpsc::channel(CHANNEL);
    let (a_evt_tx, mut a_evt_rx) = mpsc::channel(CHANNEL);
    let (b_evt_tx, mut b_evt_rx) = mpsc::channel(CHANNEL);
    let a_task = tokio::spawn(async move {
        let result = drive(&mut conversation_a, stream_a, &mut a_cmd_rx, &a_evt_tx).await;
        (conversation_a, result)
    });
    let b_task = tokio::spawn(async move {
        drive(&mut conversation_b, stream_b, &mut b_cmd_rx, &b_evt_tx).await
    });

    for expected_text in [false, true] {
        let event = timeout(WAIT, b_evt_rx.recv())
            .await
            .expect("B's event arrives in time")
            .expect("B's event channel stays open");
        match event {
            ConversationEvent::PeerHello(hello) if !expected_text => {
                assert!(hello.card().verify(key_b));
            }
            ConversationEvent::Text(message) if expected_text => {
                assert_eq!(message.id(), id);
                assert_eq!(message.text().as_str(), "queued before the walk");
                timeout(WAIT, b_cmd_tx.send(DriverCommand::Stored(message.id())))
                    .await
                    .expect("the command send is bounded")
                    .expect("B's command channel is open");
            }
            other => panic!("unexpected B event: {other:?}"),
        }
    }
    for expected_ack in [false, true] {
        let event = timeout(WAIT, a_evt_rx.recv())
            .await
            .expect("A's event arrives in time")
            .expect("A's event channel stays open");
        match event {
            ConversationEvent::PeerHello(hello) if !expected_ack => {
                assert_eq!(hello.card().key(), key_b);
            }
            ConversationEvent::Received(received) if expected_ack => assert_eq!(received, id),
            other => panic!("unexpected A event: {other:?}"),
        }
    }

    timeout(WAIT, a_cmd_tx.send(DriverCommand::Bye))
        .await
        .expect("Bye command send is bounded")
        .expect("A's command channel is open");
    let (conversation_a, result_a) = timeout(WAIT, a_task)
        .await
        .expect("A's driver task joins in time")
        .expect("A's driver task does not panic");
    assert!(
        matches!(&result_a, Ok(SessionEnd::Closed)),
        "A finished with Closed: {result_a:?}"
    );
    assert_eq!(conversation_a.outbox_len(), 0);
    let result_b = timeout(WAIT, b_task)
        .await
        .expect("B's driver task joins in time")
        .expect("B's driver task does not panic");
    assert!(
        matches!(&result_b, Ok(SessionEnd::PeerBye)),
        "B finished with PeerBye: {result_b:?}"
    );

    peer_a.request_stop();
    peer_b.request_stop();
    timeout(WAIT, peer_a.wait())
        .await
        .expect("A Peer joins in time")
        .expect("A Peer joins cleanly");
    timeout(WAIT, peer_b.wait())
        .await
        .expect("B Peer joins in time")
        .expect("B Peer joins cleanly");
}
