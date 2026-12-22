use std::time::Duration;

use shaar::identity::Identity;
use shaar::{FrameError, FrameReader, FrameWriter, Framed, PeerKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::core::DisplayName;
use crate::core::proto::{
    Conversation, ConversationError, ConversationEvent, ConversationState, DriverCommand,
    DriverError, Frame, Hello, IdentityCard, LEAVE_BOUND, MAX_FRAME_BYTES, MessageId, MessageText,
    SessionEnd, TextMessage, TimestampHint, drive,
};

const WAIT: Duration = Duration::from_secs(20);
const CHANNEL: usize = 16;
const FULL_MESSAGES: usize = 128;
const LONG_BYTES: usize = 8192;

fn identity(prefix: [u8; 4], tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(&prefix);
    seed[4] = tag;
    Identity::from_seed(seed)
}

fn display(name: &str) -> DisplayName {
    DisplayName::new(name).expect("valid display name")
}

fn text(value: &str) -> MessageText {
    MessageText::new(value).expect("valid message text")
}

fn id(n: u16) -> MessageId {
    let mut bytes = [0u8; 16];
    bytes[..2].copy_from_slice(&n.to_be_bytes());
    MessageId::from_bytes(bytes)
}

fn time() -> TimestampHint {
    TimestampHint::from_unix_seconds(1)
}

fn long_text(marker: u8, index: usize) -> String {
    let marker = char::from(marker);
    let mut value = format!("{marker}{index:03}");
    value.push_str(&"x".repeat(LONG_BYTES - value.len()));
    value
}

/// Both sides fill their 1 MiB outbox before the start. The old driver awaited
/// `framed.send` inside its select arm, so it stopped reading while writing;
/// with a 1024-byte duplex buffer each side blocked after 1024 bytes of its
/// first 8192-byte frame while the peer was also blocked writing, and the test
/// would hang until its timeout. The full-duplex driver reads and writes in the
/// same `select!` and completes.
#[tokio::test]
async fn full_duplex_drivers_finish_a_full_outbox_over_a_tiny_duplex_buffer() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrA", 1);
        let id_b = identity(*b"pDrB", 2);
        let key_a = PeerKey::of(&id_a);
        let key_b = PeerKey::of(&id_b);
        let mut a = Conversation::new(&id_a, display("Алиса"), key_b);
        let mut b = Conversation::new(&id_b, display("דנה"), key_a);
        for n in 0..FULL_MESSAGES {
            let n16 = u16::try_from(n).expect("index fits");
            a.enqueue_text(id(n16), time(), text(&long_text(b'A', n)))
                .expect("A outbox fits exactly 1 MiB");
            b.enqueue_text(id(n16), time(), text(&long_text(b'B', n)))
                .expect("B outbox fits exactly 1 MiB");
        }
        assert_eq!(a.outbox_len(), FULL_MESSAGES);
        assert_eq!(b.outbox_len(), FULL_MESSAGES);
        assert_eq!(a.outbox_bytes(), LONG_BYTES * FULL_MESSAGES);
        assert_eq!(a.outbox_bytes(), 1024 * 1024);

        let (stream_a, stream_b) = tokio::io::duplex(1024);
        let (a_cmd_tx, mut a_cmd_rx) = mpsc::channel(CHANNEL);
        let (b_cmd_tx, mut b_cmd_rx) = mpsc::channel(CHANNEL);
        let (a_evt_tx, mut a_evt_rx) = mpsc::channel(CHANNEL);
        let (b_evt_tx, mut b_evt_rx) = mpsc::channel(CHANNEL);
        let a_task = tokio::spawn(async move {
            let result = drive(&mut a, stream_a, &mut a_cmd_rx, &a_evt_tx).await;
            (a, result)
        });
        let b_task = tokio::spawn(async move {
            let result = drive(&mut b, stream_b, &mut b_cmd_rx, &b_evt_tx).await;
            (b, result)
        });

        let mut a_hello = false;
        let mut b_hello = false;
        let mut a_texts = 0usize;
        let mut b_texts = 0usize;
        let mut a_acks = 0usize;
        let mut b_acks = 0usize;
        while !a_hello
            || !b_hello
            || a_texts < FULL_MESSAGES
            || b_texts < FULL_MESSAGES
            || a_acks < FULL_MESSAGES
            || b_acks < FULL_MESSAGES
        {
            tokio::select! {
                event = a_evt_rx.recv() => {
                    let event = event.expect("A event channel stays open");
                    match event {
                        ConversationEvent::PeerHello(hello) => {
                            assert_eq!(hello.display_name().as_str(), "דנה");
                            assert_eq!(hello.card().key(), key_b);
                            assert!(hello.card().verify(key_a));
                            assert!(!a_hello, "one peer hello per session");
                            a_hello = true;
                        }
                        ConversationEvent::Text(message) => {
                            let index = a_texts;
                            let n = u16::try_from(index).expect("index fits");
                            let expected = long_text(b'B', index);
                            assert_eq!(message.id(), id(n));
                            assert_eq!(message.text().as_str(), expected.as_str());
                            a_texts += 1;
                            a_cmd_tx
                                .send(DriverCommand::Stored(message.id()))
                                .await
                                .expect("the command channel stays open");
                        }
                        ConversationEvent::Received(message_id) => {
                            let n = u16::try_from(a_acks).expect("index fits");
                            assert_eq!(message_id, id(n));
                            a_acks += 1;
                        }
                        ConversationEvent::Read(_) => panic!("unexpected Read"),
                        ConversationEvent::PeerBye => panic!("unexpected PeerBye"),
                        ConversationEvent::KeyChange => panic!("unexpected KeyChange"),
                        ConversationEvent::NotQueued { .. } => panic!("unexpected NotQueued"),
                    }
                }
                event = b_evt_rx.recv() => {
                    let event = event.expect("B event channel stays open");
                    match event {
                        ConversationEvent::PeerHello(hello) => {
                            assert_eq!(hello.display_name().as_str(), "Алиса");
                            assert_eq!(hello.card().key(), key_a);
                            assert!(hello.card().verify(key_b));
                            assert!(!b_hello, "one peer hello per session");
                            b_hello = true;
                        }
                        ConversationEvent::Text(message) => {
                            let index = b_texts;
                            let n = u16::try_from(index).expect("index fits");
                            let expected = long_text(b'A', index);
                            assert_eq!(message.id(), id(n));
                            assert_eq!(message.text().as_str(), expected.as_str());
                            b_texts += 1;
                            b_cmd_tx
                                .send(DriverCommand::Stored(message.id()))
                                .await
                                .expect("the command channel stays open");
                        }
                        ConversationEvent::Received(message_id) => {
                            let n = u16::try_from(b_acks).expect("index fits");
                            assert_eq!(message_id, id(n));
                            b_acks += 1;
                        }
                        ConversationEvent::Read(_) => panic!("unexpected Read"),
                        ConversationEvent::PeerBye => panic!("unexpected PeerBye"),
                        ConversationEvent::KeyChange => panic!("unexpected KeyChange"),
                        ConversationEvent::NotQueued { .. } => panic!("unexpected NotQueued"),
                    }
                }
            }
        }

        a_cmd_tx
            .send(DriverCommand::Disconnect)
            .await
            .expect("A command channel stays open");
        let (a, result_a) = a_task.await.expect("A driver task does not panic");
        let (b, result_b) = b_task.await.expect("B driver task does not panic");
        assert!(
            matches!(&result_a, Ok(SessionEnd::Disconnected)),
            "A ended with Disconnected: {result_a:?}"
        );
        assert!(
            matches!(&result_b, Ok(SessionEnd::Eof)),
            "B saw the end of A's stream: {result_b:?}"
        );
        assert_eq!(a.outbox_len(), 0);
        assert_eq!(b.outbox_len(), 0);
        assert_eq!(a.outbox_bytes(), 0);
        assert_eq!(b.outbox_bytes(), 0);
        if let Ok(event) = a_evt_rx.try_recv() {
            panic!("unexpected late A event: {event:?}");
        }
        if let Ok(event) = b_evt_rx.try_recv() {
            panic!("unexpected late B event: {event:?}");
        }
    })
    .await
    .expect("full-duplex exchange finishes inside the timeout");
}

#[tokio::test]
async fn refused_commands_are_reported_and_the_session_keeps_delivering() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrC", 3);
        let id_b = identity(*b"pDrD", 4);
        let key_a = PeerKey::of(&id_a);
        let key_b = PeerKey::of(&id_b);
        let mut a = Conversation::new(&id_a, display("Ada"), key_b);
        for n in 0..256usize {
            let n16 = u16::try_from(n).expect("index fits");
            a.enqueue_text(id(n16), time(), text("m"))
                .expect("count bound not exceeded");
        }
        assert_eq!(a.outbox_len(), 256);

        let (stream_a, stream_b) = tokio::io::duplex(1024);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(CHANNEL);
        let (evt_tx, mut evt_rx) = mpsc::channel(CHANNEL);
        let task = tokio::spawn(async move {
            let result = drive(&mut a, stream_a, &mut cmd_rx, &evt_tx).await;
            (a, result)
        });
        cmd_tx
            .send(DriverCommand::Text {
                id: id(256),
                time: time(),
                text: text("overflow"),
            })
            .await
            .expect("command channel stays open");
        cmd_tx
            .send(DriverCommand::Text {
                id: id(0),
                time: time(),
                text: text("duplicate"),
            })
            .await
            .expect("command channel stays open");
        cmd_tx
            .send(DriverCommand::MarkRead(id(999)))
            .await
            .expect("command channel stays open");
        cmd_tx
            .send(DriverCommand::Stored(id(998)))
            .await
            .expect("command channel stays open");

        let mut refused = Vec::new();
        for _ in 0..4 {
            let event = evt_rx.recv().await.expect("event channel stays open");
            let (message_id, error) = match event {
                ConversationEvent::NotQueued { id, error } => (id, error),
                other => panic!("expected NotQueued, got {other:?}"),
            };
            refused.push((message_id, error));
        }
        assert_eq!(
            refused,
            vec![
                (id(256), ConversationError::Backpressure),
                (id(0), ConversationError::DuplicateMessageId),
                (id(999), ConversationError::UnknownMessage),
                (id(998), ConversationError::UnknownMessage),
            ]
        );

        let mut framed_b = Framed::with_max(stream_b, MAX_FRAME_BYTES);
        let mut inbound = Vec::new();
        let got = timeout(WAIT, framed_b.recv_into(&mut inbound))
            .await
            .expect("hello frame arrives in time")
            .expect("hello frame reads");
        assert!(got);
        let hello_frame = Frame::decode(&inbound)
            .expect("hello decodes")
            .expect("hello known");
        let Frame::Hello(hello) = hello_frame else {
            panic!("expected Hello first");
        };
        assert_eq!(hello.display_name().as_str(), "Ada");
        assert_eq!(hello.card().key(), key_a);
        assert!(hello.card().verify(key_b));
        assert!(!hello.card().verify(key_a));

        for index in 0..256usize {
            let got = timeout(WAIT, framed_b.recv_into(&mut inbound))
                .await
                .expect("text frame arrives in time")
                .expect("text frame reads");
            assert!(got, "the session keeps delivering after refused commands");
            let frame = Frame::decode(&inbound)
                .expect("text decodes")
                .expect("text known");
            let Frame::Text(message) = frame else {
                panic!("expected Text at index {index}");
            };
            assert_eq!(message.id(), id(u16::try_from(index).expect("index fits")));
            assert_eq!(message.text().as_str(), "m");
        }

        cmd_tx
            .send(DriverCommand::Disconnect)
            .await
            .expect("command channel stays open");
        let (a, result) = task.await.expect("driver task does not panic");
        assert!(
            matches!(&result, Ok(SessionEnd::Disconnected)),
            "driver ended with Disconnected: {result:?}"
        );
        assert_eq!(a.outbox_len(), 256, "no acknowledgement arrived");
        if let Ok(event) = evt_rx.try_recv() {
            panic!("unexpected late event: {event:?}");
        }
    })
    .await
    .expect("refused-command session finishes inside the timeout");
}

/// The peer does not read, so our Bye waits behind a long text; the frames the peer
/// sends meanwhile are dropped and do not turn the ordinary end into an error.
#[tokio::test]
async fn bye_with_peer_frames_in_flight_ends_closed() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrE", 5);
        let id_b = identity(*b"pDrF", 6);
        let mut a = Conversation::new(&id_a, display("Ada"), PeerKey::of(&id_b));
        a.enqueue_text(id(0), time(), text(&long_text(b'A', 0)))
            .expect("one text fits");

        let (stream_a, stream_b) = tokio::io::duplex(1024);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(CHANNEL);
        let (evt_tx, mut evt_rx) = mpsc::channel(CHANNEL);
        let task = tokio::spawn(async move {
            let result = drive(&mut a, stream_a, &mut cmd_rx, &evt_tx).await;
            (a, result)
        });
        let (read_b, write_b) = tokio::io::split(stream_b);
        let mut writer = FrameWriter::with_max(write_b, MAX_FRAME_BYTES);
        let card = IdentityCard::new(&id_b, PeerKey::of(&id_a));
        let hello = Frame::Hello(Hello::new(display("Bob"), card));
        writer
            .send(&hello.encode().expect("hello encodes"))
            .await
            .expect("hello is written");
        assert!(matches!(
            evt_rx.recv().await,
            Some(ConversationEvent::PeerHello(_))
        ));

        // Once the whole Hello is here, the long text already holds the writer.
        let mut reader = FrameReader::with_max(read_b, MAX_FRAME_BYTES);
        let mut inbound = Vec::new();
        assert!(reader.recv_into(&mut inbound).await.expect("A's hello"));
        cmd_tx
            .send(DriverCommand::Bye)
            .await
            .expect("command channel stays open");
        while cmd_tx.capacity() < CHANNEL {
            tokio::task::yield_now().await;
        }
        for index in 0..3 {
            let message = TextMessage::new(
                id(u16::try_from(index).expect("index fits")),
                time(),
                text(&long_text(b'B', index)),
            );
            writer
                .send(&Frame::Text(message).encode().expect("text encodes"))
                .await
                .expect("the leaving side still reads");
        }

        let mut last = None;
        while reader.recv_into(&mut inbound).await.expect("whole frames") {
            last = Frame::decode(&inbound).expect("frame decodes");
        }
        assert_eq!(last, Some(Frame::Bye));
        let (_, result) = task.await.expect("driver task does not panic");
        assert!(
            matches!(&result, Ok(SessionEnd::Closed)),
            "driver ended with Closed: {result:?}"
        );
        assert!(evt_rx.recv().await.is_none(), "no event after Bye");
    })
    .await
    .expect("the leaving session finishes inside the timeout");
}

/// A written Bye may still be on its way, and the caller closes the connection once the
/// driver returns: it returns only when the peer, having read the Bye, ends its side.
#[tokio::test]
async fn a_bye_is_waited_for_until_the_peer_ends_its_side() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrO", 15);
        let id_b = identity(*b"pDrP", 16);
        let mut a = Conversation::new(&id_a, display("Ada"), PeerKey::of(&id_b));
        let (stream_a, stream_b) = tokio::io::duplex(1024);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(CHANNEL);
        let (evt_tx, _evt_rx) = mpsc::channel(CHANNEL);
        let task = tokio::spawn(async move {
            let result = drive(&mut a, stream_a, &mut cmd_rx, &evt_tx).await;
            (a, result)
        });
        let mut reader = FrameReader::with_max(stream_b, MAX_FRAME_BYTES);
        let mut inbound = Vec::new();
        assert!(reader.recv_into(&mut inbound).await.expect("A's hello"));
        cmd_tx
            .send(DriverCommand::Bye)
            .await
            .expect("command channel stays open");
        assert!(reader.recv_into(&mut inbound).await.expect("the Bye"));
        assert_eq!(Frame::decode(&inbound), Ok(Some(Frame::Bye)));
        let more = reader.recv_into(&mut inbound).await.expect("a clean end");
        assert!(!more, "A has ended its side");
        assert!(!task.is_finished(), "B has not ended its side");

        drop(reader);
        let (_, result) = task.await.expect("driver task does not panic");
        assert!(matches!(&result, Ok(SessionEnd::Closed)), "{result:?}");
    })
    .await
    .expect("the leaving session ends with the peer's side");
}

/// The stream ends at every byte of the peer's Hello: inside the frame it is `Truncated`,
/// and the conversation connects again with its outbox.
#[tokio::test]
async fn a_stream_cut_inside_a_frame_leaves_the_conversation_reconnectable() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrG", 7);
        let id_b = identity(*b"pDrH", 8);
        let mut a = Conversation::new(&id_a, display("Ada"), PeerKey::of(&id_b));
        a.enqueue_text(id(0), time(), text("kept"))
            .expect("one text fits");
        let card = IdentityCard::new(&id_b, PeerKey::of(&id_a));
        let hello = Frame::Hello(Hello::new(display("Bob"), card))
            .encode()
            .expect("hello encodes");
        let length = u32::try_from(hello.len()).expect("length fits");
        let mut wire = length.to_be_bytes().to_vec();
        wire.extend_from_slice(&hello);
        for cut in 0..wire.len() {
            let (stream_a, mut stream_b) = tokio::io::duplex(1024);
            stream_b
                .write_all(&wire[..cut])
                .await
                .expect("the cut frame fits the buffer");
            stream_b.shutdown().await.expect("the peer ends its side");
            let (_cmd_tx, mut cmd_rx) = mpsc::channel(CHANNEL);
            let (evt_tx, _evt_rx) = mpsc::channel(CHANNEL);
            let result = drive(&mut a, stream_a, &mut cmd_rx, &evt_tx).await;
            if cut == 0 {
                assert!(matches!(&result, Ok(SessionEnd::Eof)), "{result:?}");
            } else {
                assert!(
                    matches!(&result, Err(DriverError::Framed(FrameError::Truncated))),
                    "cut {cut}: {result:?}"
                );
            }
            assert_eq!(a.state(), ConversationState::Offline);
            assert_eq!(a.outbox_len(), 1);
        }
    })
    .await
    .expect("every cut session ends");
}

/// The application takes no events: reading pauses, but Disconnect still works and no text
/// is acknowledged that did not reach the channel.
#[tokio::test]
async fn a_full_event_channel_does_not_block_commands_or_lose_a_text() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrI", 9);
        let id_b = identity(*b"pDrJ", 10);
        let mut a = Conversation::new(&id_a, display("Ada"), PeerKey::of(&id_b));
        let (stream_a, stream_b) = tokio::io::duplex(1024);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(CHANNEL);
        let (evt_tx, mut evt_rx) = mpsc::channel(2);
        let task = tokio::spawn(async move {
            let result = drive(&mut a, stream_a, &mut cmd_rx, &evt_tx).await;
            (a, result)
        });
        let (read_b, write_b) = tokio::io::split(stream_b);
        let mut writer = FrameWriter::with_max(write_b, MAX_FRAME_BYTES);
        let card = IdentityCard::new(&id_b, PeerKey::of(&id_a));
        let mut frames = vec![Frame::Hello(Hello::new(display("Bob"), card))];
        for n in 0..3 {
            frames.push(Frame::Text(TextMessage::new(id(n), time(), text("m"))));
        }
        for frame in &frames {
            writer
                .send(&frame.encode().expect("frame encodes"))
                .await
                .expect("the frames fit the buffer");
        }
        // Only a text that reached the channel can be named as stored.
        while evt_rx.len() < 2 {
            tokio::task::yield_now().await;
        }
        cmd_tx
            .send(DriverCommand::Stored(id(0)))
            .await
            .expect("command channel stays open");
        let mut reader = FrameReader::with_max(read_b, MAX_FRAME_BYTES);
        let mut inbound = Vec::new();
        for expected_ack in [false, true] {
            assert!(reader.recv_into(&mut inbound).await.expect("whole frame"));
            let frame = Frame::decode(&inbound).expect("frame decodes");
            assert_eq!(frame == Some(Frame::Received(id(0))), expected_ack);
        }

        cmd_tx
            .send(DriverCommand::Disconnect)
            .await
            .expect("command channel stays open");
        let (_, result) = task.await.expect("driver task does not panic");
        assert!(
            matches!(&result, Ok(SessionEnd::Disconnected)),
            "{result:?}"
        );
        assert!(
            !reader.recv_into(&mut inbound).await.expect("clean end"),
            "the texts without a place are not acknowledged"
        );
        assert!(matches!(
            evt_rx.recv().await,
            Some(ConversationEvent::PeerHello(_))
        ));
        assert!(matches!(
            evt_rx.recv().await,
            Some(ConversationEvent::Text(message)) if message.id() == id(0)
        ));
        assert!(evt_rx.recv().await.is_none());
    })
    .await
    .expect("the session ends while events wait");
}

/// Real time: the peer never reads, so only the bound ends the session.
#[tokio::test]
async fn bye_to_a_stalled_peer_is_bounded() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrK", 11);
        let id_b = identity(*b"pDrL", 12);
        let mut a = Conversation::new(&id_a, display("Ada"), PeerKey::of(&id_b));
        a.enqueue_text(id(0), time(), text(&long_text(b'A', 0)))
            .expect("one text fits");
        let (stream_a, _stalled) = tokio::io::duplex(1024);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(CHANNEL);
        let (evt_tx, _evt_rx) = mpsc::channel(CHANNEL);
        let started = tokio::time::Instant::now();
        let (result, ()) = tokio::join!(drive(&mut a, stream_a, &mut cmd_rx, &evt_tx), async {
            // Lets the long text take the writer first.
            tokio::task::yield_now().await;
            cmd_tx
                .send(DriverCommand::Bye)
                .await
                .expect("command channel stays open");
        });
        assert!(matches!(&result, Ok(SessionEnd::Closed)), "{result:?}");
        assert!(started.elapsed() >= LEAVE_BOUND);
        assert_eq!(a.state(), ConversationState::Offline);
        assert_eq!(a.outbox_len(), 1, "the unacknowledged text is kept");
    })
    .await
    .expect("the bound ends the session");
}

/// Writing fails while we are leaving and the other direction stays silent: the peer is
/// gone, so the session ends Closed and not with the write error.
#[tokio::test]
async fn a_write_error_while_leaving_ends_closed() {
    timeout(WAIT, async {
        let id_a = identity(*b"pDrM", 13);
        let id_b = identity(*b"pDrN", 14);
        let mut a = Conversation::new(&id_a, display("Ada"), PeerKey::of(&id_b));
        a.enqueue_text(id(0), time(), text(&long_text(b'A', 0)))
            .expect("one text fits");
        // Two one-way pipes: reading stays pending while writing can break.
        let (_silent, from_peer) = tokio::io::duplex(64);
        let (to_peer, mut peer) = tokio::io::duplex(1024);
        let stream = tokio::io::join(from_peer, to_peer);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(CHANNEL);
        let (evt_tx, _evt_rx) = mpsc::channel(CHANNEL);
        let (result, ()) = tokio::join!(drive(&mut a, stream, &mut cmd_rx, &evt_tx), async {
            let mut length = [0u8; 4];
            peer.read_exact(&mut length).await.expect("hello length");
            let mut hello = vec![0; u32::from_be_bytes(length) as usize];
            peer.read_exact(&mut hello).await.expect("hello");
            // The head of the long text: the writer holds it now.
            peer.read_exact(&mut length).await.expect("text length");
            cmd_tx
                .send(DriverCommand::Bye)
                .await
                .expect("command channel stays open");
            while cmd_tx.capacity() < CHANNEL {
                tokio::task::yield_now().await;
            }
            drop(peer);
        });
        assert!(matches!(&result, Ok(SessionEnd::Closed)), "{result:?}");
        assert_eq!(a.state(), ConversationState::Offline);
        assert_eq!(a.outbox_len(), 1, "the unacknowledged text is kept");
    })
    .await
    .expect("the leaving session ends");
}
