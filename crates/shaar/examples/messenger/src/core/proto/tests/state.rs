use crate::core::DisplayName;
use crate::core::proto::{
    Conversation, ConversationError, ConversationEvent, ConversationState, DEDUP_WINDOW, Frame,
    Hello, IdentityCard, MAX_OUTBOX_BYTES, MAX_OUTBOX_MESSAGES, MAX_PENDING_CONTROL, MessageId,
    MessageText, TextMessage, TimestampHint,
};
use shaar::PeerKey;
use shaar::identity::Identity;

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

fn time(seconds: u64) -> TimestampHint {
    TimestampHint::from_unix_seconds(seconds)
}

fn text_frame(message_id: MessageId, value: &str) -> Frame {
    Frame::Text(TextMessage::new(message_id, time(1), text(value)))
}

fn hello_frame(peer: &Identity, receiver: PeerKey) -> Frame {
    Frame::Hello(Hello::new(
        display("Peer"),
        IdentityCard::new(peer, receiver),
    ))
}

#[test]
fn history_read_marks_an_unseen_id_without_text_replay() {
    let local = identity(*b"pStR", 18);
    let peer = identity(*b"pStS", 19);
    let mut conversation = Conversation::new(&local, display("Ada"), PeerKey::of(&peer));
    conversation.connect().expect("connect");
    conversation
        .mark_history_read(id(1))
        .expect("history-authorized read is accepted");
    conversation
        .mark_history_read(id(1))
        .expect("duplicate history read is harmless");
    assert!(matches!(
        conversation.next_outbound(),
        Some(Frame::Hello(_))
    ));
    assert_eq!(conversation.next_outbound(), Some(Frame::Read(id(1))));
    assert!(matches!(
        conversation.receive(hello_frame(&peer, PeerKey::of(&local))),
        Ok(Some(ConversationEvent::PeerHello(_)))
    ));
    assert_eq!(conversation.next_outbound(), None, "one mark, one note");
    assert_eq!(
        conversation.receive(text_frame(id(1), "replayed")),
        Ok(None),
        "the text is not surfaced again"
    );
    assert_eq!(conversation.next_outbound(), Some(Frame::Received(id(1))));
    assert_eq!(conversation.next_outbound(), Some(Frame::Read(id(1))));
}

/// A text that is not saved yet is not forgotten for marks of older ones, or its own mark could
/// later go out before it is saved.
#[test]
fn history_reads_never_push_out_a_text_that_waits_for_its_confirmation() {
    let local = identity(*b"pStV", 22);
    let peer = identity(*b"pStW", 23);
    let mut conversation = Conversation::new(&local, display("Ada"), PeerKey::of(&peer));
    conversation.connect().expect("connect");
    conversation
        .receive(hello_frame(&peer, PeerKey::of(&local)))
        .expect("hello");
    conversation
        .receive(text_frame(id(0), "waits"))
        .expect("text");
    for n in 1..=DEDUP_WINDOW {
        let old = id(u16::try_from(n).expect("the window fits"));
        conversation.mark_history_read(old).expect("a known text");
        while conversation.next_outbound().is_some() {}
    }
    conversation.mark_history_read(id(0)).expect("still known");
    assert_eq!(conversation.next_outbound(), None, "not before it is saved");
    conversation.confirm_stored(id(0)).expect("still known");
    assert_eq!(conversation.next_outbound(), Some(Frame::Received(id(0))));
    assert_eq!(conversation.next_outbound(), Some(Frame::Read(id(0))));
}

#[test]
fn unknown_read_stays_refused_without_history_authorization() {
    let local = identity(*b"pStT", 20);
    let peer = identity(*b"pStU", 21);
    let mut conversation = Conversation::new(&local, display("Ada"), PeerKey::of(&peer));
    assert_eq!(
        conversation.mark_read(id(1)),
        Err(ConversationError::UnknownMessage)
    );
    conversation.connect().expect("connect");
    assert!(matches!(
        conversation.next_outbound(),
        Some(Frame::Hello(_))
    ));
    assert_eq!(conversation.next_outbound(), None);
}

#[test]
fn conversation_handshakes_orders_text_and_tracks_receipts() {
    let id_a = identity(*b"pStA", 1);
    let id_b = identity(*b"pStB", 2);
    let key_a = PeerKey::of(&id_a);
    let key_b = PeerKey::of(&id_b);
    let name_a = display("Алиса 🚀");
    let name_b = display("דנה");
    let mut a = Conversation::new(&id_a, name_a.clone(), key_b);
    let mut b = Conversation::new(&id_b, name_b.clone(), key_a);

    assert_eq!(a.state(), ConversationState::Offline);
    assert_eq!(a.local_hello().display_name(), &name_a);
    assert_eq!(a.local_hello().card().key(), key_a);
    assert!(a.local_hello().card().verify(key_b));
    assert!(!a.local_hello().card().verify(key_a));
    assert_eq!(a.outbox_len(), 0);
    assert_eq!(a.outbox_bytes(), 0);
    assert_eq!(a.next_outbound(), None);

    let ids = [id(1), id(2), id(3)];
    let values = ["Привет", "שלום", "A\u{202E}B 🚀"];
    for (message_id, value) in ids.iter().zip(values) {
        a.enqueue_text(*message_id, time(1_700_000_000), text(value))
            .expect("offline enqueue fits");
    }
    let expected_bytes: usize = values.iter().map(|value| value.len()).sum();
    assert_eq!(a.outbox_len(), 3);
    assert_eq!(a.outbox_bytes(), expected_bytes);
    assert_eq!(a.state(), ConversationState::Offline);

    a.connect().expect("A connects");
    b.connect().expect("B connects");
    assert_eq!(a.state(), ConversationState::AwaitingHello);
    assert_eq!(b.state(), ConversationState::AwaitingHello);
    let hello_a = a.next_outbound().expect("A queues its hello");
    let hello_b = b.next_outbound().expect("B queues its hello");
    assert!(matches!(&hello_a, Frame::Hello(_)));
    assert!(matches!(&hello_b, Frame::Hello(_)));

    let Some(ConversationEvent::PeerHello(seen_a)) =
        b.receive(hello_a).expect("B accepts A's hello")
    else {
        panic!("B must observe A's hello");
    };
    assert_eq!(seen_a.display_name(), &name_a);
    assert_eq!(seen_a.card().key(), key_a);
    assert!(seen_a.card().verify(key_b));
    assert!(!seen_a.card().verify(key_a));
    let Some(ConversationEvent::PeerHello(seen_b)) =
        a.receive(hello_b).expect("A accepts B's hello")
    else {
        panic!("A must observe B's hello");
    };
    assert_eq!(seen_b.display_name(), &name_b);
    assert_eq!(seen_b.card().key(), key_b);
    assert!(seen_b.card().verify(key_a));
    assert!(!seen_b.card().verify(key_b));
    assert_eq!(a.state(), ConversationState::Active);
    assert_eq!(b.state(), ConversationState::Active);
    assert_eq!(a.peer_hello(), Some(&seen_b));
    assert_eq!(b.peer_hello(), Some(&seen_a));

    for (index, (message_id, value)) in ids.iter().zip(values).enumerate() {
        let frame = a.next_outbound().expect("A sends the next text in order");
        let Frame::Text(message) = &frame else {
            panic!("expected a text frame");
        };
        assert_eq!(message.id(), *message_id);
        assert_eq!(message.time(), time(1_700_000_000));
        assert_eq!(message.text().as_str(), value);
        let event = b.receive(frame).expect("B accepts the text");
        let Some(ConversationEvent::Text(received)) = event else {
            panic!("B must observe the new text");
        };
        assert_eq!(received.id(), *message_id);
        assert_eq!(received.text().as_str(), value);
        assert_eq!(received.text().has_bidi_controls(), index == 2);
        assert_eq!(
            b.next_outbound(),
            None,
            "not acknowledged before it is stored"
        );
        b.confirm_stored(*message_id).expect("B stores the text");
        let ack = b.next_outbound().expect("B queues a Received ack");
        assert_eq!(ack, Frame::Received(*message_id));
        let event = a.receive(ack).expect("A accepts the Received ack");
        assert_eq!(event, Some(ConversationEvent::Received(*message_id)));
    }
    assert_eq!(a.outbox_len(), 0);
    assert_eq!(a.outbox_bytes(), 0);

    b.mark_read(ids[0]).expect("B queues a Read ack");
    b.mark_read(ids[0]).expect("repeat mark_read is a no-op");
    let read_ack = b.next_outbound().expect("B queues exactly one Read ack");
    assert_eq!(read_ack, Frame::Read(ids[0]));
    assert_eq!(
        a.receive(read_ack.clone()).expect("A accepts the Read ack"),
        Some(ConversationEvent::Read(ids[0]))
    );
    assert_eq!(
        a.receive(read_ack).expect("duplicate Read ack is accepted"),
        None
    );
    assert_eq!(b.next_outbound(), None);
    assert_eq!(a.mark_read(ids[0]), Err(ConversationError::UnknownMessage));

    b.say_bye().expect("B says bye");
    let bye = b.next_outbound().expect("B queues Bye");
    assert_eq!(bye, Frame::Bye);
    assert_eq!(
        a.receive(bye).expect("A accepts Bye"),
        Some(ConversationEvent::PeerBye)
    );
    let states = [a.state(), b.state()];
    assert!(states.contains(&ConversationState::Leaving), "{states:?}");
    assert!(states.contains(&ConversationState::Offline), "{states:?}");
    assert_eq!(a.receive(Frame::Bye), Err(ConversationError::NotConnected));
    assert_eq!(a.say_bye(), Err(ConversationError::NotConnected));
    assert_eq!(b.next_outbound(), None);
    assert_eq!(a.next_outbound(), None);
}

#[test]
fn outbox_bounds_and_duplicate_ids_are_typed_errors() {
    let seed = identity(*b"pStC", 3);
    let peer = PeerKey::of(&identity(*b"pStL", 12));
    let mut conversation = Conversation::new(&seed, display("Ada"), peer);
    let one = text("x");
    assert_eq!(MAX_OUTBOX_MESSAGES, 256);
    for n in 0..MAX_OUTBOX_MESSAGES {
        let message_id = id(u16::try_from(n).expect("test id fits"));
        conversation
            .enqueue_text(message_id, time(0), one.clone())
            .expect("message count bound not exceeded");
    }
    assert_eq!(conversation.outbox_len(), MAX_OUTBOX_MESSAGES);
    let before = conversation.outbox_bytes();
    assert_eq!(
        conversation.enqueue_text(id(9999), time(0), one.clone()),
        Err(ConversationError::Backpressure)
    );
    assert_eq!(conversation.outbox_len(), MAX_OUTBOX_MESSAGES);
    assert_eq!(conversation.outbox_bytes(), before);
    assert_eq!(
        conversation.enqueue_text(id(0), time(0), one.clone()),
        Err(ConversationError::DuplicateMessageId)
    );

    let mut big = Conversation::new(&seed, display("Ada"), peer);
    let block = text(&"a".repeat(8192));
    assert_eq!(MAX_OUTBOX_BYTES, 1024 * 1024);
    for n in 0..128u16 {
        big.enqueue_text(id(n), time(0), block.clone())
            .expect("byte bound not exceeded");
    }
    assert_eq!(big.outbox_len(), 128);
    assert_eq!(big.outbox_bytes(), MAX_OUTBOX_BYTES);
    assert_eq!(
        big.enqueue_text(id(128), time(0), one.clone()),
        Err(ConversationError::Backpressure)
    );
    assert_eq!(big.outbox_len(), 128);
    assert_eq!(big.outbox_bytes(), MAX_OUTBOX_BYTES);
}

#[test]
fn pending_control_backpressure_is_typed_and_recoverable() {
    let local = identity(*b"pStD", 4);
    let peer = identity(*b"pStE", 5);
    let local_key = PeerKey::of(&local);
    let peer_key = PeerKey::of(&peer);
    let mut conversation = Conversation::new(&local, display("Ada"), peer_key);
    conversation.connect().expect("connect");
    assert_eq!(
        conversation
            .receive(hello_frame(&peer, local_key))
            .expect("hello accepted"),
        Some(ConversationEvent::PeerHello(Hello::new(
            display("Peer"),
            IdentityCard::new(&peer, local_key)
        )))
    );
    assert_eq!(MAX_PENDING_CONTROL, 1 + 512 + 256 + 2 * 256);
    let accepted = MAX_PENDING_CONTROL - 1;
    for n in 0..accepted {
        let frame = text_frame(id(u16::try_from(n).expect("test id fits")), "x");
        let event = conversation.receive(frame).expect("within control bound");
        assert!(matches!(event, Some(ConversationEvent::Text(_))));
        conversation
            .confirm_stored(id(u16::try_from(n).expect("test id fits")))
            .expect("the text is stored");
    }
    let blocked = text_frame(id(u16::try_from(accepted).expect("test id fits")), "x");
    assert_eq!(
        conversation.receive(blocked),
        Err(ConversationError::Backpressure)
    );
    assert_eq!(conversation.state(), ConversationState::Active);
    let drained = conversation.next_outbound().expect("queued control drains");
    assert!(matches!(drained, Frame::Hello(_)));
    let retry = text_frame(id(u16::try_from(accepted).expect("test id fits")), "x");
    let event = conversation
        .receive(retry)
        .expect("space is available again");
    assert!(matches!(event, Some(ConversationEvent::Text(_))));
}

#[test]
fn duplicate_suppression_window_is_bounded() {
    let local = identity(*b"pStF", 6);
    let peer = identity(*b"pStG", 7);
    let local_key = PeerKey::of(&local);
    let peer_key = PeerKey::of(&peer);
    let mut conversation = Conversation::new(&local, display("Ada"), peer_key);
    conversation.connect().expect("connect");
    assert!(matches!(
        conversation.receive(hello_frame(&peer, local_key)),
        Ok(Some(ConversationEvent::PeerHello(_)))
    ));
    assert!(matches!(
        conversation.next_outbound(),
        Some(Frame::Hello(_))
    ));
    let mut delivered = 0usize;
    for n in 0..=DEDUP_WINDOW {
        let frame = text_frame(id(u16::try_from(n).expect("test id fits")), "x");
        let event = conversation.receive(frame).expect("new id is delivered");
        assert!(matches!(event, Some(ConversationEvent::Text(_))));
        delivered += 1;
        while conversation.next_outbound().is_some() {}
    }
    assert_eq!(delivered, DEDUP_WINDOW + 1);
    let duplicate = conversation
        .receive(text_frame(id(1), "x"))
        .expect("duplicate id is accepted");
    assert_eq!(duplicate, None, "an id still in the window is suppressed");
    let evicted = conversation
        .receive(text_frame(id(0), "x"))
        .expect("evicted id is accepted");
    assert!(matches!(evicted, Some(ConversationEvent::Text(_))));
}

#[test]
fn protocol_violations_and_closed_states_are_typed() {
    let local = identity(*b"pStH", 8);
    let peer = identity(*b"pStI", 9);
    let local_key = PeerKey::of(&local);
    let peer_key = PeerKey::of(&peer);
    let mut conversation = Conversation::new(&local, display("Ada"), peer_key);
    assert_eq!(conversation.say_bye(), Err(ConversationError::NotConnected));
    assert_eq!(
        conversation.receive(Frame::Bye),
        Err(ConversationError::NotConnected)
    );
    assert_eq!(
        conversation.mark_read(id(1)),
        Err(ConversationError::UnknownMessage)
    );
    conversation.connect().expect("connect");
    assert_eq!(
        conversation.connect(),
        Err(ConversationError::AlreadyConnected)
    );
    assert_eq!(
        conversation.mark_read(id(1)),
        Err(ConversationError::UnknownMessage)
    );
    assert_eq!(
        conversation.receive(text_frame(id(1), "x")),
        Err(ConversationError::UnexpectedFrame)
    );
    assert_eq!(conversation.state(), ConversationState::Closed);
    assert_eq!(conversation.connect(), Err(ConversationError::Closed));
    assert_eq!(
        conversation.enqueue_text(id(1), time(0), text("x")),
        Err(ConversationError::Closed)
    );
    conversation.reopen();
    conversation
        .connect()
        .expect("a reopened conversation connects");

    let mut second = Conversation::new(&local, display("Ada"), peer_key);
    second.connect().expect("connect");
    assert!(matches!(
        second.receive(hello_frame(&peer, local_key)),
        Ok(Some(ConversationEvent::PeerHello(_)))
    ));
    assert_eq!(
        second.receive(hello_frame(&peer, local_key)),
        Err(ConversationError::UnexpectedFrame)
    );
    assert_eq!(second.state(), ConversationState::Closed);

    let mut third = Conversation::new(&local, display("Ada"), peer_key);
    third.connect().expect("connect");
    third.say_bye().expect("say bye");
    assert_eq!(third.state(), ConversationState::Leaving);
    assert_eq!(third.connect(), Err(ConversationError::AlreadyConnected));
    assert_eq!(third.next_outbound(), Some(Frame::Bye));
    assert_eq!(third.next_outbound(), None);
    assert_eq!(
        third.receive(Frame::Bye),
        Err(ConversationError::NotConnected)
    );
}

#[test]
fn foreign_cards_end_the_conversation_without_event() {
    let identity_a = identity(*b"pStM", 13);
    let identity_m = identity(*b"pStN", 14);
    let identity_b = identity(*b"pStO", 15);
    let key_a = PeerKey::of(&identity_a);
    let key_m = PeerKey::of(&identity_m);
    let key_b = PeerKey::of(&identity_b);

    let card_for_m = IdentityCard::new(&identity_a, key_m);
    assert!(card_for_m.verify(key_m));
    assert!(!card_for_m.verify(key_b));
    let mut b = Conversation::new(&identity_b, display("דנה"), key_a);
    b.connect().expect("B connects");
    let foreign = Frame::Hello(Hello::new(display("Алиса"), card_for_m));
    assert_eq!(b.receive(foreign), Err(ConversationError::CardNotForUs));
    assert_eq!(b.state(), ConversationState::Closed);
    assert!(b.peer_hello().is_none());
    assert_eq!(b.receive(Frame::Bye), Err(ConversationError::Closed));

    let card_for_b = IdentityCard::new(&identity_a, key_b);
    assert!(card_for_b.verify(key_b));
    assert!(!card_for_b.verify(key_m));
    let mut accepted = Conversation::new(&identity_b, display("דנה"), key_a);
    accepted.connect().expect("B connects");
    let right = Frame::Hello(Hello::new(display("Алиса"), card_for_b));
    assert!(matches!(
        accepted.receive(right),
        Ok(Some(ConversationEvent::PeerHello(_)))
    ));
    assert_eq!(accepted.state(), ConversationState::Active);
}

/// 512 read texts are replayed after a reconnect while the peer resends a full outbox of
/// 256 already read ones: 1 + 512 + 2 * 256 = 1025 control frames before the first write.
#[test]
fn an_honest_peer_never_exhausts_the_control_queue() {
    let local = identity(*b"pStP", 16);
    let peer = identity(*b"pStQ", 17);
    let local_key = PeerKey::of(&local);
    let mut conversation = Conversation::new(&local, display("Ada"), PeerKey::of(&peer));
    let number = |n: usize| id(u16::try_from(n).expect("test id fits"));
    conversation.connect().expect("first connect");
    conversation
        .receive(hello_frame(&peer, local_key))
        .expect("first hello");
    for n in 0..DEDUP_WINDOW {
        conversation
            .receive(text_frame(number(n), "x"))
            .expect("text is delivered");
        conversation
            .confirm_stored(number(n))
            .expect("text is stored");
        while conversation.next_outbound().is_some() {}
        conversation.mark_read(number(n)).expect("text is read");
    }
    conversation.disconnect();

    conversation.connect().expect("second connect");
    conversation
        .receive(hello_frame(&peer, local_key))
        .expect("second hello");
    for n in DEDUP_WINDOW - MAX_OUTBOX_MESSAGES..DEDUP_WINDOW {
        assert_eq!(
            conversation.receive(text_frame(number(n), "x")),
            Ok(None),
            "a resent text is acknowledged, not refused"
        );
    }
    let mut queued = 0usize;
    while conversation.next_outbound().is_some() {
        queued += 1;
    }
    assert_eq!(queued, 1025);
}

/// The card is genuine and signed for us, but its owner is not the peer we talk to.
#[test]
fn a_genuine_card_of_someone_else_is_refused() {
    let identity_a = identity(*b"pStR", 18);
    let identity_p = identity(*b"pStS", 19);
    let identity_b = identity(*b"pStT", 20);
    let key_b = PeerKey::of(&identity_b);
    let mut b = Conversation::new(&identity_b, display("Bob"), PeerKey::of(&identity_a));
    b.connect().expect("B connects");
    assert!(IdentityCard::new(&identity_p, key_b).verify(key_b));
    assert_eq!(
        b.receive(hello_frame(&identity_p, key_b)),
        Err(ConversationError::CardNotForUs)
    );
    assert!(b.peer_hello().is_none());
}

#[test]
fn a_bye_keeps_unsent_texts_and_the_duplicate_window_for_the_next_session() {
    let local = identity(*b"pStU", 21);
    let peer = identity(*b"pStV", 22);
    let local_key = PeerKey::of(&local);
    for bye_is_ours in [true, false] {
        let mut conversation = Conversation::new(&local, display("Ada"), PeerKey::of(&peer));
        conversation.connect().expect("first connect");
        conversation
            .receive(hello_frame(&peer, local_key))
            .expect("first hello");
        conversation
            .receive(text_frame(id(1), "in"))
            .expect("text is delivered");
        conversation.confirm_stored(id(1)).expect("text is stored");
        conversation
            .enqueue_text(id(2), time(1), text("out"))
            .expect("text is queued");
        while conversation.next_outbound().is_some() {}
        if bye_is_ours {
            conversation.say_bye().expect("say bye");
            assert_eq!(conversation.next_outbound(), Some(Frame::Bye));
        } else {
            assert_eq!(
                conversation.receive(Frame::Bye),
                Ok(Some(ConversationEvent::PeerBye))
            );
        }
        conversation.disconnect();
        conversation.mark_read(id(1)).expect("read while offline");
        assert_eq!(conversation.next_outbound(), None);

        conversation.connect().expect("second connect");
        conversation
            .receive(hello_frame(&peer, local_key))
            .expect("second hello");
        assert_eq!(
            conversation.receive(text_frame(id(1), "in")),
            Ok(None),
            "the resent text is a duplicate"
        );
        let mut sent = Vec::new();
        while let Some(frame) = conversation.next_outbound() {
            sent.push(frame);
        }
        assert!(matches!(sent.first(), Some(Frame::Hello(_))));
        assert_eq!(
            sent[1..],
            [
                Frame::Read(id(1)),
                Frame::Received(id(1)),
                Frame::Read(id(1)),
                text_frame(id(2), "out"),
            ]
        );
    }
}

#[test]
fn retarget_is_refused_while_attached_or_closed_and_needs_the_new_peers_card() {
    let local = identity(*b"pStR", 1);
    let old = identity(*b"pStR", 2);
    let new_key = PeerKey::of(&identity(*b"pStR", 3));
    let local_key = PeerKey::of(&local);
    let mut conversation = Conversation::new(&local, display("Ada"), PeerKey::of(&old));
    let hello = conversation.local_hello().clone();
    let busy = Err(ConversationError::AlreadyConnected);

    conversation.connect().expect("connect");
    assert_eq!(conversation.retarget(&local, new_key), busy);
    conversation
        .receive(hello_frame(&old, local_key))
        .expect("hello");
    assert_eq!(conversation.retarget(&local, new_key), busy);
    conversation.say_bye().expect("say bye");
    assert_eq!(conversation.retarget(&local, new_key), busy);
    assert_eq!(conversation.local_hello(), &hello);
    assert!(conversation.peer_hello().is_some());

    conversation.disconnect();
    conversation.connect().expect("second connect");
    assert_eq!(
        conversation.receive(Frame::Received(id(1))),
        Err(ConversationError::UnexpectedFrame)
    );
    assert_eq!(
        conversation.retarget(&local, new_key),
        Err(ConversationError::Closed)
    );
    assert_eq!(conversation.local_hello(), &hello);

    conversation.reopen();
    conversation.retarget(&local, new_key).expect("offline");
    conversation.connect().expect("third connect");
    assert_eq!(
        conversation.receive(hello_frame(&old, local_key)),
        Err(ConversationError::CardNotForUs),
        "the old key is not the peer any more"
    );
}

#[test]
fn retarget_signs_for_the_new_key_and_keeps_the_outbox_and_the_seen_ids() {
    let local = identity(*b"pStT", 1);
    let old = identity(*b"pStT", 2);
    let new = identity(*b"pStT", 3);
    let local_key = PeerKey::of(&local);
    let (old_key, new_key) = (PeerKey::of(&old), PeerKey::of(&new));
    let mut conversation = Conversation::new(&local, display("Ada"), old_key);
    conversation.connect().expect("first connect");
    conversation
        .receive(hello_frame(&old, local_key))
        .expect("old hello");
    conversation
        .receive(text_frame(id(1), "in"))
        .expect("text is delivered");
    conversation.confirm_stored(id(1)).expect("text is stored");
    conversation.mark_read(id(1)).expect("read");
    conversation
        .enqueue_text(id(2), time(1), text("out"))
        .expect("text is queued");
    while conversation.next_outbound().is_some() {}
    conversation.disconnect();
    let old_hello = conversation.local_hello().clone();
    assert!(old_hello.card().verify(old_key));

    conversation.retarget(&local, new_key).expect("offline");
    assert_eq!(conversation.state(), ConversationState::Offline);
    assert_eq!(conversation.peer_hello(), None);
    assert_eq!(conversation.outbox_len(), 1);
    assert_eq!(conversation.outbox_bytes(), 3);
    let hello = conversation.local_hello().clone();
    assert_eq!(hello.display_name(), old_hello.display_name());
    assert_eq!(hello.card().key(), local_key);
    assert!(hello.card().verify(new_key));
    assert!(!hello.card().verify(old_key));
    assert!(!old_hello.card().verify(new_key));

    conversation.connect().expect("second connect");
    conversation
        .receive(hello_frame(&new, local_key))
        .expect("new hello");
    assert_eq!(
        conversation.receive(text_frame(id(1), "in")),
        Ok(None),
        "the resent text is still a duplicate"
    );
    let mut sent = Vec::new();
    while let Some(frame) = conversation.next_outbound() {
        sent.push(frame);
    }
    assert_eq!(
        sent,
        [
            Frame::Hello(hello),
            Frame::Read(id(1)),
            Frame::Received(id(1)),
            Frame::Read(id(1)),
            text_frame(id(2), "out"),
        ]
    );
}
