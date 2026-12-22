use crate::core::DisplayName;
use crate::core::proto::{
    Conversation, ConversationError, ConversationEvent, ConversationState, DEDUP_WINDOW, Frame,
    Hello, IdentityCard, MessageId, MessageText, TextMessage, TimestampHint,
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

struct LossOutcome {
    delivered_first: usize,
    a: Conversation,
    b: Conversation,
    events_a: Vec<ConversationEvent>,
    events_b: Vec<ConversationEvent>,
}

fn maybe_mark_read(
    receiver: &mut Conversation,
    event: &ConversationEvent,
    read_marked: &mut bool,
    id_read: MessageId,
) {
    if let ConversationEvent::Text(message) = event
        && message.id() == id_read
        && !*read_marked
    {
        receiver.mark_read(id_read).expect("read receipt queues");
        *read_marked = true;
    }
}

fn pump(
    a: &mut Conversation,
    b: &mut Conversation,
    mut remaining: Option<usize>,
    read_marked: &mut bool,
    id_read: MessageId,
    events_a: &mut Vec<ConversationEvent>,
    events_b: &mut Vec<ConversationEvent>,
) -> usize {
    let mut delivered = 0usize;
    for _ in 0..256 {
        if remaining == Some(0) {
            break;
        }
        let mut progressed = false;
        if let Some(frame) = a.next_outbound() {
            progressed = true;
            let event = b.receive(frame).expect("B accepts A's frame");
            if let Some(event) = event {
                if let ConversationEvent::Text(message) = &event {
                    b.confirm_stored(message.id()).expect("B stores the text");
                }
                maybe_mark_read(b, &event, read_marked, id_read);
                events_b.push(event);
            }
            if let Some(left) = remaining.as_mut() {
                *left = left.saturating_sub(1);
            }
            delivered += 1;
            if remaining == Some(0) {
                break;
            }
        }
        if let Some(frame) = b.next_outbound() {
            progressed = true;
            let event = a.receive(frame).expect("A accepts B's frame");
            if let Some(event) = event {
                events_a.push(event);
            }
            if let Some(left) = remaining.as_mut() {
                *left = left.saturating_sub(1);
            }
            delivered += 1;
            if remaining == Some(0) {
                break;
            }
        }
        if !progressed {
            break;
        }
    }
    delivered
}

fn run_loss(cut: Option<usize>) -> LossOutcome {
    let id_a = identity(*b"pStJ", 10);
    let id_b = identity(*b"pStK", 11);
    let mut a = Conversation::new(&id_a, display("Алиса"), PeerKey::of(&id_b));
    let mut b = Conversation::new(&id_b, display("דנה"), PeerKey::of(&id_a));
    let ids = [id(1), id(2)];
    let values = ["Привет", "שלום 🚀"];
    for (message_id, value) in ids.iter().zip(values) {
        a.enqueue_text(*message_id, time(1), text(value))
            .expect("text fits the outbox");
    }
    a.connect().expect("A connects");
    b.connect().expect("B connects");
    let mut events_a = Vec::new();
    let mut events_b = Vec::new();
    let mut read_marked = false;
    let delivered_first = pump(
        &mut a,
        &mut b,
        cut,
        &mut read_marked,
        ids[0],
        &mut events_a,
        &mut events_b,
    );
    a.disconnect();
    b.disconnect();
    a.connect().expect("A reconnects");
    b.connect().expect("B reconnects");
    let _ = pump(
        &mut a,
        &mut b,
        None,
        &mut read_marked,
        ids[0],
        &mut events_a,
        &mut events_b,
    );
    LossOutcome {
        delivered_first,
        a,
        b,
        events_a,
        events_b,
    }
}

fn assert_converged(outcome: &LossOutcome) {
    assert_eq!(outcome.a.state(), ConversationState::Active);
    assert_eq!(outcome.b.state(), ConversationState::Active);
    assert_eq!(outcome.a.outbox_len(), 0);
    assert_eq!(outcome.a.outbox_bytes(), 0);
    let texts: Vec<MessageId> = outcome
        .events_b
        .iter()
        .filter_map(|event| match event {
            ConversationEvent::Text(message) => Some(message.id()),
            _ => None,
        })
        .collect();
    assert_eq!(
        texts,
        vec![id(1), id(2)],
        "each text arrives once in sender order"
    );
    let text_values: Vec<&str> = outcome
        .events_b
        .iter()
        .filter_map(|event| match event {
            ConversationEvent::Text(message) => Some(message.text().as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(text_values, vec!["Привет", "שלום 🚀"]);
    let received: Vec<MessageId> = outcome
        .events_a
        .iter()
        .filter_map(|event| match event {
            ConversationEvent::Received(message_id) => Some(*message_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        received,
        vec![id(1), id(2)],
        "each Received ack arrives once in order"
    );
    let reads: Vec<MessageId> = outcome
        .events_a
        .iter()
        .filter_map(|event| match event {
            ConversationEvent::Read(message_id) => Some(*message_id),
            _ => None,
        })
        .collect();
    assert_eq!(reads, vec![id(1)], "the Read ack arrives once");
    assert!(
        outcome
            .events_a
            .iter()
            .any(|event| matches!(event, ConversationEvent::PeerHello(_))),
        "A saw B's hello"
    );
    assert!(
        outcome
            .events_b
            .iter()
            .any(|event| matches!(event, ConversationEvent::PeerHello(_))),
        "B saw A's hello"
    );
}

#[test]
fn state_machine_survives_loss_of_every_single_frame_in_a_short_script() {
    let reference = run_loss(None);
    let total_frames = reference.delivered_first;
    assert_eq!(
        total_frames, 7,
        "two hellos, two texts, two Received acks and one Read ack"
    );
    assert_converged(&reference);
    for cut in 0..=total_frames {
        let outcome = run_loss(Some(cut));
        assert_converged(&outcome);
    }
}

fn incoming(n: u16) -> Frame {
    Frame::Text(TextMessage::new(id(n), time(1), text("in")))
}

/// A conversation attached to a peer whose Hello arrived, with nothing left to send, and
/// that Hello for the next stream.
fn greeted() -> (Conversation, Frame) {
    let id_a = identity(*b"pStW", 23);
    let id_b = identity(*b"pStX", 24);
    let mut a = Conversation::new(&id_a, display("Ada"), PeerKey::of(&id_b));
    let card = IdentityCard::new(&id_b, PeerKey::of(&id_a));
    let hello = Frame::Hello(Hello::new(display("Bob"), card));
    a.connect().expect("connects");
    a.receive(hello.clone()).expect("the hello is accepted");
    let _ = sent(&mut a);
    (a, hello)
}

fn sent(conversation: &mut Conversation) -> Vec<Frame> {
    std::iter::from_fn(|| conversation.next_outbound()).collect()
}

/// A new stream: what is queued after our Hello.
fn reconnect(conversation: &mut Conversation, hello: &Frame) -> Vec<Frame> {
    conversation.disconnect();
    conversation.connect().expect("connects again");
    conversation
        .receive(hello.clone())
        .expect("the hello is accepted");
    sent(conversation).split_off(1)
}

#[test]
fn a_text_is_acknowledged_only_once_it_is_stored() {
    let (mut a, _) = greeted();
    assert!(matches!(
        a.receive(incoming(1)),
        Ok(Some(ConversationEvent::Text(_)))
    ));
    assert_eq!(sent(&mut a), []);
    assert_eq!(a.receive(incoming(1)), Ok(None));
    a.mark_read(id(1)).expect("the mark is taken");
    assert_eq!(sent(&mut a), [], "neither a repeat nor a read says more");

    a.confirm_stored(id(1)).expect("stored");
    assert_eq!(sent(&mut a), [Frame::Received(id(1)), Frame::Read(id(1))]);
    a.confirm_stored(id(1)).expect("a repeat");
    assert_eq!(sent(&mut a), []);
    assert_eq!(a.receive(incoming(1)), Ok(None));
    assert_eq!(sent(&mut a), [Frame::Received(id(1)), Frame::Read(id(1))]);
    assert_eq!(
        a.confirm_stored(id(9)),
        Err(ConversationError::UnknownMessage)
    );
}

#[test]
fn a_confirmation_without_a_stream_answers_the_text_sent_again() {
    let (mut a, hello) = greeted();
    a.receive(incoming(1)).expect("delivered");
    a.receive(incoming(2)).expect("delivered");
    a.mark_read(id(2)).expect("read, not stored");
    a.disconnect();
    a.confirm_stored(id(1)).expect("stored");
    a.mark_read(id(1)).expect("read");
    assert_eq!(sent(&mut a), []);

    // Only the read of the stored text is replayed.
    assert_eq!(reconnect(&mut a, &hello), [Frame::Read(id(1))]);
    assert_eq!(a.receive(incoming(1)), Ok(None));
    // The one not stored is delivered again, once a stream.
    assert!(matches!(
        a.receive(incoming(2)),
        Ok(Some(ConversationEvent::Text(_)))
    ));
    assert_eq!(a.receive(incoming(2)), Ok(None));
    assert_eq!(sent(&mut a), [Frame::Received(id(1)), Frame::Read(id(1))]);
}

#[test]
fn a_read_mark_refused_for_room_is_sent_by_the_next_connect() {
    let (mut a, hello) = greeted();
    let window = u16::try_from(DEDUP_WINDOW).expect("the window fits");
    for n in 0..window {
        a.receive(incoming(n)).expect("delivered");
        a.confirm_stored(id(n)).expect("stored");
    }
    // Nothing is written: the acknowledgements stay queued and the marks fill the rest.
    let refused = (0..window).find(|&n| a.mark_read(id(n)) == Err(ConversationError::Backpressure));
    let refused = refused.expect("the queue fills up");
    let replayed = reconnect(&mut a, &hello);
    assert!(replayed.contains(&Frame::Read(id(refused))));
    assert_eq!(replayed.len(), usize::from(refused) + 1);
}
