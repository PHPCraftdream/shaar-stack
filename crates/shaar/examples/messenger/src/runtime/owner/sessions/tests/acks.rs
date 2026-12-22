//! When a confirmation is handed on, and where it waits.

use super::super::confirm::Unconfirmed;
use super::*;

fn release(owner: &mut Owner<Seams>) {
    let durable = owner.journal.durable();
    let saved = *durable.borrow();
    owner.release_gate(saved);
}

fn stored(number: u64) -> DriverCommand {
    DriverCommand::Stored(mid(number))
}

#[tokio::test]
async fn a_text_is_confirmed_once_its_record_is_durable_and_outside_the_gate() {
    let mut owner = owner_with(Vec::new()).await;
    let mut inbox = session(&mut owner, 128);
    owner.journal.hold();
    for number in 1..=100 {
        report(&mut owner, ConversationEvent::Text(message(number)));
    }
    release(&mut owner);
    assert!(taken(&mut inbox).is_empty());
    assert!(owner.gate.is_empty(), "the page's input is not stopped");

    owner.journal.release();
    release(&mut owner);
    assert_eq!(taken(&mut inbox), (1..=100).map(stored).collect::<Vec<_>>());
    // One held already is confirmed again.
    report(&mut owner, ConversationEvent::Text(message(1)));
    release(&mut owner);
    assert_eq!(taken(&mut inbox), [stored(1)]);
}

#[tokio::test]
async fn an_ending_session_keeps_the_confirmation_for_its_conversation() {
    let mut owner = owner_with(Vec::new()).await;
    let mut inbox = session(&mut owner, 8);
    owner
        .sessions
        .live(BOB)
        .expect("the session is live")
        .ending = true;
    report(&mut owner, ConversationEvent::Text(message(1)));
    release(&mut owner);
    assert!(taken(&mut inbox).is_empty());

    let id = SessionId {
        contact: BOB,
        epoch: 1,
    };
    owner.on_note(Note::Ended(id, received(1)));
    let talk = owner.sessions.talks.get_mut(&BOB).expect("the talk stays");
    assert!(talk.confirms.is_empty());
    let held = talk.conversation.as_mut().expect("it is back");
    held.connect().expect("it is offline");
    for frame in [hello(), arrived(1)] {
        held.receive(frame).expect("the frame is allowed");
    }
    assert!(matches!(held.next_outbound(), Some(Frame::Hello(_))));
    assert_eq!(held.next_outbound(), Some(Frame::Received(mid(1))));
}

#[test]
fn no_more_confirmations_wait_than_a_conversation_remembers() {
    let window = DEDUP_WINDOW as u64;
    let other = ContactId::new(2);
    let mut waiting = Unconfirmed::default();
    for number in 1..=window + 3 {
        waiting.push(BOB, number, mid(number));
    }
    waiting.push(other, 2, mid(1));
    assert_eq!(waiting.take(1), None);
    assert_eq!(waiting.take(2), Some((other, mid(1))));
    assert_eq!(waiting.take(3), None, "the three oldest are forgotten");
    let taken = std::iter::from_fn(|| waiting.take(u64::MAX));
    assert_eq!(
        taken.collect::<Vec<_>>(),
        (4..=window + 3)
            .map(|number| (BOB, mid(number)))
            .collect::<Vec<_>>()
    );
    waiting.push(BOB, 1, mid(1));
    waiting.forget(BOB);
    assert_eq!(waiting.take(u64::MAX), None);
}
