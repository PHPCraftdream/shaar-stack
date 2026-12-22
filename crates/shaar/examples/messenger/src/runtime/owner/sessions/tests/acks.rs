//! When a confirmation is handed on, and where it waits.

use super::super::confirm::Unconfirmed;
use super::*;
use crate::core::proto::DEDUP_WINDOW;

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
    owner.on_note(Note::Ended(id, received(1), false));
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

#[tokio::test]
async fn a_text_dropped_by_a_block_arrives_again_after_the_accept() {
    let mut owner = owner_with(Vec::new()).await;
    let _inbox = session(&mut owner, 8);
    let block = Action::ContactBlock {
        address_id: HOME.into(),
        contact_id: BOB.into(),
    };
    command(&mut owner, block);
    // It arrived before the session ended.
    report(&mut owner, ConversationEvent::Text(message(1)));
    assert!(owner.history.entry(TALK, mid(1)).is_none());
    let id = SessionId {
        contact: BOB,
        epoch: 1,
    };
    owner.on_note(Note::Ended(id, received(1), false));
    let accept = Action::ContactAccept {
        address_id: HOME.into(),
        contact_id: BOB.into(),
    };
    command(&mut owner, accept);

    // The sender, never told, sends it again on the next stream.
    let talk = owner.sessions.talks.get_mut(&BOB).expect("the talk stays");
    let held = talk.conversation.as_mut().expect("it is kept");
    held.connect().expect("it is offline");
    held.receive(hello()).expect("the frame is allowed");
    let Ok(Some(again)) = held.receive(arrived(1)) else {
        panic!("the text is delivered again");
    };
    held.disconnect();
    let mut inbox = session(&mut owner, 8);
    report(&mut owner, again);
    release(&mut owner);
    assert_eq!(owner.history.entries(TALK).count(), 1);
    assert_eq!(taken(&mut inbox), [stored(1)]);
}

#[tokio::test]
async fn a_text_read_before_its_sender_came_back_is_marked_again() {
    let mut history = History::default();
    let records = history
        .insert_incoming(TALK, mid(1), 0, body())
        .into_iter()
        .collect();
    let mut owner = owner_with(records).await;
    let read = Action::ConversationRead {
        address_id: HOME.into(),
        contact_id: BOB.into(),
        message_id: mid(1).into(),
    };
    command(&mut owner, read);
    // A new conversation, which does not know the text, takes the mark and drops it.
    assert_eq!(owner.next_receipt(BOB), Some(mid(1)));

    let mut inbox = session(&mut owner, 8);
    report(&mut owner, ConversationEvent::Text(message(1)));
    release(&mut owner);
    assert_eq!(
        taken(&mut inbox),
        [DriverCommand::MarkRead(mid(1)), stored(1)]
    );
}

#[tokio::test]
async fn an_id_of_one_of_ours_is_not_confirmed() {
    let mut owner = owner_with(Vec::new()).await;
    let mut inbox = session(&mut owner, 8);
    send(&mut owner, 1);
    assert_eq!(taken(&mut inbox), [text(1)]);
    report(&mut owner, ConversationEvent::Text(message(1)));
    release(&mut owner);
    assert!(taken(&mut inbox).is_empty());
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
