//! A text is acknowledged only once its receiver has saved it.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use super::super::scripted::ScriptNet;
use super::super::{App, TestJournal, within};
use super::{
    Side, add, address, boot, contact, friends, message, named, open, opens, pushed, read, send,
    shown, started, view,
};
use crate::bridge::{
    Action, AddressState, ContactId, Event, EventBody, MessageDirection, MessageState, MessageText,
};
use crate::core::contacts::ConversationId;
use crate::core::proto::RETRY_FIRST;
use crate::runtime::data::{Journal, Record};
use crate::runtime::{CONTACT_UNSAVED, MAX_UNSAVED};

use MessageDirection::{Incoming, Outgoing};
use MessageState::{Delivered, Queued, Read};

#[tokio::test(start_paused = true)]
async fn a_restarted_receiver_can_read_saved_text_on_its_reconnected_session() {
    let (net, mut a, mut b) = friends().await;
    let (_, events) = a.app.ask(send(1)).await;
    pushed(&events, &[(1, Delivered)]);
    b.app.quiet().await;
    b.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    let App {
        handle,
        keys,
        journal,
        ..
    } = b.app;
    within(handle.shutdown()).await;
    let mut again = boot(&net, keys, journal);
    again.ask(Action::PageReady).await;
    again
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    again.ask(open()).await;
    assert_eq!(shown(&mut again).await, [view(1, Incoming, Delivered)]);
    again.ask(read(1)).await;
    again.ask(read(999)).await;
    again.ask(read(1)).await;
    pushed(&a.app.quiet().await, &[(1, Read)]);
    assert_eq!(shown(&mut again).await, [view(1, Incoming, Read)]);
}

#[tokio::test(start_paused = true)]
async fn a_restarted_receiver_can_read_saved_text_while_reconnecting() {
    let (net, mut a, mut b) = friends().await;
    let (_, events) = a.app.ask(send(1)).await;
    pushed(&events, &[(1, Delivered)]);
    b.app.quiet().await;
    b.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;

    let App {
        handle,
        keys,
        journal,
        ..
    } = b.app;
    within(handle.shutdown()).await;
    let mut again = boot(&net, keys, journal);
    again.ask(Action::PageReady).await;
    assert_eq!(shown(&mut again).await, [view(1, Incoming, Delivered)]);
    again.ask(read(1)).await;
    again.ask(read(999)).await;
    again.ask(read(1)).await;
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Delivered)]);
    again
        .ask(Action::AddressStart {
            address_id: address(),
        })
        .await;
    again.ask(open()).await;
    pushed(&a.app.quiet().await, &[(1, Read)]);
    assert_eq!(shown(&mut again).await, [view(1, Incoming, Read)]);
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Read)]);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_acknowledged_until_the_text_is_saved() {
    let (_net, mut a, mut b) = friends().await;
    b.app.journal.held.store(true, SeqCst);
    let (_, events) = a.app.ask(send(1)).await;
    pushed(&events, &[]);
    assert_eq!(shown(&mut b.app).await, [view(1, Incoming, Delivered)]);
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Queued)]);

    b.app.journal.release();
    pushed(&a.app.quiet().await, &[(1, Delivered)]);
}

/// Holds the journal of `side` and renames its contact until it is far behind.
async fn fall_behind(side: &mut Side) {
    side.app.journal.held.store(true, SeqCst);
    for number in 1..=MAX_UNSAVED {
        let name = named(&format!("n{number}"));
        side.app
            .ask(Action::ContactRename {
                address_id: address(),
                contact_id: contact(),
                name,
            })
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_journal_far_behind_takes_no_text_over_until_it_has_caught_up() {
    let (_net, mut a, mut b) = friends().await;
    fall_behind(&mut b).await;
    a.app.ask(send(1)).await;
    assert!(shown(&mut b.app).await.is_empty(), "not taken over");
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Queued)]);

    b.app.journal.release();
    pushed(&a.app.quiet().await, &[(1, Delivered)]);
    assert_eq!(shown(&mut b.app).await, [view(1, Incoming, Delivered)]);
}

#[tokio::test(start_paused = true)]
async fn an_address_with_a_live_session_stops_while_its_journal_is_behind() {
    let (_net, mut a, mut b) = friends().await;
    fall_behind(&mut b).await;
    a.app.ask(send(1)).await;
    let stop = Action::AddressStop {
        address_id: address(),
    };
    let (_, events) = b.app.ask(stop).await;
    assert!(
        matches!(events.last(), Some(Event { body: EventBody::Addresses(view), .. })
            if view.addresses[0].state == AddressState::Stopped),
        "{events:?}"
    );
    b.app.journal.release();
}

#[tokio::test(start_paused = true)]
async fn a_contact_that_floods_a_slow_journal_holds_back_only_itself() {
    const FLOOD: u64 = MAX_UNSAVED + 16;
    let (net, mut a, mut b) = friends().await;
    let mut c = started(&net).await;
    let second = ContactId::new("2").expect("the id is valid");
    b.app
        .ask(Action::ContactAdd {
            address_id: address(),
            code: c.code.clone(),
            name: named("Third"),
        })
        .await;
    c.app.ask(add(&b.code)).await;
    c.app.ask(open()).await;

    b.app.journal.held.store(true, SeqCst);
    for number in 1..=FLOOD {
        a.app.ask(send(number)).await;
    }
    b.app.quiet().await;
    assert_eq!(shown(&mut b.app).await.len(), CONTACT_UNSAVED);

    let own = b.app.send(Action::SendText {
        address_id: address(),
        contact_id: second.clone(),
        message_id: message(1000),
        text: MessageText::new("text 1000").expect("the text is valid"),
    });
    let events = b.app.quiet().await;
    // It waits for its record and is not refused.
    assert!(
        events
            .iter()
            .all(|event| event.request_id.as_ref() != Some(&own))
    );
    c.app.ask(send(500)).await;
    b.app.quiet().await;
    let page = Action::ConversationPage {
        address_id: address(),
        contact_id: second,
        before: None,
    };
    let (_, events) = b.app.ask(page).await;
    let arrived = events.iter().any(|event| match &event.body {
        EventBody::Conversation(page) => page.messages.iter().any(|one| one.id == message(500)),
        _ => false,
    });
    assert!(arrived, "{events:?}");

    b.app.journal.release();
    let events = b.app.quiet().await;
    let answer = events
        .iter()
        .find(|event| event.request_id.as_ref() == Some(&own));
    let answered = answer.map(|event| &event.body);
    assert!(
        matches!(answered, Some(EventBody::Conversation(_))),
        "{events:?}"
    );
    a.app.quiet().await;
    let sent = shown(&mut a.app).await;
    assert_eq!(sent.len() as u64, FLOOD);
    assert!(sent.iter().all(|found| found.state == Delivered));
    pushed(&c.app.quiet().await, &[(500, Delivered)]);
}

/// B stops for good with a text it has not saved, and comes back with what it had saved
/// before the text arrived, or after it.
async fn crash_in_the_window(net: ScriptNet, mut a: Side, b: Side, persisted: bool) {
    let before = b.app.journal.saved().await;
    b.app.journal.held.store(true, SeqCst);
    let (_, events) = a.app.ask(send(1)).await;
    pushed(&events, &[]);
    let App {
        handle,
        keys,
        journal,
        ..
    } = b.app;
    let after = journal.saved().await;
    // Nothing more becomes durable, as when the program dies.
    journal.lose();
    within(handle.shutdown()).await;
    pushed(&a.app.quiet().await, &[]);

    let left = if persisted { after } else { before };
    let talk = ConversationId::new(1);
    let mut records = vec![Record::Model(left.model.expect("a model is saved"))];
    let texts = left.history.entries(talk);
    records.extend(texts.map(|entry| Record::Appended(talk, entry.clone())));
    let journal = Arc::<TestJournal>::default();
    journal.memory.append(records);
    let mut again = boot(&net, keys, journal);
    again.ask(Action::PageReady).await;

    pushed(&a.app.quiet().await, &[(1, Delivered)]);
    assert_eq!(shown(&mut again).await, [view(1, Incoming, Delivered)]);
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Delivered)]);
}

#[tokio::test(start_paused = true)]
async fn a_text_lost_by_a_crash_arrives_again_and_once() {
    let (net, a, b) = friends().await;
    crash_in_the_window(net, a, b, false).await;
}

#[tokio::test(start_paused = true)]
async fn a_text_saved_just_before_a_crash_is_shown_once_and_acknowledged() {
    let (net, a, b) = friends().await;
    crash_in_the_window(net, a, b, true).await;
}

#[tokio::test(start_paused = true)]
async fn a_receiver_that_lost_its_journal_acknowledges_nothing() {
    let (net, mut a, mut b) = friends().await;
    b.app.journal.lose();
    b.app.quiet().await;
    a.app.ask(send(1)).await;
    b.app.quiet().await;

    // The text is sent again on a new stream, to the same end.
    net.sever();
    a.app.quiet().await;
    b.app.quiet().await;
    let dialed = opens(&net);
    tokio::time::sleep(RETRY_FIRST).await;
    pushed(&a.app.quiet().await, &[]);
    assert!(opens(&net) > dialed, "a new stream was dialed");
    assert_eq!(shown(&mut a.app).await, [view(1, Outgoing, Queued)]);
    assert_eq!(shown(&mut b.app).await, [view(1, Incoming, Delivered)]);
}
