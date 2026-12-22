//! A text is acknowledged only once its receiver has saved it.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use super::super::scripted::ScriptNet;
use super::super::{App, TestJournal, within};
use super::{Side, boot, friends, opens, pushed, send, shown, view};
use crate::bridge::{Action, MessageDirection, MessageState};
use crate::core::contacts::ConversationId;
use crate::core::proto::RETRY_FIRST;
use crate::runtime::data::{Journal, Record};

use MessageDirection::{Incoming, Outgoing};
use MessageState::{Delivered, Queued};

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
