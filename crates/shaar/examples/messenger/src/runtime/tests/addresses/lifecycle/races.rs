//! What happens while a start is on its way: between the command and `Net::start`, while the
//! host starts, before it is resumed, and between the end of a host and its join.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use shaar::{PeerKey, SdkError, ServingState};

use super::super::super::scripted::Call;
use super::super::super::{App, TestJournal, TestKeys, key, settle, within};
use super::super::{listed, page_id, refused, remove, save, saved_addresses};
use super::gated::{GatedNet, boot};
use super::{
    agree, befriend, first_host, home, keys_of, pause, pushed, resume, start, stop, wishes,
    with_addresses,
};
use crate::bridge::{self, Action, AddressState, ErrorCode, Event};
use crate::core::contacts::{ContactId, TrustState};
use crate::core::proto::{MessageId, RETRY_FIRST};
use crate::core::state::RunState;

use AddressState::{Paused, Serving, Starting, Stopped, Stopping, Waiting};

/// Home, stopped, with an accepted contact 1 and a pending contact 2.
async fn with_contacts(net: &GatedNet) -> (App, PeerKey, [PeerKey; 2]) {
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Stopped)]).await;
    let contacts = [key(44, 1), key(44, 2)];
    befriend(&mut model, 1, 1, &contacts[..1], TrustState::Accepted);
    befriend(&mut model, 1, 2, &contacts[1..], TrustState::Pending);
    save(&journal, &model);
    let mut app = boot(net, keys, journal);
    app.ask(Action::PageReady).await;
    (app, keys_of(&model)[0], contacts)
}

fn accept(contact: u64) -> Action {
    Action::ContactAccept {
        address_id: page_id("1"),
        contact_id: bridge::ContactId::from(ContactId::new(contact)),
    }
}

fn send(number: u8) -> Action {
    Action::SendText {
        address_id: page_id("1"),
        contact_id: bridge::ContactId::from(ContactId::new(1)),
        message_id: MessageId::from_bytes([number; 16]).into(),
        text: bridge::MessageText::new("hi").expect("the text is valid"),
    }
}

fn block(contact: u64) -> Action {
    Action::ContactBlock {
        address_id: page_id("1"),
        contact_id: bridge::ContactId::from(ContactId::new(contact)),
    }
}

#[tokio::test(start_paused = true)]
async fn a_block_while_the_host_starts_is_applied_before_it_is_opened() {
    let net = GatedNet::default();
    let (mut app, host, [first, second]) = with_contacts(&net).await;
    net.starts.shut();
    app.ask(start("1")).await;
    assert_eq!(net.admitted(host), Some(vec![first]));
    app.ask(block(1)).await;
    app.ask(accept(2)).await;
    net.starts.open();
    assert_eq!(app.quiet().await, [pushed(home(Serving))]);

    let calls = net.calls();
    assert_eq!(calls[0], Call::Start { host, paused: true });
    let at = |wanted: Call| calls.iter().position(|call| *call == wanted);
    let removed = at(Call::Remove { host, key: first }).expect("the blocked key is removed");
    let resumed = at(Call::Resume(host)).expect("the host is opened");
    assert!(removed < resumed);
    assert!(at(Call::Allow { host, key: second }).is_some());
}

#[tokio::test(start_paused = true)]
async fn a_key_accepted_again_while_the_host_starts_waits_for_that_accept_to_be_saved() {
    let net = GatedNet::default();
    let (mut app, host, [first, _]) = with_contacts(&net).await;
    net.starts.shut();
    app.ask(start("1")).await;
    app.journal.held.store(true, SeqCst);
    app.ask(block(1)).await;
    app.ask(accept(1)).await;
    net.starts.open();
    app.quiet().await;

    let allowed = Call::Allow { host, key: first };
    let calls = net.calls();
    let at = |wanted: Call| calls.iter().position(|call| *call == wanted);
    let removed = at(Call::Remove { host, key: first }).expect("the unsaved key is removed");
    let resumed = at(Call::Resume(host)).expect("the host is opened");
    assert!(removed < resumed);
    assert!(!calls.contains(&allowed));

    app.journal.release();
    app.quiet().await;
    assert!(net.calls().contains(&allowed));
}

#[tokio::test(start_paused = true)]
async fn the_host_is_started_with_the_keys_of_the_moment_it_starts() {
    let net = GatedNet::default();
    let (mut app, host, [_, second]) = with_contacts(&net).await;
    net.loads.shut();
    app.ask(start("1")).await;
    app.ask(block(1)).await;
    app.ask(accept(2)).await;
    net.toggles.shut();
    net.loads.open();
    assert!(app.quiet().await.is_empty());
    assert_eq!(net.admitted(host), Some(vec![second]));
    let started = Call::Start { host, paused: true };
    assert_eq!(
        net.calls(),
        [started],
        "nothing is dialed before it is open"
    );

    net.toggles.open();
    assert_eq!(app.quiet().await, [pushed(home(Serving))]);
    let key = second;
    assert_eq!(
        net.calls(),
        [
            started,
            Call::Resume(host),
            Call::Open { host, key },
            Call::Release { host, key },
        ]
    );
}

fn dials(net: &GatedNet) -> usize {
    let calls = net.calls();
    let opens = calls
        .iter()
        .filter(|call| matches!(call, Call::Open { .. }));
    opens.count()
}

#[tokio::test(start_paused = true)]
async fn an_address_saved_as_paused_dials_nobody_by_itself() {
    let net = GatedNet::default();
    let keys = Arc::<TestKeys>::default();
    let journal = Arc::<TestJournal>::default();
    let mut model = saved_addresses(&keys, &[(1, "Home", RunState::Paused)]).await;
    befriend(&mut model, 1, 1, &[key(44, 3)], TrustState::Accepted);
    save(&journal, &model);
    let mut app = boot(&net, keys, journal);
    settle().await;
    agree(&mut app, &net, &[Paused]).await;
    tokio::time::sleep(RETRY_FIRST).await;
    assert_eq!(dials(&net), 0);

    // What the user does still dials.
    app.ask(Action::ConversationPage {
        address_id: page_id("1"),
        contact_id: bridge::ContactId::from(ContactId::new(1)),
        before: None,
    })
    .await;
    assert_eq!(dials(&net), 1);
}

#[tokio::test(start_paused = true)]
async fn an_open_host_serves_before_the_resume_of_its_start_returns() {
    let net = GatedNet::default();
    let (mut app, _, _) = with_contacts(&net).await;
    net.publishes.shut();
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting)), pushed(home(Serving))]);
    assert_eq!(dials(&net), 1, "its contacts are dialed");

    // The user may pause while the record is still on its way.
    let (id, events) = app.ask(pause("1")).await;
    assert_eq!(events, [listed(id, home(Paused))]);
    net.publishes.open();
    assert!(
        app.quiet().await.is_empty(),
        "the overtaken resume says nothing"
    );
    agree(&mut app, &net, &[Paused]).await;
    assert_eq!(dials(&net), 1, "and dials nobody");
}

#[tokio::test(start_paused = true)]
async fn a_pause_left_behind_by_a_failed_resume_still_dials() {
    let net = GatedNet::default();
    let (mut app, _, _) = with_contacts(&net).await;
    net.broken.store(true, SeqCst);
    let (_, events) = app.ask(start("1")).await;
    assert!(events.contains(&pushed(home(Paused))), "{events:?}");
    assert_eq!(dials(&net), 1);

    app.ask(send(1)).await;
    tokio::time::sleep(RETRY_FIRST).await;
    app.quiet().await;
    assert_eq!(dials(&net), 2, "the retry is kept");
}

#[tokio::test(start_paused = true)]
async fn a_pause_dials_nobody_and_a_resume_does() {
    let net = GatedNet::default();
    let (mut app, _, _) = with_contacts(&net).await;
    app.ask(start("1")).await;
    assert_eq!(dials(&net), 1);
    // The retry comes with nothing to send, so none is pending after it.
    tokio::time::sleep(RETRY_FIRST).await;
    app.quiet().await;

    app.ask(pause("1")).await;
    assert_eq!(dials(&net), 1, "a dial would show the user online");
    app.ask(resume("1")).await;
    assert_eq!(dials(&net), 2);
}

#[tokio::test(start_paused = true)]
async fn a_start_waits_until_the_keys_it_admits_are_saved() {
    let net = GatedNet::default();
    let (mut app, host, mut contacts) = with_contacts(&net).await;
    net.loads.shut();
    app.ask(start("1")).await;
    app.journal.held.store(true, SeqCst);
    app.ask(accept(2)).await;
    net.loads.open();
    assert!(app.quiet().await.is_empty());
    assert_eq!(net.admitted(host), None, "the accept is not saved");

    app.journal.release();
    assert_eq!(app.quiet().await, [pushed(home(Serving))]);
    contacts.sort_unstable();
    assert_eq!(net.admitted(host), Some(contacts.to_vec()));
}

#[tokio::test(start_paused = true)]
async fn a_stop_between_the_calls_of_a_start_never_starts_a_host() {
    let net = GatedNet::default();
    let (mut app, host, _) = with_contacts(&net).await;
    // While the key is loaded.
    net.loads.shut();
    app.ask(start("1")).await;
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(events, [listed(id, home(Stopping))]);
    net.loads.open();
    assert_eq!(app.quiet().await, [pushed(home(Stopped))]);
    assert_eq!(net.admitted(host), None, "Net::start was not called");

    // While what the host would admit is saved.
    net.loads.shut();
    app.ask(start("1")).await;
    app.journal.held.store(true, SeqCst);
    app.ask(accept(2)).await;
    net.loads.open();
    app.quiet().await;
    app.ask(stop("1")).await;
    app.journal.release();
    assert_eq!(app.quiet().await, [pushed(home(Stopped))]);
    assert_eq!(net.admitted(host), None);
    assert!(net.calls().is_empty());
    agree(&mut app, &net, &[Stopped]).await;
}

#[tokio::test(start_paused = true)]
async fn shutdown_between_the_calls_of_a_start_never_starts_a_host() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    net.loads.shut();
    app.ask(start("1")).await;

    let App {
        handle, journal, ..
    } = app;
    let shutdown = tokio::spawn(handle.shutdown());
    settle().await;
    assert!(!shutdown.is_finished());
    net.loads.open();
    within(shutdown).await.expect("the shutdown ends");

    assert_eq!(net.admitted(host), None, "Net::start was not called");
    assert!(net.calls().is_empty());
    assert_eq!(wishes(&journal).await, [RunState::Running]);
}

#[tokio::test(start_paused = true)]
async fn a_stop_while_the_host_starts_stops_it_when_it_arrives() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    net.starts.shut();
    app.ask(start("1")).await;
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting))]);
    for action in [pause("1"), resume("1")] {
        let (id, events) = app.ask(action).await;
        assert_eq!(events, [refused(id, ErrorCode::AddressBusy)]);
    }
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(events, [listed(id, home(Stopping))]);
    for action in [start("1"), remove("1")] {
        let (id, events) = app.ask(action).await;
        assert_eq!(events, [refused(id, ErrorCode::AddressBusy)]);
    }
    let (id, events) = app.ask(stop("1")).await;
    assert_eq!(events, [listed(id, home(Stopping))]);
    assert!(net.calls().is_empty());

    net.starts.open();
    assert_eq!(app.quiet().await, [pushed(home(Stopped))]);
    agree(&mut app, &net, &[Stopped]).await;
    assert_eq!(wishes(&app.journal).await, [RunState::Stopped]);
    let started = Call::Start { host, paused: true };
    assert_eq!(net.calls(), [started, Call::Stop(host), Call::Join(host)]);

    // A start that fails after the stop is not reported.
    net.starts.shut();
    net.inner.fail_start(host, || SdkError::Closed);
    app.ask(start("1")).await;
    app.ask(stop("1")).await;
    net.starts.open();
    assert_eq!(app.quiet().await, [pushed(home(Stopped))]);
}

#[tokio::test(start_paused = true)]
async fn shutdown_while_the_host_starts_stops_it_and_keeps_the_wish() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    net.starts.shut();
    app.ask(start("1")).await;

    let App {
        handle, journal, ..
    } = app;
    let shutdown = tokio::spawn(handle.shutdown());
    settle().await;
    assert!(!shutdown.is_finished());
    net.starts.open();
    within(shutdown).await.expect("the shutdown ends");

    let started = Call::Start { host, paused: true };
    assert_eq!(net.calls(), [started, Call::Stop(host), Call::Join(host)]);
    assert_eq!(net.host(host), None);
    assert_eq!(wishes(&journal).await, [RunState::Running]);
}

#[tokio::test(start_paused = true)]
async fn the_page_shows_a_start_until_the_host_is_open() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    net.toggles.shut();
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [listed(id, home(Starting))]);
    assert_eq!(net.host(host), Some(ServingState::Paused));
    let (id, events) = app.ask(pause("1")).await;
    assert_eq!(events, [refused(id, ErrorCode::AddressBusy)]);

    net.toggles.open();
    assert_eq!(app.quiet().await, [pushed(home(Serving))]);
    agree(&mut app, &net, &[Serving]).await;
}

#[tokio::test(start_paused = true)]
async fn the_end_of_a_host_is_shown_before_its_join() {
    let net = GatedNet::default();
    let mut app = with_addresses(&net, &["Home"]).await;
    let host = first_host(&app).await;
    app.ask(start("1")).await;
    net.joins.shut();
    net.inner.drive(host, ServingState::Stopped);
    assert_eq!(app.quiet().await, [pushed(home(Stopping))]);
    assert!(!net.calls().contains(&Call::Join(host)));
    let (id, events) = app.ask(start("1")).await;
    assert_eq!(events, [refused(id, ErrorCode::AddressBusy)]);

    net.joins.open();
    let lost = Event::push_error(ErrorCode::Internal);
    assert_eq!(app.quiet().await, [pushed(home(Waiting)), lost]);
}
