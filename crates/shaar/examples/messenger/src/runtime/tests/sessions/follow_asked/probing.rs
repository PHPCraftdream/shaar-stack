//! A probe of the offered key beside a session with it.

use super::*;
use crate::runtime::net::trace::Report;

/// The runtime asks the offered key whether the move stands, and the move is confirmed and the
/// contact dials meanwhile. The contact takes the probe for a new session, so it ends the one it
/// has; when the probe is over too, the runtime dials within less than the pause after a loss.
#[tokio::test]
async fn a_probe_that_ended_the_session_is_followed_by_a_dial() {
    let _report = Report::begin();
    let directory = Directory::default();
    let (_home, mut app, own) = asked(&directory).await;
    let mut old = Raw::start(&directory, 204, 1, own).await;
    let mut new = Raw::start(&directory, 204, 2, own).await;
    befriend(&mut app, old.key).await;
    let mut talk = old.talk(own).await;
    talk.heard().await;

    // A goodbye while the acceptance waits for its answer makes the runtime probe.
    old.answers.send_replace(None);
    old.offer(own, new.key);
    talk.signal().await;
    old.asked().await;
    talk.command(DriverCommand::Bye).await;
    let probe = within(new.streams.recv()).await.expect("the probe");
    old.answers.send_replace(Some(true));
    assert_eq!(followed(&mut app).await, followed_first());

    // The new key is let in once the switch is saved.
    app.quiet().await;
    let at = directory.get(own).expect("the runtime is listed");
    let opened = within(new.peer.connect(PeerTarget::direct(own, at))).await;
    let stream = opened.expect("the new key is admitted").into_stream();
    let mut session = new.talk_on(stream, own);
    session.heard().await;
    app.quiet().await;
    drop(session);
    until(&mut app, |body| {
        matches!(body, EventBody::Contacts(view)
            if view.contacts.iter().all(|found| found.path.is_none()))
    })
    .await;

    let _greeted = new.talk_on(probe, own);
    let mut dialed = new.talk(own).await;
    dialed.heard().await;
    within(app.handle.shutdown()).await;
    old.gone().await;
    new.gone().await;
}
