//! The mark of how a dialed contact is reached: it follows the watched path of the side that
//! dialed, and goes with the watch or the session.

use shaar::StreamPath;

use super::{Side, accept, add, address, contact, started};
use crate::bridge::{Action, ContactPath, Event, EventBody};
use crate::runtime::tests::scripted::ScriptNet;

/// The mark of contact 1 in each contact list among `events`.
fn marks(events: &[Event]) -> Vec<Option<ContactPath>> {
    events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::Contacts(view) => {
                let found = view.contacts.iter().find(|found| found.id == contact())?;
                Some(found.path)
            }
            _ => None,
        })
        .collect()
}

/// `a` admits and `b` dials, each with a watched direct path; only `b` may show one.
async fn dialed() -> (ScriptNet, Side, Side) {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut b = started(&net).await;
    a.app.ask(add(&b.code)).await;
    b.app.ask(add(&a.code)).await;
    // This dial is refused, so the later side dials in.
    a.app.ask(accept()).await;
    net.set_path(a.key, b.key, Some(StreamPath::Native));
    net.set_path(b.key, a.key, Some(StreamPath::Native));
    let (_, events) = b.app.ask(accept()).await;
    assert_eq!(marks(&events).last(), Some(&Some(ContactPath::Direct)));
    let admitted = a.app.quiet().await;
    assert!(marks(&admitted).iter().all(Option::is_none), "{admitted:?}");
    (net, a, b)
}

#[tokio::test(start_paused = true)]
async fn the_mark_follows_the_watched_path_of_the_dialing_side() {
    let (net, mut a, mut b) = dialed().await;
    for (path, mark) in [
        (Some(StreamPath::YggdrasilStandby), ContactPath::Standby),
        (None, ContactPath::NoRoute),
        (Some(StreamPath::Native), ContactPath::Direct),
        (Some(StreamPath::GenericBackup), ContactPath::Standby),
    ] {
        net.set_path(b.key, a.key, path);
        assert_eq!(marks(&b.app.quiet().await), [Some(mark)], "{path:?}");
    }
    net.set_path(b.key, a.key, Some(StreamPath::GenericBackup));
    assert_eq!(b.app.quiet().await, [], "the same path is not told again");
    net.set_path(a.key, b.key, None);
    assert_eq!(
        a.app.quiet().await,
        [],
        "the admitting side watches nothing"
    );

    // A reload shows the mark as it is now.
    let (_, events) = b.app.ask(Action::PageReady).await;
    assert_eq!(marks(&events), [Some(ContactPath::Standby)]);

    net.close_path(b.key, a.key);
    assert_eq!(marks(&b.app.quiet().await), [None]);
}

#[tokio::test(start_paused = true)]
async fn the_mark_goes_with_the_session() {
    let (_net, mut a, mut b) = dialed().await;
    a.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    let events = b.app.quiet().await;
    assert_eq!(marks(&events).last(), Some(&None), "{events:?}");
}
