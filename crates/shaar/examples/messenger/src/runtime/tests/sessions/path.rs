//! The mark of how a dialed contact is reached: the path of the stream its session runs on,
//! on the side that dialed it and only while it lives.

use shaar::network::NetworkError;
use shaar::{SdkError, StreamPath};

use super::{Side, accept, add, address, contact, started};
use crate::bridge::{Action, ContactPath, Event, EventBody};
use crate::core::proto::RETRY_FIRST;
use crate::runtime::tests::scripted::{Dial, ScriptNet};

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

/// `b` dials `a` on a stream of `path`, which `mark` shows; `a` admits and shows none,
/// whatever its own dials would be named.
async fn dialed(path: StreamPath, mark: ContactPath) -> (ScriptNet, Side, Side) {
    let net = ScriptNet::default();
    let mut a = started(&net).await;
    let mut b = started(&net).await;
    a.app.ask(add(&b.code)).await;
    b.app.ask(add(&a.code)).await;
    // This dial is refused, so the later side dials in.
    a.app.ask(accept()).await;
    net.set_path(a.key, b.key, path);
    net.set_path(b.key, a.key, path);
    let (_, events) = b.app.ask(accept()).await;
    assert_eq!(marks(&events).last(), Some(&Some(mark)), "{events:?}");
    let admitted = a.app.quiet().await;
    assert!(marks(&admitted).iter().all(Option::is_none), "{admitted:?}");
    (net, a, b)
}

#[tokio::test(start_paused = true)]
async fn the_mark_is_the_path_of_the_dialed_stream() {
    for (path, mark) in [
        (StreamPath::Native, ContactPath::Direct),
        (StreamPath::YggdrasilStandby, ContactPath::Standby),
        (StreamPath::GenericBackup, ContactPath::Standby),
    ] {
        let (net, a, mut b) = dialed(path, mark).await;
        // What a new stream would take says nothing about the one that runs.
        net.set_path(b.key, a.key, StreamPath::Native);
        let (_, events) = b.app.ask(Action::PageReady).await;
        assert_eq!(marks(&events), [Some(mark)], "{path:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_new_session_brings_its_own_mark() {
    let (net, mut a, mut b) = dialed(StreamPath::YggdrasilStandby, ContactPath::Standby).await;
    // Only the dial of `b` gets through again.
    net.script_dial(
        b.key,
        Dial::Fail(|| SdkError::Network(NetworkError::AccessDenied)),
    );
    net.set_path(b.key, a.key, StreamPath::Native);
    net.sever();
    a.app.quiet().await;
    let lost = b.app.quiet().await;
    assert_eq!(marks(&lost).last(), Some(&None), "{lost:?}");

    tokio::time::sleep(RETRY_FIRST).await;
    let again = b.app.quiet().await;
    assert_eq!(
        marks(&again).last(),
        Some(&Some(ContactPath::Direct)),
        "{again:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn the_mark_goes_with_the_session() {
    let (_net, mut a, mut b) = dialed(StreamPath::Native, ContactPath::Direct).await;
    a.app
        .ask(Action::AddressStop {
            address_id: address(),
        })
        .await;
    let events = b.app.quiet().await;
    assert_eq!(marks(&events).last(), Some(&None), "{events:?}");
}
