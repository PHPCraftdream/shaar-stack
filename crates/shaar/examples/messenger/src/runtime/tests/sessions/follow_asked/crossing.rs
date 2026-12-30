//! Both sides change their keys at once.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::{Duration, Instant};

use shaar::{JournalSeal, RotationNotice, SessionClose};

use super::super::follow::change;
use super::*;
use crate::core::proto::RETRY_FIRST;
use crate::runtime::net::trace::Report;
use crate::runtime::tests::WAIT;

/// The runtime confirms an acceptance within this bound or refuses it.
const CONFIRM: Duration = Duration::from_secs(3);

/// The contact, followed on the address that it moved to by the runtime's own change.
fn followed_moved() -> ContactFollowedView {
    ContactFollowedView {
        address_id: address(2),
        ..followed_first()
    }
}

fn direct(directory: &Directory, key: PeerKey) -> PeerTarget {
    PeerTarget::direct(key, directory.get(key).expect("the key is listed"))
}

async fn until_reported(talk: &mut Talk, wanted: impl Fn(&ConversationEvent) -> bool) {
    within(async {
        loop {
            let event = talk.reported.recv().await.expect("the session is live");
            if wanted(&event) {
                return;
            }
        }
    })
    .await;
}

/// The runtime has begun a change of its own and the contact, at its old key, one too. The
/// runtime accepts under its first key and hears nothing, while the contact has accepted and
/// speaks with the runtime's second key.
struct Crossing {
    _home: Home,
    app: App,
    /// The first key of the runtime and the one it offered.
    own: [PeerKey; 2],
    old: Raw,
    new: Raw,
    /// The session with the second key.
    moved: Talk,
    /// When the unanswered acceptance began, at the latest.
    held: Instant,
}

impl Crossing {
    async fn new(case: u8) -> Self {
        let directory = Directory::default();
        let (home, mut app, own) = asked(&directory).await;
        let mut old = Raw::start(&directory, case, 1, own).await;
        let new = Raw::start(&directory, case, 2, own).await;
        befriend(&mut app, old.key).await;
        let mut talk = old.talk(own).await;

        app.send(change());
        until_reported(&mut talk, |event| *event == ConversationEvent::KeyChange).await;
        let notice = within(old.peer.ask_rotation(direct(&directory, own))).await;
        let RotationNotice::Offered(offer) = notice.expect("the offer is answered") else {
            panic!("the runtime offers a move");
        };
        let next = offer.target();
        for raw in [&old, &new] {
            let control = raw.peer.server_control();
            control.allow_key(next).expect("the new identity is let in");
        }

        old.answers.send_replace(None);
        old.offer(own, new.key);
        let held = Instant::now();
        talk.signal().await;
        old.asked().await;
        let (from, to) = (direct(&directory, own), direct(&directory, next));
        within(old.peer.accept_rotation(&offer, from, to))
            .await
            .expect("the offer of the runtime is accepted");
        let mut moved = old.talk(next).await;
        until_reported(&mut moved, |event| {
            matches!(event, ConversationEvent::PeerHello(_))
        })
        .await;
        Self {
            _home: home,
            app,
            own: [own, next],
            old,
            new,
            moved,
            held,
        }
    }

    async fn end(self) {
        within(self.app.handle.shutdown()).await;
        self.old.gone().await;
        self.new.gone().await;
    }
}

/// The contact has recorded the acceptance and shuts the first key out before the answer
/// leaves. It then says goodbye and signals nothing more.
#[tokio::test]
async fn an_acceptance_whose_answer_is_lost_is_found_at_the_new_key() {
    let _report = Report::begin();
    let mut scene = Box::pin(Crossing::new(201)).await;
    let control = scene.old.peer.server_control();
    control
        .remove_key(scene.own[0], SessionClose::CloseLive)
        .expect("the first key is shut out");
    let late = scene.held.elapsed();
    assert!(late < CONFIRM, "the answer was refused before: {late:?}");
    scene.moved.command(DriverCommand::Bye).await;
    let _greeted = scene.new.talk(scene.own[1]).await;
    assert_eq!(followed(&mut scene.app).await, followed_moved());
    Box::pin(scene.end()).await;
}

/// The answer comes too late for the first acceptance. The next one is made by the same
/// identity, the only one that the offer is for.
#[tokio::test]
async fn an_unanswered_acceptance_is_repeated_by_the_identity_that_asked() {
    let _report = Report::begin();
    let mut scene = Box::pin(Crossing::new(202)).await;
    tokio::time::timeout(RETRY_FIRST + WAIT, scene.old.asked.recv())
        .await
        .expect("the acceptance is repeated")
        .expect("the contact serves");
    scene.old.answers.send_replace(Some(true));
    assert_eq!(followed(&mut scene.app).await, followed_moved());
    Box::pin(scene.end()).await;
}

/// A seal of the rotation journal that keeps the bytes and, once armed, holds one write until
/// the case lets it go.
struct Held {
    armed: Arc<AtomicBool>,
    entered: mpsc::UnboundedSender<()>,
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl JournalSeal for Held {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if self.armed.swap(false, SeqCst) {
            let _ = self.entered.send(());
            let _ = self.release.lock().expect("one writer").recv();
        }
        Some(plain.to_vec())
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        Some(sealed.to_vec())
    }
}

/// The change names the contact by the key it had when the change began; the contact gets a
/// new key before that is written.
#[tokio::test]
async fn a_change_begun_while_the_contact_switches_keys_is_offered_to_its_new_key() {
    let _report = Report::begin();
    Box::pin(async {
        let directory = Directory::default();
        let armed = Arc::new(AtomicBool::new(false));
        let (entered, mut writing) = mpsc::unbounded_channel();
        let (release, released) = std_mpsc::channel();
        let home = Home::new(&directory);
        let app = home.boot_sealed(Held {
            armed: Arc::clone(&armed),
            entered,
            release: Mutex::new(released),
        });
        let (mut app, code) = serving(app).await;
        let own = PeerKey::from_share_code(code.as_str()).expect("a share code");
        let mut old = Raw::start(&directory, 203, 1, own).await;
        let mut new = Raw::start(&directory, 203, 2, own).await;
        befriend(&mut app, old.key).await;
        let talk = old.talk(own).await;

        armed.store(true, SeqCst);
        app.send(change());
        within(writing.recv()).await.expect("the change is written");
        old.offer(own, new.key);
        talk.signal().await;
        let mut switched = new.talk(own).await;
        assert_eq!(followed(&mut app).await, followed_first());
        // Its greeting has proven the new key, so the old one is spent.
        switched.heard().await;

        release.send(()).expect("the write waits");
        until_reported(&mut switched, |event| {
            *event == ConversationEvent::KeyChange
        })
        .await;
        let notice = within(new.peer.ask_rotation(direct(&directory, own))).await;
        let notice = notice.expect("the runtime answers");
        assert!(
            matches!(notice, RotationNotice::Offered(_)),
            "the new key is offered the move"
        );
        within(app.handle.shutdown()).await;
        old.gone().await;
        new.gone().await;
    })
    .await;
}
