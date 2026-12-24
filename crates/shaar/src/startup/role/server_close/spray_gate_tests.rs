//! The hard sides that one composition answers: one runs at a time, over all its contacts.

use super::*;

const OTHER: [u8; 32] = [8; 32];
const BUSY: &str = "shaar: spray offer-in outcome=dropped:busy role=hard";
const ANSWERED: &str = "shaar: spray offer-in outcome=answered role=hard";

/// Two contacts' responders of one hard device.
fn two_contacts() -> (Rig, Rig, HardGate) {
    let gate = HardGate::default();
    let rig_of = || {
        let (tx, started) = mpsc::unbounded_channel();
        let opened = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let ground = Fake {
            role: Some(Role::Hard),
            endpoint: None,
            public_ip: Some(*HARD_PEER.ip()),
            opened: Arc::clone(&opened),
            started: tx,
            release: Arc::clone(&release),
            on_open: None,
            hard: gate.clone(),
        };
        Rig {
            spray: Spray::new(ground),
            link: Link::new(),
            opened,
            started,
            release,
        }
    };
    (rig_of(), rig_of(), gate.clone())
}

#[tokio::test(start_paused = true)]
async fn a_second_contact_is_dropped_as_busy_and_answered_after_the_first_trial_ended() {
    let (mut first, mut second, gate) = two_contacts();
    let offer = easy_offer(7);
    assert!(first.spray.handle(&offer, PEER, &mut first.link).await);
    assert!(second.spray.handle(&offer, OTHER, &mut second.link).await);
    settle().await;
    assert!(first.started.try_recv().is_ok());
    assert!(second.started.try_recv().is_err(), "one hard run");
    assert!(second.link.sent().is_empty());
    assert_eq!(second.spray.said, [BUSY]);

    first.release.notify_one();
    settle().await;
    assert!(gate.is_free());
    // The same Offer again: the drop booked nothing.
    assert!(second.spray.handle(&offer, OTHER, &mut second.link).await);
    settle().await;
    assert!(second.started.try_recv().is_ok());
    assert_eq!(second.spray.said, [BUSY, ANSWERED]);
}

#[tokio::test(start_paused = true)]
async fn an_aborted_trial_frees_the_right() {
    let (mut first, _, gate) = two_contacts();
    let offer = easy_offer(7);
    assert!(first.spray.handle(&offer, PEER, &mut first.link).await);
    settle().await;
    assert!(!gate.is_free());
    drop(first);
    settle().await;
    assert!(gate.is_free());
}

#[tokio::test(start_paused = true)]
async fn an_easy_side_is_answered_while_the_right_is_taken() {
    let mut rig = rig(Some(Role::Easy), Some(ENDPOINT));
    let gate = HardGate::default();
    let _held = gate.answer(OWN, OTHER).expect("a free gate");
    let mut ground = easy(mpsc::unbounded_channel().0, Arc::default());
    ground.hard = gate;
    rig.spray = Spray::new(ground);
    assert!(rig.spray.handle(&hard_offer(7), PEER, &mut rig.link).await);
    assert_eq!(rig.link.sent().len(), 1);
}
