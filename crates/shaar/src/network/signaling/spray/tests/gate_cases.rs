//! The one right to run a hard side, and the release after a refused open.

use super::super::HardGate;
use super::*;

const OWN: [u8; 32] = [9; 32];
const FIRST: [u8; 32] = [1; 32];
const SECOND: [u8; 32] = [2; 32];

#[test]
fn one_right_is_out_at_a_time_and_its_drop_frees_it() {
    let gate = HardGate::default();
    let right = gate.answer(OWN, FIRST).expect("a free gate");
    assert!(gate.answer(OWN, SECOND).is_none() && gate.answer(OWN, FIRST).is_none());
    assert!(gate.offer(OWN, SECOND).is_none());
    drop(right);
    assert!(gate.offer(OWN, SECOND).is_some());
    assert!(gate.is_free(), "the unused right was dropped");
}

#[test]
fn only_the_same_pair_takes_the_own_offer_over_and_the_old_right_frees_nothing() {
    let gate = HardGate::default();
    let own = gate.offer(OWN, FIRST).expect("a free gate");
    assert!(gate.answer(OWN, SECOND).is_none());
    // Another identity of the program, offered to by the same peer.
    assert!(gate.answer(SECOND, FIRST).is_none());
    let answered = gate.answer(OWN, FIRST).expect("the same pair");
    assert!(!own.start(), "taken over");
    drop(own);
    assert!(!gate.is_free());
    drop(answered);
    assert!(gate.is_free());
}

#[test]
fn a_started_trial_is_not_taken_over() {
    let gate = HardGate::default();
    let own = gate.offer(OWN, FIRST).expect("a free gate");
    assert!(own.start());
    assert!(gate.answer(OWN, FIRST).is_none());
}

#[tokio::test(start_paused = true)]
async fn a_refused_socket_closes_a_quarter_of_the_open_ones_and_the_rest_listen_on() {
    let net = Net::new(12);
    let mut opener = net.opener(100);
    let (_keep, cancel) = watch::channel(false);
    let counters = Arc::new(Counters::new());
    let token = Rng::seeded(12).token();
    let plan = HardPlan {
        sockets: 200,
        schedule: INSTANT,
    };
    let run = run_hard(&mut opener, EASY, plan, trial_of(token, &counters, &cancel));
    let look = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        net.live_sockets()
    };
    let (hit, live) = tokio::join!(run, look);
    assert!(hit.is_none());
    assert_eq!(counters.report().sockets, 100);
    assert_eq!(live, 75);
}
