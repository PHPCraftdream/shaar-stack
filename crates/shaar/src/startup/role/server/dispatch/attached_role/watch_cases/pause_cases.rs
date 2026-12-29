//! The sessions that a lane keeps, and the lane of a paused contact.

use std::rc::Rc;
use std::time::Duration;

use super::super::tests::{Next, World, dialed, open, request, with_lane, with_pausable_lane};
use super::super::*;
use crate::identity::Identity;
use crate::network::Allowlist;

#[tokio::test(start_paused = true)]
async fn a_session_without_paths_is_kept_for_its_streams_until_it_ends() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.lose_paths();
        dialed(&script, 2).await;
        assert_eq!(script.live_links(), 2, "the stream's session stays");
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(script.live_links(), 2, "a newer stream cuts no older one");
        // The older connection ends; the idle lane releases its session. Under paused time the
        // sleep ends only once the lane has nothing left to do.
        script.close_link(1);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(script.live_links(), 1);
        Some(stop)
    })
    .await;
    assert_eq!(world.live_links(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_lane_keeps_no_more_than_two_sessions() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        for number in 2..=3 {
            script.lose_paths();
            dialed(&script, number).await;
            assert_eq!(script.live_links(), 2, "an idle lane, before the open");
            assert_eq!(open(&opens).await, Ok((number, PathKind::Native)));
            assert_eq!(script.live_links(), 2);
        }
        Some(stop)
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn an_idle_lane_holds_one_session_after_a_loss_and_a_redial() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        script.cut_links();
        dialed(&script, 2).await;
        assert_eq!(script.live_links(), 1, "the ended session was released");
        Some(stop)
    })
    .await;
}

/// A list with one key, and the pause of that key.
fn one_contact() -> (Allowlist, PeerKey, KeyPause) {
    let key = PeerKey::of(&Identity::from_seed([0x91; 32]));
    let list = Allowlist::new(&[key]).expect("one key fits");
    let pause = KeyPause::new(list.clone(), key);
    (list, key, pause)
}

const LONG: Duration = Duration::from_secs(600);

/// Turns red if a paused contact is dialed, if the session that ended in the pause keeps its
/// slot, or if the resume leaves the lane without a link.
#[tokio::test(start_paused = true)]
async fn a_link_lost_in_a_pause_is_released_at_once_and_dialed_after_the_resume() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    let (list, key, pause) = one_contact();
    with_pausable_lane(&world, pause, |opens, stop| async move {
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        list.pause(key).expect("the key is listed");
        tokio::time::sleep(LONG).await;
        assert_eq!(script.live_links(), 1, "the pause leaves the session alone");
        assert_eq!(*script.paths.borrow(), Some(StreamPath::Native));

        script.cut_links();
        tokio::time::sleep(LONG).await;
        assert_eq!(script.dials(), 1, "nothing is dialed in the pause");
        assert_eq!(script.live_links(), 0, "the ended session is released");
        assert_eq!(*script.paths.borrow(), None);

        list.resume(key).expect("the key is listed");
        dialed(&script, 2).await;
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        Some(stop)
    })
    .await;
}

/// Turns red if an open that waits for a route goes on dialing in the pause, or if one that
/// comes in the pause is served.
#[tokio::test(start_paused = true)]
async fn a_pause_ends_the_open_that_waits_and_refuses_the_next() {
    let world = World::new(Next::Fail);
    let script = Rc::clone(&world);
    let (list, key, pause) = one_contact();
    with_pausable_lane(&world, pause, |opens, stop| async move {
        let waiting = request(&opens).await;
        dialed(&script, 1).await;
        let before = Instant::now();
        list.pause(key).expect("the key is listed");
        assert_eq!(waiting.await, Ok(Err(ForwardError::PathUnavailable)));
        assert_eq!(open(&opens).await, Err(ForwardError::PathUnavailable));
        assert_eq!(before.elapsed(), Duration::ZERO, "both end at once");
        let dials = script.dials();
        tokio::time::sleep(LONG).await;
        assert_eq!(script.dials(), dials, "nothing is dialed in the pause");

        script.next.set(Next::Link);
        list.resume(key).expect("the key is listed");
        dialed(&script, dials + 1).await;
        Some(stop)
    })
    .await;
}

/// Turns red if a resume dials a contact that nothing asked for.
#[tokio::test(start_paused = true)]
async fn a_resume_dials_nothing_for_a_lane_that_was_never_opened() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    let (list, key, pause) = one_contact();
    with_pausable_lane(&world, pause, |_opens, stop| async move {
        list.pause(key).expect("the key is listed");
        tokio::time::sleep(LONG).await;
        list.resume(key).expect("the key is listed");
        tokio::time::sleep(LONG).await;
        assert_eq!(script.dials(), 0);
        Some(stop)
    })
    .await;
}
