//! What the lane loop tells the path watch of a key-only lane, over the scripted dialer.

use std::rc::Rc;

use super::tests::{Next, World, open, with_lane};
use super::*;

/// Turns red if a dialed link is not told, or an owner given up for a refusal stays told.
#[tokio::test(start_paused = true)]
async fn the_path_watch_reports_none_once_the_lane_gives_its_owner_up() {
    let world = World::new(Next::Link);
    let script = Rc::clone(&world);
    with_lane(&world, |opens, stop| async move {
        let mut paths = script.paths.subscribe();
        assert_eq!(*paths.borrow_and_update(), None, "no owner yet");
        assert_eq!(open(&opens).await, Ok((1, PathKind::Native)));
        assert_eq!(*paths.borrow_and_update(), Some(StreamPath::Native));
        script
            .refusals
            .send_replace(Some(NetworkError::AccessDenied));
        let told = tokio::time::timeout(std::time::Duration::from_secs(5), paths.changed()).await;
        told.expect("told in time").expect("the lane lives");
        assert_eq!(*paths.borrow_and_update(), None);
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(*paths.borrow_and_update(), Some(StreamPath::Native));
        Some(stop)
    })
    .await;
    assert_eq!(*world.paths.borrow(), None, "the stop gave the owner up");
}
