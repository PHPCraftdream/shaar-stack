//! Scripted, socket-free action races. Poll the role to quiescence without advancing time.
use super::super::tests::{act, dialed, request};
use super::*;
use crate::ConnectionActionError::{AlreadyDirect, Busy, RateLimited};

#[tokio::test(start_paused = true)]
async fn pending_route_and_stream_hear_actions_without_restarting() {
    for next in [Next::Silent, Next::Link] {
        let (native, standby) = (World::new(next), World::new(Next::Silent));
        native.mute.set(true);
        let world = &native;
        with_standby_lane(&native, &standby, |opens, actions| async move {
            let mut answer = request(&opens).await;
            dialed(world, 1).await;
            let linked = matches!(next, Next::Link);
            let expected = if linked { AlreadyDirect } else { Busy };
            assert_eq!(act(&actions, Action::TryDirect).await, Err(expected));
            let prefer = Action::Prefer(Some(PathKind::Native));
            assert_eq!(act(&actions, prefer).await, Ok(()));
            assert!(futures::poll!(&mut answer).is_pending());
            assert_eq!(world.users.borrow().len(), usize::from(linked));
            assert_eq!((world.owners.get(), world.dials()), (1, 1));
            assert_eq!(
                act(&actions, Action::Disconnect("bye".into())).await,
                Ok(())
            );
            assert_eq!(answer.try_recv().unwrap(), Err(ForwardError::PeerClosed));
            let reason = if linked { "bye" } else { "" };
            assert_eq!(world.reason.borrow().as_slice(), reason.as_bytes());
        })
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn disconnect_reaches_pending_standby_after_native_recovers() {
    let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
    let (world, side) = (Rc::clone(&native), Rc::clone(&standby));
    side.mute.set(true);
    with_standby_lane(&native, &standby, |opens, actions| async move {
        let mut answer = request(&opens).await;
        dialed(&world, 1).await;
        dialed(&side, 1).await;
        assert_eq!(
            side.users.borrow().len(),
            1,
            "the standby stream setup waits"
        );
        world.next.set(Next::Link);
        tokio::time::sleep(Duration::from_secs(60)).await;
        dialed(&world, 2).await;
        assert_eq!(
            act(&actions, Action::Disconnect("recovered".into())).await,
            Ok(())
        );
        assert_eq!(answer.try_recv().unwrap(), Err(ForwardError::PeerClosed));
        assert_eq!(side.reason.borrow().as_slice(), b"recovered");
    })
    .await;
}

/// Regression: an open on the standby ended with its dead session after the direct path had come
/// back, and took the restored direct session with it.
#[tokio::test(start_paused = true)]
async fn stale_standby_open_keeps_restored_native_owner_for_reuse() {
    let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
    let (world, side) = (Rc::clone(&native), Rc::clone(&standby));
    side.mute.set(true);
    with_standby_lane(&native, &standby, |opens, actions| async move {
        let mut paths = world.paths.subscribe();
        let pending = request(&opens).await;
        dialed(&side, 1).await;

        world.next.set(Next::Link);
        tokio::time::advance(Duration::from_secs(60)).await;
        dialed(&world, 2).await;
        drop(
            paths
                .wait_for(|path| *path == Some(StreamPath::Native))
                .await
                .expect("native route remains published"),
        );

        side.dead.set(1);
        side.close_link(1);
        assert_eq!(
            pending.await.expect("stale standby open answers"),
            Err(ForwardError::PeerClosed)
        );
        assert_eq!(*paths.borrow(), Some(StreamPath::Native));
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(world.dials(), 2, "reuse the restored native link");
        assert_eq!(world.owners.get(), 1, "keep the restored owner");
        drop(actions);
    })
    .await;
}

/// Disconnect preempts both the active and queued opens; neither can start a replacement owner.
#[tokio::test(start_paused = true)]
async fn disconnect_preempts_active_and_queued_opens_without_redial() {
    let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
    let (world, side) = (Rc::clone(&native), Rc::clone(&standby));
    side.mute.set(true);
    with_standby_lane(&native, &standby, |opens, actions| async move {
        let first = request(&opens).await;
        dialed(&world, 1).await;
        dialed(&side, 1).await;
        let mut second = request(&opens).await;
        assert_eq!((world.owners.get(), world.dials()), (1, 1));

        assert_eq!(
            act(&actions, Action::Disconnect("queued-close".into())).await,
            Ok(())
        );
        // Answered before the close was: an open left in the queue would dial after it.
        assert_eq!(
            second.try_recv().expect("answered by now"),
            Err(ForwardError::PeerClosed)
        );
        assert_eq!(
            first.await.expect("first open answered"),
            Err(ForwardError::PeerClosed)
        );
        assert_eq!(side.reason.borrow().as_slice(), b"queued-close");
        assert_eq!((world.owners.get(), world.dials()), (1, 1));

        side.mute.set(false);
        side.next.set(Next::Fail);
        world.next.set(Next::Link);
        assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
        assert_eq!(world.owners.get(), 2, "fresh open builds one owner");
        assert_eq!(world.dials(), 2, "only the fresh open dials native");
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn stale_and_disconnected_owners_keep_preference_and_direct_pacing() {
    for disconnect in [false, true] {
        let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
        let (world, side) = (Rc::clone(&native), Rc::clone(&standby));
        with_standby_lane(&native, &standby, |opens, actions| async move {
            assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
            let prefer = Action::Prefer(Some(PathKind::Yggdrasil));
            assert_eq!(act(&actions, prefer).await, Ok(()));
            assert_eq!(act(&actions, Action::TryDirect).await, Ok(()));
            if disconnect {
                assert_eq!(
                    act(&actions, Action::Disconnect(String::new())).await,
                    Ok(())
                );
            } else {
                side.close_link(1);
            }
            assert_eq!(open(&opens).await, Ok((2, PathKind::Yggdrasil)));
            assert_eq!(world.owners.get(), 2);
            assert_eq!(act(&actions, Action::TryDirect).await, Err(RateLimited));
            world.next.set(Next::Link);
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(open(&opens).await, Ok((2, PathKind::Yggdrasil)));
            assert_eq!(act(&actions, Action::Prefer(None)).await, Ok(()));
            assert!(matches!(open(&opens).await, Ok((_, PathKind::Native))));
        })
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn disconnect_reaches_superseded_standby_and_native_even_after_owner_loss() {
    for (lose_owner, text) in [(false, "current owner"), (true, "retained only")] {
        let (native, standby) = (World::new(Next::Fail), World::new(Next::Link));
        let (world, side) = (&native, &standby);
        with_standby_lane(&native, &standby, |opens, actions| async move {
            assert_eq!(open(&opens).await, Ok((1, PathKind::Yggdrasil)));
            world.next.set(Next::Link);
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(open(&opens).await, Ok((2, PathKind::Native)));
            if lose_owner {
                let mut paths = world.paths.subscribe();
                world.refusals.send_replace(Some(NetworkError::Closed));
                paths.changed().await.expect("lane lives");
                assert_eq!(*paths.borrow(), None);
                assert_eq!(world.closes(), 1);
            }
            for link in [side, world] {
                assert_eq!(link.live_links(), 1);
                assert_eq!(link.users.borrow().len(), 1);
                assert!(link.reason.borrow().is_empty());
            }
            assert_eq!(act(&actions, Action::Disconnect(text.into())).await, Ok(()));
            assert_eq!(side.reason.borrow().as_slice(), text.as_bytes(), "standby");
            assert_eq!(world.reason.borrow().as_slice(), text.as_bytes(), "native");
        })
        .await;
    }
}
