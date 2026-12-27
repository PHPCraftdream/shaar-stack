//! Lease and discovery-idle observations from the erased Client owner.

use super::*;
use crate::network::{ForwardError, ForwardStats, LocalForward};
use crate::path::{Mode, PathKind, PolicyConfig, StandbyOwner};
use futures::FutureExt;
use futures::task::ArcWake;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::{Notify, watch};

struct ChargedLink {
    _permit: crate::network::AdmissionPermit,
}

impl RouteLink for ChargedLink {
    fn forward(
        &self,
        _: LocalForward,
    ) -> Pin<Box<dyn Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>> {
        Box::pin(std::future::ready(Err(ForwardError::PathUnavailable)))
    }
}

struct ChargedDialer {
    slots: crate::network::AdmissionSlots,
    loss: watch::Receiver<bool>,
    allow: watch::Receiver<bool>,
    entered: Arc<Notify>,
    idle: watch::Receiver<bool>,
}

impl Dialer for ChargedDialer {
    type Link = ChargedLink;

    async fn dial(&mut self, _: Instant) -> Result<Self::Link, DialError> {
        assert!(
            !*self.idle.borrow(),
            "idle must clear before polling a dial"
        );
        self.entered.notify_one();
        self.allow.wait_for(|allowed| *allowed).await.expect("gate");
        Ok(ChargedLink {
            _permit: self.slots.try_admit().map_err(|_| DialError)?,
        })
    }

    async fn lost(&mut self, _: &Self::Link) {
        loop {
            if *self.loss.borrow_and_update() {
                return;
            }
            self.loss.changed().await.expect("retained loss sender");
        }
    }

    async fn close(&mut self) -> Result<(), DialError> {
        Ok(())
    }
}

struct FailedFallback {
    attempts: watch::Sender<usize>,
    gate: watch::Receiver<bool>,
}

impl Dialer for FailedFallback {
    type Link = ChargedLink;

    async fn dial(&mut self, _: Instant) -> Result<Self::Link, DialError> {
        self.attempts.send_modify(|attempts| *attempts += 1);
        if *self.gate.borrow() {
            tokio::task::yield_now().await;
        } else {
            self.gate.wait_for(|open| *open).await.unwrap();
        }
        Err(DialError)
    }

    async fn lost(&mut self, _: &Self::Link) {
        unreachable!("failed fallback never holds a link")
    }

    async fn close(&mut self) -> Result<(), DialError> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn fallback_retries_preserve_native_discovery_rest_until_loss() {
    use crate::identity::Identity;
    use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner, TestClock};

    let mut seed = [0; 32];
    seed[..2].copy_from_slice(&0xd7e5_u16.to_le_bytes());
    let identity = Identity::from_seed(seed);
    let target = n0_mainline::MutableItem::target_from_key(&identity.public_key_bytes(), None);
    let mut peer = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap) = peer.address else {
        panic!("IPv4 bootstrap");
    };
    let (count, mut gets) = watch::channel(0_usize);
    let responder = tokio::spawn(async move {
        loop {
            let (source, transaction) = peer.capture_get(target).await;
            count.send_modify(|n| *n += 1);
            peer.reply_get_vote(source, &transaction, Some([203, 0, 113, 5].into()))
                .await;
        }
    });
    let mut runtime = RuntimeOwner::start_controlled(
        identity,
        "127.0.0.1:0".parse().unwrap(),
        &[bootstrap],
        TestClock::new(1_700_000_000_000_000),
    )
    .await
    .unwrap();
    let control = runtime.reflexive_control();
    let mut hints = runtime.punch_hint_watch();
    let (sender, mut rest) = watch::channel(false);
    let (loss, observed_loss) = watch::channel(false);
    let (ready, allow) = watch::channel(true);
    let (attempts, mut retries) = watch::channel(0);
    let (release, gate) = watch::channel(false);
    let mut owner = StandbyOwner::new(
        ChargedDialer {
            slots: crate::network::AdmissionSlots::of(1),
            loss: observed_loss,
            allow,
            entered: Arc::new(Notify::new()),
            idle: sender.subscribe(),
        },
        FailedFallback { attempts, gate },
        Mode::Standby,
        PolicyConfig::default(),
    )
    .unwrap();
    let mut lease = None;
    let kind = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender))
        .await
        .unwrap();
    assert_eq!(kind, PathKind::Native);
    lease = ErasedClientOwner::route(&owner).map(|link| (kind, link));
    let mut next = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender));
    tokio::select! {
        result = &mut next => panic!("unexpected route change: {result:?}"),
        entered = retries.wait_for(|n| *n > 0) => assert_eq!(*entered.unwrap(), 1),
    }
    assert!(!*rest.borrow(), "initial fallback is still pending");
    assert!(!rest.has_changed().unwrap());
    release.send(true).unwrap();
    tokio::select! {
        result = &mut next => panic!("unexpected route change: {result:?}"),
        changed = rest.changed() => changed.unwrap(),
    }
    assert!(*rest.borrow_and_update());
    control.set_idle(*rest.borrow());
    tokio::task::yield_now().await;
    let start = Instant::now();
    let mut transitions = 0;
    for second in 1..=600 {
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(futures::poll!(&mut next).is_pending());
        // Even a false/true pair within one poll changes the watch version.
        if rest.has_changed().unwrap() {
            control.set_idle(*rest.borrow_and_update());
            transitions += 1;
        }
        if second < 600 {
            assert_eq!(*gets.borrow(), 0);
        }
    }
    assert!(*retries.borrow() >= 3, "fallback retried repeatedly");
    assert_eq!(start.elapsed(), Duration::from_secs(600));
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(5), hints.wait_for(Option::is_some))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*gets.borrow(), 1, "one self GET at the idle boundary");

    assert_eq!(transitions, 0, "no transient rest changes during retries");
    // A session that stood this long is redialed at once: hold that dial.
    ready.send(false).unwrap();
    loss.send(true).unwrap();
    assert!(futures::poll!(&mut next).is_pending());
    assert!(!*rest.borrow_and_update());
    control.set_idle(*rest.borrow());
    tokio::time::timeout(Duration::from_secs(5), gets.wait_for(|n| *n >= 2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*gets.borrow(), 2, "native loss triggers an immediate GET");
    drop(next);
    drop(lease);
    ErasedClientOwner::close(&mut owner).await.unwrap();
    runtime.close().await.unwrap();
    responder.abort();
    assert!(responder.await.unwrap_err().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn standby_idle_requires_native_and_no_pending_dial() {
    for native_first in [true, false] {
        let (sender, idle) = watch::channel(false);
        let (_loss, loss) = watch::channel(false);
        let (release, blocked) = watch::channel(false);
        let (_ready, ready) = watch::channel(true);
        let entered = Arc::new(Notify::new());
        let side = |first: bool| ChargedDialer {
            slots: crate::network::AdmissionSlots::of(1),
            loss: loss.clone(),
            allow: if first {
                ready.clone()
            } else {
                blocked.clone()
            },
            entered: if first {
                Arc::new(Notify::new())
            } else {
                entered.clone()
            },
            idle: sender.subscribe(),
        };
        let mut owner = StandbyOwner::new(
            side(native_first),
            side(!native_first),
            Mode::Standby,
            PolicyConfig::default(),
        )
        .unwrap();
        let mut lease = None;
        let kind = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender))
            .await
            .unwrap();
        let expected = if native_first {
            PathKind::Native
        } else {
            PathKind::Yggdrasil
        };
        assert_eq!(kind, expected);
        lease = ErasedClientOwner::route(&owner).map(|link| (kind, link));
        assert!(lease.is_some());
        assert!(!idle.has_changed().unwrap(), "no transient idle on return");
        let mut next = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender));
        assert!(futures::poll!(&mut next).is_pending());
        assert!(entered.notified().now_or_never().is_some());
        assert!(!*idle.borrow());
        if native_first {
            release.send(true).unwrap();
            assert!(futures::poll!(&mut next).is_pending());
            assert!(*idle.borrow(), "two loss watches are not dials");
        }
        drop(next);
        assert_eq!(lease.as_ref().map(|(kind, _)| *kind), Some(expected));
        drop(lease);
        ErasedClientOwner::close(&mut owner).await.unwrap();
    }
}

#[derive(Default)]
struct WakeProbe {
    notified: Notify,
}

impl ArcWake for WakeProbe {
    fn wake_by_ref(probe: &Arc<Self>) {
        probe.notified.notify_one();
    }
}

#[tokio::test(start_paused = true)]
async fn pending_loss_releases_role_lease_retains_worker_and_keeps_timer_waker() {
    for worker_holds_old_link in [false, true] {
        let slots = crate::network::AdmissionSlots::of(1);
        let (loss, observed_loss) = watch::channel(false);
        let (sender, idle) = watch::channel(false);
        let (allow, gate) = watch::channel(true);
        let entered = Arc::new(Notify::new());
        let config = PolicyConfig::default();
        let mut owner = StandbyOwner::new(
            ChargedDialer {
                slots: slots.clone(),
                loss: observed_loss,
                allow: gate,
                entered: entered.clone(),
                idle: sender.subscribe(),
            },
            MissingYggDialer,
            Mode::Signal,
            config,
        )
        .expect("bounded real policy owner");
        let mut lease = None;
        let kind = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender))
            .await
            .expect("initial route");
        lease = ErasedClientOwner::route(&owner).map(|link| (kind, link));
        assert_eq!(kind, PathKind::Native);
        assert!(*idle.borrow());
        entered.notified().await;
        allow.send(false).unwrap();
        let worker =
            worker_holds_old_link.then(|| Arc::clone(&lease.as_ref().expect("role lease").1));
        loss.send(true).expect("actual policy loss");
        let mut advanced = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender));
        let probe = Arc::new(WakeProbe::default());
        let waker = futures::task::waker_ref(&probe);
        let mut context = Context::from_waker(&waker);
        assert!(matches!(
            advanced.as_mut().poll(&mut context),
            Poll::Pending
        ));
        assert!(!*idle.borrow(), "loss clears idle during grace");
        assert_eq!(
            slots.available_permits(),
            usize::from(!worker_holds_old_link)
        );
        drop(worker);
        assert_eq!(slots.available_permits(), 1);
        loss.send(false).expect("the replacement path is not lost");
        // Discard any earlier notification; the next one must come from retained work.
        let _ = probe.notified.notified().now_or_never();
        tokio::time::advance(Duration::from_millis(config.loss_grace)).await;
        tokio::time::timeout(
            Duration::from_millis(config.attempt_timeout),
            probe.notified.notified(),
        )
        .await
        .expect("the original grace timer must retain its registered waker");
        tokio::select! {
            result = &mut advanced => panic!("replacement bypassed gate: {result:?}"),
            () = entered.notified() => {}
        }
        assert!(!*idle.borrow(), "replacement dial still pending");
        allow.send(true).unwrap();
        let kind = tokio::time::timeout(Duration::from_millis(config.attempt_timeout), advanced)
            .await
            .expect("bounded policy progress")
            .expect("replacement admission");
        assert_eq!(kind, PathKind::Native);
        assert!(*idle.borrow(), "replacement is standing");
        assert!(
            lease.is_none(),
            "withdrawn role lease was released during Pending"
        );
        lease = ErasedClientOwner::route(&owner).map(|link| (kind, link));
        assert_eq!(slots.available_permits(), 0);
        drop(lease);
        ErasedClientOwner::close(&mut owner)
            .await
            .expect("joined policy close");
        assert_eq!(slots.available_permits(), 1);
    }
}

/// A native session can go away while the first fallback dial is still pending, so before the
/// discovery ever rested: the resolver still probes at once.
#[tokio::test(start_paused = true)]
async fn native_loss_before_the_first_rest_probes_at_once() {
    use crate::identity::Identity;
    use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner, TestClock};

    let mut seed = [0; 32];
    seed[..2].copy_from_slice(&0xd7e9_u16.to_le_bytes());
    let identity = Identity::from_seed(seed);
    let target = n0_mainline::MutableItem::target_from_key(&identity.public_key_bytes(), None);
    let mut peer = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap) = peer.address else {
        panic!("IPv4 bootstrap");
    };
    let (count, mut gets) = watch::channel(0_usize);
    let responder = tokio::spawn(async move {
        loop {
            let (source, transaction) = peer.capture_get(target).await;
            count.send_modify(|n| *n += 1);
            peer.reply_get_vote(source, &transaction, Some([203, 0, 113, 5].into()))
                .await;
        }
    });
    let mut runtime = RuntimeOwner::start_controlled(
        identity,
        "127.0.0.1:0".parse().unwrap(),
        &[bootstrap],
        TestClock::new(1_700_000_000_000_000),
    )
    .await
    .unwrap();
    let control = runtime.reflexive_control();
    let (sender, mut rest) = watch::channel(false);
    let (loss, observed_loss) = watch::channel(false);
    let (_ready, allow) = watch::channel(true);
    let (attempts, mut retries) = watch::channel(0);
    let (_release, gate) = watch::channel(false);
    let mut owner = StandbyOwner::new(
        ChargedDialer {
            slots: crate::network::AdmissionSlots::of(1),
            loss: observed_loss,
            allow,
            entered: Arc::new(Notify::new()),
            idle: sender.subscribe(),
        },
        FailedFallback { attempts, gate },
        Mode::Standby,
        PolicyConfig::default(),
    )
    .unwrap();
    let mut lease = None;
    let kind = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender))
        .await
        .unwrap();
    assert_eq!(kind, PathKind::Native);
    lease = ErasedClientOwner::route(&owner).map(|link| (kind, link));
    let mut next = ErasedClientOwner::follow(&mut owner, &mut lease, Some(&sender));
    tokio::select! {
        result = &mut next => panic!("unexpected route change: {result:?}"),
        entered = retries.wait_for(|n| *n > 0) => assert_eq!(*entered.unwrap(), 1),
    }
    assert!(!rest.has_changed().unwrap(), "no rest has begun");

    tokio::time::resume();
    let before = *gets.borrow_and_update();
    loss.send(true).unwrap();
    assert!(futures::poll!(&mut next).is_pending());
    assert!(
        rest.has_changed().unwrap(),
        "the loss is reported without a rest"
    );
    assert!(!*rest.borrow_and_update());
    control.set_idle(*rest.borrow());
    // Far inside the ordinary refresh window, so only the loss can have asked.
    tokio::time::timeout(Duration::from_secs(5), gets.wait_for(|n| *n > before))
        .await
        .unwrap()
        .unwrap();

    drop(next);
    drop(lease);
    ErasedClientOwner::close(&mut owner).await.unwrap();
    runtime.close().await.unwrap();
    responder.abort();
    assert!(responder.await.unwrap_err().is_cancelled());
}
