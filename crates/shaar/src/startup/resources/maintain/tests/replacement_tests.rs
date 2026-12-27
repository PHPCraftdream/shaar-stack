//! A clock that is set back ends the runtime owner; the maintenance loop starts a new one.

use std::sync::Mutex;

use super::super::replacement::{Backoff, Pauses, Restart};
use super::*;
use crate::native_discovery::runtime::owner::TestClock;

const WALL: i64 = 1_700_000_000_000_000;
const HOUR: Duration = Duration::from_secs(3600);

type ClockIdle = (
    TestClock,
    watch::Receiver<(u64, bool, u64, Option<Instant>)>,
);

struct Replacing {
    peer: LoopbackPeer,
    native: SignaledEndpoint,
    maintenance: Maintenance,
    /// The clock of each owner started so far; a refused start leaves none.
    clocks: Arc<Mutex<Vec<ClockIdle>>>,
    attempts: Arc<AtomicUsize>,
    first_fault: watch::Receiver<bool>,
}

/// The real maintenance loop over owners with controlled clocks; the first `refused`
/// replacements fail to start.
async fn replacing(seed: u8, first_pause: Duration, refused: usize) -> Replacing {
    let peer = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap) = peer.address else {
        panic!("IPv4 loopback bootstrap");
    };
    let identity = Identity::from_seed([seed; 32]);
    let native = SignaledEndpoint::bind(
        &identity,
        "127.0.0.1:0".parse().expect("loopback native bind"),
        "127.0.0.1:0".parse().expect("signaling bind"),
        &[],
        Limits::default(),
    )
    .await
    .expect("native endpoint for the endpoint watcher");
    let clocks = Arc::new(Mutex::new(Vec::new()));
    let attempts = Arc::new(AtomicUsize::new(0));
    let start = {
        let (clocks, attempts) = (Arc::clone(&clocks), Arc::clone(&attempts));
        move || {
            let (identity, clocks) = (identity.clone(), Arc::clone(&clocks));
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if (1..=refused).contains(&attempt) {
                    return Err(std::io::ErrorKind::AddrInUse.into());
                }
                let clock = TestClock::new(WALL);
                let bind = "127.0.0.1:0".parse().expect("Mainline bind");
                let owner =
                    RuntimeOwner::start_controlled(identity, bind, &[bootstrap], clock.clone())
                        .await?;
                let idle = owner.reflexive_control().idle_watch_for_tests();
                clocks.lock().expect("clock list").push((clock, idle));
                Ok(owner)
            }
        }
    };
    let owner = start().await.expect("the first owner");
    let first_fault = owner.clock_fault_watch();
    let restart = Restart {
        start: Box::new(move || Box::pin(start())),
        pauses: Pauses {
            first: first_pause,
            longest: HOUR,
            calm: HOUR,
        },
    };
    let maintenance = Maintenance::spawn_replacing(
        owner,
        native.native_addr_watcher(),
        PublishAddress::Off,
        false,
        Some(restart),
    );
    Replacing {
        peer,
        native,
        maintenance,
        clocks,
        attempts,
        first_fault,
    }
}

impl Replacing {
    /// Acknowledges the next record, waits until it counts as published, returns its list.
    async fn publishes(&mut self, seed: u8) -> Vec<SocketAddr> {
        let (source, transaction, signed, _item) =
            tokio::time::timeout(BUDGET, self.peer.capture_put_record())
                .await
                .expect("a record is published in time");
        self.peer.acknowledge(source, &transaction).await;
        tokio::time::timeout(BUDGET, async {
            while !matches!(
                Maintenance::query_status(&self.maintenance.commands).await,
                Some(PublicationStatus::Published { .. })
            ) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the record counts as published");
        decode(seed, &signed)
    }

    /// Sets the clock of the newest owner back and lets its periodic refresh find that.
    async fn set_clock_back(&self) {
        let newest = self.clocks.lock().expect("clock list").last().cloned();
        newest.expect("an owner").0.set_wall(WALL - 1);
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(61)).await;
        tokio::time::resume();
    }

    async fn stop(mut self) {
        self.maintenance.signal_stop();
        let joined = tokio::time::timeout(BUDGET, self.maintenance.join_task())
            .await
            .expect("the maintenance stops promptly");
        let Some(MaintenanceJoin::Exit(exit)) = joined else {
            panic!("the maintenance returns its owner");
        };
        let mut owner = exit.owner;
        owner.close().await.expect("the last owner is joined");
        self.native.close().await.expect("native endpoint joined");
    }
}

#[tokio::test]
async fn each_clock_fault_gets_a_new_owner_that_publishes_the_same_list() {
    use crate::{PublicationOutcome, ServerEvent};

    let seed = 0xE1;
    let mut rig = replacing(seed, Duration::from_millis(200), 0).await;
    let (sender, mut events) = tokio::sync::broadcast::channel(16);
    let control = PublicationControl::from_commands(rig.maintenance.commands.clone());
    tokio::time::timeout(BUDGET, control.observe(sender.downgrade()))
        .await
        .expect("registration completed before the first PUT acknowledgement")
        .expect("maintenance installed the observer");
    let first = rig.publishes(seed).await;
    assert_eq!(first.len(), 1, "one loopback endpoint candidate");
    let next = async |events: &mut tokio::sync::broadcast::Receiver<ServerEvent>| {
        tokio::time::timeout(BUDGET, events.recv())
            .await
            .expect("publication event in time")
            .expect("no lag or closure")
    };
    assert_eq!(
        next(&mut events).await,
        ServerEvent::Publication(PublicationOutcome::Published)
    );
    // Two refresh cycles with the clock itself left UNCHANGED (the controlled
    // monotonic is crate-private to `native`): the record timestamp still moves
    // forward via `next_timestamp`, so the previous record compares equal by
    // list, not by sequence. Each periodic PUT is rejected on the wire and the
    // owner reports `Failing { retry_step: 0 }`; nothing else may surface.
    for advance_by in [Duration::from_secs(11), Duration::from_secs(61)] {
        tokio::time::pause();
        tokio::time::advance(advance_by).await;
        tokio::time::resume();
        let (source, transaction, _signed, _item) =
            tokio::time::timeout(BUDGET, rig.peer.capture_put_record())
                .await
                .expect("the periodic refresh PUT arrives in time");
        rig.peer.reject(source, &transaction).await;
        assert_eq!(
            next(&mut events).await,
            ServerEvent::Publication(PublicationOutcome::Failing { retry_step: 0 })
        );
    }
    // Isolation: a 5-second rest passes the maintenance retry deadline (2s)
    // but not the 60s cap, and neither an extra event nor an extra PUT may
    // appear. The idle query is a real loop barrier, not a timed sleep.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::time::resume();
    assert!(
        Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
        "the loop answers the isolation barrier"
    );
    assert_eq!(
        events.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty),
        "no extra publication event while the clock rests"
    );
    rig.peer.assert_no_put_for(QUIET).await;
    let mut first_idle = {
        let clocks = rig.clocks.lock().expect("clock list");
        clocks.first().expect("the first owner").1.clone()
    };
    rig.maintenance.client_idle.send_replace(true);
    drop(
        tokio::time::timeout(BUDGET, first_idle.wait_for(|state| state.1))
            .await
            .expect("the initial owner learns the idle flag")
            .expect("the initial resolver lives"),
    );
    assert!(
        Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
        "the first owner rests"
    );
    drop(first_idle);
    for owners in [2, 3] {
        rig.set_clock_back().await;
        assert_eq!(rig.publishes(seed).await, first);
        let idle = {
            let clocks = rig.clocks.lock().expect("clock list");
            assert_eq!(clocks.len(), owners);
            clocks[owners - 1].1.clone()
        };
        assert!(idle.borrow().1, "the replacement rests before updates");
        rig.maintenance.client_idle.send_replace(false);
        let applied = Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await;
        assert!(applied, "the idle barrier answers");
        assert!(!idle.borrow().1, "the replacement control reports");
        rig.maintenance.client_idle.send_replace(true);
        assert!(
            Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
            "the replacement rests"
        );
        assert!(idle.borrow().1, "the replacement control rests");
        for outcome in [
            PublicationOutcome::ClockFault,
            PublicationOutcome::Replaced,
            PublicationOutcome::Published,
        ] {
            assert_eq!(next(&mut events).await, ServerEvent::Publication(outcome));
        }
    }
    rig.stop().await;
}

#[tokio::test]
async fn a_replacement_that_does_not_start_is_tried_again() {
    let seed = 0xE2;
    let mut rig = replacing(seed, Duration::from_millis(50), 2).await;
    let first = rig.publishes(seed).await;
    rig.set_clock_back().await;
    assert_eq!(rig.publishes(seed).await, first);
    assert_eq!(rig.attempts.load(Ordering::SeqCst), 4);
    rig.stop().await;
}

#[tokio::test]
async fn a_stop_during_the_pause_is_prompt_and_starts_no_owner() {
    let seed = 0xE3;
    let mut rig = replacing(seed, HOUR, 0).await;
    rig.publishes(seed).await;
    rig.set_clock_back().await;
    tokio::time::timeout(BUDGET, rig.first_fault.wait_for(|raised| *raised))
        .await
        .expect("the refresh finds the fault")
        .expect("the owner lives");
    let attempts = Arc::clone(&rig.attempts);
    rig.stop().await;
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

#[test]
fn pauses_double_to_the_longest_and_start_over_after_a_calm_owner() {
    let seconds = Duration::from_secs;
    let mut backoff = Backoff::new(Pauses {
        first: seconds(5),
        longest: seconds(30),
        calm: seconds(600),
    });
    let lived = seconds(1);
    let pauses = [(); 5].map(|()| backoff.take(lived));
    assert_eq!(pauses, [5, 10, 20, 30, 30].map(seconds));
    assert_eq!(backoff.take(seconds(600)), seconds(5));
    assert_eq!(backoff.take(lived), seconds(10));
}
