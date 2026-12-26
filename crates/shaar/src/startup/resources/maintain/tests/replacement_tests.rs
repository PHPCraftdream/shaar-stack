//! A clock that is set back ends the runtime owner; the maintenance loop starts a new one.

use std::sync::Mutex;

use super::super::replacement::{Backoff, Pauses, Restart};
use super::*;
use crate::native_discovery::runtime::owner::TestClock;

const WALL: i64 = 1_700_000_000_000_000;
const HOUR: Duration = Duration::from_secs(3600);

struct Replacing {
    peer: LoopbackPeer,
    native: SignaledEndpoint,
    maintenance: Maintenance,
    /// The clock of each owner started so far; a refused start leaves none.
    clocks: Arc<Mutex<Vec<TestClock>>>,
    attempts: Arc<AtomicUsize>,
    controls: watch::Receiver<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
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
    let (controls, controls_receiver) = watch::channel(None::<Arc<dyn Fn() -> bool + Send + Sync>>);
    let start = {
        let (clocks, attempts) = (Arc::clone(&clocks), Arc::clone(&attempts));
        move || {
            let (identity, clocks, controls) =
                (identity.clone(), Arc::clone(&clocks), controls.clone());
            let attempt = attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                if (1..=refused).contains(&attempt) {
                    return Err(std::io::ErrorKind::AddrInUse.into());
                }
                let clock = TestClock::new(WALL);
                clocks.lock().expect("clock list").push(clock.clone());
                let bind = "127.0.0.1:0".parse().expect("Mainline bind");
                let owner =
                    RuntimeOwner::start_controlled(identity, bind, &[bootstrap], clock).await?;
                let control = owner.reflexive_control();
                controls.send_replace(Some(Arc::new(move || control.idle_for_tests())
                    as Arc<dyn Fn() -> bool + Send + Sync>));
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
        controls: controls_receiver,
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
        newest.expect("an owner").set_wall(WALL - 1);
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
    let seed = 0xE1;
    let mut rig = replacing(seed, Duration::from_millis(200), 0).await;
    let first = rig.publishes(seed).await;
    assert_eq!(first.len(), 1, "one loopback endpoint candidate");
    let first_control = rig
        .controls
        .borrow_and_update()
        .clone()
        .expect("the first control");
    rig.maintenance
        .client_idle
        .send(true)
        .expect("the client idle route stands");
    assert!(
        Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
        "the first owner rests"
    );
    assert!(first_control(), "the first control rests");
    for owners in [2, 3] {
        rig.set_clock_back().await;
        assert_eq!(rig.publishes(seed).await, first);
        assert_eq!(rig.clocks.lock().expect("clock list").len(), owners);
        let control = rig
            .controls
            .borrow_and_update()
            .clone()
            .expect("a replacement control");
        assert!(control(), "the replacement rests before updates");
        rig.maintenance
            .client_idle
            .send(false)
            .expect("the client idle route stands");
        let applied = Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await;
        assert!(applied, "the idle barrier answers");
        assert!(!control(), "the replacement control reports");
        rig.maintenance
            .client_idle
            .send(true)
            .expect("the client idle route stands");
        assert!(
            Maintenance::resolve_idle_for_tests(&rig.maintenance.commands).await,
            "the replacement rests"
        );
        assert!(control(), "the replacement control rests");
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
