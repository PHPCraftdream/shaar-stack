#[tokio::test(start_paused = true)]
async fn a_ready_dialer_ends_the_fifth_pause_and_settles_the_route() {
    let counters = Arc::new(Counters::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let owner = scripted_owner(false, true, &counters);
    let mut rounds = Rounds::new(PolicyConfig::default());
    for _ in 0..4 {
        rounds.pause();
        rounds.resumed();
    }
    rounds.pause();
    let mut parts = live_parts(owner, listener);
    let (listening, _bound) = tokio::sync::watch::channel(None);
    let (client_idle, _idle_receiver) = tokio::sync::watch::channel(false);
    let mut shutdown = std::pin::pin!(std::future::pending::<()>());
    counters.readiness.notify_one();
    {
        let run = std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            Some(client_idle.clone()),
            None,
            &mut shutdown,
        ));
        tokio::select! {
            biased;
            result = run => panic!("unexpected {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert_eq!(counters.new_rounds.load(Ordering::SeqCst), 1);
    assert_eq!(
        parts.lease.as_ref().map(|(kind, _)| *kind),
        Some(PathKind::Native)
    );
    assert_eq!(rounds.resume_at(), None);
    assert_eq!(
        rounds.settle_at(),
        Some(Instant::now() + Duration::from_secs(5))
    );
    advance(Duration::from_secs(5)).await;
    {
        let run = std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            Some(client_idle.clone()),
            None,
            &mut shutdown,
        ));
        tokio::select! {
            biased;
            result = run => panic!("unexpected {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert_eq!(rounds.settle_at(), None);
    rounds.pause();
    assert_eq!(
        rounds.resume_at(),
        Some(Instant::now() + Duration::from_secs(4)),
        "a settled route restarts the backoff, not the minute"
    );
}

#[tokio::test(start_paused = true)]
async fn a_route_lost_before_it_stood_keeps_the_grown_pause() {
    let counters = Arc::new(Counters::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let owner = scripted_owner(false, true, &counters);
    let mut rounds = Rounds::new(PolicyConfig::default());
    for _ in 0..4 {
        rounds.pause();
        rounds.resumed();
    }
    rounds.pause();
    let mut parts = live_parts(owner, listener);
    let (listening, _bound) = tokio::sync::watch::channel(None);
    let (client_idle, _idle_receiver) = tokio::sync::watch::channel(false);
    let mut shutdown = std::pin::pin!(std::future::pending::<()>());
    counters.readiness.notify_one();
    {
        let run = std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            Some(client_idle.clone()),
            None,
            &mut shutdown,
        ));
        tokio::select! {
            biased;
            result = run => panic!("unexpected {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert_eq!(counters.new_rounds.load(Ordering::SeqCst), 1);
    assert_eq!(
        parts.lease.as_ref().map(|(kind, _)| *kind),
        Some(PathKind::Native)
    );
    assert_eq!(rounds.resume_at(), None);
    assert_eq!(
        rounds.settle_at(),
        Some(Instant::now() + Duration::from_secs(5))
    );
    // The route goes away before it has stood.
    parts.lease = None;
    advance(Duration::from_secs(5)).await;
    {
        let run = std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            Some(client_idle.clone()),
            None,
            &mut shutdown,
        ));
        tokio::select! {
            biased;
            result = run => panic!("unexpected {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert_eq!(rounds.settle_at(), None);
    rounds.pause();
    assert_eq!(
        rounds.resume_at(),
        Some(Instant::now() + Duration::from_secs(60)),
        "a lost route does not restart the backoff"
    );
}

#[tokio::test(start_paused = true)]
async fn an_exhausted_renewed_round_closes_eligible_parked_tcp_before_the_next_pause() {
    let counters = Arc::new(Counters::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let owner = StandbyOwner::new(
        ScriptedDialer {
            gated: true,
            success_after_round: false,
            fail: true,
            counters: Arc::clone(&counters),
        },
        MissingYggDialer,
        Mode::Signal,
        PolicyConfig {
            max_attempts: 1,
            ..Default::default()
        },
    )
    .unwrap();
    let mut rounds = Rounds::new(PolicyConfig::default());
    for _ in 0..4 {
        rounds.pause();
        rounds.resumed();
    }
    rounds.pause();
    advance(Duration::from_secs(10)).await;
    assert!(
        rounds.demand_due(),
        "TCP demand is eligible to renew the round"
    );
    let mut parts = live_parts(owner, listener);
    let (listening, _bound) = tokio::sync::watch::channel(None);
    let (client_idle, _idle_receiver) = tokio::sync::watch::channel(false);
    let mut shutdown = std::pin::pin!(std::future::pending::<()>());
    {
        let run = std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            Some(client_idle.clone()),
            None,
            &mut shutdown,
        ));
        tokio::select! {
            biased;
            result = run => panic!("unexpected {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert!(
        parts.waiting.is_some(),
        "eligible TCP waits for the renewed round"
    );
    assert_eq!(rounds.resume_at(), None);
    assert_eq!(counters.dials.load(Ordering::SeqCst), 1);

    counters.release.notify_one();
    assert!(
        parts.waiting.is_some(),
        "the released round still parks the client before the claims"
    );
    let exhausted_at = Instant::now();
    let mut byte = [0_u8; 1];
    {
        let run = std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            Some(client_idle),
            None,
            &mut shutdown,
        ));
        tokio::select! {
            biased;
            result = run => panic!("unexpected {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert_eq!(
        rounds.resume_at(),
        Some(exhausted_at + Duration::from_secs(60)),
        "the failed renewed round entered the next pause from the release"
    );
    assert!(
        parts.waiting.is_none(),
        "the failed renewed round drops parked TCP"
    );
    let eof = tokio::time::timeout(Duration::from_secs(1), client.read(&mut byte))
        .await
        .expect("EOF after claims")
        .unwrap();
    assert_eq!(eof, 0);
    assert_eq!(counters.new_rounds.load(Ordering::SeqCst), 1);
    assert_eq!(counters.dials.load(Ordering::SeqCst), 1);
    assert_eq!(counters.forwards.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn tracked_open_during_a_pause_is_refused_without_renewing_the_round() {
    let counters = Arc::new(Counters::default());
    let owner = scripted_owner(false, true, &counters);
    let (requests, openings) = tokio::sync::mpsc::channel(1);
    let (reply, mut answered) = tokio::sync::oneshot::channel();
    assert!(requests.try_send(reply).is_ok());
    let mut parts = LiveParts {
        owner: Some(Box::new(owner)),
        payload: None,
        listener: None,
        waiting: None,
        lease: None,
        workers: JoinSet::new(),
        openings: Some(openings),
        actions: None,
        pump_finished: false,
        outcome: None,
        events: None,
        path_observer: None,
    };
    let mut rounds = Rounds::new(PolicyConfig::default());
    for _ in 0..4 {
        rounds.pause();
        rounds.resumed();
    }
    rounds.pause();
    advance(Duration::from_secs(10)).await;
    let deadline = rounds.resume_at();
    let now = Instant::now();
    let (listening, _bound) = tokio::sync::watch::channel(None);
    let mut shutdown = std::pin::pin!(std::future::pending::<()>());
    {
        let run = std::pin::pin!(run_parts(
            &mut parts,
            None,
            &listening,
            Some(&mut rounds),
            None,
            None,
            &mut shutdown
        ));
        tokio::select! {
            biased;
            result = run => panic!("unexpected {result:?}"),
            () = std::future::ready(()) => {}
        }
    }
    assert!(matches!(
        answered.try_recv(),
        Ok(Err(ForwardError::PathUnavailable))
    ));
    assert_eq!(Instant::now(), now);
    assert_eq!(rounds.resume_at(), deadline);
    assert_eq!(counters.new_rounds.load(Ordering::SeqCst), 0);
    assert_eq!(counters.dials.load(Ordering::SeqCst), 0);
    assert!(parts.waiting.is_none());
    assert!(parts.workers.is_empty());
}

async fn close_scripted(counters: &Counters) -> Result<(), DialError> {
    if let Some(gate) = &counters.close_gate {
        gate.entered.notify_one();
        gate.release.notified().await;
    }
    Ok(())
}

fn dial_started(counters: &Counters) {
    counters.dials.fetch_add(1, Ordering::SeqCst);
    if let Some(gate) = &counters.close_gate {
        gate.dialing.notify_one();
    }
}

#[derive(Default)]
struct CloseGate {
    dialing: tokio::sync::Notify,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[tokio::test(start_paused = true)]
async fn shutdown_closes_parked_tcp_before_teardown_finishes() {
    let counters = Arc::new(Counters {
        close_gate: Some(Default::default()),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let owner = scripted_owner(true, true, &counters);
    let mut rounds = Rounds::new(PolicyConfig::default());
    for _ in 0..4 {
        rounds.pause();
        rounds.resumed();
    }
    rounds.pause();
    advance(Duration::from_secs(10)).await;
    let mut parts = live_parts(owner, listener);
    let (listening, _bound) = tokio::sync::watch::channel(None);
    let (client_idle, _idle_receiver) = tokio::sync::watch::channel(false);
    let gate = counters.close_gate.as_ref().unwrap();
    let mut shutdown = std::pin::pin!(async { gate.dialing.notified().await });
    bounded(std::pin::pin!(run_parts(
        &mut parts,
        None,
        &listening,
        Some(&mut rounds),
        Some(client_idle),
        None,
        &mut shutdown,
    )))
    .await
    .unwrap();
    assert!(parts.waiting.is_some(), "TCP remains parked at shutdown");
    assert_eq!(counters.forwards.load(Ordering::SeqCst), 0);
    let mut close = std::pin::pin!(close_parts(ClientParts {
        start: SharedResources::detached_start_for_tests(),
        resources: SharedResources::detached_for_tests(),
        live: parts,
        native: None,
        joined: false,
        mapping: None,
    }));
    bounded(std::pin::pin!(async {
        tokio::select! {
            result = close.as_mut() => panic!("close finished before the gate: {result:?}"),
            () = gate.entered.notified() => {}
        }
    }))
    .await;
    let mut byte = [0_u8; 1];
    bounded(std::pin::pin!(async {
        tokio::select! {
            result = close.as_mut() => panic!("close finished before EOF: {result:?}"),
            result = client.read(&mut byte) => {
                assert_eq!(result.unwrap(), 0, "EOF");
            }
        }
    }))
    .await;
    gate.release.notify_one();
    bounded(close).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn tcp_demand_at_four_seconds_resets_the_fifth_pause_and_dials_once() {
    scenario(false, Duration::from_millis(4000), false).await;
}

#[tokio::test(start_paused = true)]
async fn a_direct_request_after_a_standby_route_starts_a_fresh_spray_attempt() {
    use super::super::{Fake, Link, PEER, PUBLIC_IP, SprayDial, dial, settle};
    use crate::network::signaling::punch::EndReason;
    use crate::network::signaling::spray::Role;

    struct SprayNative {
        dial: SprayDial<Fake>,
        attempts: Arc<AtomicUsize>,
    }

    impl Dialer for SprayNative {
        type Link = ();

        async fn dial(&mut self, deadline: Instant) -> Result<Self::Link, DialError> {
            let epoch = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            let mut link = Link::new(super::super::Peer::Easy);
            self.dial
                .attempt(&mut link, PEER, epoch as u32, deadline, EndReason::Probe)
                .await;
            Err(DialError)
        }

        async fn lost(&mut self, _: &Self::Link) {
            std::future::pending::<()>().await;
        }

        async fn close(&mut self) -> Result<(), DialError> {
            Ok(())
        }
    }

    let attempts = Arc::new(AtomicUsize::new(0));
    let (spray, mut started) = dial(Some(Role::Hard), Some(PUBLIC_IP));
    let counters = Arc::new(Counters::default());
    let mut owner = StandbyOwner::new(
        SprayNative {
            dial: spray,
            attempts: Arc::clone(&attempts),
        },
        ScriptedDialer {
            gated: false,
            success_after_round: false,
            fail: false,
            counters,
        },
        Mode::Standby,
        PolicyConfig::default(),
    )
    .unwrap();
    assert_eq!(owner.follow().await.unwrap(), PathKind::Yggdrasil);
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    settle().await;
    assert_eq!(started.try_recv().map(|agreement| agreement.epoch), Ok(1));
    owner.try_direct().unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1), owner.follow())
            .await
            .is_err()
    );
    settle().await;
    assert!(attempts.load(Ordering::SeqCst) >= 2);
    assert!(started.try_recv().is_err());
}
