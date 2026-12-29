use super::super::tests::{INTERNAL, LOCAL, fake, pcp_answer};
use super::*;
use crate::network::signaling::ports::recv_past_reset;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle};

/// Seconds are the unit of a lease on the wire, so the leases are one or two seconds long.
const FAST: Timing = Timing {
    lifetime: Duration::from_secs(2),
    request_budget: Duration::from_millis(300),
    min_renew: Duration::from_millis(50),
    retry: Duration::from_millis(100),
    silent_retry: Duration::from_millis(100),
    recheck: Duration::from_secs(60),
};

pub(super) fn gateway(address: SocketAddr) -> Gateway {
    Gateway {
        address,
        upnp: SocketAddr::new(LOCAL, 9),
        local: LOCAL,
    }
}

pub(super) fn grant(request: &[u8], external_port: u16, seconds: u32) -> Vec<u8> {
    let mut answer = pcp_answer(request, 0, external_port);
    answer[4..8].copy_from_slice(&seconds.to_be_bytes());
    answer
}

pub(super) async fn reaches(state: &mut watch::Receiver<State>, external_port: u16) {
    tokio::time::timeout(
        Duration::from_secs(8),
        state.wait_for(
            |now| matches!(now, State::Mapped(mapping) if mapping.external_port == external_port),
        ),
    )
    .await
    .expect("mapped in time")
    .expect("keeper alive");
}

#[tokio::test]
async fn tcp_keeper_renews_changed_port_and_releases_that_grant_on_stop() {
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("tcp_keeper_renew_release", || {
            "controlled loopback gateway; TCP mapping renewal and stop deletion".to_owned()
        });
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start_tcp(gateway(gateway_fake.address), INTERNAL, FAST);
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    assert_eq!(request[36], 6, "initial request maps TCP");
    answer_grant(&request, answer, 51_111, 2);
    mapped_state(&mut state, 51_111).await;

    let (renewal, answer, _) = gateway_fake.request().await;
    assert_eq!(renewal[36], 6, "renewal preserves TCP");
    answer_grant(&renewal, answer, 52_222, 2);
    mapped_state(&mut state, 52_222).await;
    assert!(matches!(keeper.state(), State::Mapped(mapping)
        if mapping.transport == Transport::Tcp && mapping.external_port == 52_222));

    keeper.stop().await;
    let releases = gateway_fake.releases.lock().unwrap();
    assert!(
        releases.iter().any(|request| {
            request.len() == 60
                && request[36] == 6
                && request[4..8] == [0, 0, 0, 0]
                && request[40..42] == INTERNAL.to_be_bytes()
                && request[42..44] == [0, 0]
        }),
        "stop releases the TCP mapping"
    );
}
#[tokio::test]
async fn tcp_keeper_reports_loss_after_a_renewal_is_silent() {
    let _flake =
        crate::startup::facade::tests::Flake959Guard::new("tcp_keeper_silent_renewal", || {
            "loopback gateway answers initial grant then stays silent".to_owned()
        });
    let answer_first = Arc::new(AtomicBool::new(true));
    let answers = Arc::clone(&answer_first);
    let gateway_fake = fake(move |_, request| {
        if answers.swap(false, Ordering::SeqCst) {
            vec![grant(request, 51_111, 1)]
        } else {
            Vec::new()
        }
    })
    .await;
    let keeper = Keeper::start_tcp(gateway(gateway_fake.address), INTERNAL, FAST);
    let mut state = keeper.watch();
    mapped_state(&mut state, 51_111).await;
    tokio::time::timeout(
        Duration::from_secs(4),
        state.wait_for(|now| matches!(now, State::Unavailable(_))),
    )
    .await
    .expect("silent renewal becomes unavailable after the lease ends")
    .expect("keeper remains alive");
    assert!(matches!(keeper.state(), State::Unavailable(_)));
    keeper.stop().await;
}

#[tokio::test]
async fn a_silent_home_gateway_is_looked_up_again() {
    let first_answers = Arc::new(AtomicBool::new(true));
    let answering = Arc::clone(&first_answers);
    let first = fake(move |_, request| {
        if answering.load(Ordering::SeqCst) {
            vec![grant(request, 51_111, 2)]
        } else {
            Vec::new()
        }
    })
    .await;
    let second = fake(|_, request| vec![grant(request, 52_222, 2)]).await;
    let (first_gateway, second_gateway) = (gateway(first.address), gateway(second.address));
    let lookups = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&lookups);
    let (sender, mut state) = watch::channel(State::Pending);
    let (gateway, _seen) = watch::channel(None);
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(keep(
        (Source::Home, INTERNAL, Transport::Udp, None, FAST),
        sender,
        gateway,
        stopped,
        move || {
            let found = if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                first_gateway
            } else {
                second_gateway
            };
            async move { Some(found) }
        },
    ));
    reaches(&mut state, 51_111).await;
    first_answers.store(false, Ordering::SeqCst);
    reaches(&mut state, 52_222).await;
    assert_eq!(lookups.load(Ordering::SeqCst), 2, "one lookup per router");
    let _ = stop.send(());
    task.await.expect("keeper task joins");
}

#[tokio::test]
async fn a_named_gateway_is_never_looked_up() {
    let answers = Arc::new(AtomicBool::new(true));
    let answering = Arc::clone(&answers);
    let named = fake(move |_, request| {
        if answering.load(Ordering::SeqCst) {
            vec![grant(request, INTERNAL, 2)]
        } else {
            Vec::new()
        }
    })
    .await;
    let lookups = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&lookups);
    let (sender, mut state) = watch::channel(State::Pending);
    let named = gateway(named.address);
    let (gateway, _seen) = watch::channel(Some(named));
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(keep(
        (Source::Fixed(named), INTERNAL, Transport::Udp, None, FAST),
        sender,
        gateway,
        stopped,
        move || {
            counted.fetch_add(1, Ordering::SeqCst);
            async { None }
        },
    ));
    reaches(&mut state, INTERNAL).await;
    answers.store(false, Ordering::SeqCst);
    tokio::time::timeout(
        Duration::from_secs(8),
        state.wait_for(|now| matches!(now, State::Unavailable(_))),
    )
    .await
    .expect("the silence is noticed")
    .expect("keeper alive");
    assert_eq!(lookups.load(Ordering::SeqCst), 0);
    let _ = stop.send(());
    task.await.expect("keeper task joins");
}

pub(super) struct ControlledGateway {
    pub(super) address: SocketAddr,
    requests: mpsc::Receiver<(Vec<u8>, oneshot::Sender<Vec<u8>>, tokio::time::Instant)>,
    /// The requests the gateway answers by itself: the releases.
    pub(super) releases: Arc<Mutex<Vec<Vec<u8>>>>,
    task: JoinHandle<()>,
}

impl Drop for ControlledGateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ControlledGateway {
    /// The next request. The wait is bounded (in test time) so a request that never comes fails
    /// the case at once, instead of leaving a paused clock to spin.
    pub(super) async fn request(
        &mut self,
    ) -> (Vec<u8>, oneshot::Sender<Vec<u8>>, tokio::time::Instant) {
        tokio::time::timeout(Duration::from_secs(30), self.requests.recv())
            .await
            .expect("no further request reached the gateway")
            .expect("gateway task alive")
    }
}

pub(super) async fn controlled_gateway() -> ControlledGateway {
    let socket = Arc::new(
        UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap(),
    );
    let address = socket.local_addr().unwrap();
    let (send, requests) = mpsc::channel(8);
    let releases = Arc::new(Mutex::new(Vec::new()));
    let logged = Arc::clone(&releases);
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        loop {
            let Ok((length, from)) = recv_past_reset(&socket, &mut buffer).await else {
                return;
            };
            let request = buffer[..length].to_vec();
            if request.get(4..8) == Some(&[0_u8; 4][..]) {
                logged.lock().unwrap().push(request.clone());
                let _ = socket.send_to(&grant(&request, 0, 0), from).await;
                continue;
            }
            // The frozen instant at which the request reached the gateway: recorded here in
            // the parent, immediately after `recv_from` returns, so no spawned task can let
            // paused time advance before the handoff timestamp is taken.
            let sent = tokio::time::Instant::now();
            let socket = Arc::clone(&socket);
            let send = send.clone();
            tokio::spawn(async move {
                let (answer, response) = oneshot::channel::<Vec<u8>>();
                if send.send((request.clone(), answer, sent)).await.is_err() {
                    return;
                }
                if let Ok(answer) = response.await {
                    let _ = socket.send_to(&answer, from).await;
                }
            });
        }
    });
    ControlledGateway {
        address,
        requests,
        releases,
        task,
    }
}

pub(super) fn answer_grant(
    request: &[u8],
    answer: oneshot::Sender<Vec<u8>>,
    external_port: u16,
    seconds: u32,
) {
    answer.send(grant(request, external_port, seconds)).unwrap();
}

pub(super) async fn mapped_state(
    state: &mut watch::Receiver<State>,
    external_port: u16,
) -> Mapping {
    // Bounded in test time: a state that never comes fails the case instead of spinning.
    let mapped = tokio::time::timeout(
        Duration::from_secs(30),
        state.wait_for(
            |now| matches!(now, State::Mapped(mapping) if mapping.external_port == external_port),
        ),
    )
    .await
    .expect("the keeper did not report the wanted mapping")
    .expect("keeper alive");
    match &*mapped {
        State::Mapped(mapping) => mapping.clone(),
        other => panic!("{other:?}"),
    }
}

async fn pending_state(state: &mut watch::Receiver<State>) {
    tokio::time::timeout(
        Duration::from_secs(3),
        state.wait_for(|now| *now == State::Pending),
    )
    .await
    .expect("lease expires in time")
    .expect("keeper alive");
}

fn paced(lifetime: Duration, min_renew: Duration) -> Timing {
    Timing {
        lifetime,
        request_budget: Duration::from_secs(10),
        min_renew,
        retry: Duration::from_millis(100),
        silent_retry: Duration::from_millis(100),
        recheck: Duration::from_secs(60),
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_successful_renewal_maps_again_after_the_old_lease_expires() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_millis(100)),
    );
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    answer_grant(&request, answer, 51_111, 1);
    mapped_state(&mut state, 51_111).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(500)).await;
    let (renewal, response, _) = gateway_fake.request().await;
    tokio::time::advance(Duration::from_millis(750)).await;
    pending_state(&mut state).await;
    assert_eq!(keeper.state(), State::Pending);
    answer_grant(&renewal, response, 52_222, 2);
    mapped_state(&mut state, 52_222).await;
    assert!(matches!(keeper.state(), State::Mapped(mapping) if mapping.external_port == 52_222));
    keeper.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_one_second_lease_equal_to_minimum_renewal_pacing_expires_at_renewal_boundary() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_secs(1)),
    );
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    answer_grant(&request, answer, 51_111, 1);
    mapped_state(&mut state, 51_111).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(matches!(keeper.state(), State::Mapped(mapping) if mapping.external_port == 51_111));
    assert!(matches!(
        gateway_fake.requests.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    tokio::time::advance(Duration::from_millis(1)).await;
    pending_state(&mut state).await;
    assert_eq!(
        keeper.state(),
        State::Pending,
        "lease expires at pacing boundary"
    );
    let (renewal, response, _) = gateway_fake.request().await;
    answer_grant(&renewal, response, 52_222, 2);
    mapped_state(&mut state, 52_222).await;
    assert!(matches!(keeper.state(), State::Mapped(mapping) if mapping.external_port == 52_222));
    keeper.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_short_lease_expires_before_minimum_renewal_pacing_is_due() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_secs(2)),
    );
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    answer_grant(&request, answer, INTERNAL, 1);
    mapped_state(&mut state, INTERNAL).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_secs(1)).await;
    pending_state(&mut state).await;
    assert!(matches!(
        gateway_fake.requests.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    tokio::time::advance(Duration::from_secs(1)).await;
    let (renewal, response, _) = gateway_fake.request().await;
    answer_grant(&renewal, response, INTERNAL, 2);
    mapped_state(&mut state, INTERNAL).await;
    keeper.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_lease_longer_than_renewal_pace_waits_until_pacing_is_due() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_millis(100)),
    );
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    answer_grant(&request, answer, 51_111, 2);
    mapped_state(&mut state, 51_111).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(matches!(
        gateway_fake.requests.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    tokio::time::advance(Duration::from_millis(1)).await;
    let (renewal, response, _) = gateway_fake.request().await;
    answer_grant(&renewal, response, 52_222, 2);
    mapped_state(&mut state, 52_222).await;
    keeper.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_failed_renewal_after_expiry_reports_unavailable() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_millis(100)),
    );
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    answer_grant(&request, answer, INTERNAL, 1);
    mapped_state(&mut state, INTERNAL).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(500)).await;
    let (renewal, response, _) = gateway_fake.request().await;
    tokio::time::advance(Duration::from_millis(500)).await;
    pending_state(&mut state).await;
    response
        .send(pcp_answer(&renewal, 2, 0))
        .expect("renewal response is held");
    state
        .wait_for(|now| *now == State::Unavailable(MapError::Refused(2)))
        .await
        .expect("keeper alive");
    assert_eq!(keeper.state(), State::Unavailable(MapError::Refused(2)));
    keeper.stop().await;
}

#[tokio::test(start_paused = true)]
async fn stopping_while_a_renewal_is_in_flight_keeps_expired_state_pending() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_millis(100)),
    );
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    answer_grant(&request, answer, INTERNAL, 1);
    mapped_state(&mut state, INTERNAL).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(500)).await;
    let (_renewal, response, _) = gateway_fake.request().await;
    tokio::time::advance(Duration::from_millis(500)).await;
    pending_state(&mut state).await;
    keeper.stop().await;
    drop(response);
    assert_eq!(*state.borrow(), State::Pending);
    assert!(
        gateway_fake.releases.lock().unwrap().is_empty(),
        "no release after the old lease deadline"
    );
}

#[tokio::test(start_paused = true)]
async fn a_late_grant_is_counted_from_the_request_not_the_answer() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_millis(100)),
    );
    let mut state = keeper.watch();
    let (request, answer, sent) = gateway_fake.request().await;
    // The paused clock only moves when the case moves it: the handoff instant is the send time.
    assert_eq!(sent, tokio::time::Instant::now(), "the clock is frozen");
    tokio::time::advance(Duration::from_millis(500)).await;
    answer_grant(&request, answer, 51_111, 1);
    let mapping = mapped_state(&mut state, 51_111).await;
    assert_eq!(
        mapping.details.lease_deadline,
        Some(sent + Duration::from_secs(1)),
        "the lease counts from the request, not the delayed answer"
    );
    keeper.stop().await;
}

#[tokio::test(start_paused = true)]
async fn a_grant_that_ended_before_its_answer_arrived_is_never_mapped_nor_released() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_millis(100)),
    );
    let state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    // The answer carries a one-second lease and arrives after one and a half seconds: counted
    // from the request, the grant already ended.
    tokio::time::advance(Duration::from_millis(1500)).await;
    answer_grant(&request, answer, 51_111, 1);
    // Step the paused clock past the keeper's follow-up pace, looking at the state each time.
    for _ in 0..20 {
        tokio::time::advance(Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert!(
            !matches!(&*state.borrow(), State::Mapped(_)),
            "an expired grant is never mapped: {:?}",
            *state.borrow()
        );
    }
    keeper.stop().await;
    assert!(
        gateway_fake.releases.lock().unwrap().is_empty(),
        "an expired grant is not released"
    );
}

#[test]
fn a_pending_is_published_once_until_another_state_is_seen() {
    let (state, mut watch) = watch::channel(State::Unavailable(MapError::Silent));
    let mut pending = false;
    publish_pending(&mut pending, &state);
    assert!(watch.has_changed().unwrap());
    drop(watch.borrow_and_update());
    publish_pending(&mut pending, &state);
    assert!(!watch.has_changed().unwrap(), "no second identical pending");
    pending = false;
    publish_pending(&mut pending, &state);
    assert!(watch.has_changed().unwrap(), "pending again after a change");
}

#[tokio::test(start_paused = true)]
async fn a_failed_renewal_while_the_grant_is_live_keeps_it_for_the_release_on_stop() {
    let mut gateway_fake = controlled_gateway().await;
    let keeper = Keeper::start(
        gateway(gateway_fake.address),
        INTERNAL,
        paced(Duration::from_secs(2), Duration::from_millis(100)),
    );
    let mut state = keeper.watch();
    let (request, answer, _) = gateway_fake.request().await;
    answer_grant(&request, answer, INTERNAL, 1);
    mapped_state(&mut state, INTERNAL).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(500)).await;
    let (renewal, response, _) = gateway_fake.request().await;
    response
        .send(pcp_answer(&renewal, 2, 0))
        .expect("renewal response is held");
    state
        .wait_for(|now| *now == State::Unavailable(MapError::Refused(2)))
        .await
        .expect("keeper alive");
    keeper.stop().await;
    let releases = gateway_fake.releases.lock().unwrap().clone();
    assert_eq!(releases.len(), 1, "the live old grant is released on stop");
    assert_eq!(&releases[0][4..8], &[0, 0, 0, 0], "lifetime zero");
    assert_eq!(&releases[0][24..36], &request[24..36], "same nonce");
}

#[tokio::test]
async fn a_fixed_keeper_exposes_its_gateway_at_once() {
    let named = fake(|_, request| vec![grant(request, INTERNAL, 2)]).await;
    let named_gateway = gateway(named.address);
    let keeper = Keeper::start(named_gateway, INTERNAL, FAST);
    assert_eq!(
        keeper.gateway(),
        Some(named_gateway),
        "known before the task runs"
    );
    keeper.stop().await;
}

#[tokio::test]
async fn a_home_keeper_exposes_the_gateway_only_after_its_lookup() {
    let home = fake(|_, request| vec![grant(request, INTERNAL, 2)]).await;
    let found = gateway(home.address);
    let (gateway, seen) = watch::channel(None);
    let (sender, mut state) = watch::channel(State::Pending);
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(keep(
        (Source::Home, INTERNAL, Transport::Udp, None, FAST),
        sender,
        gateway,
        stopped,
        move || async move { Some(found) },
    ));
    assert_eq!(*seen.borrow(), None, "the lookup has not run yet");
    reaches(&mut state, INTERNAL).await;
    assert_eq!(*seen.borrow(), Some(found));
    let _ = stop.send(());
    task.await.expect("keeper task joins");
}

#[tokio::test]
async fn a_stop_after_a_failed_renewal_still_deletes_at_the_granting_router() {
    let mut granted = false;
    // Grants once, never answers the renewal, and answers the deletion.
    let home = fake(move |_, request| {
        if request[4..8] == [0; 4] {
            vec![grant(request, 0, 0)]
        } else if std::mem::replace(&mut granted, true) {
            Vec::new()
        } else {
            vec![grant(request, 51_111, 6)]
        }
    })
    .await;
    let found = gateway(home.address);
    let lookups = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&lookups);
    let (sender, mut state) = watch::channel(State::Pending);
    let (gateway, _seen) = watch::channel(None);
    let (stop, stopped) = oneshot::channel();
    let timing = Timing {
        request_budget: Duration::from_secs(1),
        ..FAST
    };
    let task = tokio::spawn(keep(
        (Source::Home, INTERNAL, Transport::Udp, None, timing),
        sender,
        gateway,
        stopped,
        move || {
            let first = counted.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if !first {
                    // The second lookup never ends, so the stop arrives during it.
                    std::future::pending::<()>().await;
                }
                Some(found)
            }
        },
    ));
    reaches(&mut state, 51_111).await;
    tokio::time::timeout(Duration::from_secs(8), async {
        while lookups.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the router is looked up again");
    let _ = stop.send(());
    task.await.expect("keeper task joins");
    let requests = home.requests();
    let deletion = requests.iter().find(|sent| sent[4..8] == [0; 4]);
    let deletion = deletion.expect("the live mapping is deleted");
    assert_eq!(deletion[24..36], requests[0][24..36], "the same mapping");
}
