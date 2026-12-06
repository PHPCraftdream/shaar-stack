use super::super::tests::{INTERNAL, LOCAL, fake, pcp_answer};
use super::*;
use std::sync::{
    Arc,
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
};

fn gateway(address: SocketAddr) -> Gateway {
    Gateway {
        address,
        upnp: SocketAddr::new(LOCAL, 9),
        local: LOCAL,
    }
}

fn grant(request: &[u8], external_port: u16, seconds: u32) -> Vec<u8> {
    let mut answer = pcp_answer(request, 0, external_port);
    answer[4..8].copy_from_slice(&seconds.to_be_bytes());
    answer
}

async fn reaches(state: &mut watch::Receiver<State>, external_port: u16) {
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
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(keep(
        Source::Home,
        INTERNAL,
        FAST,
        sender,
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
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(keep(
        Source::Fixed(gateway(named.address)),
        INTERNAL,
        FAST,
        sender,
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

struct ControlledGateway {
    address: SocketAddr,
    requests: mpsc::Receiver<(Vec<u8>, oneshot::Sender<Vec<u8>>)>,
    task: JoinHandle<()>,
}

impl Drop for ControlledGateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ControlledGateway {
    async fn request(&mut self) -> (Vec<u8>, oneshot::Sender<Vec<u8>>) {
        self.requests.recv().await.expect("gateway task alive")
    }
}

async fn controlled_gateway() -> ControlledGateway {
    let socket = Arc::new(
        UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap(),
    );
    let address = socket.local_addr().unwrap();
    let (send, requests) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        loop {
            let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let request = buffer[..length].to_vec();
            if request.get(4..8) == Some(&[0_u8; 4][..]) {
                let _ = socket.send_to(&grant(&request, 0, 0), from).await;
                continue;
            }
            let socket = Arc::clone(&socket);
            let send = send.clone();
            tokio::spawn(async move {
                let (answer, response) = oneshot::channel::<Vec<u8>>();
                if send.send((request.clone(), answer)).await.is_err() {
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
        task,
    }
}

fn answer_grant(
    request: &[u8],
    answer: oneshot::Sender<Vec<u8>>,
    external_port: u16,
    seconds: u32,
) {
    answer.send(grant(request, external_port, seconds)).unwrap();
}

async fn mapped_state(state: &mut watch::Receiver<State>, external_port: u16) {
    state
        .wait_for(
            |now| matches!(now, State::Mapped(mapping) if mapping.external_port == external_port),
        )
        .await
        .expect("keeper alive");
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
    let (request, answer) = gateway_fake.request().await;
    answer_grant(&request, answer, 51_111, 1);
    mapped_state(&mut state, 51_111).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(500)).await;
    let (renewal, response) = gateway_fake.request().await;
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
    let (request, answer) = gateway_fake.request().await;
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
    let (renewal, response) = gateway_fake.request().await;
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
    let (request, answer) = gateway_fake.request().await;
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
    let (renewal, response) = gateway_fake.request().await;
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
    let (request, answer) = gateway_fake.request().await;
    answer_grant(&request, answer, 51_111, 2);
    mapped_state(&mut state, 51_111).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(999)).await;
    assert!(matches!(
        gateway_fake.requests.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    tokio::time::advance(Duration::from_millis(1)).await;
    let (renewal, response) = gateway_fake.request().await;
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
    let (request, answer) = gateway_fake.request().await;
    answer_grant(&request, answer, INTERNAL, 1);
    mapped_state(&mut state, INTERNAL).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(500)).await;
    let (renewal, response) = gateway_fake.request().await;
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
    let (request, answer) = gateway_fake.request().await;
    answer_grant(&request, answer, INTERNAL, 1);
    mapped_state(&mut state, INTERNAL).await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(500)).await;
    let (_renewal, response) = gateway_fake.request().await;
    tokio::time::advance(Duration::from_millis(500)).await;
    pending_state(&mut state).await;
    keeper.stop().await;
    drop(response);
    assert_eq!(*state.borrow(), State::Pending);
}
