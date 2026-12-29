//! Tests of the chain keeper against two controlled fake routers on the loopback.

use crate::network::signaling::ports::recv_past_reset;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time::Instant,
};

use super::{ChainGrant, ChainKeeper, ChainState};
use crate::network::observe::{SinkHandle, install_sink};
use crate::network::signaling::ports::mapping::{
    Gateway, Mapping, MappingDetails, Protocol, Timing, Transport,
    tests::{INTERNAL, LOCAL, pcp_answer},
};

/// The external address the inner gateway granted (the client the outer hop claims).
const INNER_WAN: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
/// The external address the outer gateway granted: the published endpoint.
const OUTER_WAN: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
const INNER_EXTERNAL_PORT: u16 = 51_001;
const OUTER_EXTERNAL_PORT: u16 = 51_002;
const OUTER_ENDPOINT: SocketAddr = SocketAddr::new(OUTER_WAN, OUTER_EXTERNAL_PORT);

/// The pace of the chain keeper tests: a two-second lifetime is renewed after
/// one; every request gets ten seconds, so only the case moves the clock.
const PACED: Timing = Timing {
    lifetime: Duration::from_secs(2),
    request_budget: Duration::from_secs(10),
    min_renew: Duration::from_millis(100),
    retry: Duration::from_millis(100),
    silent_retry: Duration::from_millis(100),
    recheck: Duration::from_secs(60),
};

fn grant(
    gateway: SocketAddr,
    client: IpAddr,
    internal_port: u16,
    external_port: u16,
    external_ip: IpAddr,
    lifetime: Duration,
    lease: Instant,
) -> ChainGrant {
    ChainGrant {
        gateway,
        client,
        mapping: Mapping {
            protocol: Protocol::Pcp,
            internal_port,
            transport: Transport::Udp,
            external_port,
            external_ip: Some(external_ip),
            lifetime,
            details: MappingDetails {
                lease_deadline: Some(lease),
                nonce: [0_u8; 12],
                igd: None,
            },
        },
    }
}

struct ControlledGateway {
    address: SocketAddr,
    requests: mpsc::Receiver<(Vec<u8>, oneshot::Sender<Vec<u8>>, Instant)>,
    task: JoinHandle<()>,
}

impl Drop for ControlledGateway {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl ControlledGateway {
    /// The next request. The wait is bounded (in test time) so a request that
    /// never comes fails the case at once, instead of leaving a paused clock to
    /// spin.
    async fn request(&mut self) -> (Vec<u8>, oneshot::Sender<Vec<u8>>, Instant) {
        tokio::time::timeout(Duration::from_secs(30), self.requests.recv())
            .await
            .expect("no further request reached the gateway")
            .expect("gateway task alive")
    }

    /// Only retransmissions of the silent renewal may be queued: none is a release.
    fn has_no_release(&mut self) {
        while let Ok((request, _, _)) = self.requests.try_recv() {
            assert!(
                !is_release(&request),
                "the expired outer grant is never released"
            );
        }
    }

    fn is_idle(&mut self) {
        assert!(
            matches!(
                self.requests.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "the gateway received an unexpected request",
        );
    }
}

async fn controlled_gateway() -> ControlledGateway {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let address = socket.local_addr().unwrap();
    let (send, requests) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut buffer = [0_u8; 128];
        loop {
            let Ok((length, from)) = recv_past_reset(&socket, &mut buffer).await else {
                return;
            };
            let request = buffer[..length].to_vec();
            // The frozen instant at which the request reached the gateway.
            let sent = Instant::now();
            let socket = Arc::clone(&socket);
            let send = send.clone();
            tokio::spawn(async move {
                let (answer, response) = oneshot::channel::<Vec<u8>>();
                if send.send((request, answer, sent)).await.is_err() {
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

struct Chain {
    inner: ControlledGateway,
    outer: ControlledGateway,
    keeper: ChainKeeper,
    state: watch::Receiver<ChainState>,
    lines: Arc<Mutex<Vec<String>>>,
}

/// A two-hop chain whose inner lease ends at `inner_lease` and outer lease at
/// `outer_lease`, with the given granted lifetimes: the renewal of each hop
/// falls due at half of its lifetime.
async fn chain(
    inner_lease: Instant,
    outer_lease: Instant,
    inner_lifetime: Duration,
    outer_lifetime: Duration,
) -> Chain {
    let inner = controlled_gateway().await;
    let outer = controlled_gateway().await;
    let first = Gateway {
        address: inner.address,
        upnp: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9),
        local: LOCAL,
    };
    // The outer grant's internal port is the inner grant's external port: the
    // tuple the outer request was built from at attempt time.
    let grants = vec![
        grant(
            first.address,
            LOCAL,
            INTERNAL,
            INNER_EXTERNAL_PORT,
            INNER_WAN,
            inner_lifetime,
            inner_lease,
        ),
        grant(
            outer.address,
            INNER_WAN,
            INNER_EXTERNAL_PORT,
            OUTER_EXTERNAL_PORT,
            OUTER_WAN,
            outer_lifetime,
            outer_lease,
        ),
    ];
    let lines = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&lines);
    install_sink(Some(SinkHandle::new(move |line: &str| {
        captured
            .lock()
            .expect("the line sink locks")
            .push(line.to_owned())
    })));
    let keeper = ChainKeeper::start(first, grants, PACED);
    install_sink(None);
    let state = keeper.watch();
    Chain {
        inner,
        outer,
        keeper,
        state,
        lines,
    }
}

fn grant_answer(
    request: &[u8],
    answer: oneshot::Sender<Vec<u8>>,
    external_port: u16,
    seconds: u32,
) {
    let mut reply = pcp_answer(request, 0, external_port);
    reply[4..8].copy_from_slice(&seconds.to_be_bytes());
    answer.send(reply).expect("the gateway answer is delivered");
}

fn refusal(request: &[u8], answer: oneshot::Sender<Vec<u8>>) {
    answer
        .send(pcp_answer(request, 2, 0))
        .expect("the refusal is delivered");
}

fn is_release(request: &[u8]) -> bool {
    request[4..8] == [0, 0, 0, 0]
}

async fn mapped_state(state: &mut watch::Receiver<ChainState>, outer: SocketAddr) {
    tokio::time::timeout(
        Duration::from_secs(5),
        state.wait_for(|now| *now == ChainState::Mapped { outer }),
    )
    .await
    .expect("the chain is published in time")
    .expect("the keeper is alive");
}

async fn lost_state(state: &mut watch::Receiver<ChainState>) {
    tokio::time::timeout(
        Duration::from_secs(5),
        state.wait_for(|now| *now == ChainState::Lost),
    )
    .await
    .expect("lost is published in time")
    .expect("the keeper is alive");
}

/// The outer release is taken and answered; the still-empty queue of the inner
/// gateway proves the outer release was requested first. Then the inner release
/// is taken and answered.
async fn outer_release_then_inner(outer: &mut ControlledGateway, inner: &mut ControlledGateway) {
    let (request, answer, _) = outer.request().await;
    assert!(
        is_release(&request),
        "the outer release carries no lifetime",
    );
    inner.is_idle();
    grant_answer(&request, answer, 0, 0);
    let (request, answer, _) = inner.request().await;
    assert!(
        is_release(&request),
        "the inner release carries no lifetime",
    );
    grant_answer(&request, answer, 0, 0);
}

/// The lines the chain keeper emitted, in order, asserted equal to `expected`.
fn assert_emitted(lines: &Arc<Mutex<Vec<String>>>, expected: &[&str]) {
    assert_eq!(
        lines
            .lock()
            .expect("the line sink locks")
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        expected
    );
}

#[tokio::test(start_paused = true)]
async fn a_two_hop_chain_is_published_with_the_outer_grants_endpoint() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    // Both renewals fall due after one second; at the tie the inner hop, the
    // earlier index, is renewed first.
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.inner.request().await;
    assert!(!is_release(&request), "the inner request is a renewal");
    grant_answer(&request, answer, INNER_EXTERNAL_PORT, 7200);
    // The outer renewal is already due when the inner answer is processed, so
    // it is sent at once.
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.outer.request().await;
    assert!(!is_release(&request), "the outer request is a renewal");
    grant_answer(&request, answer, OUTER_EXTERNAL_PORT, 7200);
    assert_eq!(
        chain.keeper.state(),
        ChainState::Mapped {
            outer: OUTER_ENDPOINT
        },
    );
    let stopper = tokio::spawn(chain.keeper.stop());
    outer_release_then_inner(&mut chain.outer, &mut chain.inner).await;
    stopper.await.expect("stop joins");
}

#[tokio::test(start_paused = true)]
async fn an_inner_refusal_loses_the_chain_and_releases_outer_first() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.inner.request().await;
    refusal(&request, answer);
    lost_state(&mut chain.state).await;
    assert_eq!(chain.keeper.state(), ChainState::Lost);
    // The outer release is open while the inner gateway has received nothing:
    // the outer hop is released first.
    let (request, answer, _) = chain.outer.request().await;
    assert!(is_release(&request));
    chain.inner.is_idle();
    grant_answer(&request, answer, 0, 0);
    let (request, answer, _) = chain.inner.request().await;
    assert!(is_release(&request));
    grant_answer(&request, answer, 0, 0);
    // The task ended by itself; the stop afterwards only joins it.
    chain.keeper.stop().await;
    assert_emitted(&chain.lines, &["shaar: chain outcome=lost reason=refused"]);
}

#[tokio::test(start_paused = true)]
async fn an_outer_lease_expires_while_its_renewal_is_silent() {
    let now = Instant::now();
    // The inner hop falls due after two seconds; the outer lease ends at 1.5s,
    // after its own renewal falls due at 1s.
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_millis(1500),
        Duration::from_secs(4),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let (renewal, answer, _) = chain.outer.request().await;
    assert!(!is_release(&renewal), "the outer request is a renewal");
    // The deadline, not the answer, ends the chain.
    tokio::time::advance(Duration::from_millis(500)).await;
    lost_state(&mut chain.state).await;
    assert_eq!(chain.keeper.state(), ChainState::Lost);
    // Only now the silent renewal is answered, with a refusal. The expired
    // outer grant is not released; the live inner one is.
    refusal(&renewal, answer);
    let (request, answer, _) = chain.inner.request().await;
    assert!(is_release(&request));
    grant_answer(&request, answer, 0, 0);
    chain.keeper.stop().await;
    // The silent renewal was retransmitted while the clock ran to the deadline.
    chain.outer.has_no_release();
    assert_emitted(&chain.lines, &["shaar: chain outcome=lost reason=lease"]);
}

#[tokio::test(start_paused = true)]
async fn a_stop_releases_outer_first_then_inner_and_ends() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    let stopper = tokio::spawn(chain.keeper.stop());
    let (request, answer, _) = chain.outer.request().await;
    assert!(is_release(&request));
    chain.inner.is_idle();
    // `Lost` is published before the releases end.
    assert_eq!(*chain.state.borrow(), ChainState::Lost);
    grant_answer(&request, answer, 0, 0);
    let (request, answer, _) = chain.inner.request().await;
    assert!(is_release(&request));
    grant_answer(&request, answer, 0, 0);
    stopper.await.expect("the task ends after the releases");
    assert_emitted(&chain.lines, &[]);
}

#[tokio::test(start_paused = true)]
async fn the_earliest_due_hop_is_renewed_first() {
    let now = Instant::now();
    // The inner hop lives four seconds and falls due after two; the outer hop
    // lives two seconds and falls due after one.
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(4),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.outer.request().await;
    assert!(
        !is_release(&request),
        "the outer hop, due first, is renewed"
    );
    chain.inner.is_idle();
    grant_answer(&request, answer, OUTER_EXTERNAL_PORT, 7200);
    tokio::time::advance(Duration::from_secs(1)).await;
    chain.outer.is_idle();
    let (request, answer, _) = chain.inner.request().await;
    assert!(
        !is_release(&request),
        "the inner renewal is due at two seconds"
    );
    grant_answer(&request, answer, INNER_EXTERNAL_PORT, 7200);
    let stopper = tokio::spawn(chain.keeper.stop());
    outer_release_then_inner(&mut chain.outer, &mut chain.inner).await;
    stopper.await.expect("stop joins");
}

#[tokio::test(start_paused = true)]
async fn an_outer_refusal_at_renewal_loses_the_chain() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    // Both renewals fall due at one second; at the tie the inner hop is renewed
    // first, and its renewed endpoint still matches the outer claim.
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.inner.request().await;
    assert!(!is_release(&request), "the inner request is a renewal");
    grant_answer(&request, answer, INNER_EXTERNAL_PORT, 7200);
    // The outer renewal is already due when the inner answer is processed.
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.outer.request().await;
    assert!(!is_release(&request), "the outer request is a renewal");
    refusal(&request, answer);
    lost_state(&mut chain.state).await;
    assert_eq!(chain.keeper.state(), ChainState::Lost);
    outer_release_then_inner(&mut chain.outer, &mut chain.inner).await;
    // The task ended by itself; the stop afterwards only joins it.
    chain.keeper.stop().await;
    assert_emitted(&chain.lines, &["shaar: chain outcome=lost reason=refused"]);
}

#[tokio::test(start_paused = true)]
async fn a_silent_outer_renewal_with_a_live_lease_loses_the_chain() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    // At the tie the inner hop is renewed first; its renewed endpoint still
    // matches the outer claim.
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.inner.request().await;
    assert!(!is_release(&request), "the inner request is a renewal");
    grant_answer(&request, answer, INNER_EXTERNAL_PORT, 7200);
    // The outer renewal is already due when the inner answer is processed.
    tokio::time::advance(Duration::from_secs(1)).await;
    // The answer handle stays alive, unused, so that the renewal is silent and not closed.
    let (renewal, _silent_answer, _) = chain.outer.request().await;
    assert!(!is_release(&renewal), "the outer request is a renewal");
    // The whole request budget passes without an answer while the outer lease
    // is still live: the silence itself loses the chain.
    tokio::time::advance(PACED.request_budget).await;
    lost_state(&mut chain.state).await;
    assert_eq!(chain.keeper.state(), ChainState::Lost);
    // The retransmissions of the silent renewal precede the release, which is
    // outer-first; the inner gateway receives nothing before it.
    loop {
        let (request, answer, _) = chain.outer.request().await;
        if is_release(&request) {
            chain.inner.is_idle();
            grant_answer(&request, answer, 0, 0);
            break;
        }
    }
    let (request, answer, _) = chain.inner.request().await;
    assert!(is_release(&request));
    grant_answer(&request, answer, 0, 0);
    // The task ended by itself; the stop afterwards only joins it.
    chain.keeper.stop().await;
    assert_emitted(&chain.lines, &["shaar: chain outcome=lost reason=silent"]);
}

/// Regression: a renewal that named another public address of the outer router changed nothing
/// in the published state.
#[tokio::test(start_paused = true)]
async fn an_outer_renewal_with_another_public_address_is_published() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(4),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.outer.request().await;
    assert!(!is_release(&request), "the outer hop is due first");
    let moved = Ipv4Addr::new(203, 0, 113, 77);
    let mut reply = pcp_answer(&request, 0, OUTER_EXTERNAL_PORT);
    reply[4..8].copy_from_slice(&7200_u32.to_be_bytes());
    reply[44..60].copy_from_slice(&moved.to_ipv6_mapped().octets());
    answer.send(reply).expect("the gateway answer is delivered");
    let endpoint = SocketAddr::from((moved, OUTER_EXTERNAL_PORT));
    mapped_state(&mut chain.state, endpoint).await;
    let stopper = tokio::spawn(chain.keeper.stop());
    outer_release_then_inner(&mut chain.outer, &mut chain.inner).await;
    stopper.await.expect("stop joins");
}

#[tokio::test(start_paused = true)]
async fn an_inner_renewal_that_changes_the_endpoint_loses_the_chain() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    // The inner renewal falls due first at the tie; the outer renewal is due at
    // the same instant but is never sent.
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.inner.request().await;
    assert!(!is_release(&request), "the inner request is a renewal");
    // The renewed grant names a different external port: the outer hop's claim,
    // built from the old endpoint, can no longer be honored.
    grant_answer(&request, answer, INNER_EXTERNAL_PORT + 1, 7200);
    lost_state(&mut chain.state).await;
    assert_eq!(chain.keeper.state(), ChainState::Lost);
    // The outer gateway stays idle until its release, which goes first.
    outer_release_then_inner(&mut chain.outer, &mut chain.inner).await;
    // The task ended by itself; the stop afterwards only joins it.
    chain.keeper.stop().await;
    assert_emitted(&chain.lines, &["shaar: chain outcome=lost reason=moved"]);
}

#[tokio::test(start_paused = true)]
async fn an_inner_renewal_without_an_external_address_keeps_the_chain() {
    let now = Instant::now();
    let mut chain = chain(
        now + Duration::from_secs(7200),
        now + Duration::from_secs(7200),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .await;
    mapped_state(&mut chain.state, OUTER_ENDPOINT).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.inner.request().await;
    assert!(!is_release(&request), "the inner request is a renewal");
    // The renewal is granted on the same port but states no external address
    // (an unspecified PCP address): that proves no changed tuple.
    let mut reply = pcp_answer(&request, 0, INNER_EXTERNAL_PORT);
    reply[4..8].copy_from_slice(&7200_u32.to_be_bytes());
    reply[44..60].fill(0);
    answer.send(reply).expect("the gateway answer is delivered");
    // The chain lives on: the next request of the outer gateway is its renewal.
    tokio::time::advance(Duration::from_secs(1)).await;
    let (request, answer, _) = chain.outer.request().await;
    assert!(!is_release(&request), "the outer request is a renewal");
    grant_answer(&request, answer, OUTER_EXTERNAL_PORT, 7200);
    assert_eq!(
        chain.keeper.state(),
        ChainState::Mapped {
            outer: OUTER_ENDPOINT
        },
    );
    let stopper = tokio::spawn(chain.keeper.stop());
    outer_release_then_inner(&mut chain.outer, &mut chain.inner).await;
    stopper.await.expect("stop joins");
}
