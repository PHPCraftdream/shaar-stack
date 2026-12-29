//! A Client has one place for a session. Its candidates are dialed beside each other over real
//! sockets here: a silent one must not keep the place from the one that answers.

use std::time::Duration;

use tokio::time::Instant;

use super::*;
use crate::identity::{Identity, PeerKey};
use crate::network::signaling::punch::{Kind, PunchLink, PunchMessage, SendError, encode};
use crate::network::{Allowlist, Endpoint, Limits, Session};
use crate::startup::role::client::route_link::punch_round;

const BOUND: Duration = Duration::from_secs(30);

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

struct Pair {
    client: Arc<SignaledEndpoint>,
    server: Endpoint,
    peer: PublicKey,
    /// Bound and never read: whoever dials it waits.
    silent: std::net::UdpSocket,
}

impl Pair {
    async fn new() -> Self {
        let (client_id, server_id) = (Identity::generate(), Identity::generate());
        let peer = server_id.transport_key().public();
        let allowed = PeerKey::from_iroh(client_id.transport_key().public());
        let allowlist = Allowlist::new(&[allowed]).expect("one key");
        let server = Endpoint::bind(&server_id, loopback(), allowlist, Limits::default());
        let one = Limits::new(1).expect("one session is a valid limit");
        let peers = [peer];
        let client = SignaledEndpoint::bind(&client_id, loopback(), loopback(), &peers, one);
        Self {
            client: Arc::new(client.await.expect("the client binds")),
            server: server.await.expect("the server binds"),
            peer,
            silent: std::net::UdpSocket::bind(loopback()).expect("a silent socket"),
        }
    }

    /// The silent address first, then the one of the Server.
    fn candidates(&self) -> Vec<SocketAddr> {
        let silent = self.silent.local_addr().expect("bound");
        vec![silent, self.server.local_addr()]
    }
}

/// Runs the Server beside `dial` until the dial ends by itself.
async fn beside<T>(server: &mut Endpoint, dial: impl Future<Output = T>) -> T {
    let serve = async {
        let _held = server.accept().await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        ended = tokio::time::timeout(BOUND, dial) => ended.expect("the dial ends"),
        () = serve => unreachable!("the accept side never ends"),
    }
}

/// Regression (2026-12-29, live): the record of a Server named four addresses, the first silent.
/// The other three were refused by the Client itself and then counted as failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_first_address_of_a_record_does_not_stop_the_next() {
    let mut pair = Pair::new().await;
    let mut dialer = NativeDialer::over(
        Arc::clone(&pair.client),
        pair.peer,
        SharedResources::detached_for_tests(),
        tokio::sync::watch::channel(None).0,
        None,
        None,
    );
    dialer.candidates = pair.candidates();
    let deadline = Instant::now() + Duration::from_secs(10);
    let phase = async {
        dialer
            .direct_phase(&Default::default(), deadline, false, false, None)
            .await
    };
    let session = beside(&mut pair.server, phase).await;
    assert!(matches!(session, Ok(Some(_))), "the second address answers");
    assert!(dialer.failed.is_empty(), "no address has failed");
}

/// A punch link whose peer answers the Offer once.
struct Answering(Option<Vec<u8>>);

impl PunchLink for Answering {
    async fn send(&self, _: &PunchMessage, _: Duration) -> Result<(), SendError> {
        Ok(())
    }

    async fn recv_raw(&mut self) -> Option<Vec<u8>> {
        match self.0.take() {
            Some(answer) => Some(answer),
            None => std::future::pending().await,
        }
    }
}

/// The same over a punch round, which dials all candidates of the Answer at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_punched_address_does_not_stop_the_next() {
    let mut pair = Pair::new().await;
    let answer = encode(&PunchMessage {
        kind: Kind::Answer,
        epoch: 1,
        candidates: pair.candidates(),
    });
    let mut link = Answering(Some(answer.expect("the answer encodes")));
    let (denial, resources) = (Denial::default(), SharedResources::detached_for_tests());
    let round = punch_round(
        &mut link,
        Arc::clone(&pair.client),
        Default::default(),
        pair.peer,
        (1, ScanEpoch::new()),
        &resources,
        Instant::now() + Duration::from_secs(10),
        None,
        &denial,
        false,
    );
    let (session, _): (Option<Session>, _) = beside(&mut pair.server, round).await;
    assert!(session.is_some(), "the second candidate answers");
}
