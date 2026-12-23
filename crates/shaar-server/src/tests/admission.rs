use std::time::Duration;

use shaar::identity::PeerKey;
use shaar::{
    identity::Identity,
    network::{Allowlist, Endpoint, ForwardError, Limits, NetworkError},
};
use tokio::time::timeout;

fn key(seed: u8) -> PeerKey {
    PeerKey::from_bytes(Identity::from_seed([seed; 32]).public_key_bytes()).unwrap()
}

#[tokio::test]
async fn denied_authenticated_peer_never_gets_a_session() {
    timeout(Duration::from_secs(10), async {
        let identity = Identity::from_seed([91; 32]);
        let mut server = Endpoint::bind(
            &identity,
            "127.0.0.1:0".parse().unwrap(),
            Allowlist::new(&[]).unwrap(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let client = Endpoint::bind(
            &Identity::from_seed([92; 32]),
            "127.0.0.1:0".parse().unwrap(),
            Allowlist::new(&[]).unwrap(),
            Limits::new(1).unwrap(),
        )
        .await
        .unwrap();
        let address = server.local_addr();
        let (accepted, connected) = tokio::join!(server.accept(), client.connect(key(91), address));
        assert!(matches!(accepted, Err(NetworkError::AccessDenied)));
        match connected {
            Ok(session) => {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let (app, bridge) = tokio::join!(
                    tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
                    listener.accept()
                );
                assert!(matches!(
                    session.forward(bridge.unwrap().0).await,
                    Err(ForwardError::AccessDenied)
                ));
                drop(app.unwrap());
            }
            Err(error) => assert!(matches!(error, NetworkError::AccessDenied)),
        }
        server.close().await;
        client.close().await;
    })
    .await
    .expect("admission deadline");
}

struct RefusedAttempts(u32);

impl super::super::SessionSource for RefusedAttempts {
    async fn next_session(&mut self) -> Result<shaar::network::Session, NetworkError> {
        if self.0 == 0 {
            return Err(NetworkError::Closed);
        }
        self.0 -= 1;
        Err(NetworkError::AccessDenied)
    }
}

#[tokio::test]
async fn the_direct_loop_bounds_its_refused_session_lines() {
    let mut refusals = shaar::network::RefusalLines::default();
    let mut shutdown = Box::pin(std::future::pending::<std::io::Result<()>>());
    let outcome = super::super::server_loop_with_options(
        &mut RefusedAttempts(100),
        "127.0.0.1:1".parse().unwrap(),
        &mut shutdown,
        super::super::GateLoopOptions {
            session_limit: 1,
            serving_budget: None,
            program: "shaar-server",
        },
        &mut tokio::task::JoinSet::new(),
        || std::future::ready(()),
        &mut refusals,
    )
    .await;
    assert_eq!(outcome, Err("SDK endpoint closed unexpectedly".into()));
    // 8 printed at once, the rest only counted.
    assert_eq!(refusals.suppressed(), 92);
}
