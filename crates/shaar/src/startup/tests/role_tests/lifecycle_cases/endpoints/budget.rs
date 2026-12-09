//! Direct Servers under one program stream budget: weights follow the Server lifecycle.
//! Seeds 0x48, 0x4E, 0x4F, 0x50 (unique per test, because identity claims are process-wide).

use std::time::Duration;

use tokio::sync::oneshot;

use super::super::fixtures::identity;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_program_budget_tracks_server_lifecycle_weights() {
    use std::num::NonZeroU32;

    use crate::network::{ForwardError, ServiceStream};
    use crate::startup::facade::{
        AllowList, Client, ProgramBudget, RunningClient, RunningServer, SdkError, Server,
    };

    const WAIT: Duration = Duration::from_secs(20);
    const SERVER_A: u8 = 0x48;
    const SERVER_B: u8 = 0x4E;
    const CLIENT_A: u8 = 0x4F;
    const CLIENT_B: u8 = 0x50;
    type HeldStream = (ServiceStream, oneshot::Sender<()>);

    async fn start_client(seed: u8, server: &RunningServer) -> RunningClient {
        let address = server.local_addr().expect("direct server address");
        Client::builder(identity(seed), server.address())
            .server_address(address)
            .build()
            .expect("direct client builds")
            .start()
            .await
            .expect("direct client starts")
    }

    async fn exchange_and_hold(
        client: &RunningClient,
        request: &'static [u8; 16],
        controls: &mut tokio::sync::mpsc::Receiver<oneshot::Sender<()>>,
    ) -> HeldStream {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = client.connect().await.expect("stream admitted");
        stream.write_all(request).await.expect("request writes");
        let mut reply = [0; 16];
        stream.read_exact(&mut reply).await.expect("reply received");
        assert_eq!(&reply, request, "handler confirms exact payload");
        let release = tokio::time::timeout(WAIT, controls.recv())
            .await
            .expect("handler publishes release control")
            .expect("handler control channel remains open");
        (stream, release)
    }

    async fn release_all(
        holds: Vec<HeldStream>,
        completions: &mut tokio::sync::mpsc::Receiver<()>,
    ) {
        let count = holds.len();
        for (stream, release) in holds {
            release.send(()).expect("handler is waiting for release");
            drop(stream);
        }
        for _ in 0..count {
            tokio::time::timeout(WAIT, completions.recv())
                .await
                .expect("handler confirms stream drop")
                .expect("completion channel remains open");
        }
    }

    fn server(
        seed: u8,
        client_seed: u8,
        budget: ProgramBudget,
        weight: u32,
        controls: tokio::sync::mpsc::Sender<oneshot::Sender<()>>,
        completions: tokio::sync::mpsc::Sender<()>,
    ) -> Server {
        Server::builder(identity(seed))
            .allow(AllowList::new([crate::identity::PeerKey::of(&identity(client_seed))]).unwrap())
            .bind("127.0.0.1:0".parse().unwrap())
            .handler(move |_peer, mut stream: ServiceStream| {
                let controls = controls.clone();
                let completions = completions.clone();
                async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut request = [0; 16];
                    if stream.read_exact(&mut request).await.is_ok()
                        && stream.write_all(&request).await.is_ok()
                        && stream.shutdown().await.is_ok()
                    {
                        let (release, wait) = oneshot::channel();
                        if controls.send(release).await.is_ok() {
                            let _ = wait.await;
                        }
                    }
                    drop(stream);
                    let _ = completions.send(()).await;
                }
            })
            .budget(budget, weight)
            .build()
            .expect("budgeted server builds")
    }

    let budget = ProgramBudget::isolated(NonZeroU32::new(4)).expect("isolated four-stream budget");
    let (b_controls_tx, mut b_controls) = tokio::sync::mpsc::channel(4);
    let (b_done_tx, mut b_done) = tokio::sync::mpsc::channel(4);
    let server_b = tokio::time::timeout(
        WAIT,
        server(
            SERVER_B,
            CLIENT_B,
            budget.clone(),
            1,
            b_controls_tx,
            b_done_tx,
        )
        .start(),
    )
    .await
    .expect("B starts in time")
    .expect("B starts");
    let client_b = start_client(CLIENT_B, &server_b).await;

    // B owns all four slots before A is active.
    let mut b_holds = Vec::new();
    for request in [
        b"B-stream-0000001",
        b"B-stream-0000002",
        b"B-stream-0000003",
        b"B-stream-0000004",
    ] {
        b_holds.push(exchange_and_hold(&client_b, request, &mut b_controls).await);
    }
    assert!(matches!(
        client_b.connect_with_path().await,
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));
    let failed_a = Server::builder(identity(SERVER_A))
        .allow(AllowList::new([crate::identity::PeerKey::of(&identity(CLIENT_A))]).unwrap())
        .handler(|_peer, _stream: ServiceStream| async {})
        .bind(server_b.local_addr().expect("B address"))
        .budget(budget.clone(), 3)
        .build()
        .expect("budgeted server builds")
        .start()
        .await;
    assert!(
        matches!(failed_a, Err(SdkError::Network(_))),
        "A start fails on B's occupied address"
    );
    assert!(
        matches!(
            client_b.connect_with_path().await,
            Err(SdkError::Forward(ForwardError::LimitReached))
        ),
        "failed A start leaves B's four-slot quota unchanged"
    );
    release_all(b_holds, &mut b_done).await;
    // No ghost share: with A absent B refills its four slots, and the fifth is refused.
    let mut b_refill = Vec::new();
    for request in [
        b"B-refill-0000001",
        b"B-refill-0000002",
        b"B-refill-0000003",
        b"B-refill-0000004",
    ] {
        b_refill.push(exchange_and_hold(&client_b, request, &mut b_controls).await);
    }
    assert!(matches!(
        client_b.connect_with_path().await,
        Err(SdkError::Forward(ForwardError::LimitReached))
    ));
    let b_temporary = b_refill.pop().expect("four refilled streams");
    release_all(b_refill, &mut b_done).await;

    let (a_controls_tx, mut a_controls) = tokio::sync::mpsc::channel(4);
    let (a_done_tx, mut a_done) = tokio::sync::mpsc::channel(4);
    let mut server_a = tokio::time::timeout(
        WAIT,
        server(
            SERVER_A,
            CLIENT_A,
            budget.clone(),
            3,
            a_controls_tx,
            a_done_tx,
        )
        .start(),
    )
    .await
    .expect("A starts in time")
    .expect("A starts");
    let client_a = start_client(CLIENT_A, &server_a).await;
    let mut a_holds = Vec::new();
    for request in [
        b"A-stream-0000001",
        b"A-stream-0000002",
        b"A-stream-0000003",
    ] {
        a_holds.push(exchange_and_hold(&client_a, request, &mut a_controls).await);
    }
    assert!(
        matches!(
            client_a.connect_with_path().await,
            Err(SdkError::Forward(ForwardError::LimitReached))
        ),
        "A's weight-three share admits exactly three concurrent streams"
    );
    assert!(
        matches!(
            client_b.connect_with_path().await,
            Err(SdkError::Forward(ForwardError::LimitReached))
        ),
        "B's held stream fills its weight-one share"
    );

    release_all(a_holds, &mut a_done).await;
    tokio::time::timeout(WAIT, client_a.shutdown())
        .await
        .expect("A client closes")
        .unwrap();
    tokio::time::timeout(WAIT, server_a.shutdown())
        .await
        .expect("A stops")
        .unwrap();
    let b_after_stop = exchange_and_hold(&client_b, b"B-after-stop-001", &mut b_controls).await;
    release_all(vec![b_temporary, b_after_stop], &mut b_done).await;

    // Re-register A after its joined stop with equal weights: each server gets two slots.
    let (a2_controls_tx, mut a2_controls) = tokio::sync::mpsc::channel(4);
    let (a2_done_tx, mut a2_done) = tokio::sync::mpsc::channel(4);
    server_a = tokio::time::timeout(
        WAIT,
        server(
            SERVER_A,
            CLIENT_A,
            budget.clone(),
            1,
            a2_controls_tx,
            a2_done_tx,
        )
        .start(),
    )
    .await
    .expect("restarted A starts in time")
    .expect("A restarts with a changed weight");
    let client_a2 = start_client(CLIENT_A, &server_a).await;
    let mut a2_holds = Vec::new();
    for request in [b"restart-A-000001", b"restart-A-000002"] {
        a2_holds.push(exchange_and_hold(&client_a2, request, &mut a2_controls).await);
    }
    let mut b2_holds = Vec::new();
    for request in [b"B-reweight-00001", b"B-reweight-00002"] {
        b2_holds.push(exchange_and_hold(&client_b, request, &mut b_controls).await);
    }
    assert!(
        matches!(
            client_a2.connect_with_path().await,
            Err(SdkError::Forward(ForwardError::LimitReached))
        ),
        "restarted A's weight-one share admits exactly two concurrent streams"
    );
    assert!(
        matches!(
            client_b.connect_with_path().await,
            Err(SdkError::Forward(ForwardError::LimitReached))
        ),
        "B's equal-weight share admits exactly two concurrent streams"
    );
    release_all(a2_holds, &mut a2_done).await;
    release_all(b2_holds, &mut b_done).await;
    tokio::time::timeout(WAIT, client_a2.shutdown())
        .await
        .expect("restarted client closes")
        .unwrap();
    tokio::time::timeout(WAIT, server_a.shutdown())
        .await
        .expect("restarted A stops")
        .unwrap();
    let b_after_restart_stop =
        exchange_and_hold(&client_b, b"B-after-stop-002", &mut b_controls).await;
    release_all(vec![b_after_restart_stop], &mut b_done).await;
    tokio::time::timeout(WAIT, client_b.shutdown())
        .await
        .expect("B client closes")
        .unwrap();
    tokio::time::timeout(WAIT, server_b.shutdown())
        .await
        .expect("B stops")
        .unwrap();
}
