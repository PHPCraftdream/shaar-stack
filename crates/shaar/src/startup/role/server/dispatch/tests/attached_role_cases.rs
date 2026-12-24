// The attached Client role (MES-1b): one live Server A dials a second live
// Server B through A's own native stack, with the attach guard gating A's
// close and the sessions charged to A's one admission pool. Included into the
// test module of `attached.rs`, so no inner doc comment is allowed here.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::network::ForwardError;
use crate::startup::facade::server::attached::AttachedClient;
use crate::startup::facade::{AllowList, SdkError, Server, StreamPath};

use super::*;

/// Several times the 10 s native handshake bound: a hang detector for the
/// typed failure, never an oracle.
const OPEN_BOUND: Duration = Duration::from_secs(45);

/// Answers with the authenticated client key, then `|`, then the exact request.
fn replying_handler(hits: Arc<AtomicUsize>) -> StreamHandler {
    Arc::new(move |peer: PeerKey, mut stream| {
        let hits = Arc::clone(&hits);
        Box::pin(async move {
            hits.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            stream
                .read_to_end(&mut request)
                .await
                .expect("the attached handler reads its request");
            let mut reply = peer.to_string().into_bytes();
            reply.push(b'|');
            reply.extend_from_slice(&request);
            stream
                .write_all(&reply)
                .await
                .expect("the attached handler writes its reply");
            stream
                .shutdown()
                .await
                .expect("the attached handler finishes its reply");
        }) as Pin<Box<dyn Future<Output = ()> + Send>>
    })
}

/// Drives the dialed Server's live loop while awaiting one test future; the
/// Server ending early is a test failure, never a silent result.
async fn driving<T>(
    mut run: Pin<&mut impl Future<Output = Result<(), StartupError>>>,
    future: impl Future<Output = T>,
) -> T {
    tokio::select! {
        result = run.as_mut() => panic!("the dialed Server ended early: {result:?}"),
        value = future => value,
    }
}

/// Whether a failed unreachable open carried one of the typed failures.
fn unreachable_failure(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Forward(ForwardError::Deadline | ForwardError::PathUnavailable)
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_client_opens_one_native_stream_and_its_guard_gates_the_server_close() {
    let identity_a = Identity::from_seed(attach_seed(0x31));
    let identity_b = Identity::from_seed(attach_seed(0x33));
    let key_a = PeerKey::of(&identity_a);
    let key_b = PeerKey::of(&identity_b);
    let hits = Arc::new(AtomicUsize::new(0));
    let (mut role_a, config_a, transit_a, _bootstrap_a) = start_live_role(
        0x31,
        0x32,
        Allowlist::new(&[key_b]).expect("A's allowlist builds"),
        None,
    )
    .await;
    let (mut role_b, config_b, transit_b, _bootstrap_b) = start_live_role(
        0x33,
        0x34,
        Allowlist::new(&[key_a]).expect("B's allowlist builds"),
        Some(replying_handler(Arc::clone(&hits))),
    )
    .await;
    let stack_a = role_a
        .attached_stack()
        .expect("the live dialer exposes the attach stack");
    assert_eq!(
        stack_a.gate.count(),
        0,
        "no guard before the attached role starts"
    );
    let gate = stack_a.gate.clone();
    let slots_a = role_a
        .admission_slots_for_tests()
        .expect("the live Server exposes its admission pool");
    assert_eq!(
        slots_a.available_permits(),
        4,
        "A's pool starts with four permits"
    );
    let address_b = loopback_of(
        role_b
            .native_addr()
            .expect("the dialed Server has a native address"),
    );
    let started = AttachedClient::start(stack_a, key_a, key_b, vec![address_b]);
    let mut attached = timeout(WAIT, started)
        .await
        .expect("the attached role starts within the budget")
        .expect("the attached role starts");
    assert_eq!(gate.count(), 1, "the attached role holds one guard");
    {
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_b = std::pin::pin!(role_b.run(&mut shutdown_b));
        let opened = driving(run_b.as_mut(), timeout(WAIT, attached.open()))
            .await
            .expect("the attached open answers within the budget")
            .expect("the attached stream opens");
        assert_eq!(opened.path(), StreamPath::Native);
        assert_eq!(opened.path().to_string(), "native");
        let mut stream = opened.into_stream();
        assert_eq!(gate.count(), 1, "the guard lives while a stream is open");
        assert_eq!(
            slots_a.available_permits(),
            3,
            "the outbound session took one permit from A's one pool"
        );
        let payload: &[u8] = b"mes1b-attached";
        let exchange = async {
            stream.write_all(payload).await.expect("the request write");
            stream.shutdown().await.expect("the request finish");
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.expect("reply read");
            reply
        };
        let reply = driving(run_b.as_mut(), timeout(WAIT, exchange))
            .await
            .expect("the attached exchange finishes within the budget");
        let mut expected = key_a.to_string().into_bytes();
        assert_eq!(
            expected.len(),
            64,
            "the reply names A's key as 64 hex characters"
        );
        expected.push(b'|');
        expected.extend_from_slice(payload);
        assert_eq!(
            reply, expected,
            "the reply carries A's key and the exact payload"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "B's handler served one stream"
        );
        assert_eq!(gate.count(), 1, "the guard still lives after the exchange");
        assert_eq!(
            slots_a.available_permits(),
            3,
            "the held session keeps its permit"
        );

        let mut close_a = std::pin::pin!(role_a.shutdown());
        one_poll_parked(close_a.as_mut()).await;
        assert_eq!(
            gate.count(),
            1,
            "A's close stays parked while the guard lives"
        );

        attached.request_stop();
        let joined = driving(run_b.as_mut(), timeout(CLOSE_BUDGET, attached.wait()))
            .await
            .expect("the attached role joins within the budget");
        assert!(
            joined.is_ok(),
            "the attached role stops cleanly: {joined:?}"
        );
        assert_eq!(
            gate.count(),
            0,
            "the guard is released with the attached role"
        );
        assert_eq!(
            slots_a.available_permits(),
            4,
            "the stopped role returned its session to A's pool"
        );
        let after_stop = timeout(OPEN_BOUND, attached.open())
            .await
            .expect("the open after the stop answers within the budget");
        assert!(
            matches!(&after_stop, Err(SdkError::Closed)),
            "a stopped attached role refuses new opens: {after_stop:?}"
        );
        let closed_a = timeout(CLOSE_BUDGET, close_a.as_mut())
            .await
            .expect("A's joined close completes within the budget after the guard drops");
        assert!(closed_a.is_ok(), "A's joined close is clean: {closed_a:?}");
    }
    assert_eq!(gate.count(), 0);
    assert_binds_released(&config_a);
    let closed_b = timeout(CLOSE_BUDGET, role_b.shutdown())
        .await
        .expect("B's joined close completes within the budget");
    assert!(closed_b.is_ok(), "B's joined close is clean: {closed_b:?}");
    assert_binds_released(&config_b);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "B's handler was still hit once"
    );
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
    timeout(CLOSE_BUDGET, transit_b.close())
        .await
        .expect("transit B closes within the budget")
        .expect("transit B closes cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_open_to_a_refusing_allowlist_is_typed_and_releases_the_guard() {
    let identity_a = Identity::from_seed(attach_seed(0x41));
    let identity_b = Identity::from_seed(attach_seed(0x43));
    let key_a = PeerKey::of(&identity_a);
    let key_b = PeerKey::of(&identity_b);
    let other = Identity::from_seed(attach_seed(0x46));
    let key_other = PeerKey::of(&other);
    let hits = Arc::new(AtomicUsize::new(0));
    let (mut role_a, config_a, transit_a, _bootstrap_a) = start_live_role(
        0x41,
        0x42,
        Allowlist::new(&[key_b]).expect("A's allowlist builds"),
        None,
    )
    .await;
    let (mut role_b, config_b, transit_b, _bootstrap_b) = start_live_role(
        0x43,
        0x44,
        Allowlist::new(&[key_other]).expect("B's allowlist builds"),
        Some(replying_handler(Arc::clone(&hits))),
    )
    .await;
    let stack_a = role_a
        .attached_stack()
        .expect("the live dialer exposes the attach stack");
    let gate = stack_a.gate.clone();
    let slots_a = role_a
        .admission_slots_for_tests()
        .expect("the live Server exposes its admission pool");
    let address_b = loopback_of(
        role_b
            .native_addr()
            .expect("the dialed Server has a native address"),
    );
    let started = AttachedClient::start(stack_a, key_a, key_b, vec![address_b]);
    let mut attached = timeout(WAIT, started)
        .await
        .expect("the attached role starts within the budget")
        .expect("the attached role starts");
    assert_eq!(gate.count(), 1);
    {
        let mut shutdown_b = std::pin::pin!(std::future::pending::<()>());
        let mut run_b = std::pin::pin!(role_b.run(&mut shutdown_b));
        let refused = driving(run_b.as_mut(), timeout(OPEN_BOUND, attached.open()))
            .await
            .expect("the refused open answers within the handshake bound");
        let error = refused.expect_err("B's allowlist must refuse A");
        // The allowlist is enforced after the handshake, so the refusal can
        // surface as the typed access denial or as the refused dial's closed
        // native-path classification of a forwarding failure.
        assert!(
            matches!(&error, SdkError::AccessDenied | SdkError::Forward(_)),
            "the refusal is a typed denial or forwarding failure: {error:?}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the refusal never reaches B's handler"
        );
        assert_eq!(
            slots_a.available_permits(),
            4,
            "the refused dial returned its permit"
        );
        assert_eq!(gate.count(), 1, "the role lives after the refused dial");
        attached.request_stop();
        let joined = driving(run_b.as_mut(), timeout(CLOSE_BUDGET, attached.wait()))
            .await
            .expect("the attached role joins within the budget");
        assert!(
            joined.is_ok(),
            "the attached role stops cleanly: {joined:?}"
        );
        assert_eq!(gate.count(), 0, "the guard returns to zero after the stop");
    }
    let closed_a = timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A's joined close completes within the budget");
    assert!(closed_a.is_ok(), "A's joined close is clean: {closed_a:?}");
    assert_binds_released(&config_a);
    let closed_b = timeout(CLOSE_BUDGET, role_b.shutdown())
        .await
        .expect("B's joined close completes within the budget");
    assert!(closed_b.is_ok(), "B's joined close is clean: {closed_b:?}");
    assert_binds_released(&config_b);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "B's handler was never reached"
    );
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
    timeout(CLOSE_BUDGET, transit_b.close())
        .await
        .expect("transit B closes within the budget")
        .expect("transit B closes cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_open_to_an_unreachable_destination_is_typed_and_releases_the_guard() {
    let identity_a = Identity::from_seed(attach_seed(0x51));
    let key_a = PeerKey::of(&identity_a);
    let destination = PeerKey::of(&Identity::from_seed(attach_seed(0x53)));
    // The port stays bound (and silent) for the whole test: no other test can take it.
    let held = std::net::UdpSocket::bind("127.0.0.1:0").expect("the silent destination binds");
    let unreachable = held.local_addr().expect("the silent destination address");
    let (mut role_a, config_a, transit_a, _bootstrap_a) =
        start_live_role(0x51, 0x52, allow_of(0x5f), None).await;
    let stack_a = role_a
        .attached_stack()
        .expect("the live dialer exposes the attach stack");
    let gate = stack_a.gate.clone();
    let slots_a = role_a
        .admission_slots_for_tests()
        .expect("the live Server exposes its admission pool");
    let started = AttachedClient::start(stack_a, key_a, destination, vec![unreachable]);
    let mut attached = timeout(WAIT, started)
        .await
        .expect("the attached role starts within the budget")
        .expect("the attached role starts");
    assert_eq!(gate.count(), 1, "the attached role holds one guard");
    let refused = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the unreachable dial answers within the handshake bound");
    let error = refused.expect_err("an unreachable destination fails");
    assert!(
        unreachable_failure(&error),
        "the unreachable dial answers a typed path or deadline failure: {error:?}"
    );
    assert_eq!(gate.count(), 1, "the role lives after the failed dial");
    attached.request_stop();
    let joined = timeout(CLOSE_BUDGET, attached.wait())
        .await
        .expect("the attached role joins within the budget");
    assert!(
        joined.is_ok(),
        "the attached role stops cleanly: {joined:?}"
    );
    assert_eq!(gate.count(), 0, "the guard returns to zero after the stop");
    // Read after the stop: an open that ended at its bound leaves the owner dialing.
    assert_eq!(
        slots_a.available_permits(),
        4,
        "the failed dials returned their permits"
    );
    let closed_a = timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A's joined close completes within the budget");
    assert!(closed_a.is_ok(), "A's joined close is clean: {closed_a:?}");
    assert_binds_released(&config_a);
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attached_role_redials_a_destination_that_returns_on_the_same_address() {
    let identity_a = Identity::from_seed(attach_seed(0x61));
    let identity_b = Identity::from_seed(attach_seed(0x63));
    let key_a = PeerKey::of(&identity_a);
    let key_b = PeerKey::of(&identity_b);
    let (mut role_a, config_a, transit_a, _bootstrap_a) = start_live_role(
        0x61,
        0x62,
        Allowlist::new(&[key_b]).expect("A's allowlist builds"),
        None,
    )
    .await;
    let stack_a = role_a
        .attached_stack()
        .expect("the live dialer exposes the attach stack");
    let gate = stack_a.gate.clone();
    let direct_b = |hits: &Arc<AtomicUsize>, bind: SocketAddr| {
        let replying = replying_handler(Arc::clone(hits));
        Server::builder(Identity::from_seed(attach_seed(0x63)))
            .allow(AllowList::new([key_a]).expect("B's allowlist builds"))
            .bind(bind)
            .handler(move |peer: PeerKey, stream: ServiceStream| replying(peer, stream))
            .build()
            .expect("the direct destination Server builds")
    };
    let hits_b = Arc::new(AtomicUsize::new(0));
    let role_b = timeout(
        START_BUDGET,
        direct_b(&hits_b, SocketAddr::from(([127, 0, 0, 1], 0))).start(),
    )
    .await
    .expect("B starts within the budget")
    .expect("the direct destination Server starts");
    // B's own bound address: the restarted B2 binds exactly it.
    let address_b = loopback_of(
        role_b
            .local_addr()
            .expect("the dialed Server has a native address"),
    );
    let started = AttachedClient::start(stack_a, key_a, key_b, vec![address_b]);
    let mut attached = timeout(WAIT, started)
        .await
        .expect("the attached role starts within the budget")
        .expect("the attached role starts");
    assert_eq!(gate.count(), 1, "the attached role holds one guard");

    let payload: &[u8] = b"mes2-attached";
    let opened = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the first open answers within the budget")
        .expect("the attached role dials B");
    assert_eq!(opened.path(), StreamPath::Native);
    let mut stream = opened.into_stream();
    let exchange = async {
        stream.write_all(payload).await.expect("the request write");
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("reply read");
        reply
    };
    let reply = timeout(OPEN_BOUND, exchange)
        .await
        .expect("the first exchange finishes within the budget");
    let mut expected = key_a.to_string().into_bytes();
    expected.push(b'|');
    expected.extend_from_slice(payload);
    assert_eq!(
        reply, expected,
        "the first reply carries A's key and the exact payload"
    );
    assert_eq!(hits_b.load(Ordering::SeqCst), 1, "B served A once");

    let closed_b = timeout(CLOSE_BUDGET, role_b.shutdown())
        .await
        .expect("B's joined close completes within the budget");
    assert!(closed_b.is_ok(), "B's joined close is clean: {closed_b:?}");
    let away = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the open to the away destination answers within the budget")
        .expect_err("the away destination cannot be reached");
    assert!(
        matches!(
            &away,
            SdkError::Forward(
                ForwardError::Deadline | ForwardError::PathUnavailable | ForwardError::PeerClosed
            )
        ),
        "the away destination answers a typed forwarding failure: {away:?}"
    );
    assert_eq!(gate.count(), 1, "the attach gate count stays one");

    let hits_b2 = Arc::new(AtomicUsize::new(0));
    let role_b2 = timeout(START_BUDGET, direct_b(&hits_b2, address_b).start())
        .await
        .expect("B2 starts within the budget")
        .expect("the destination returns on the same address");
    assert_eq!(
        loopback_of(role_b2.local_addr().expect("B2 has a native address")),
        address_b,
        "B2 returns on B's bound address"
    );
    let payload2: &[u8] = b"mes2-return";
    let opened = timeout(OPEN_BOUND, attached.open())
        .await
        .expect("the open to the returned destination answers within the budget")
        .expect("the attached role redials the returned destination");
    assert_eq!(opened.path(), StreamPath::Native);
    let mut stream = opened.into_stream();
    let exchange = async {
        stream.write_all(payload2).await.expect("the request write");
        stream.shutdown().await.expect("the request finish");
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.expect("reply read");
        reply
    };
    let reply = timeout(OPEN_BOUND, exchange)
        .await
        .expect("the returning exchange finishes within the budget");
    let mut expected = key_a.to_string().into_bytes();
    expected.push(b'|');
    expected.extend_from_slice(payload2);
    assert_eq!(
        reply, expected,
        "B2's reply carries A's key and the exact payload"
    );
    assert_eq!(hits_b2.load(Ordering::SeqCst), 1, "B2 served A once");

    attached.request_stop();
    let joined = timeout(CLOSE_BUDGET, attached.wait())
        .await
        .expect("the attached role joins within the budget");
    assert!(
        joined.is_ok(),
        "the attached role stops cleanly: {joined:?}"
    );
    assert_eq!(gate.count(), 0, "the guard returns to zero after the stop");
    let closed_a = timeout(CLOSE_BUDGET, role_a.shutdown())
        .await
        .expect("A's joined close completes within the budget");
    assert!(closed_a.is_ok(), "A's joined close is clean: {closed_a:?}");
    assert_binds_released(&config_a);
    let closed_b2 = timeout(CLOSE_BUDGET, role_b2.shutdown())
        .await
        .expect("B2's joined close completes within the budget");
    assert!(
        closed_b2.is_ok(),
        "B2's joined close is clean: {closed_b2:?}"
    );
    timeout(CLOSE_BUDGET, transit_a.close())
        .await
        .expect("transit A closes within the budget")
        .expect("transit A closes cleanly");
}

mod lane_cases {
    include!("../attached_role/lane_cases.rs");
}

mod punch_cases {
    include!("../attached_role/punch_cases.rs");
}

mod standby_cases {
    include!("../attached_role/standby_cases.rs");
}

mod first_dial_cases {
    include!("../attached_role/first_dial_cases.rs");
}
