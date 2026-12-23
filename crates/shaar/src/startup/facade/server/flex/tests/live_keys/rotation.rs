//! FLEX-L4b on a running Server: offer, proof and acceptance over the loopback
//! control ALPN, data admission, a stop during the hook, restore before start and
//! the composed shape.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::desk::{acceptance, held_hook, offer};
use super::*;
use crate::network::{Answer, Endpoint, Limits, Request, exchange as raw_exchange};
use crate::startup::facade::server::flex::rotation::desk::unix_now;
use crate::{KeyRotationProof, RotationOffer, RotationOfferError, RotationPhase};

fn rot_identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l4bR");
    seed[4] = tag;
    Identity::from_seed(seed)
}

fn rot_key(tag: u8) -> PeerKey {
    PeerKey::of(&rot_identity(tag))
}

fn refusing(_: PeerKey, _: RotationOffer) -> std::future::Ready<bool> {
    std::future::ready(false)
}

/// The control side of one contact: a raw endpoint with the contact's key.
struct Control {
    endpoint: Endpoint,
    server: PeerKey,
    address: SocketAddr,
    table: Allowlist,
}

impl Control {
    async fn bind(identity: &Identity, server: &RunningServer) -> Self {
        let bound = server
            .local_addr()
            .expect("a started Server has an address");
        let address = if bound.ip().is_unspecified() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound.port())
        } else {
            bound
        };
        let endpoint = Endpoint::bind(
            identity,
            loopback(),
            Allowlist::new(&[]).expect("the empty allowlist is valid"),
            Limits::new(1).expect("the client limits are valid"),
        );
        Self {
            endpoint: timeout(WAIT, endpoint)
                .await
                .expect("the client endpoint binds in time")
                .expect("the client endpoint binds"),
            server: server.address(),
            address,
            table: server.control().cell.allowlist().clone(),
        }
    }

    async fn send(&self, request: &Request) -> Result<Answer, NetworkError> {
        // A Server holds the slot of an answered connection until it sees it closed, and
        // closes a contact that comes back sooner for capacity (the SDK's client asks
        // again). Wait for the slot here.
        timeout(WAIT, async {
            while self.table.live_control_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the previous control connection is released in time");
        let exchange = raw_exchange(
            self.endpoint.raw_endpoint(),
            self.server,
            iroh::TransportAddr::Ip(self.address),
            request,
        );
        timeout(WAIT, exchange)
            .await
            .expect("the control exchange completes in time")
    }

    async fn proof(&self) -> KeyRotationProof {
        match self.send(&Request::AskProof).await {
            Ok(Answer::Proof(bytes)) => KeyRotationProof::from_bytes(&bytes).expect("a proof"),
            other => panic!("expected a proof: {other:?}"),
        }
    }

    async fn close(self) {
        timeout(WAIT, self.endpoint.close())
            .await
            .expect("the client endpoint closes in time");
    }
}

async fn assert_data_refused(identity: Identity, server: &RunningServer) {
    let refused = refusal_error(identity, server).await;
    assert!(
        matches!(refused, SdkError::Network(NetworkError::AccessDenied)),
        "no new data session: {refused}"
    );
}

#[tokio::test]
async fn an_offered_contact_accepts_over_the_control_channel_and_is_moved() {
    let server_key = rot_key(1);
    let (contact_key, other_key, target) = (rot_key(2), rot_key(3), rot_key(4));
    let (hook, mut runs) = held_hook();
    let server = timeout(
        WAIT,
        Server::builder(rot_identity(1))
            .allow(AllowList::new([contact_key, other_key]).expect("the allowlist is valid"))
            .bind(loopback())
            .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
            .rotation_confirm(hook)
            .build()
            .expect("the test Server builds")
            .start(),
    )
    .await
    .expect("the Server starts in time")
    .expect("the Server starts");
    let control = server.control();
    let contact = Control::bind(&rot_identity(2), &server).await;
    let other = Control::bind(&rot_identity(3), &server).await;
    assert_eq!(
        contact.send(&Request::AskProof).await,
        Ok(Answer::NoRotation)
    );

    // Offered while paused; the proof is served after the resume.
    timeout(WAIT, control.pause())
        .await
        .expect("the pause resolves in time")
        .expect("the pause succeeds");
    let current = offer(1, target, unix_now() + 3600);
    control
        .offer_rotation(contact_key, current)
        .expect("a paused Server takes an offer");
    assert_eq!(
        contact.send(&Request::AskProof).await,
        Err(NetworkError::AccessDenied)
    );
    timeout(WAIT, control.resume())
        .await
        .expect("the resume resolves in time")
        .expect("the resume succeeds");
    assert_eq!(
        control.rotation(&contact_key),
        Some((current, RotationPhase::Offered))
    );

    let proof = contact.proof().await;
    assert_eq!(proof.verify(unix_now(), &server_key, &contact_key), Ok(()));
    assert_eq!(proof.new(), target);
    assert_eq!(proof.rotation_id(), current.rotation_id);
    assert_eq!(proof.not_after() - proof.issued_at(), 300);
    assert_eq!(other.send(&Request::AskProof).await, Ok(Answer::NoRotation));

    let live = native_client_of(rot_identity(2), &server)
        .await
        .expect("an offered contact gets a new data session");
    exchange_ok(&live, b"offered", contact_key).await;

    let accept = acceptance(&rot_identity(2), server_key, &current);
    let (answer, ()) = tokio::join!(contact.send(&accept), async {
        let (from, offered, reply) = timeout(WAIT, runs.recv())
            .await
            .expect("the hook runs in time")
            .expect("the hook runs");
        assert_eq!((from, offered), (contact_key, current));
        reply.send(true).expect("the hook waits");
    });
    assert_eq!(answer, Ok(Answer::Accepted));
    assert_eq!(
        control.rotation(&contact_key),
        Some((current, RotationPhase::Moved))
    );

    exchange_ok(&live, b"live", contact_key).await;
    assert_data_refused(rot_identity(2), &server).await;
    assert_eq!(
        contact.send(&accept).await,
        Ok(Answer::Accepted),
        "a resent acceptance"
    );
    assert!(runs.try_recv().is_err(), "without the hook");
    assert_eq!(
        control.offer_rotation(contact_key, offer(2, target, current.window_end)),
        Err(RotationOfferError::Accepted)
    );
    assert_eq!(
        control.withdraw_rotation(contact_key, current.rotation_id),
        Err(RotationOfferError::Accepted)
    );
    let unaffected = native_client_of(rot_identity(3), &server)
        .await
        .expect("another contact starts");
    exchange_ok(&unaffected, b"other", other_key).await;

    // Removing the key drops the state; adding it again starts clean.
    control
        .remove_key(contact_key, SessionClose::KeepLive)
        .expect("removed");
    assert_eq!(control.rotation(&contact_key), None);
    control.allow_key(contact_key).expect("re-added");
    let again = native_client_of(rot_identity(2), &server)
        .await
        .expect("the re-added contact starts");
    exchange_ok(&again, b"again", contact_key).await;

    for client in [live, unaffected, again] {
        let _ = timeout(WAIT, client.shutdown()).await;
    }
    contact.close().await;
    other.close().await;
    clean_shutdown(server).await;
}

#[tokio::test]
async fn a_stop_during_the_hook_confirms_nothing() {
    let (server_key, contact_key) = (rot_key(5), rot_key(6));
    let (hook, mut runs) = held_hook();
    let server = timeout(
        WAIT,
        Server::builder(rot_identity(5))
            .allow(AllowList::new([contact_key]).expect("the allowlist is valid"))
            .bind(loopback())
            .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
            .rotation_confirm(hook)
            .build()
            .expect("the test Server builds")
            .start(),
    )
    .await
    .expect("the Server starts in time")
    .expect("the Server starts");
    let control = server.control();
    let contact = Control::bind(&rot_identity(6), &server).await;
    let current = offer(1, rot_key(7), unix_now() + 3600);
    control
        .offer_rotation(contact_key, current)
        .expect("offered");
    let accept = acceptance(&rot_identity(6), server_key, &current);
    let (answer, reply) = tokio::join!(contact.send(&accept), async {
        let (_, _, reply) = timeout(WAIT, runs.recv())
            .await
            .expect("the hook runs in time")
            .expect("the hook runs");
        clean_shutdown(server).await;
        reply
    });
    assert!(answer.is_err(), "a stop answers nothing: {answer:?}");
    assert!(reply.send(true).is_err(), "the stop dropped the hook");
    assert_eq!(
        control.rotation(&contact_key),
        Some((current, RotationPhase::Offered))
    );
    assert_eq!(
        control.offer_rotation(contact_key, current),
        Err(RotationOfferError::Closed)
    );
    assert_eq!(
        control.withdraw_rotation(contact_key, current.rotation_id),
        Err(RotationOfferError::Closed)
    );
    contact.close().await;
}

#[tokio::test]
async fn restored_rotations_hold_from_the_start() {
    let server_key = rot_key(8);
    let (moved_key, offered_key) = (rot_key(9), rot_key(10));
    let window_end = unix_now() + 3600;
    let moved = offer(1, rot_key(11), window_end);
    let offered = offer(2, rot_key(12), window_end);
    let server = timeout(
        WAIT,
        Server::builder(rot_identity(8))
            .allow(AllowList::new([moved_key, offered_key]).expect("the allowlist is valid"))
            .bind(loopback())
            .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
            .rotation_confirm(refusing)
            .restore_rotation(moved_key, moved, RotationPhase::Moved)
            .restore_rotation(offered_key, offered, RotationPhase::Offered)
            .build()
            .expect("the restored Server builds")
            .start(),
    )
    .await
    .expect("the Server starts in time")
    .expect("the Server starts");
    let control = server.control();
    assert_eq!(
        control.rotation(&moved_key),
        Some((moved, RotationPhase::Moved))
    );
    assert_eq!(
        control.rotation(&offered_key),
        Some((offered, RotationPhase::Offered))
    );

    assert_data_refused(rot_identity(9), &server).await;
    let data = native_client_of(rot_identity(10), &server)
        .await
        .expect("a restored offer admits data");
    exchange_ok(&data, b"offered", offered_key).await;

    let first = Control::bind(&rot_identity(9), &server).await;
    assert_eq!(first.proof().await.new(), moved.target);
    // The hook refuses everything, so this answer cannot come from it.
    let accept = acceptance(&rot_identity(9), server_key, &moved);
    assert_eq!(first.send(&accept).await, Ok(Answer::Accepted));
    let second = Control::bind(&rot_identity(10), &server).await;
    assert_eq!(second.proof().await.new(), offered.target);
    let accept = acceptance(&rot_identity(10), server_key, &offered);
    assert_eq!(second.send(&accept).await, Ok(Answer::Refused));

    let _ = timeout(WAIT, data.shutdown()).await;
    first.close().await;
    second.close().await;
    clean_shutdown(server).await;
}

fn assert_setup<T: std::fmt::Debug>(result: Result<T, SdkError>, expected: &str) {
    match result {
        Err(SdkError::Setup(message)) => assert_eq!(message, expected),
        other => panic!("expected a setup error: {other:?}"),
    }
}

#[tokio::test]
async fn rotation_settings_are_checked_before_anything_is_bound() {
    let contact = rot_key(14);
    let base = || {
        Server::builder(rot_identity(13))
            .allow(AllowList::new([contact]).expect("the allowlist is valid"))
            .bind(loopback())
            .handler(pong_handler(Arc::new(AtomicUsize::new(0))))
    };
    for validity in [
        std::time::Duration::ZERO,
        std::time::Duration::from_millis(999),
        std::time::Duration::from_secs(3601),
    ] {
        assert_setup(
            base().rotation_proof_validity(validity).build(),
            "rotation_proof_validity must be from 1 second to 1 hour",
        );
    }
    for seconds in [1, 3600] {
        let validity = std::time::Duration::from_secs(seconds);
        assert!(base().rotation_proof_validity(validity).build().is_ok());
    }
    let window_end = unix_now() + 3600;
    let good = offer(1, rot_key(15), window_end);
    assert_setup(
        base()
            .restore_rotation(contact, good, RotationPhase::Moved)
            .build(),
        "restore_rotation needs rotation_confirm",
    );

    let own = offer(1, rot_key(13), window_end);
    let zero = offer(0, rot_key(15), window_end);
    let cases = [
        (
            vec![(rot_key(16), good)],
            "restore_rotation names a contact outside the allow list",
        ),
        (
            vec![(contact, own)],
            "restore_rotation target is the Server's or the contact's key",
        ),
        (
            vec![(contact, zero)],
            "restore_rotation rotation id is all zeros",
        ),
        (
            vec![(contact, good), (contact, good)],
            "restore_rotation names one contact twice",
        ),
    ];
    for (records, expected) in cases {
        let mut builder = base().rotation_confirm(refusing);
        for (who, record) in records {
            builder = builder.restore_rotation(who, record, RotationPhase::Offered);
        }
        let server = builder
            .build()
            .expect("the table rules are checked at start");
        let started = timeout(WAIT, server.start())
            .await
            .expect("the refusal resolves in time");
        assert_setup(started, expected);
    }

    // A window further ahead than an offer may be given (a clock set back) is
    // shortened instead of failing the start.
    let far = offer(1, rot_key(15), window_end + 31 * 24 * 3600);
    let server = base()
        .rotation_confirm(refusing)
        .restore_rotation(contact, far, RotationPhase::Offered)
        .build()
        .expect("builds");
    let server = timeout(WAIT, server.start())
        .await
        .expect("the Server starts in time")
        .expect("the Server starts");
    let (restored, _) = server.control().rotation(&contact).expect("restored");
    assert!(restored.window_end <= unix_now() + 30 * 24 * 3600);
    clean_shutdown(server).await;

    // Without a hook nothing can be offered.
    let server = timeout(WAIT, base().build().expect("builds").start())
        .await
        .expect("the Server starts in time")
        .expect("the Server starts");
    let control = server.control();
    assert_eq!(
        control.offer_rotation(contact, good),
        Err(RotationOfferError::NoConfirmation)
    );
    assert_eq!(control.rotation(&contact), None);
    assert_eq!(control.withdraw_rotation(contact, good.rotation_id), Ok(()));
    clean_shutdown(server).await;
}

#[tokio::test]
async fn a_composed_server_rotates_a_contact_the_same_way() {
    use crate::native_discovery::runtime::owner::LoopbackPeer;
    use crate::startup::facade::tests::composed::local_transit_listener_seed;

    let mut bootstrap = LoopbackPeer::bind().await;
    let SocketAddr::V4(bootstrap_address) = bootstrap.address else {
        unreachable!("the bootstrap fixture is IPv4 loopback");
    };
    let mut transit_seed = [0x20; 32];
    transit_seed[..4].copy_from_slice(b"l4bT");
    let (transit, transit_port) = local_transit_listener_seed(transit_seed).await;
    let (server_key, contact_key) = (rot_key(0x20), rot_key(0x21));
    let (hook, mut runs) = held_hook();
    let builder = composed_server(
        rot_identity(0x20),
        &[contact_key],
        bootstrap_address,
        transit_port,
        Arc::new(AtomicUsize::new(0)),
    )
    .rotation_confirm(hook);
    let (server, _addresses, _sequence) = start_composed_recording(builder, &mut bootstrap).await;
    let control = server.control();
    let contact = Control::bind(&rot_identity(0x21), &server).await;
    let current = offer(1, rot_key(0x22), unix_now() + 3600);
    control
        .offer_rotation(contact_key, current)
        .expect("offered");
    assert_eq!(contact.proof().await.new(), current.target);
    let accept = acceptance(&rot_identity(0x21), server_key, &current);
    // An answer that comes without the hook names why the hook did not run.
    let answer = {
        let sent = contact.send(&accept);
        tokio::pin!(sent);
        let (_, _, reply) = tokio::select! {
            run = timeout(WAIT, runs.recv()) => {
                run.expect("the hook runs in time").expect("the hook runs")
            }
            early = &mut sent => panic!("answered without the hook: {early:?}"),
        };
        reply.send(true).expect("the hook waits");
        sent.await
    };
    assert_eq!(answer, Ok(Answer::Accepted));
    assert_data_refused(rot_identity(0x21), &server).await;

    contact.close().await;
    clean_shutdown(server).await;
    timeout(WAIT, transit.close())
        .await
        .expect("the transit closes in time")
        .expect("the transit closes");
    drop(bootstrap);
}
