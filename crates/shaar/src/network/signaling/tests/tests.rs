use super::*;
use crate::identity::PeerKey;
use crate::network::{Allowlist, Endpoint, Limits};
use shaar_p2p::Datagram;
use std::{error::Error, time::Duration};
use tokio::{sync::oneshot, task::JoinSet};

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[test]
fn both_transport_keys_match_and_cross_verify_without_exposing_a_seed() {
    let identity = Identity::generate();
    let other = Identity::generate();
    let key = identity.signaling_key().unwrap();
    assert_eq!(
        key.public().to_peer_id().to_bytes(),
        identity.peer_id_bytes()
    );
    assert_eq!(
        peer_id(&identity.transport_key().public()).unwrap(),
        key.public().to_peer_id()
    );
    assert_eq!(format!("{identity:?}"), "Identity(..)");
    let message = b"shaar identity bridge test";
    let signature = key.sign(message).unwrap();
    let signature = iroh_base::Signature::try_from(signature.as_slice()).unwrap();
    assert!(
        identity
            .transport_key()
            .public()
            .verify(message, &signature)
            .is_ok()
    );
    assert!(
        other
            .transport_key()
            .public()
            .verify(message, &signature)
            .is_err()
    );
    assert!(
        identity
            .transport_key()
            .public()
            .verify(b"modified", &signature)
            .is_err()
    );
    let signature = identity.transport_key().sign(message);
    assert!(key.public().verify(message, &signature.to_bytes()));
    assert!(
        !other
            .signaling_key()
            .unwrap()
            .public()
            .verify(message, &signature.to_bytes())
    );
}

#[test]
fn signaling_construction_without_a_runtime_returns_a_typed_initialization_error() {
    let identity = Identity::generate();
    let Err(error) = bind_signaling(&identity, loopback(), &[]) else {
        panic!("signaling construction unexpectedly succeeded without a runtime");
    };
    assert!(matches!(error, NetworkError::Signaling { .. }));
    assert_eq!(error.to_string(), "signaling carrier initialization failed");
    assert!(error.source().is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn input_count_is_bounded_before_deduplication_and_owned_run_joins() {
    let identity = Identity::generate();
    let peer = Identity::generate().transport_key().public();
    let Err(error) = bind_signaling(&identity, loopback(), &[peer; 17]) else {
        panic!("oversized signaling allowlist was accepted");
    };
    assert!(matches!(error, NetworkError::Signaling { kind } if kind == FailureKind::Rejected));
    let (owner, handle, _incoming) = bind_signaling(&identity, loopback(), &[peer; 16]).unwrap();
    assert_eq!(handle.peer_id().to_bytes(), identity.peer_id_bytes());
    owner.run(async {}).await.unwrap();
    assert!(handle.local_addr().await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn real_noise_carriers_and_native_endpoints_use_the_same_sdk_identities() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let a = Identity::generate();
        let b = Identity::generate();
        let other = Identity::generate();
        let pa = a.transport_key().public();
        let pb = b.transport_key().public();
        let unknown = other.transport_key().public();
        let wrong_client = Identity::generate();
        let wrong_public = wrong_client.transport_key().public();
        let native_a = Endpoint::bind(
            &a,
            loopback(),
            Allowlist::new(&[PeerKey::from_iroh(pb)]).unwrap(),
            Limits::default(),
        )
        .await
        .unwrap();
        let native_b = Endpoint::bind(
            &b,
            loopback(),
            Allowlist::new(&[PeerKey::from_iroh(pa)]).unwrap(),
            Limits::default(),
        )
        .await
        .unwrap();
        let (a_owner, ah, mut a_in) = bind_signaling(&a, loopback(), &[pb]).unwrap();
        let (b_owner, bh, mut b_in) = bind_signaling(&b, loopback(), &[pa, wrong_public]).unwrap();
        let (wrong_owner, wrong_handle, _wrong_in) =
            bind_signaling(&wrong_client, loopback(), &[unknown]).unwrap();
        assert_eq!(peer_id(&native_a.id().to_iroh()).unwrap(), ah.peer_id());
        assert_eq!(peer_id(&native_b.id().to_iroh()).unwrap(), bh.peer_id());
        let mut tasks = JoinSet::new();
        let mut stops = Vec::with_capacity(3);
        for owner in [a_owner, b_owner, wrong_owner] {
            let (stop, stopped) = oneshot::channel();
            stops.push(stop);
            tasks.spawn(owner.run(async {
                let _ = stopped.await;
            }));
        }
        let a_address = ah.local_addr().await.unwrap();
        let b_address = bh.local_addr().await.unwrap();
        let wrong_address = wrong_handle.local_addr().await.unwrap();
        // A separate allowed client avoids racing its failed connection against the positive link.
        // Its incorrect server pin must fail actual Noise, not the server's application allowlist.
        assert!(
            wrong_handle
                .connect(peer_id(&unknown).unwrap(), b_address)
                .await
                .is_err()
        );
        ah.connect(bh.peer_id(), b_address).await.unwrap();
        ah.send(bh.peer_id(), Datagram::new(b"same SDK identity").unwrap())
            .await
            .unwrap();
        let received = b_in.recv().await.unwrap();
        assert_eq!(received.peer.to_bytes(), a.peer_id_bytes());
        assert!(bh.is_current(&received));
        assert_eq!(received.packet.as_bytes(), b"same SDK identity");
        bh.send(ah.peer_id(), received.packet).await.unwrap();
        let received = a_in.recv().await.unwrap();
        assert_eq!(received.peer.to_bytes(), b.peer_id_bytes());
        assert_eq!(received.packet.as_bytes(), b"same SDK identity");
        for stop in stops {
            stop.send(()).unwrap();
        }
        let mut joined = 0;
        while let Some(result) = tasks.join_next().await {
            result.unwrap().unwrap();
            joined += 1;
        }
        assert_eq!(joined, 3);
        assert!(ah.local_addr().await.is_err());
        assert!(bh.local_addr().await.is_err());
        let _a_rebound = tokio::net::TcpListener::bind(a_address).await.unwrap();
        let _b_rebound = tokio::net::TcpListener::bind(b_address).await.unwrap();
        let _wrong_rebound = tokio::net::TcpListener::bind(wrong_address).await.unwrap();
        native_a.close().await;
        native_b.close().await;
    })
    .await
    .expect("same SDK identity native/Noise proof deadline");
}

/// Moved from the former `tests/identity/vectors.rs` integration test, which relied on the
/// once-public low-level signaling constructors. The constructors are crate-private now
/// (SDK-ERRORS-1b step 1), so the three-identity P04 reference assertions live in-crate:
/// for each RFC 8032 §7.1 reference identity, the signaling carrier's peer id must carry
/// the wire prefix `00 24 08 01 12 20` followed by the identity's public key.
#[tokio::test(flavor = "current_thread")]
async fn signaling_carrier_uses_all_three_p04_reference_identities() {
    const TEST1_SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x49, 0x2e, 0xc2,
        0xcc, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const TEST1_PUB: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    const TEST2_SEED: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];
    const TEST2_PUB: [u8; 32] = [
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e,
        0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4,
        0x66, 0x0c,
    ];
    const TEST3_SEED: [u8; 32] = [
        0xc5, 0xaa, 0x8d, 0xf4, 0x3f, 0x9f, 0x83, 0x7b, 0xed, 0xb7, 0x44, 0x2f, 0x31, 0xdc, 0xb7,
        0xb1, 0x66, 0xd3, 0x85, 0x35, 0x07, 0x6f, 0x09, 0x4b, 0x85, 0xce, 0x3a, 0x2e, 0x0b, 0x44,
        0x58, 0xf7,
    ];
    const TEST3_PUB: [u8; 32] = [
        0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0,
        0x58, 0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90,
        0x80, 0x25,
    ];
    for (seed, public) in [
        (TEST1_SEED, TEST1_PUB),
        (TEST2_SEED, TEST2_PUB),
        (TEST3_SEED, TEST3_PUB),
    ] {
        let identity = Identity::from_seed(seed);
        let (owner, handle, _incoming) =
            bind_signaling(&identity, "127.0.0.1:0".parse().unwrap(), &[]).unwrap();
        let bytes = handle.peer_id().to_bytes();
        assert_eq!(&bytes[..6], &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
        assert_eq!(&bytes[6..], &public);
        owner.run(async {}).await.unwrap();
    }
}
