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
    // RFC 8032 section 7.1 test vectors (public data, not secrets).
    const VECTORS: [(&str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        ),
    ];
    fn hex32(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
            let digits = std::str::from_utf8(pair).expect("ascii hex");
            *slot = u8::from_str_radix(digits, 16).expect("hex digit pair");
        }
        out
    }
    for (seed, public) in VECTORS {
        let (seed, public) = (hex32(seed), hex32(public));
        let identity = Identity::from_seed(seed);
        let (owner, handle, _incoming) =
            bind_signaling(&identity, "127.0.0.1:0".parse().unwrap(), &[]).unwrap();
        let bytes = handle.peer_id().to_bytes();
        assert_eq!(&bytes[..6], &[0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
        assert_eq!(&bytes[6..], &public);
        owner.run(async {}).await.unwrap();
    }
}
