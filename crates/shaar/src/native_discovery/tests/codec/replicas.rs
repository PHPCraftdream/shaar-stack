// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! One lookup answers with several replicas of a record, not all of them readable.

use super::sealed::{key, sealed_record, sealed_record_for};
use super::{DecodeError, id, identity, ip};
use crate::native_discovery::codec::{DecodedRecord, decode_replicas};
use iroh_dns::endpoint_info::{EndpointData, EndpointInfo};
use n0_mainline::MutableItem;

const OLD: u64 = 1_700_000_000_000_000;
const NEW: u64 = OLD + 1_000_000;

/// A deterministic signer unique to one live test or one lookup, tagged by
/// the leading bytes of its seed so distinct tags never collide.
fn wide(tag: u16) -> crate::identity::Identity {
    let mut seed = [0; 32];
    seed[..2].copy_from_slice(&tag.to_be_bytes());
    crate::identity::Identity::from_seed(seed)
}

fn item(signed: &[u8], sequence: u64) -> MutableItem {
    MutableItem::new_signed_unchecked(
        signed[..32].try_into().expect("signer key"),
        signed[32..96].try_into().expect("signature"),
        &signed[104..],
        i64::try_from(sequence).expect("sequence"),
        None,
    )
}

fn plain_for(owner: &crate::identity::Identity, sequence: u64, address: &str) -> MutableItem {
    let address = ip(address.parse().expect("address"));
    let packet = EndpointInfo::from_parts(
        id(owner.public_key_bytes()),
        EndpointData::new(vec![address]),
    )
    .to_pkarr_signed_packet_at(&owner.transport_key(), 30, sequence)
    .expect("signed record");
    item(packet.as_bytes(), sequence)
}

fn plain_at(sequence: u64, address: &str) -> MutableItem {
    plain_for(&identity(), sequence, address)
}

fn plain(sequence: u64) -> MutableItem {
    plain_at(sequence, "203.0.113.7:4433")
}

/// A live controlled owner walking a two-node Mainline: only the current
/// replica of the looked-up record resolves, once both hops answered.
#[tokio::test]
async fn a_controlled_owner_resolves_the_fresh_replica_after_a_referral() {
    use std::net::SocketAddr;
    use std::time::Duration;

    use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner, TestClock};

    let signer = wide(0xf2a0);
    let key = id(signer.public_key_bytes());
    let address = "203.0.113.7:4433";
    let fresh = plain_for(&signer, NEW, address);
    let future = plain_for(&signer, NEW + 31_000_000, address);
    let target = MutableItem::target_from_key(fresh.key(), None);
    let mut a = LoopbackPeer::bind().await;
    let mut b = LoopbackPeer::bind().await;
    let SocketAddr::V4(x) = a.address else {
        panic!("IPv4 loopback peer");
    };
    let mut owner = RuntimeOwner::start_controlled(
        wide(0xf296),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[x],
        TestClock::new(NEW as i64),
    )
    .await
    .expect("controlled runtime owner");
    {
        let mut lookup = Box::pin(
            owner.resolve_until(key, tokio::time::Instant::now() + Duration::from_secs(10)),
        );
        let (u, v) = tokio::select! {
            r = &mut lookup => panic!("resolved early: {r:?}"),
            held = async {
                let (s, t) = a.capture_get(target).await;
                a.reply_get_and_refer(s, &t, &future, &b.address).await;
                b.capture_get(target).await
            } => held,
        };
        // The future-dated replica of the first hop must not resolve.
        tokio::time::pause();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), &mut lookup)
                .await
                .is_err(),
            "the future-dated replica must not resolve"
        );
        tokio::time::resume();
        // Only the current replica of the referred second hop settles the lookup.
        b.reply_get(u, &v, &fresh).await;
        let got = lookup.await.expect("current replica resolves");
        assert_eq!(got.sequence(), NEW as i64);
        let expected: SocketAddr = "203.0.113.7:4433".parse().expect("address");
        assert_eq!(got.addresses(), &[expected]);
    }
    owner.close().await.expect("owner closes");
}

/// A live controlled owner with an early-handover freshness hint settles a
/// partial walk whose vote carries the time and address of the requester.
#[tokio::test]
async fn an_early_handover_hint_reports_the_partial_walk_vote_of_the_observed_requester() {
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::select;

    use crate::native_discovery::runtime::owner::{LoopbackPeer, RuntimeOwner, TestClock};

    let signer = wide(0xf2a1);
    let fresh = plain_for(&signer, NEW, "203.0.113.7:4433");
    let target = MutableItem::target_from_key(fresh.key(), None);
    let mut peer = LoopbackPeer::bind().await.report_observed(true);
    let silent = LoopbackPeer::bind().await;
    let SocketAddr::V4(x) = peer.address else {
        panic!("IPv4 loopback peer");
    };
    let mut owner = RuntimeOwner::start_controlled(
        wide(0xf297),
        "127.0.0.1:0".parse().expect("loopback bind"),
        &[x],
        TestClock::new(NEW as i64),
    )
    .await
    .expect("controlled runtime owner");
    let handle = owner.dht_handle().expect("dht handle");
    let hint = n0_mainline::FreshnessHint::new(|_| true).with_early_handover(|_| true);
    let before = tokio::time::Instant::now();
    let mut walk = Box::pin(handle.resolve_mutable_until_with_hint(
        target,
        before + Duration::from_secs(8),
        Some(hint),
    ));
    let captured;
    let requester;
    select! {
        r = &mut walk => panic!("resolved before any reply: {r:?}"),
        held = async {
            let (answer, tx) = peer.capture_get(target).await;
            peer
                .reply_get_and_refer(answer, &tx, &fresh, &silent.address)
                .await;
            answer
        } => {
            captured = tokio::time::Instant::now();
            requester = held;
        }
    }
    let done = tokio::time::timeout(Duration::from_secs(2), &mut walk)
        .await
        .expect("early handover settles the walk")
        .expect("walk succeeds");
    assert!(done.is_partial(), "early handover yields a partial result");
    let (stamp, address) = done.walk_vote().expect("walk vote recorded");
    assert!(
        before <= stamp && stamp <= captured,
        "the walk vote must be stamped between the start and the capture"
    );
    assert_eq!(
        SocketAddr::V4(address),
        requester,
        "the walk vote must name the requester endpoint"
    );
    drop(done);
    drop(walk);
    drop(handle);
    owner.close().await.expect("owner closes");
}

/// A live receipt decides the freshness of a replica against the wall clock of
/// the moment the unreadable referral answer arrives: a replica exactly inside
/// the future bound, admitted at a slightly later receipt, beats the unreadable
/// record; a clock held constant leaves the walk undecodable.
#[tokio::test]
async fn a_receipt_inside_the_future_bound_beats_the_unreadable_referral() {
    use std::net::SocketAddr;
    use std::time::Duration;

    use crate::native_discovery::runtime::owner::{
        LoopbackPeer, ResolveError, RuntimeError, RuntimeOwner, TestClock,
    };

    for (seed_tag, signer_tag, advance) in [
        (0xf298_u16, 0xf2a2_u16, false),
        (0xf299_u16, 0xf2a3_u16, true),
    ] {
        let signer = wide(signer_tag);
        let expected = id(signer.public_key_bytes());
        let ahead = plain_for(&signer, NEW + 30_000_001, "203.0.113.7:4433");
        let unreadable = item(&sealed_record_for(&signer, &key(2), NEW, NEW), NEW);
        let target = MutableItem::target_from_key(ahead.key(), None);
        let mut a = LoopbackPeer::bind().await;
        let mut b = LoopbackPeer::bind().await;
        let SocketAddr::V4(x) = a.address else {
            panic!("IPv4 loopback peer");
        };
        let clock = TestClock::new(NEW as i64);
        let mut owner = RuntimeOwner::start_controlled(
            wide(seed_tag),
            "127.0.0.1:0".parse().expect("loopback bind"),
            &[x],
            clock.clone(),
        )
        .await
        .expect("controlled runtime owner");
        {
            let mut lookup = Box::pin(owner.resolve_until(
                expected,
                tokio::time::Instant::now() + Duration::from_secs(10),
            ));
            let (u, v) = tokio::select! {
                r = &mut lookup => panic!("settled before the referral answer: {r:?}"),
                held = async {
                    let (s, t) = a.capture_get(target).await;
                    a.reply_get_and_refer(s, &t, &ahead, &b.address).await;
                    b.capture_get(target).await
                } => held,
            };
            if advance {
                // The receipt of the unreadable answer happens at the later wall
                // clock, exactly inside the future bound of the first replica.
                clock.set_wall(NEW as i64 + 1);
            }
            b.reply_get(u, &v, &unreadable).await;
            let got = lookup.await;
            if advance {
                let got = got.expect("the receipt admits the readable replica");
                assert_eq!(got.sequence(), ahead.seq());
            } else {
                assert!(
                    matches!(
                        got,
                        Err(RuntimeError::Resolve(ResolveError::Decode(
                            DecodeError::Sealed
                        )))
                    ),
                    "a constant clock leaves the walk undecodable: {got:?}"
                );
            }
        }
        owner.close().await.expect("owner closes");
    }
}

/// A replica that a Client without a key, or with the key `1`, cannot open.
fn sealed(sequence: u64) -> MutableItem {
    item(&sealed_record(&key(2), sequence, sequence), sequence)
}

/// The signed sequences of the decoded replicas of a lookup.
fn decode(items: &[MutableItem], with_key: bool) -> Result<Vec<i64>, DecodeError> {
    let address_key = with_key.then(|| key(1));
    let expected = id(identity().public_key_bytes());
    let wall_us = i64::try_from(OLD).expect("clock");
    let records = decode_replicas::<DecodedRecord>(items, expected, address_key.as_ref(), wall_us)?;
    Ok(records
        .iter()
        .map(|record| record.signed_sequence)
        .collect())
}

#[test]
fn fresh_signed_replica_wins_in_either_order_with_a_later_clock() {
    use crate::native_discovery::{ClockSample, CompletedQuery, PolicyOwner, QuerySource};

    let key = id(identity().public_key_bytes());
    let ahead = NEW + 31_000_000;
    let now = ClockSample {
        wall_us: i64::try_from(NEW).expect("sequence"),
        monotonic_us: 10,
    };
    for items in [[plain(ahead), plain(NEW)], [plain(NEW), plain(ahead)]] {
        let records = decode_replicas(&items, key, None, now.wall_us).expect("signed replicas");
        let mut owner = PolicyOwner::new();
        owner.admit_expected_key(key).expect("authorized");
        owner
            .complete_query(key, CompletedQuery::new(QuerySource::Network, now, records))
            .expect("fresh replica");
        assert_eq!(owner.winner_sequence(key), Some(now.wall_us));
    }
}

#[test]
fn an_older_unreadable_replica_is_skipped_in_either_order() {
    let newest = i64::try_from(NEW).expect("sequence");
    for with_key in [false, true] {
        for items in [[sealed(OLD), plain(NEW)], [plain(NEW), sealed(OLD)]] {
            assert_eq!(decode(&items, with_key), Ok(vec![newest]));
        }
    }
}

#[test]
fn an_unreadable_replica_as_new_as_the_readable_one_is_skipped() {
    let sequence = i64::try_from(NEW).expect("sequence");
    for items in [[sealed(NEW), plain(NEW)], [plain(NEW), sealed(NEW)]] {
        assert_eq!(decode(&items, false), Ok(vec![sequence]));
    }
}

#[test]
fn a_newer_unreadable_record_is_never_replaced_by_an_older_one() {
    for items in [[plain(OLD), sealed(NEW)], [sealed(NEW), plain(OLD)]] {
        assert_eq!(decode(&items, false), Err(DecodeError::Sealed));
        assert_eq!(decode(&items, true), Err(DecodeError::SealRejected));
    }
}

#[test]
fn only_unreadable_replicas_report_the_error_of_the_newest_one() {
    // A salted item fails before its value is read, with an error of its own.
    let salted = |sequence| {
        MutableItem::new_signed_unchecked([0; 32], [0; 64], &[1], sequence, Some(b"salt"))
    };
    let old = i64::try_from(OLD).expect("sequence");
    let new = i64::try_from(NEW).expect("sequence");
    for items in [[salted(old), sealed(NEW)], [sealed(NEW), salted(old)]] {
        assert_eq!(decode(&items, false), Err(DecodeError::Sealed));
    }
    for items in [[sealed(OLD), salted(new)], [salted(new), sealed(OLD)]] {
        assert_eq!(decode(&items, false), Err(DecodeError::InvalidPacket));
    }
}

#[test]
fn a_lookup_without_replicas_decodes_to_nothing() {
    assert_eq!(decode(&[], false), Ok(Vec::new()));
}

#[test]
fn a_newer_unreadable_replica_still_shields_an_older_readable_one() {
    for items in [
        [plain(OLD), sealed(NEW), plain(OLD + 31_000_000)],
        [plain(OLD + 31_000_000), sealed(NEW), plain(OLD)],
    ] {
        assert_eq!(decode(&items, false), Err(DecodeError::Sealed));
        assert_eq!(decode(&items, true), Err(DecodeError::SealRejected));
    }
}

#[test]
fn a_newer_replica_with_an_invalid_address_shields_an_older_readable_one() {
    for items in [
        [plain_at(NEW, "0.0.0.0:9001"), plain(OLD)],
        [plain(OLD), plain_at(NEW, "0.0.0.0:9001")],
    ] {
        assert_eq!(decode(&items, false), Err(DecodeError::InvalidAddress));
    }
}

#[test]
fn an_older_or_equal_replica_with_an_invalid_address_is_skipped_beside_a_readable_one() {
    let newest = i64::try_from(NEW).expect("sequence");
    for items in [
        [plain_at(OLD, "0.0.0.0:9001"), plain(NEW)],
        [plain(NEW), plain_at(OLD, "0.0.0.0:9001")],
        [plain_at(NEW, "0.0.0.0:9001"), plain(NEW)],
        [plain(NEW), plain_at(NEW, "0.0.0.0:9001")],
    ] {
        assert_eq!(decode(&items, false), Ok(vec![newest]));
    }
}
