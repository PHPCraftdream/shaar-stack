// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! One lookup answers with several replicas of a record, not all of them readable.

use super::sealed::{key, sealed_record};
use super::{DecodeError, id, identity, ip};
use crate::native_discovery::codec::{DecodedRecord, decode_replicas};
use iroh_dns::endpoint_info::{EndpointData, EndpointInfo};
use n0_mainline::MutableItem;

const OLD: u64 = 1_700_000_000_000_000;
const NEW: u64 = OLD + 1_000_000;

fn item(signed: &[u8], sequence: u64) -> MutableItem {
    MutableItem::new_signed_unchecked(
        identity().public_key_bytes(),
        signed[32..96].try_into().expect("signature"),
        &signed[104..],
        i64::try_from(sequence).expect("sequence"),
        None,
    )
}

fn plain(sequence: u64) -> MutableItem {
    let owner = identity();
    let address = ip("203.0.113.7:4433".parse().expect("address"));
    let packet = EndpointInfo::from_parts(
        id(owner.public_key_bytes()),
        EndpointData::new(vec![address]),
    )
    .to_pkarr_signed_packet_at(&owner.transport_key(), 30, sequence)
    .expect("signed record");
    item(packet.as_bytes(), sequence)
}

/// A replica that a Client without a key, or with the key `1`, cannot open.
fn sealed(sequence: u64) -> MutableItem {
    item(&sealed_record(&key(2), sequence, sequence), sequence)
}

/// The signed sequences of the decoded replicas of a lookup.
fn decode(items: &[MutableItem], with_key: bool) -> Result<Vec<i64>, DecodeError> {
    let address_key = with_key.then(|| key(1));
    let expected = id(identity().public_key_bytes());
    decode_replicas::<DecodedRecord>(items, expected, address_key.as_ref()).map(|records| {
        records
            .iter()
            .map(|record| record.signed_sequence)
            .collect()
    })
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
