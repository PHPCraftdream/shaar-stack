// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

mod address;
mod codec;
mod policy;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "parts of the private runtime are used by tests only"
    )
)]
pub(crate) mod runtime;

pub(crate) use address::compose_published;
use address::validate_addresses;
#[cfg(test)]
use address::{SnapshotError, validate_snapshot, validate_transport_addresses};
#[cfg(test)]
use codec::{DecodeError, decode_record};

/// Test-only signed-record oracle for the advertised Ygg listener URIs.
#[cfg(test)]
pub(crate) fn ygg_peers_from_signed_record(
    bytes: &[u8],
    expected: iroh_base::EndpointId,
    address_key: Option<&crate::identity::address_key::AddressKey>,
) -> Result<Vec<String>, DecodeError> {
    codec::decode_record_with(bytes, expected, address_key).map(|record| record.ygg_peers)
}
/// Widen for the held lookup's typed cache-miss classification; no behavior change.
pub(crate) use policy::RecordError;
#[cfg(test)]
use policy::{ClockSample, CompletedQuery, PolicyOwner, QuerySource, RecordObservation};
#[cfg(test)]
use policy::{check_freshness, sequence_from_signed, sequence_from_unsigned};

#[cfg(test)]
mod tests;
