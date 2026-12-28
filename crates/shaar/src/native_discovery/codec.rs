// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use crate::identity::address_key::{AddressKey, is_sealed, open_payload};
use crate::native_discovery::address::{SnapshotError, validate_addresses_with_snapshot};
use iroh_base::EndpointId;
use iroh_dns::pkarr::SignedPacket;
use simple_dns::{CLASS, OPCODE, Packet, PacketFlag, RCODE, header_buffer, rdata::RData};
use std::net::SocketAddr;

const SIGNED_HEADER_BYTES: usize = 104;
const MAX_DNS_BYTES: usize = 1000;
const MAX_TXT_RECORDS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DecodedRecord {
    pub(super) key: EndpointId,
    pub(super) signed_sequence: i64,
    pub(super) signed_at_us: i64,
    pub(super) signed_bytes: Vec<u8>,
    raw_addresses: Vec<SocketAddr>,
    canonical_addresses: Vec<SocketAddr>,
    pub(super) ygg_peers: Vec<String>,
    metadata: Vec<(String, String)>,
}
impl DecodedRecord {
    #[cfg(test)]
    pub(super) fn addresses(&self) -> &[SocketAddr] {
        &self.canonical_addresses
    }
    #[cfg(test)]
    pub(super) fn raw_addresses(&self) -> &[SocketAddr] {
        &self.raw_addresses
    }
    #[cfg(test)]
    pub(super) fn metadata(&self) -> &[(String, String)] {
        &self.metadata
    }
    pub(super) fn into_policy_parts(self) -> PolicyRecordParts {
        let DecodedRecord {
            key,
            signed_sequence,
            signed_at_us,
            signed_bytes,
            canonical_addresses,
            ygg_peers,
            metadata,
            ..
        } = self;
        PolicyRecordParts {
            key,
            signed_sequence,
            signed_at_us,
            signed_bytes,
            canonical_addresses,
            ygg_peers,
            metadata,
        }
    }
}

#[derive(Debug)]
pub(super) struct DnsProfile {
    pub(super) raw_addresses: Vec<SocketAddr>,
    pub(super) canonical_addresses: Vec<SocketAddr>,
    pub(super) ygg_peers: Vec<String>,
    pub(super) metadata: Vec<(String, String)>,
}

#[derive(Debug)]
pub(super) struct PolicyRecordParts {
    pub(super) key: EndpointId,
    pub(super) signed_sequence: i64,
    pub(super) signed_at_us: i64,
    pub(super) signed_bytes: Vec<u8>,
    pub(super) canonical_addresses: Vec<SocketAddr>,
    pub(super) ygg_peers: Vec<String>,
    pub(super) metadata: Vec<(String, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    InvalidPacket,
    WrongKey,
    MalformedAddress,
    InvalidAddress,
    InvalidSequence,
    OverLimit,
    /// The record seals its addresses and no address key is configured: nothing to dial.
    Sealed,
    /// The address key does not open the sealed value, or the value was altered.
    SealRejected,
}
impl From<SnapshotError> for DecodeError {
    fn from(error: SnapshotError) -> Self {
        match error {
            SnapshotError::InvalidAddress | SnapshotError::UnsupportedTransport => {
                Self::InvalidAddress
            }
            SnapshotError::TooManyAddresses => Self::OverLimit,
        }
    }
}

/// The key a Client holds, with the signed timestamp the seal of one record is bound to.
pub(super) struct Opener<'a> {
    key: &'a AddressKey,
    timestamp_us: u64,
}

/// Reuse the signed-envelope verifier for an unsalted native mutable item. `address_key` opens a
/// record that seals its addresses (leaf L3b).
pub(super) fn decode_mutable_record(
    item: &n0_mainline::MutableItem,
    expected: EndpointId,
    address_key: Option<&AddressKey>,
) -> Result<DecodedRecord, DecodeError> {
    if item.salt().is_some() {
        return Err(DecodeError::InvalidPacket);
    }
    let value = item.value();
    if value.len() > MAX_DNS_BYTES {
        return Err(DecodeError::OverLimit);
    }
    if item.seq() < 0 {
        return Err(DecodeError::InvalidSequence);
    }
    let mut envelope = [0; SIGNED_HEADER_BYTES + MAX_DNS_BYTES];
    envelope[..32].copy_from_slice(item.key());
    envelope[32..96].copy_from_slice(item.signature());
    envelope[96..SIGNED_HEADER_BYTES].copy_from_slice(&item.seq().to_be_bytes());
    let end = SIGNED_HEADER_BYTES + value.len();
    envelope[SIGNED_HEADER_BYTES..end].copy_from_slice(value);
    decode_record_with(&envelope[..end], expected, address_key)
}

/// Decode the replicas of one DHT lookup, with `wall_us` as the wall clock for freshness: only a
/// freshness-eligible readable replica advances the newest read sequence. One that does not decode is skipped when a readable one
/// has the same or a greater signed sequence: an older record never stands in for a newer one.
/// The reported error is then that of the greatest `(sequence, value)`, whatever the arrival order.
pub(super) fn decode_replicas<T: From<DecodedRecord>>(
    items: &[n0_mainline::MutableItem],
    expected: EndpointId,
    address_key: Option<&AddressKey>,
    wall_us: i64,
) -> Result<Vec<T>, DecodeError> {
    let mut records = Vec::with_capacity(items.len());
    let mut newest_read = None;
    let mut unread: Option<((i64, &[u8]), DecodeError)> = None;
    for item in items {
        match decode_mutable_record(item, expected, address_key) {
            Ok(record) => {
                if super::policy::check_freshness(wall_us, record.signed_at_us).is_ok() {
                    newest_read = newest_read.max(Some(record.signed_sequence));
                }
                records.push(record.into());
            }
            Err(error) => {
                let rank = (item.seq(), item.value());
                if unread.is_none_or(|(newest, _)| rank > newest) {
                    unread = Some((rank, error));
                }
            }
        }
    }
    match unread {
        Some(((sequence, _), error)) if newest_read < Some(sequence) => Err(error),
        _ => Ok(records),
    }
}

/// Decode the body of a pkarr relay's `GET` (leaf PKARR-4): the signed packet without its 32-byte
/// key. The expected key is re-attached, so a packet signed by any other key fails the signature
/// check, and the rest is the same verification and profile as for any record.
pub(super) fn decode_relay_record(
    body: &[u8],
    expected: EndpointId,
    address_key: Option<&AddressKey>,
) -> Result<DecodedRecord, DecodeError> {
    const KEY_BYTES: usize = 32;
    if body.len() > SIGNED_HEADER_BYTES - KEY_BYTES + MAX_DNS_BYTES {
        return Err(DecodeError::OverLimit);
    }
    let mut packet = [0; SIGNED_HEADER_BYTES + MAX_DNS_BYTES];
    packet[..KEY_BYTES].copy_from_slice(expected.as_bytes());
    let end = KEY_BYTES + body.len();
    packet[KEY_BYTES..end].copy_from_slice(body);
    decode_record_with(&packet[..end], expected, address_key)
}

/// Verify the upstream signed envelope, then enforce this leaf's strict DNS/TXT profile.
#[cfg(test)]
pub(super) fn decode_record(
    bytes: &[u8],
    expected: EndpointId,
) -> Result<DecodedRecord, DecodeError> {
    decode_record_with(bytes, expected, None)
}

/// `decode_record` that also opens a sealed address list with `address_key`.
pub(super) fn decode_record_with(
    bytes: &[u8],
    expected: EndpointId,
    address_key: Option<&AddressKey>,
) -> Result<DecodedRecord, DecodeError> {
    if bytes.len() < SIGNED_HEADER_BYTES || bytes.len() > SignedPacket::MAX_BYTES {
        return Err(DecodeError::InvalidPacket);
    }
    let dns = bytes
        .get(SIGNED_HEADER_BYTES..)
        .filter(|dns| !dns.is_empty() && dns.len() <= MAX_DNS_BYTES)
        .ok_or(DecodeError::InvalidPacket)?;
    if dns.len() < 12 || dns[..2] != [0, 0] || dns[2..4] != [0x80, 0] {
        return Err(DecodeError::InvalidPacket);
    }
    // The pinned parser reserves section counts before parsing; reject other sections and bound answers.
    let questions = header_buffer::questions(dns).map_err(|_| DecodeError::InvalidPacket)?;
    let answers = header_buffer::answers(dns).map_err(|_| DecodeError::InvalidPacket)?;
    let authorities = header_buffer::name_servers(dns).map_err(|_| DecodeError::InvalidPacket)?;
    let additionals =
        header_buffer::additional_records(dns).map_err(|_| DecodeError::InvalidPacket)?;
    if questions != 0
        || answers == 0
        || usize::from(answers) > MAX_TXT_RECORDS
        || authorities != 0
        || additionals != 0
    {
        return Err(DecodeError::OverLimit);
    }
    let signed = SignedPacket::from_bytes(bytes).map_err(|_| DecodeError::InvalidPacket)?;
    let key = EndpointId::from_bytes(signed.public_key().as_bytes())
        .map_err(|_| DecodeError::InvalidPacket)?;
    if key != expected {
        return Err(DecodeError::WrongKey);
    }
    let timestamp =
        i64::try_from(signed.timestamp().as_micros()).map_err(|_| DecodeError::InvalidSequence)?;
    if timestamp < 0 {
        return Err(DecodeError::InvalidSequence);
    }

    let opener = address_key
        .map(|key| {
            u64::try_from(timestamp)
                .map(|timestamp_us| Opener { key, timestamp_us })
                .map_err(|_| DecodeError::InvalidSequence)
        })
        .transpose()?;
    let profile = parse_dns_profile_with(dns, key, opener)?;
    Ok(DecodedRecord {
        key,
        signed_sequence: timestamp,
        signed_at_us: timestamp,
        signed_bytes: bytes.to_vec(),
        raw_addresses: profile.raw_addresses,
        canonical_addresses: profile.canonical_addresses,
        ygg_peers: profile.ygg_peers,
        metadata: profile.metadata,
    })
}

pub(super) fn encode_ygg_advertisements(peers: &[String]) -> Option<String> {
    crate::identity::address_key::listener_text(peers).map(|value| format!("ygg={value}"))
}

/// Parse a message with the dependency's strict parser, which rejects trailing bytes.
fn parse_complete_dns(dns: &[u8]) -> Result<Packet<'_>, DecodeError> {
    Packet::parse_exact(dns).map_err(|_| DecodeError::InvalidPacket)
}

/// Parse and validate DNS profile bytes; this helper does not authenticate signatures.
#[cfg(test)]
pub(super) fn parse_dns_profile(dns: &[u8], key: EndpointId) -> Result<DnsProfile, DecodeError> {
    parse_dns_profile_with(dns, key, None)
}

/// `parse_dns_profile` that also opens a sealed address list (`user-data` with the reserved mark
/// and no `addr` record) when an `opener` is given.
pub(super) fn parse_dns_profile_with(
    dns: &[u8],
    key: EndpointId,
    opener: Option<Opener<'_>>,
) -> Result<DnsProfile, DecodeError> {
    if dns.len() > MAX_DNS_BYTES || dns.len() < 12 || dns[..2] != [0, 0] || dns[2..4] != [0x80, 0] {
        return Err(DecodeError::InvalidPacket);
    }
    let questions = header_buffer::questions(dns).map_err(|_| DecodeError::InvalidPacket)?;
    let answers = header_buffer::answers(dns).map_err(|_| DecodeError::InvalidPacket)?;
    let authorities = header_buffer::name_servers(dns).map_err(|_| DecodeError::InvalidPacket)?;
    let additionals =
        header_buffer::additional_records(dns).map_err(|_| DecodeError::InvalidPacket)?;
    if questions != 0
        || answers == 0
        || usize::from(answers) > MAX_TXT_RECORDS
        || authorities != 0
        || additionals != 0
    {
        return Err(DecodeError::OverLimit);
    }
    let packet = parse_complete_dns(dns)?;
    if packet.id() != 0
        || packet.opcode() != OPCODE::StandardQuery
        || packet.rcode() != RCODE::NoError
        || !packet.has_flags(PacketFlag::RESPONSE)
        || packet.opt().is_some()
        || !packet.questions.is_empty()
        || packet.answers.len() != usize::from(answers)
        || !packet.name_servers.is_empty()
        || !packet.additional_records.is_empty()
    {
        return Err(DecodeError::InvalidPacket);
    }
    let origin = key.to_z32();
    let mut addresses = Vec::new();
    let mut plain_ygg = Vec::new();
    let mut metadata = Vec::new();
    for record in &packet.answers {
        if record.class != CLASS::IN || record.cache_flush {
            return Err(DecodeError::InvalidPacket);
        }
        let labels: Vec<&[u8]> = record.name.as_bytes().collect();
        if labels.len() != 2
            || !labels[0].eq_ignore_ascii_case(b"_iroh")
            || !labels[1].eq_ignore_ascii_case(origin.as_bytes())
        {
            return Err(DecodeError::InvalidPacket);
        }
        let RData::TXT(txt) = &record.rdata else {
            return Err(DecodeError::InvalidPacket);
        };
        // Every byte of the strings in one piece, valid UTF-8 or not.
        let raw = String::try_from(txt.clone())
            .map_or_else(|error| error.into_bytes(), String::into_bytes);
        if raw == b"ygg" {
            plain_ygg.push(Vec::new());
            continue;
        }
        if let Some(value) = raw.strip_prefix(b"ygg=") {
            plain_ygg.push(value.to_vec());
            continue;
        }
        let full_txt = String::from_utf8(raw).map_err(|_| DecodeError::MalformedAddress)?;
        let (key, value) = full_txt
            .split_once('=')
            .ok_or(DecodeError::MalformedAddress)?;
        if value.is_empty() {
            return Err(DecodeError::MalformedAddress);
        }
        match key {
            "addr" => {
                let parsed = value
                    .parse::<SocketAddr>()
                    .map_err(|_| DecodeError::MalformedAddress)?;
                if addresses.len() == 4 {
                    return Err(DecodeError::OverLimit);
                }
                addresses.push(parsed);
            }
            "relay" => return Err(DecodeError::InvalidAddress),
            "user-data" => {
                if value.len() > 245 || !metadata.is_empty() {
                    return Err(DecodeError::OverLimit);
                }
                metadata.push((key.to_owned(), value.to_owned()));
            }
            _ => return Err(DecodeError::MalformedAddress),
        }
    }
    let sealed = metadata
        .first()
        .map(|(_, value)| value.as_str())
        .filter(|value| is_sealed(value));
    let ygg_peers = if let Some(value) = sealed {
        // The sealed list replaces the plain addresses; both in one record are ambiguous.
        if !addresses.is_empty() {
            return Err(DecodeError::MalformedAddress);
        }
        let opener = opener.ok_or(DecodeError::Sealed)?;
        let (direct, peers) = open_payload(opener.key, key.as_bytes(), opener.timestamp_us, value)
            .map_err(|_| DecodeError::SealRejected)?;
        addresses = direct;
        peers
    } else if addresses.is_empty() {
        return Err(DecodeError::MalformedAddress);
    } else if let [value] = plain_ygg.as_slice() {
        std::str::from_utf8(value)
            .map(crate::identity::address_key::parse_listener_text)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let (raw_addresses, canonical_addresses) =
        validate_addresses_with_snapshot(&addresses).map_err(DecodeError::from)?;
    Ok(DnsProfile {
        raw_addresses,
        canonical_addresses,
        ygg_peers,
        metadata,
    })
}
