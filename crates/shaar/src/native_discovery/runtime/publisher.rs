// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use self::relay::RelayMirror;
use super::super::address::{SnapshotError, validate_transport_addresses};
use super::super::codec::encode_ygg_advertisements;
use super::clock::ClockSample;
use crate::identity::Identity;
use crate::identity::address_key::{AddressKey, SealError, seal_payload};
use iroh_base::{EndpointId, TransportAddr};
use iroh_dns::endpoint_info::{EndpointData, EndpointInfo, UserData};
use iroh_dns::pkarr::SignedPacket;
use std::net::SocketAddr;
use std::time::Duration;

pub(crate) mod fault;
pub(crate) mod relay;
pub(crate) mod warm_cache;

const TTL_SECONDS: u32 = 30;
const SIGNED_AGE_SECONDS: u64 = 300;
const PUBLICATION_TTL: Duration = Duration::from_secs(SIGNED_AGE_SECONDS);
const MAX_DNS_BYTES: usize = 1000;
const MAX_SIGNED_BYTES: usize = 1104;
const MAX_FUTURE_US: i64 = 30_000_000;
const CLOCK_RATE_SCALE: i128 = 1_000_000;
const MAX_CLOCK_RATE_DEFICIT_PPM: i128 = 500;

// EndpointInfo cannot express extra TXT attributes. Only extended plain records need
// this path; sign the exact DNS bytes at the publisher's monotonic BEP 44 sequence.
fn advertised_packet(
    identity: &Identity,
    timestamp: u64,
    addresses: &[SocketAddr],
    advertisement: String,
) -> Result<Vec<u8>, PublishError> {
    let values: Vec<_> = addresses
        .iter()
        .map(|address| format!("addr={address}"))
        .chain(std::iter::once(advertisement))
        .collect();
    signed_txt_packet(identity, timestamp, &values)
}

fn signed_txt_packet(
    identity: &Identity,
    timestamp: u64,
    values: &[String],
) -> Result<Vec<u8>, PublishError> {
    use simple_dns::rdata::{RData, TXT};
    use simple_dns::{CLASS, Name, Packet, ResourceRecord};

    let key = identity.transport_key();
    let owner = format!("_iroh.{}", key.public().to_z32());
    let mut packet = Packet::new_reply(0);
    for value in values {
        let mut txt = TXT::new();
        txt.add_string(value.as_str())
            .map_err(|_| PublishError::Oversize)?;
        packet.answers.push(ResourceRecord::new(
            Name::new(&owner).map_err(|_| PublishError::Oversize)?,
            CLASS::IN,
            TTL_SECONDS,
            RData::TXT(txt),
        ));
    }
    let dns = packet
        .build_bytes_vec_compressed()
        .map_err(|_| PublishError::Oversize)?;
    if dns.len() > MAX_DNS_BYTES {
        return Err(PublishError::Oversize);
    }
    let mut message = format!("3:seqi{timestamp}e1:v{}:", dns.len()).into_bytes();
    message.extend_from_slice(&dns);
    let mut bytes = Vec::with_capacity(104 + dns.len());
    bytes.extend_from_slice(key.public().as_bytes());
    bytes.extend_from_slice(&key.sign(&message).to_bytes());
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.extend_from_slice(&dns);
    SignedPacket::from_bytes(&bytes).map_err(|_| PublishError::Oversize)?;
    Ok(bytes)
}

fn exceeds_clock_rate_deficit(wall_elapsed: i128, minimum_monotonic_elapsed: u64) -> bool {
    wall_elapsed * CLOCK_RATE_SCALE
        < i128::from(minimum_monotonic_elapsed) * (CLOCK_RATE_SCALE - MAX_CLOCK_RATE_DEFICIT_PPM)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublishError {
    Snapshot(SnapshotError),
    WrongIdentity,
    ClockFault,
    TimestampOverflow,
    TimestampFuture,
    Oversize,
    GenerationOverflow,
    /// The address list could not be sealed (encrypted publication).
    Seal(SealError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicationStatus {
    Pending {
        generation: u64,
    },
    Published {
        generation: u64,
        expires_at: tokio::time::Instant,
    },
    Unavailable {
        generation: u64,
    },
}

impl PublicationStatus {
    pub(crate) fn generation(self) -> u64 {
        match self {
            Self::Pending { generation }
            | Self::Unavailable { generation }
            | Self::Published { generation, .. } => generation,
        }
    }

    pub(crate) fn pending(generation: u64) -> Self {
        Self::Pending { generation }
    }

    pub(crate) fn published(generation: u64, signed_at: tokio::time::Instant) -> Self {
        Self::Published {
            generation,
            expires_at: signed_at + PUBLICATION_TTL,
        }
    }

    pub(crate) fn unavailable(generation: u64) -> Self {
        Self::Unavailable { generation }
    }

    pub(crate) fn publication_ttl_seconds() -> u64 {
        SIGNED_AGE_SECONDS
    }

    pub(crate) fn current(self, now: tokio::time::Instant) -> Self {
        match self {
            Self::Published {
                generation,
                expires_at,
            } if now >= expires_at => Self::Unavailable { generation },
            status => status,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SignedSnapshot {
    pub(super) timestamp_us: i64,
    pub(super) bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct CleanupReceipt {
    pub(super) cleanup_count: u64,
    pub(super) refresh_count: u64,
    pub(super) active: bool,
}

#[derive(Debug)]
pub(super) enum Desired {
    Unrestricted,
    Ineligible,
    Snapshot(Vec<TransportAddr>),
}

#[derive(Debug)]
pub(super) struct PublisherState {
    key: EndpointId,
    last_timestamp_us: Option<i64>,
    last_wall_us: Option<i64>,
    last_monotonic_before_us: Option<u64>,
    last_monotonic_after_us: Option<u64>,
    clock_anchor: Option<(i64, u64)>,
    clock_fault: bool,
    generation: u64,
    last_signed_at: tokio::time::Instant,
    desired: Option<tokio::sync::watch::Receiver<Desired>>,
    active_snapshot: Vec<TransportAddr>,
    active: Option<Vec<SocketAddr>>,
    ygg_peers: Vec<String>,
    ygg_mapping: Option<String>,
    seal: Option<AddressKey>,
    mirror: Option<RelayMirror>,
}

impl PublisherState {
    pub(super) fn new(key: EndpointId) -> Self {
        Self {
            key,
            last_timestamp_us: None,
            last_wall_us: None,
            last_monotonic_before_us: None,
            last_monotonic_after_us: None,
            clock_anchor: None,
            clock_fault: false,
            generation: 0,
            last_signed_at: tokio::time::Instant::now(),
            desired: None,
            active_snapshot: Vec::new(),
            active: None,
            ygg_peers: Vec::new(),
            ygg_mapping: None,
            seal: None,
            mirror: None,
        }
    }

    /// Mirrors every signed packet to public pkarr relays (leaf PKARR-1); `None` keeps the
    /// publication to the DHT alone.
    pub(super) fn with_mirror(mut self, mirror: Option<RelayMirror>) -> Self {
        self.mirror = mirror;
        self
    }

    pub(super) fn mirror(&self) -> Option<&RelayMirror> {
        self.mirror.as_ref()
    }

    /// Seals every published address list under `seal` (encrypted publication); `None` keeps
    /// the plain `addr` records.
    pub(super) fn with_seal(mut self, seal: Option<AddressKey>) -> Self {
        self.seal = seal;
        self
    }

    pub(super) fn with_ygg_peers(mut self, peers: Vec<String>) -> Self {
        self.ygg_peers = peers;
        self
    }

    pub(super) fn with_ygg_mapping(&mut self, candidate: Option<String>) -> bool {
        let mut peers = Vec::with_capacity(2);
        for peer in &self.ygg_peers {
            if !peers.contains(peer) {
                peers.push(peer.clone());
                if peers.len() == 2 {
                    break;
                }
            }
        }
        // One endpoint may be spelled in two ways, `:05000` and `:5000`.
        let same = |a: &str, b: &str| url::Url::parse(a).ok() == url::Url::parse(b).ok();
        let candidate = candidate
            .filter(|candidate| peers.len() < 2 && !peers.iter().any(|peer| same(peer, candidate)));
        let changed = self.ygg_mapping != candidate;
        self.ygg_mapping = candidate;
        changed
    }

    pub(super) fn current_ygg_peers(&self) -> Vec<String> {
        let mut peers = Vec::with_capacity(2);
        for peer in &self.ygg_peers {
            if !peers.contains(peer) {
                peers.push(peer.clone());
                if peers.len() == 2 {
                    break;
                }
            }
        }
        if let Some(peer) = &self.ygg_mapping
            && !peers.contains(peer)
            && peers.len() < 2
        {
            peers.push(peer.clone());
        }
        peers
    }

    pub(super) fn with_desired(mut self, desired: tokio::sync::watch::Receiver<Desired>) -> Self {
        self.desired = Some(desired);
        self
    }

    /// Serialize maintenance updates with the signing decision, including signing itself.
    pub(super) fn sign_current<T>(
        &mut self,
        replacement: Option<&[TransportAddr]>,
        sign: impl FnOnce(&mut Self) -> T,
    ) -> Option<T> {
        let receiver = self.desired.clone();
        let desired = receiver.as_ref().map(|rx| rx.borrow());
        match desired.as_deref() {
            Some(Desired::Ineligible) => return None,
            Some(Desired::Snapshot(next)) => {
                if next.as_slice() != replacement.unwrap_or(&self.active_snapshot) {
                    return None;
                }
            }
            None | Some(Desired::Unrestricted) => {}
        }
        Some(sign(self))
    }

    pub(super) fn replace(
        &mut self,
        identity: &Identity,
        snapshot: &[TransportAddr],
        sample: ClockSample,
    ) -> Result<(u64, Option<SignedSnapshot>), PublishError> {
        self.revoke()?;
        self.check_clock(sample)?;
        if EndpointId::from_bytes(&identity.public_key_bytes()).ok() != Some(self.key) {
            return Err(PublishError::WrongIdentity);
        }
        let addresses = validate_transport_addresses(snapshot).map_err(PublishError::Snapshot)?;
        if addresses.is_empty() {
            return Ok((self.generation, None));
        }
        let packet = self.make_packet(identity, &addresses, sample.wall_us)?;
        self.active_snapshot = snapshot.to_vec();
        self.active = Some(addresses);
        Ok((self.generation, Some(packet)))
    }

    pub(super) fn refresh(
        &mut self,
        identity: &Identity,
        sample: ClockSample,
    ) -> Result<(u64, Option<SignedSnapshot>), PublishError> {
        if self.clock_fault {
            return Err(PublishError::ClockFault);
        }
        let active = self.active.clone().ok_or(PublishError::ClockFault)?;
        self.check_clock(sample)?;
        let packet = self.make_packet(identity, &active, sample.wall_us)?;
        Ok((self.generation, Some(packet)))
    }

    fn make_packet(
        &mut self,
        identity: &Identity,
        addresses: &[SocketAddr],
        wall_us: i64,
    ) -> Result<SignedSnapshot, PublishError> {
        if self.clock_fault {
            return Err(PublishError::ClockFault);
        }
        if identity.public_key_bytes() != *self.key.as_bytes() {
            return Err(PublishError::WrongIdentity);
        }
        let timestamp = self.next_timestamp(wall_us)?;
        let signed_at = tokio::time::Instant::now();
        let bytes = self.packet_bytes(identity, addresses, timestamp)?;
        let dns_bytes = bytes.len().checked_sub(104).ok_or(PublishError::Oversize)?;
        if dns_bytes > MAX_DNS_BYTES || bytes.len() > MAX_SIGNED_BYTES {
            return Err(PublishError::Oversize);
        }
        let timestamp_us = i64::try_from(timestamp).map_err(|_| PublishError::TimestampOverflow)?;
        self.last_timestamp_us = Some(timestamp_us);
        self.last_signed_at = signed_at;
        Ok(SignedSnapshot {
            timestamp_us,
            bytes,
        })
    }

    fn packet_bytes(
        &self,
        identity: &Identity,
        addresses: &[SocketAddr],
        timestamp: u64,
    ) -> Result<Vec<u8>, PublishError> {
        let peers = self.current_ygg_peers();
        let data = if let Some(seal) = &self.seal {
            let value = seal_payload(seal, self.key.as_bytes(), timestamp, addresses, &peers)
                .map_err(PublishError::Seal)?;
            EndpointData::new(Vec::new())
                .with_user_data(UserData::try_from(value).map_err(|_| PublishError::Oversize)?)
        } else {
            if let Some(txt) = encode_ygg_advertisements(&peers) {
                return advertised_packet(identity, timestamp, addresses, txt);
            }
            EndpointData::new(addresses.iter().copied().map(TransportAddr::Ip).collect())
        };
        let packet = EndpointInfo::from_parts(self.key, data)
            .to_pkarr_signed_packet_at(&identity.transport_key(), TTL_SECONDS, timestamp)
            .map_err(|_| PublishError::Oversize)?;
        Ok(packet.as_bytes().to_vec())
    }

    pub(super) fn revoke(&mut self) -> Result<u64, PublishError> {
        self.generation = self.generation.checked_add(1).ok_or_else(|| {
            self.clock_fault = true;
            self.active = None;
            PublishError::GenerationOverflow
        })?;
        self.active_snapshot.clear();
        self.active = None;
        Ok(self.generation)
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn signed_at(&self) -> tokio::time::Instant {
        self.last_signed_at
    }

    pub(super) fn has_active(&self) -> bool {
        self.active.is_some()
    }

    pub(super) fn generation_is_active(&self, generation: u64) -> bool {
        self.active.is_some() && self.generation == generation
    }

    pub(super) fn check_clock(&mut self, sample: ClockSample) -> Result<(), PublishError> {
        if self.clock_fault {
            return Err(PublishError::ClockFault);
        }
        if sample.monotonic_before_us > sample.monotonic_after_us
            || self.last_wall_us.is_some_and(|last| sample.wall_us < last)
            || self
                .last_monotonic_before_us
                .is_some_and(|last| sample.monotonic_after_us < last)
        {
            #[cfg(test)]
            eprintln!(
                "publisher clock rejection (invalid-or-backward): previous_wall_us={:?}, previous_monotonic_before_us={:?}, previous_monotonic_after_us={:?}, sample={sample:?}",
                self.last_wall_us, self.last_monotonic_before_us, self.last_monotonic_after_us,
            );
            self.clock_fault = true;
            self.active = None;
            return Err(PublishError::ClockFault);
        }
        let previous = self.last_wall_us.zip(self.last_monotonic_after_us);
        // Adjacent samples catch stalls after forward jumps; the fixed anchor
        // prevents repeated overlapping brackets from hiding a cumulative stall.
        for (last_wall, last_monotonic_after) in [previous, self.clock_anchor].into_iter().flatten()
        {
            let wall_elapsed = i128::from(sample.wall_us) - i128::from(last_wall);
            let proven_monotonic_elapsed = sample
                .monotonic_before_us
                .saturating_sub(last_monotonic_after);
            if exceeds_clock_rate_deficit(wall_elapsed, proven_monotonic_elapsed) {
                #[cfg(test)]
                eprintln!(
                    "publisher clock rejection (elapsed-deficit): previous_wall_us={last_wall}, previous_monotonic_after_us={last_monotonic_after}, wall_elapsed_us={wall_elapsed}, minimum_monotonic_elapsed_us={proven_monotonic_elapsed}, sample={sample:?}",
                );
                self.clock_fault = true;
                self.active = None;
                return Err(PublishError::ClockFault);
            }
        }
        self.clock_anchor
            .get_or_insert((sample.wall_us, sample.monotonic_after_us));
        self.last_wall_us = Some(sample.wall_us);
        self.last_monotonic_before_us = Some(sample.monotonic_before_us);
        self.last_monotonic_after_us = Some(sample.monotonic_after_us);
        Ok(())
    }

    fn next_timestamp(&self, wall_us: i64) -> Result<u64, PublishError> {
        let wall = u64::try_from(wall_us).map_err(|_| PublishError::TimestampOverflow)?;
        let candidate = match self.last_timestamp_us {
            Some(last) => {
                let next = last.checked_add(1).ok_or(PublishError::TimestampOverflow)?;
                wall.max(u64::try_from(next).map_err(|_| PublishError::TimestampOverflow)?)
            }
            None => wall,
        };
        let ceiling = wall_us
            .checked_add(MAX_FUTURE_US)
            .ok_or(PublishError::TimestampOverflow)?;
        if i64::try_from(candidate).map_err(|_| PublishError::TimestampOverflow)? > ceiling {
            return Err(PublishError::TimestampFuture);
        }
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests;
