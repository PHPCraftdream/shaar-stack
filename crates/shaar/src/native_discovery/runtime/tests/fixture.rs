// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

// Shared wire behavior stays test-only; production-codec conversion stays here.
#[path = "fixture/responder_tests.rs"]
mod responder_tests;
#[path = "fixture/wire.rs"]
mod wire;

use crate::network::signaling::ports::recv_past_reset;
use serde_bencode::value::Value;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub(crate) use wire::{CapturedPut, LoopbackPeer};

/// The next bencoded dictionary. Another test may have held this loopback port and still
/// be sending to it: anything else is not for this stand-in.
async fn recv_krpc(socket: &UdpSocket, packet: &mut [u8]) -> std::io::Result<(SocketAddr, Value)> {
    loop {
        let (length, source) = recv_past_reset(socket, packet).await?;
        if let Ok(value @ Value::Dict(_)) = serde_bencode::from_bytes(&packet[..length]) {
            return Ok((source, value));
        }
    }
}

impl LoopbackPeer {
    pub(crate) async fn capture_put_record(
        &mut self,
    ) -> (
        SocketAddr,
        Vec<u8>,
        iroh_dns::pkarr::SignedPacket,
        n0_mainline::MutableItem,
    ) {
        let (source, transaction, captured) = self.capture_put().await;
        (
            source,
            transaction,
            captured.signed_packet(),
            captured.to_mutable_item(),
        )
    }
}

impl CapturedPut {
    pub(crate) fn to_mutable_item(&self) -> n0_mainline::MutableItem {
        super::super::to_mutable(
            &crate::native_discovery::runtime::publisher::SignedSnapshot {
                timestamp_us: self.sequence,
                bytes: self.signed_envelope(),
            },
        )
        .expect("captured signed packet converts through production helper")
    }
}
