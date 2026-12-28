// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

// Shared wire behavior stays test-only; production-codec conversion stays here.
#[path = "fixture/responder_tests.rs"]
mod responder_tests;
#[path = "fixture/wire.rs"]
mod wire;

use crate::network::signaling::ports::recv_past_reset;
use std::net::SocketAddr;

pub(crate) use wire::{CapturedPut, LoopbackPeer};

impl LoopbackPeer {
    /// The next PUT whose record was not signed at `held` (0: none is held). The actor re-sends
    /// an unanswered PUT unchanged, so a case that holds one past its request timeout would
    /// read that retry in place of the record it waits for.
    pub(crate) async fn capture_put_record_after(
        &mut self,
        held: u64,
    ) -> (
        SocketAddr,
        Vec<u8>,
        iroh_dns::pkarr::SignedPacket,
        n0_mainline::MutableItem,
    ) {
        loop {
            let captured = self.capture_put_record().await;
            if captured.2.timestamp().as_micros() != held {
                return captured;
            }
        }
    }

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

/// A payload-free line for the failure report of the restart test.
pub(super) fn failure(step: &str, error: &super::super::RuntimeError) -> String {
    match error {
        super::super::RuntimeError::CloseTimeout => format!("{step}: CloseTimeout"),
        other => format!("{step}: {}", other.trace_token()),
    }
}
