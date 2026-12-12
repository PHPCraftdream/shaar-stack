//! Test-only campaign façade of leaf DNS-A3 (cold-start evidence).
//!
//! Compiled ONLY under `cfg(test)`; no production path references this
//! module. It owns the loopback DoH GET witness fixtures, their throwaway
//! per-fixture trust roots, and the single permitted seam install: handing
//! the witness-backed resolver to
//! `crate::startup::preflight::resolve::a3_seam`. Production resolver
//! behavior — the embedded catalog, selector health, and the loopback and
//! special-use answer rejection of the wire filter — is untouched; the
//! `LoopbackAnswer` regression in `tests/transport.rs` proves that
//! rejection unchanged with the seam absent.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use super::select::a3_resolver_for_test;
use super::select::descriptor::{EndpointDesc, EndpointKind, OperatorId, ProviderId};
use super::BootstrapDnsFailure;
use super::tests::fixtures;
use crate::startup::preflight::resolve::a3_seam;

/// One running loopback DoH GET witness fixture and its recorded proof
/// surface. Dropping the handle aborts the fixture's listener task.
pub(crate) struct WitnessHandle {
    server: fixtures::FixtureServer,
    host: Ipv4Addr,
    tls_name: String,
}

impl WitnessHandle {
    /// The numeric loopback dial address of this witness.
    pub(crate) fn addr(&self) -> SocketAddrV4 {
        self.server.addr
    }

    /// The 127/8 host this witness is bound to; its /24 is the witness
    /// independence IPv4 network of the endpoint descriptor.
    pub(crate) fn host(&self) -> Ipv4Addr {
        self.host
    }

    /// The catalog TLS identity this witness presents and demands (SAN and
    /// SNI must both match it or the production client rejects the attempt).
    pub(crate) fn tls_name(&self) -> &str {
        &self.tls_name
    }

    /// Every recorded request as `(method, uri)` pairs, in order.
    pub(crate) fn requests(&self) -> Vec<(String, String)> {
        self.server
            .request_details
            .lock()
            .expect("fixture lock")
            .iter()
            .map(|record| (record.method.clone(), record.uri.clone()))
            .collect()
    }

    /// Every accepted DNS question's wire bytes, in order.
    pub(crate) fn questions(&self) -> Vec<Vec<u8>> {
        self.server
            .questions
            .lock()
            .expect("fixture lock")
            .clone()
    }

    /// Every TLS SNI name seen at handshake, in order.
    pub(crate) fn snis(&self) -> Vec<String> {
        self.server.sni.lock().expect("fixture lock").clone()
    }
}

/// The DoH GET path every witness serves.
pub(crate) fn doh_get_path() -> &'static str {
    fixtures::DOH_PATH
}

/// The answering DoH GET knob for campaign witnesses.
pub(crate) fn doh_mode_get_answer() -> fixtures::DohMode {
    fixtures::DohMode::GetAnswer
}

/// The loopback-answer knob for the seam-absent rejection regression.
pub(crate) fn doh_mode_loopback_answer() -> fixtures::DohMode {
    fixtures::DohMode::LoopbackAnswer
}

/// Start one DoH GET witness fixture on the given 127/8 `host` presenting
/// `tls_name`; a fresh throwaway CA and leaf are minted for it, and only
/// that fixture's own CA ever trusts its certificate.
pub(crate) async fn start_witness(
    host: Ipv4Addr,
    tls_name: String,
    mode: fixtures::DohMode,
) -> WitnessHandle {
    let server = fixtures::start_doh_on(host, &tls_name, mode).await;
    WitnessHandle {
        server,
        host,
        tls_name,
    }
}

/// The endpoint descriptors of the given witnesses: distinct providers and
/// operators, one DoH GET kind each, bound to the fixture's own host and
/// port so the witness independence networks (/24 of `host`) differ.
fn witness_endpoints(witnesses: &[&WitnessHandle]) -> Vec<EndpointDesc> {
    witnesses
        .iter()
        .enumerate()
        .map(|(index, witness)| EndpointDesc {
            provider: ProviderId(index as u64 + 1),
            operator: OperatorId(index as u64 + 1),
            tls_name: witness.tls_name().to_owned(),
            ip: witness.host(),
            port: witness.addr().port(),
            kind: EndpointKind::DohGet {
                path: fixtures::DOH_PATH.to_owned(),
            },
            region: None,
        })
        .collect()
}

/// The per-endpoint root stores: each witness is trusted only by its own
/// fixture CA; production roots are never consulted on this path.
fn witness_roots(witnesses: &[&WitnessHandle]) -> HashMap<(Ipv4Addr, u16), rustls::RootCertStore> {
    witnesses
        .iter()
        .map(|witness| {
            (
                (witness.host(), witness.addr().port()),
                fixtures::fixture_roots(&witness.server.ca),
            )
        })
        .collect()
}

/// Build the verified resolver over the given witnesses (test-only
/// constructor inside the secure subtree; no descriptor type escapes it).
fn witness_resolver(witnesses: &[&WitnessHandle]) -> super::select::VerifiedResolver {
    a3_resolver_for_test(witness_endpoints(witnesses), witness_roots(witnesses))
}

/// Install the witness-backed resolver as the seam's substitute for the
/// process-wide catalog resolver. The seam stays inert for every name and
/// address the campaign never touches.
pub(crate) fn install_witness_resolver(witnesses: &[&WitnessHandle]) {
    a3_seam::install_resolver(witness_resolver(witnesses));
}

/// Resolve `name` directly through a witness-backed resolver WITHOUT the
/// seam (used by the seam-absent loopback rejection regression).
pub(crate) async fn resolve_with_witnesses(
    witnesses: &[&WitnessHandle],
    name: &str,
) -> Result<Ipv4Addr, BootstrapDnsFailure> {
    let resolver = witness_resolver(witnesses);
    resolver.resolve(name).await
}
