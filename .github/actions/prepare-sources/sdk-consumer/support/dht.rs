#![forbid(unsafe_code)]
//! Server PUT capture, validation and Client replay for the detached composed
//! driver, using the shared wire fixture already included by `composed/mod.rs`.
//! Nothing here fabricates an address record: the replay uses the exact
//! `(k, sig, seq, v)` fields of the captured signed publication.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::process::{ExitStatus, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use iroh_base::EndpointId;
use n0_mainline::{Id, MutableItem};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::time::{Instant, timeout_at};

use super::mainline_fixture::{CapturedPut, LoopbackPeer};

const MAX_RECORD_ADDRESSES: usize = 4;

/// Captures the Server's actual signed PUT on its responder, validates every
/// field fail-closed, acknowledges the observed source and transaction, and
/// returns the retained immutable record plus its decoded address snapshot.
/// Ancillary queries and repeat PUTs are answered by the shared capture
/// helper; the service record is never returned on the Server responder.
/// cancel-safe: NO — a timed-out capture may consume the publication.
pub(crate) async fn capture_publication(
    server_peer: &mut LoopbackPeer,
    expected_key: &[u8; 32],
    deadline: Duration,
) -> Result<(CapturedRecord, Vec<SocketAddr>), String> {
    let (source, transaction, captured) =
        match tokio::time::timeout(deadline, server_peer.capture_put()).await {
            Ok(value) => value,
            Err(_) => return Err("no signed Server PUT before the publication deadline".to_owned()),
        };
    let addresses = validate(&captured, expected_key)?;
    server_peer.acknowledge(source, &transaction).await;
    let item = MutableItem::new_signed_unchecked(
        *expected_key,
        captured
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "captured signature is not exactly 64 bytes".to_owned())?,
        captured.value.as_slice(),
        captured.sequence,
        None,
    );
    Ok((
        CapturedRecord {
            item,
            evidence: Mutex::new(RecordEvidence::default()),
        },
        addresses,
    ))
}

/// Bounded Client GET/reply timing evidence for the failure message of the
/// marker timeout. The record represents only the Client target: the driver
/// notes a GET only after a successful matching capture.
#[derive(Default)]
struct RecordEvidence {
    matching_gets_captured: u64,
    replies_completed: u64,
    go_deadline: Option<Instant>,
    go_remaining_ms: Option<u64>,
    first_reply_remaining_ms: Option<u64>,
}

/// Remaining scenario-deadline milliseconds; never negative.
fn remaining_ms(deadline: Instant) -> u64 {
    deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64
}

/// Poison-recovered, short-lived lock: the guard never spans an await.
fn evidence_lock(mutex: &Mutex<RecordEvidence>) -> MutexGuard<'_, RecordEvidence> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The immutable retained record.
pub(crate) struct CapturedRecord {
    item: MutableItem,
    evidence: Mutex<RecordEvidence>,
}

impl CapturedRecord {
    /// The Mainline target of the captured key.
    pub(crate) fn target(&self) -> Id {
        MutableItem::target_from_key(self.item.key(), None)
    }

    /// Records the scenario deadline and its remaining milliseconds at GO.
    /// Synchronous: the guard is short and never spans an await.
    pub(crate) fn note_go(&self, deadline: Instant) {
        let mut evidence = evidence_lock(&self.evidence);
        evidence.go_deadline = Some(deadline);
        evidence.go_remaining_ms = Some(remaining_ms(deadline));
    }

    /// Counts one matching GET captured on the Client responder.
    pub(crate) fn note_get(&self) {
        evidence_lock(&self.evidence).matching_gets_captured += 1;
    }

    /// The marker-timeout failure message, enriched with the bounded timing
    /// evidence collected so far.
    pub(crate) fn marker_timeout_error(&self) -> String {
        let evidence = evidence_lock(&self.evidence);
        format!(
            "no EXCHANGE_OK marker before the 60 s scenario deadline \
             (matching GETs captured: {}, replies completed: {}, \
             scenario deadline remaining at GO: {} ms, \
             at first completed reply: {} ms)",
            evidence.matching_gets_captured,
            evidence.replies_completed,
            evidence
                .go_remaining_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "n/a".to_owned()),
            evidence
                .first_reply_remaining_ms
                .map(|ms| ms.to_string())
                .unwrap_or_else(|| "n/a".to_owned()),
        )
    }

    /// Replies to the observed Client source and transaction with the captured
    /// fields unchanged; the four item fields are preserved by the wire reply.
    /// The reply counter and the first-reply evidence are recorded only after
    /// the send completes; the guard is taken strictly after the await.
    pub(crate) async fn reply(&self, peer: &LoopbackPeer, source: SocketAddr, transaction: &[u8]) {
        peer.reply_get(source, transaction, &self.item).await;
        let mut evidence = evidence_lock(&self.evidence);
        evidence.replies_completed += 1;
        if evidence.first_reply_remaining_ms.is_none() {
            evidence.first_reply_remaining_ms = evidence.go_deadline.map(remaining_ms);
        }
    }
}

/// Field and signature validation of one captured PUT, including the endpoint
/// ID oracle; returns the decoded concrete native address snapshot.
fn validate(captured: &CapturedPut, expected_key: &[u8; 32]) -> Result<Vec<SocketAddr>, String> {
    if captured.key.as_slice() != expected_key {
        return Err("captured PUT key is not the expected Server key".to_owned());
    }
    if captured.signature.len() != 64 || captured.sequence < 0 || captured.value.len() > 1000 {
        return Err("captured PUT fields are outside the bounded signed shape".to_owned());
    }
    let packet = captured.signed_packet();
    let record = iroh_dns::endpoint_info::EndpointInfo::from_pkarr_signed_packet(&packet)
        .map_err(|error| format!("captured PUT is not an endpoint record: {error}"))?;
    if record.endpoint_id
        != EndpointId::from_bytes(expected_key)
            .map_err(|_| "the Server key is not a valid endpoint ID".to_owned())?
    {
        return Err("captured PUT endpoint ID is not the expected Server key".to_owned());
    }
    let addresses: Vec<SocketAddr> = record.ip_addrs().copied().collect();
    if addresses.is_empty() || addresses.len() > MAX_RECORD_ADDRESSES {
        return Err(format!(
            "captured PUT carries {} native addresses, expected 1..=4",
            addresses.len()
        ));
    }
    if addresses.iter().any(|address| address.port() == 0) {
        return Err("captured PUT carries a zero-port native address".to_owned());
    }
    Ok(addresses)
}

/// The fail-closed ownership gate: every candidate IP, compared in its
/// canonical form (including IPv4-mapped V6), must be loopback or assigned to
/// this runner. `owned` is the numeric interface inventory of the driver setup.
pub(crate) fn require_owned_addresses(
    addresses: &[SocketAddr],
    owned: &HashSet<IpAddr>,
) -> Result<(), String> {
    for address in addresses {
        let ip = canonical(address.ip());
        if !ip.is_loopback() && !owned.contains(&ip) {
            return Err(
                "captured signed record advertises an unowned candidate address".to_owned(),
            );
        }
    }
    Ok(())
}

/// Canonical IP form: an IPv4-mapped IPv6 address collapses to its IPv4 form.
pub(crate) fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Runs the command into `stdout`, which keeps what arrived when the caller
/// gives up. cancel-safe: NO — dropping it kills the child (`kill_on_drop`).
async fn run_into(command: &mut Command, stdout: &mut Vec<u8>) -> std::io::Result<ExitStatus> {
    let mut child = command.spawn()?;
    if let Some(mut pipe) = child.stdout.take() {
        while pipe.read_buf(stdout).await? != 0 {}
    }
    child.wait().await
}

/// Numeric local-interface inventory, taken once in driver setup and bounded
/// by the scenario deadline: command failure, timeout or EMPTY inventory is
/// `Err` — fail closed, no loopback seeding (the gate accepts loopback
/// directly). Linux parses only the address immediately after an exact
/// `inet`/`inet6` token per `ip -o addr show` line; Windows parses each
/// nonempty whole line, one unicast address of the .NET `NetworkInterface`
/// list. That reads IP Helper; the `Get-NetIPAddress` cmdlet goes through WMI
/// and once took the whole scenario budget on a loaded runner. A missed
/// deadline reports the bytes received: the Windows script prints a marker
/// line first, so zero bytes means the shell itself never ran.
pub(crate) async fn owned_addresses(deadline: Instant) -> Result<HashSet<IpAddr>, String> {
    let mut owned = HashSet::new();
    let mut command = Command::new(if cfg!(windows) { "powershell" } else { "ip" });
    command.kill_on_drop(true);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if cfg!(windows) {
        // Any failure must fail the process: `ErrorActionPreference = 'Stop'`
        // sends it to `exit 1`, which the status gate treats as failure;
        // success = one address per line.
        command.args([
            "-NoProfile",
            "-Command",
            "$ErrorActionPreference = 'Stop'; try { \
             [Console]::Out.WriteLine('inventory-shell-started'); \
             [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() \
             | ForEach-Object { $_.GetIPProperties().UnicastAddresses } \
             | ForEach-Object { $_.Address.IPAddressToString } } catch { exit 1 }",
        ]);
    } else {
        command.args(["-o", "addr", "show"]);
    }
    let mut stdout = Vec::new();
    let started = Instant::now();
    let finished = timeout_at(deadline, run_into(&mut command, &mut stdout)).await;
    let status = match finished {
        Ok(result) => result.map_err(|error| format!("interface inventory failed: {error}"))?,
        Err(_) => {
            return Err(format!(
                "interface inventory command missed its deadline after {} ms with {} bytes \
                 of output; failing closed",
                started.elapsed().as_millis(),
                stdout.len()
            ));
        }
    };
    if !status.success() {
        return Err("interface inventory command failed; failing closed".to_owned());
    }
    let text = String::from_utf8_lossy(&stdout);
    if cfg!(windows) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line == "inventory-shell-started" {
                continue;
            }
            // A line is exactly one assigned address, optionally with an
            // IPv6 scope suffix; anything unparsable fails closed.
            let address = line.split('%').next().unwrap_or(line).trim();
            let ip = address
                .parse::<IpAddr>()
                .map_err(|_| format!("malformed assigned interface address: {line}"))?;
            owned.insert(canonical(ip));
        }
    } else {
        for line in text.lines() {
            let mut tokens = line.split_whitespace();
            while let Some(token) = tokens.next() {
                if token != "inet" && token != "inet6" {
                    continue;
                }
                // Only the address immediately after the exact token counts.
                let Some(address) = tokens.next() else {
                    return Err("interface inventory line ends without an address".to_owned());
                };
                // `ip -o addr show` prints CIDR form; IPv6 zone IDs are
                // stripped too.
                let address = address.split('/').next().unwrap_or(address);
                let address = address.split('%').next().unwrap_or(address);
                let ip = address
                    .parse::<IpAddr>()
                    .map_err(|_| format!("malformed assigned interface address: {address}"))?;
                owned.insert(canonical(ip));
            }
        }
    }
    if owned.is_empty() {
        return Err("interface inventory is empty; failing closed".to_owned());
    }
    Ok(owned)
}
