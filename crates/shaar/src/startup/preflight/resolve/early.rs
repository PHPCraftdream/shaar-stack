//! The per-name lookup race: every name runs its own stages concurrently, and
//! the start goes on [`RESOLVE_GRACE`] after it has something usable, and with
//! a numeric entry [`NUMERIC_GRACE`] after it began at the latest. Names
//! still pending then are dropped with their lookups: nothing is spawned, so a
//! late answer is neither used nor cached.

use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use futures::stream::{FuturesUnordered, StreamExt};
use tokio::time::{Instant, timeout_at};

use crate::config::BootstrapHost;

use super::super::secure::BootstrapDnsFailure;
use super::{BootstrapSystemFailure, SYSTEM_RESOLVE_DEADLINE, first_usable};

/// How long the other names may still answer once the start could go on:
/// long enough that a slower second node is rarely lost, small against the
/// 3 s first-byte criterion.
pub(super) const RESOLVE_GRACE: Duration = Duration::from_millis(500);

/// How long names may still answer beside a configured numeric address. The
/// number is not proven to work, so the names get longer than beside an answer:
/// an ordinary lookup still ends in time and backs a dead number up, while
/// silent names no longer hold the start for their whole budgets.
pub(super) const NUMERIC_GRACE: Duration = Duration::from_millis(1_500);

/// The stage a name is waiting in.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    Encrypted,
    System,
}

/// What one configured name came to, in configuration order.
pub(super) struct Name {
    pub(super) address: Option<SocketAddrV4>,
    /// Why the encrypted stage did not answer.
    pub(super) verified: Option<BootstrapDnsFailure>,
    /// Why the system stage did not answer.
    pub(super) system: Option<BootstrapSystemFailure>,
    /// Set when the name was given up in this stage.
    pub(super) pending: Option<Stage>,
}

enum Step<V, S> {
    Encrypted(V),
    System(S),
}

enum Answer {
    Encrypted(Result<Ipv4Addr, BootstrapDnsFailure>),
    System(Result<SocketAddrV4, BootstrapSystemFailure>),
}

/// An unverified answer never cuts off a pending encrypted lookup.
fn may_go_on(names: &[Name]) -> bool {
    let verified = names
        .iter()
        .any(|name| name.address.is_some() && name.verified.is_none());
    let usable = names.iter().any(|name| name.address.is_some());
    let encrypted_pending = names
        .iter()
        .any(|name| name.pending == Some(Stage::Encrypted));
    verified || (usable && !encrypted_pending)
}

/// Runs the stages of every host; `None` from `verified` or `system` means the
/// mode has no such stage. `deadline` bounds the first stage; a system stage
/// that follows an encrypted failure gets [`SYSTEM_RESOLVE_DEADLINE`] from
/// that failure. `numeric` says that the configuration also names a number.
/// At most four hosts, so the scans stay constant.
/// cancel-safe: YES — every lookup is owned here and drops with the future.
pub(super) async fn resolve_names<'h, V, VF, S, SF>(
    hosts: &'h [BootstrapHost],
    numeric: bool,
    deadline: Instant,
    verified: V,
    system: S,
) -> Vec<Name>
where
    V: Fn(&'h BootstrapHost) -> Option<VF>,
    VF: Future<Output = Result<Ipv4Addr, BootstrapDnsFailure>>,
    S: Fn(&'h BootstrapHost) -> Option<SF>,
    SF: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let run = |index: usize, step: Step<VF, SF>, until: Instant| async move {
        let answer = match step {
            Step::Encrypted(lookup) => Answer::Encrypted(match timeout_at(until, lookup).await {
                Ok(outcome) => outcome,
                Err(_) => Err(BootstrapDnsFailure::Deadline),
            }),
            Step::System(lookup) => Answer::System(match timeout_at(until, lookup).await {
                Ok(Ok(addresses)) => {
                    first_usable(&addresses).ok_or(BootstrapSystemFailure::NoAddress)
                }
                Ok(Err(_)) => Err(BootstrapSystemFailure::Lookup),
                Err(_) => Err(BootstrapSystemFailure::Deadline),
            }),
        };
        (index, answer)
    };
    let mut running = FuturesUnordered::new();
    let mut names = Vec::with_capacity(hosts.len());
    for (index, host) in hosts.iter().enumerate() {
        let pending = match verified(host) {
            Some(lookup) => {
                running.push(run(index, Step::Encrypted(lookup), deadline));
                Some(Stage::Encrypted)
            }
            None => system(host).map(|lookup| {
                running.push(run(index, Step::System(lookup), deadline));
                Stage::System
            }),
        };
        names.push(Name {
            address: None,
            verified: None,
            system: None,
            pending,
        });
    }
    let mut go_on_at = numeric.then(|| Instant::now() + NUMERIC_GRACE);
    let mut answered = false;
    loop {
        let next = match go_on_at {
            Some(at) => timeout_at(at, running.next()).await.ok().flatten(),
            None => running.next().await,
        };
        let Some((index, answer)) = next else {
            break;
        };
        let name = &mut names[index];
        name.pending = None;
        match answer {
            Answer::Encrypted(Ok(address)) => {
                name.address = Some(SocketAddrV4::new(address, hosts[index].port()));
            }
            Answer::Encrypted(Err(class)) => {
                name.verified = Some(class);
                if let Some(lookup) = system(&hosts[index]) {
                    name.pending = Some(Stage::System);
                    let until = Instant::now() + SYSTEM_RESOLVE_DEADLINE;
                    running.push(run(index, Step::System(lookup), until));
                }
            }
            Answer::System(Ok(address)) => name.address = Some(address),
            Answer::System(Err(failure)) => name.system = Some(failure),
        }
        if !answered && may_go_on(&names) {
            answered = true;
            let graced = Instant::now() + RESOLVE_GRACE;
            go_on_at = Some(go_on_at.map_or(graced, |at| at.min(graced)));
        }
    }
    names
}
