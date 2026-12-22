//! The bounds of the sessions, in one place. None of them is a setting yet.

use std::time::Duration;

use shaar::startup::facade::MAX_PEERS;

use crate::core::proto::{DEDUP_WINDOW, MAX_OUTBOX_MESSAGES};
/// The delays of the retries: the first one, doubling, and the longest.
pub(super) use crate::core::proto::{RETRY_FIRST, retry_delay};

/// Most walks of one address at a time.
pub(super) const MAX_WALKS: usize = 4;
/// Most keys one address has dialed and not freed: what a Peer holds.
pub(super) const MAX_LANES: usize = MAX_PEERS;
/// Longest wait at shutdown for the goodbyes of all sessions before they are cut.
pub(in crate::runtime::owner) const GOODBYE_BOUND: Duration = Duration::from_secs(4);
/// One hand-over never finds the channel of a new session full: 256 outbox texts, 512 read
/// marks, 512 confirmations and the goodbye are 1281 commands, and 1288 fit.
pub(super) const SESSION_COMMANDS: usize = MAX_OUTBOX_MESSAGES + 2 * DEDUP_WINDOW + 8;
