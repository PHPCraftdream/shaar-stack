//! The walk over the keys of one contact: strictly one dial at a time, in the given order.
//!
//! The walk has no task, no timer of its own between walks and no memory: it derives no
//! key and changes no model, so a success never makes a key the current one.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use shaar::network::{ForwardError, NetworkError};
use shaar::startup::facade::{Peer, PeerError, PeerTarget};
use shaar::{OpenedStream, PeerKey, SdkError, StreamPath};
use tokio::sync::oneshot;

/// The one bound of a whole walk.
pub const WALK_BOUND: Duration = Duration::from_secs(120);
/// Delay before the first automatic retry of a walk.
pub const RETRY_FIRST: Duration = Duration::from_secs(30);
/// Longest delay between automatic retries.
pub const RETRY_MAX: Duration = Duration::from_secs(600);

/// Delay before automatic retry number `retry`, where 0 is the first: [`RETRY_FIRST`],
/// doubling, at most [`RETRY_MAX`].
pub fn retry_delay(retry: u32) -> Duration {
    let factor = 1u32.checked_shl(retry).unwrap_or(u32::MAX);
    RETRY_FIRST.saturating_mul(factor).min(RETRY_MAX)
}

/// What a walk needs from the network: open one key and release one key.
pub trait Dialer {
    /// The stream of a successful open.
    type Stream;

    /// Opens one stream to `key`; dropping the future abandons the open.
    fn open(&self, key: PeerKey) -> impl Future<Output = Result<Self::Stream, SdkError>> + Send;

    /// [`Dialer::open`] with the path that carries the stream, where the network names it.
    fn open_on(
        &self,
        key: PeerKey,
    ) -> impl Future<Output = Result<(Self::Stream, Option<StreamPath>), SdkError>> + Send {
        let opened = self.open(key);
        async move { Ok((opened.await?, None)) }
    }

    /// Releases what an open of `key` left behind. It cuts streams opened to that key.
    fn release(&self, key: PeerKey) -> impl Future<Output = Result<(), SdkError>> + Send;
}

/// Key-only targets: only a composed [`Peer`] accepts them.
impl Dialer for Peer {
    type Stream = OpenedStream;

    async fn open(&self, key: PeerKey) -> Result<OpenedStream, SdkError> {
        self.connect(PeerTarget::by_key(key)).await
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        self.forget(key).await.map(|_| ())
    }
}

/// A key that did not answer, so the walk went on.
#[derive(Debug)]
pub struct FailedDial {
    /// The dialed key.
    pub key: PeerKey,
    /// Why its open failed.
    pub error: SdkError,
}

/// A walk that opened a stream.
#[derive(Debug)]
pub struct Connected<S> {
    /// The key that answered.
    pub key: PeerKey,
    /// The open stream.
    pub stream: S,
    /// The path that carries it, where the network names it.
    pub path: Option<StreamPath>,
    /// The keys that failed before it, in dial order.
    pub failed: Vec<FailedDial>,
}

/// Why a walk halted before its last key.
#[derive(Debug)]
pub enum Halt {
    /// An error that another key of the contact would not cure.
    Error(SdkError),
    /// [`WALK_BOUND`] passed.
    Expired,
}

/// A walk that opened no stream.
#[derive(Debug)]
pub enum WalkError {
    /// Every key failed, in dial order.
    AllFailed(Vec<FailedDial>),
    /// The walk halted and dialed nothing more.
    Halted {
        /// The key being dialed or released, or the next one, when the walk halted.
        at: PeerKey,
        /// Why it halted.
        cause: Halt,
        /// The keys that failed, in dial order; `at` is among them only when its release
        /// failed.
        failed: Vec<FailedDial>,
    },
    /// The stop signal arrived.
    Cancelled {
        /// The keys that failed before, in dial order.
        failed: Vec<FailedDial>,
    },
}

impl fmt::Display for WalkError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllFailed(_) => formatter.write_str("no key of the contact answered"),
            Self::Halted {
                cause: Halt::Error(error),
                ..
            } => write!(formatter, "the walk halted: {error}"),
            Self::Halted {
                cause: Halt::Expired,
                ..
            } => formatter.write_str("the walk bound passed"),
            Self::Cancelled { .. } => formatter.write_str("the walk was cancelled"),
        }
    }
}

impl std::error::Error for WalkError {}

/// Whether another key of the same contact may still answer after `error`. Every error not
/// listed here halts the walk, but for a stream reset at a later key; a halted walk releases
/// nothing more: a full budget keeps its lane.
fn tries_next(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Peer(PeerError::NotFound | PeerError::LookupFailed | PeerError::PeerDown)
            | SdkError::Network(NetworkError::AccessDenied | NetworkError::PeerMismatch)
            | SdkError::Forward(
                ForwardError::AccessDenied
                    | ForwardError::PathUnavailable
                    | ForwardError::Deadline
                    | ForwardError::PeerClosed
            )
    )
}

/// Dials the keys of one contact in `order` (see `ContactKeys::dial_order`) until one
/// answers. Each key is opened at most once and never two at a time; a key that failed is
/// released before the next one.
///
/// Sending on `stop`, or dropping its sender, abandons the open in flight, releases that key
/// and returns [`WalkError::Cancelled`]. [`WALK_BOUND`] does the same to the whole walk and
/// halts it with [`Halt::Expired`]. A release that has started runs to completion first.
///
/// Walk only a contact with no live stream: a release cuts the streams of its key.
///
/// cancel-safe: NO: dropping the future skips the release of the key in flight.
pub async fn connect_contact<D: Dialer>(
    dialer: &D,
    order: &[PeerKey],
    stop: oneshot::Receiver<()>,
) -> Result<Connected<D::Stream>, WalkError> {
    walk(dialer, order, stop, tokio::time::sleep(WALK_BOUND)).await
}

/// How the open of one key ended.
enum Step<S> {
    Stopped,
    Expired,
    Opened(Result<(S, Option<StreamPath>), SdkError>),
}

/// [`connect_contact`] with its bound given as a future.
async fn walk<D: Dialer>(
    dialer: &D,
    order: &[PeerKey],
    mut stop: oneshot::Receiver<()>,
    expiry: impl Future<Output = ()>,
) -> Result<Connected<D::Stream>, WalkError> {
    let mut expiry = std::pin::pin!(expiry);
    let mut failed = Vec::new();
    for (index, &key) in order.iter().enumerate() {
        if order[..index].contains(&key) {
            continue;
        }
        // A key whose open never started is not released: it may serve someone else.
        let mut started = false;
        let step = tokio::select! {
            biased;
            _ = &mut stop => Step::Stopped,
            () = &mut expiry => Step::Expired,
            opened = async {
                started = true;
                dialer.open_on(key).await
            } => Step::Opened(opened),
        };
        match step {
            Step::Opened(Ok((stream, path))) => {
                return Ok(Connected {
                    key,
                    stream,
                    path,
                    failed,
                });
            }
            Step::Opened(Err(error)) => {
                // A reset halts at the first key, the current one: the caller acts on that.
                // At a later key it says nothing of the keys after it.
                let reset_later =
                    index > 0 && matches!(error, SdkError::Forward(ForwardError::StreamReset));
                if !(reset_later || tries_next(&error)) {
                    return Err(WalkError::Halted {
                        at: key,
                        cause: Halt::Error(error),
                        failed,
                    });
                }
                failed.push(FailedDial { key, error });
                if let Err(error) = dialer.release(key).await {
                    return Err(WalkError::Halted {
                        at: key,
                        cause: Halt::Error(error),
                        failed,
                    });
                }
            }
            Step::Stopped => {
                if started {
                    // The walk is over either way; a release error changes nothing.
                    let _ = dialer.release(key).await;
                }
                return Err(WalkError::Cancelled { failed });
            }
            Step::Expired => {
                if started {
                    let _ = dialer.release(key).await;
                }
                return Err(WalkError::Halted {
                    at: key,
                    cause: Halt::Expired,
                    failed,
                });
            }
        }
    }
    Err(WalkError::AllFailed(failed))
}

#[cfg(test)]
mod tests;
