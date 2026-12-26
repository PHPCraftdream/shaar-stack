// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

#[path = "owned_completion.rs"]
mod completion;
#[path = "publication_observer.rs"]
mod publication_observer;
// the pure helpers of slice A1 include paths that only its cases reach
#[allow(dead_code)]
#[path = "overlap.rs"]
mod overlap;
pub(crate) use overlap::{
    Outcome, ReseedDecision, ReseedReason, Status, WalkTracker, emit_footer,
    note_reseed_suppressed, overlap_enabled, overlap_put_ack, overlap_put_begin, overlap_put_end,
};
#[cfg(test)]
pub(crate) use overlap::suppressed_for_test;
#[path = "store_owner.rs"]
mod store_owner;
#[cfg(test)]
#[path = "store_resource_tests.rs"]
mod store_resource_tests;
#[path = "visited_store.rs"]
mod visited_store;

pub use publication_observer::{CleanupHold, Observer};
pub use completion::{OwnedPutAdmission, OwnedPutAdmissionError, OwnedPutCleanup, OwnedPutCompletion, OwnedPutError, OwnedPutOperation};
pub(crate) use completion::ChargedPutReceiver;
pub use completion::OwnedQueryCompletion;
pub(crate) use completion::{ChargedResultReceiver, RequestBudget, RequestLease, RequestReply};
pub(crate) use completion::{ResultBudget, ResultLease};
pub(crate) use store_owner::{HolderLease, StoreBudget, VisitedLease};
pub(crate) use visited_store::VisitedStore;

/// Optional resolver hint for an owned GET: which items are fresh (leaf GET-EARLY-1) and,
/// by opt-in, which may end the walk early (leaf LOOKUP-EARLY-RECORD).
pub struct FreshnessHint(ItemPredicate, Option<ItemPredicate>);

type ItemPredicate = std::sync::Arc<dyn Fn(&crate::MutableItem) -> bool + Send + Sync + 'static>;

impl FreshnessHint {
    /// The predicate runs on the actor's thread once per stored mutable item; it must be
    /// cheap (one comparison) and nonblocking — no I/O, locking, or waiting — since `Fn`
    /// does not enforce this.
    pub fn new(f: impl Fn(&crate::MutableItem) -> bool + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(f), None)
    }
    /// Opts a record GET into early hand-over: `usable` says that the caller would accept
    /// `item` now. It runs on the actor's thread at most once per stored item and must be
    /// bounded and nonblocking.
    pub fn with_early_handover(
        mut self,
        usable: impl Fn(&crate::MutableItem) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.1 = Some(std::sync::Arc::new(usable));
        self
    }
    /// Whether the hint opted in: the mark of the resolver's lookup.
    pub(crate) fn hands_over_early(&self) -> bool {
        self.1.is_some()
    }
    /// Reports whether `item` may end the walk early; `false` without the opt-in.
    pub fn delivers_early(&self, item: &crate::MutableItem) -> bool {
        self.1.as_ref().is_some_and(|usable| usable(item))
    }
    /// Reports whether this hint accepts `item` as fresh. G1 only records the verdict per
    /// stored item; it never changes the walk's rounds, results, or stop decisions.
    pub fn accepts(&self, item: &crate::MutableItem) -> bool {
        (self.0)(item)
    }
    pub(crate) fn same(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Clone for FreshnessHint {
    fn clone(&self) -> Self {
        Self(std::sync::Arc::clone(&self.0), self.1.clone())
    }
}

impl std::fmt::Debug for FreshnessHint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FreshnessHint")
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct OperationId(u64);

impl OperationId {
    pub(crate) fn new(value: u64) -> Self {
        Self(value)
    }
    pub(crate) fn value(self) -> u64 { self.0 }
}

/// Errors reported when an owned Mainline operation exceeds a resource or profile constraint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResourceError {
    /// The aggregate retained-candidate holder limit of 256 for operations was reached
    /// (the routing tables have their own budget and a lookup keeps its closest 20).
    CandidateLimit,
    /// The actor operation or bounded waiting queue is full.
    OperationLimit,
    /// The bounded result backlog was exceeded.
    ResultLimit,
    /// The aggregate visited-address limit of 256 was reached.
    VisitedLimit,
    /// The owned RPC budget was exceeded (128 aggregate, or 16 for one operation).
    RpcLimit,
    /// The native socket transaction identifier space was exhausted.
    TransactionSpaceExhausted,
    /// The owned datagram outbox reached its capacity of 128.
    OutboxFull,
    /// An encoded datagram exceeded the maximum size of 2048 bytes.
    DatagramTooLarge,
    /// Encoding an owned datagram failed.
    Encode,
    /// Enqueuing an owned datagram failed.
    Enqueue,
    /// Sending an owned datagram failed.
    Send,
    /// An operation requiring owned resources was used with another profile.
    NotOwnedProfile,
    /// The actor query was cancelled before its result could be delivered.
    QueryCancelled,
    /// The original absolute caller deadline elapsed.
    DeadlineExceeded,
    /// The mutable item violates the owned unsalted PUT constraints.
    InvalidMutableItem,
}

impl ResourceError {
    pub(crate) fn io_kind(self) -> std::io::ErrorKind {
        match self {
            Self::CandidateLimit
            | Self::VisitedLimit
            | Self::RpcLimit
            | Self::TransactionSpaceExhausted
            | Self::OutboxFull
            | Self::OperationLimit
            | Self::ResultLimit => std::io::ErrorKind::WouldBlock,
            Self::Send => std::io::ErrorKind::BrokenPipe,
            Self::QueryCancelled => std::io::ErrorKind::Interrupted,
            Self::DeadlineExceeded => std::io::ErrorKind::TimedOut,
            Self::InvalidMutableItem => std::io::ErrorKind::InvalidInput,
            Self::DatagramTooLarge | Self::Encode | Self::Enqueue | Self::NotOwnedProfile => {
                std::io::ErrorKind::InvalidInput
            }
        }
    }
}

impl std::fmt::Display for ResourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Mainline resource admission failed: {self:?}")
    }
}

impl std::error::Error for ResourceError {}
