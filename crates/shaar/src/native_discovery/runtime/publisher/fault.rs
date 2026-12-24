// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::sync::Arc;

use tokio::sync::watch;

use super::PublishError;
use crate::native_discovery::policy::RecordError;
use crate::native_discovery::runtime::owner::{ResolveError, RuntimeError};
use crate::network::observe::{emit, server_publication};

/// Whether `error` reports a clock fault, whichever part of the owner found it.
pub(crate) fn is_clock_error(error: &RuntimeError) -> bool {
    matches!(
        error,
        RuntimeError::Clock
            | RuntimeError::Publish(PublishError::ClockFault)
            | RuntimeError::Resolve(ResolveError::Policy(RecordError::ClockFault))
    )
}

/// The terminal clock fault of one owner, shared by every route into it.
#[derive(Clone)]
pub(crate) struct ClockLatch(Arc<watch::Sender<bool>>);

impl ClockLatch {
    pub(crate) fn new() -> Self {
        Self(Arc::new(watch::channel(false).0))
    }

    /// Latches the fault; only the first call prints the operator line.
    pub(crate) fn raise(&self) {
        let first = self
            .0
            .send_if_modified(|raised| !std::mem::replace(raised, true));
        if first {
            emit(server_publication("failed:clock", 0));
        }
    }

    pub(crate) fn note<T>(&self, result: &Result<T, RuntimeError>) {
        if result.as_ref().is_err_and(is_clock_error) {
            self.raise();
        }
    }

    pub(crate) fn error(&self) -> Option<RuntimeError> {
        (*self.0.borrow()).then_some(RuntimeError::Publish(PublishError::ClockFault))
    }

    /// The answer of a terminal publisher: the clock error after a fault, else `Closed`.
    pub(crate) fn terminal_error(&self) -> RuntimeError {
        self.error().unwrap_or(RuntimeError::Closed)
    }

    pub(crate) fn watch(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::network::observe::{SinkContext, SinkHandle};

    #[tokio::test]
    async fn a_fault_prints_one_line_and_stays_the_answer() {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        let sink = SinkHandle::new(move |line: &str| {
            assert!(line.contains("failed:clock"), "{line}");
            seen.fetch_add(1, Ordering::SeqCst);
        });
        let latch = ClockLatch::new();
        assert!(matches!(latch.terminal_error(), RuntimeError::Closed));
        SinkContext::from_sink(sink)
            .wrap(async {
                latch.note::<()>(&Err(RuntimeError::Closed));
                assert!(latch.error().is_none());
                latch.note::<()>(&Err(RuntimeError::Clock));
                latch.raise();
            })
            .await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(is_clock_error(&latch.terminal_error()));
        assert!(*latch.watch().borrow());
    }
}
