// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::sync::{Arc, OnceLock};

use tokio::sync::{broadcast, watch};

use crate::{PublicationOutcome, ServerEvent};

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
pub(crate) struct ClockLatch {
    raised: Arc<watch::Sender<bool>>,
    events: Arc<OnceLock<PublicationEvents>>,
    #[cfg(test)]
    pub(in crate::native_discovery::runtime) refresh_failure: Arc<OnceLock<RefreshFailure>>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::native_discovery::runtime) enum RefreshFailure {
    Admission,
    MissingOperation,
    Signing,
    WakeCleanup,
}

#[derive(Clone, Default)]
pub(crate) struct PublicationEvents(pub(crate) Option<broadcast::WeakSender<ServerEvent>>);

impl PublicationEvents {
    pub(crate) fn report(&self, outcome: PublicationOutcome) {
        if let Some(sender) = self.0.as_ref().and_then(broadcast::WeakSender::upgrade) {
            let _ = sender.send(ServerEvent::Publication(outcome));
        }
    }
}

impl ClockLatch {
    pub(crate) fn new() -> Self {
        Self {
            raised: Arc::new(watch::channel(false).0),
            events: Arc::default(),
            #[cfg(test)]
            refresh_failure: Arc::default(),
        }
    }

    pub(crate) fn observe(&self, events: PublicationEvents) {
        if events.0.is_none() {
            return;
        }
        let _ = self.events.set(events);
    }

    /// Latches the fault; only the first call prints the operator line.
    pub(crate) fn raise(&self) {
        let first = self.raised.send_if_modified(|raised| {
            if *raised {
                return false;
            }
            // Publish before the watch can wake replacement on another worker.
            if let Some(events) = self.events.get() {
                events.report(PublicationOutcome::ClockFault);
            }
            *raised = true;
            true
        });
        if first {
            emit(server_publication("failed:clock", 0));
        }
    }

    pub(in crate::native_discovery::runtime) fn report_refresh(
        &self,
        state: &mut super::PublisherState,
        initial: bool,
        generation: u64,
        successful: bool,
    ) {
        // Maintenance owns initial attempts, including their wake restarts.
        if initial || !state.generation_is_active(generation) {
            return;
        }
        let Some(events) = self.events.get() else {
            return;
        };
        // Serialize with both snapshot invalidation and the terminal clock event.
        let _ = state.sign_current(None, |_| {
            let raised = self.raised.borrow();
            if !*raised {
                events.report(if successful {
                    PublicationOutcome::Published
                } else {
                    PublicationOutcome::Failing { retry_step: 0 }
                });
            }
        });
    }

    pub(crate) fn note<T>(&self, result: &Result<T, RuntimeError>) {
        if result.as_ref().is_err_and(is_clock_error) {
            self.raise();
        }
    }

    pub(crate) fn error(&self) -> Option<RuntimeError> {
        (*self.raised.borrow()).then_some(RuntimeError::Publish(PublishError::ClockFault))
    }

    /// The answer of a terminal publisher: the clock error after a fault, else `Closed`.
    pub(crate) fn terminal_error(&self) -> RuntimeError {
        self.error().unwrap_or(RuntimeError::Closed)
    }

    pub(crate) fn watch(&self) -> watch::Receiver<bool> {
        self.raised.subscribe()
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
        let (sender, mut events) = broadcast::channel(4);
        latch.observe(PublicationEvents(Some(sender.downgrade())));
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
        assert_eq!(
            events.try_recv().expect("one fault"),
            ServerEvent::Publication(PublicationOutcome::ClockFault)
        );
        assert!(matches!(
            events.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ));
        assert!(is_clock_error(&latch.terminal_error()));
        assert!(*latch.watch().borrow());
    }
}
