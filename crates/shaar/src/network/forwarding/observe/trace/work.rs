//! The gated future and the poll guards of the async-poll work gate.
//!
//! Each poll resolves the route: no live account (gate inactive, staged
//! before boot acceptance, retired) means an ungated poll, never charged
//! retrospectively. With a live account, the first poll registers the task
//! in the global arena — a full arena fails that ONE task OPEN (ungated,
//! counted once, never refused) — stores the executor waker, and
//! transitions `Idle -> Queued` with dispatch. A granted turn polls the
//! inner future with a `Context` built from the gate waker, NEVER the
//! executor's, and settles the measured wall-time exactly once.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use crate::network::cleanup::ActivityLease;
use crate::startup::facade::{ActivationCell, TaskHandle, TaskSlot, WorkLane, WorkRoute};

/// The gated half of [`ContextFuture`](super::ContextFuture).
pub(crate) struct GatedFuture<F> {
    context: super::SinkContext,
    route: WorkRoute,
    lane: WorkLane,
    future: Option<Pin<Box<F>>>,
    lease: ActivityLease,
    task: Option<TaskHandle>,
    /// Set once when registration fails: this future stays ungated for
    /// good, so the fail-open counter charges once per wrapped task.
    fail_open: bool,
}

impl<F: Future> GatedFuture<F> {
    pub(crate) fn new(
        context: super::SinkContext,
        future: F,
        lane: WorkLane,
        route: WorkRoute,
    ) -> Self {
        let lease = crate::network::cleanup::acquire_lease(context.1.as_ref());
        Self {
            context,
            route,
            lane,
            future: Some(Box::pin(future)),
            lease,
            task: None,
            fail_open: false,
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<F::Output> {
        let future = self
            .future
            .as_mut()
            .expect("a wrapped future is polled before its drop");
        let _guard = self.context.enter();
        if self.fail_open {
            // Arena was full: this future remains permanently ungated.
            return future.as_mut().poll(cx);
        }
        if !self.route.routable() {
            // Inactive, staged, or retired: this poll is ungated and never
            // charged retrospectively. A leftover registration of a retired
            // account is released here, so no later poll reuses it.
            self.task = None;
            return future.as_mut().poll(cx);
        }
        if self.task.is_none() {
            self.task = self.route.cell.register(&self.route, self.lane);
            if self.task.is_none() {
                // Arena full: fail open for exactly this task, once —
                // later polls never retry the registration.
                self.fail_open = true;
                return future.as_mut().poll(cx);
            }
        }
        let task = self.task.as_ref().expect("the task is registered");
        let Poll::Ready(guard) = self.route.cell.acquire(task, self.lane, cx.waker()) else {
            return Poll::Pending;
        };
        let gate_waker = guard.gate_waker();
        let polling = guard.start();
        if !polling.won() {
            // Start ownership: retirement won the one-lock race between
            // acquisition and start, so the grant was already refunded and
            // the inner future polls UNGATED on the executor waker — never
            // under an inert gate waker — and the stale registration is
            // released.
            self.task = None;
            return future.as_mut().poll(cx);
        }
        let mut inner = Context::from_waker(&gate_waker);
        match future.as_mut().poll(&mut inner) {
            Poll::Ready(output) => {
                polling.finish_ready();
                Poll::Ready(output)
            }
            Poll::Pending => {
                polling.finish_pending();
                Poll::Pending
            }
        }
    }

    /// Drops the inner future (and cancels the registration) under the
    /// captured context, on completion or on cancellation.
    pub(crate) fn drop_inner(&mut self) {
        let _guard = self.context.enter();
        self.task.take();
        drop(self.future.take());
    }
}

/// One acquired poll turn: owns exactly one grant and one lane slot.
/// Dropping it before `start` refunds the reservation and releases the
/// slot; the caller builds the inner `Context` BEFORE calling `start`.
pub(crate) struct OwnedPollGuard {
    cell: Arc<ActivationCell>,
    id: TaskSlot,
    token: u64,
    armed: bool,
    started: bool,
}

impl OwnedPollGuard {
    /// The gate waker for the inner future's `Context`; never the
    /// executor's waker.
    pub(crate) fn gate_waker(&self) -> Waker {
        self.cell.gate_waker_of(self.id)
    }

    /// Consumes this turn into a [`PollingGuard`]. `start_turn` is the ONE
    /// `Selected -> Polling` transition under the gate lock: if it loses a
    /// race to retirement it returns a guard whose [`PollingGuard::won`]
    /// is `false` (the grant was refunded by the retirement itself, and
    /// neither drop of this turn nor of the guard refunds or settles).
    pub(crate) fn start(mut self) -> PollingGuard {
        let won = self.armed && self.cell.start_turn(self.id, self.token);
        // Consumed: `Drop` refunds only an unconsumed turn, and a lost
        // race was already refunded by the retirement itself.
        self.started = true;
        PollingGuard {
            cell: Arc::clone(&self.cell),
            id: self.id,
            token: self.token,
            settled: !won,
            at: Instant::now(),
        }
    }
}

impl Drop for OwnedPollGuard {
    fn drop(&mut self) {
        if !self.started {
            self.cell.refund_turn(self.id, self.token);
        }
    }
}

/// A started grant: settles the measured elapsed poll wall-time exactly
/// once, quantized to at least one nanosecond tick, on `finish_pending`,
/// `finish_ready` or `drop` (unwind included).
pub(crate) struct PollingGuard {
    cell: Arc<ActivationCell>,
    id: TaskSlot,
    token: u64,
    settled: bool,
    at: Instant,
}

impl PollingGuard {
    /// Whether the start won the `Selected -> Polling` transition. A lost
    /// race means the grant was refunded by retirement: never settle, and
    /// never poll under the gate waker.
    pub(crate) fn won(&self) -> bool {
        !self.settled
    }

    /// Settles: requeues iff one wake is pending, otherwise the task goes
    /// idle; the slot releases and eligible work dispatches.
    pub(crate) fn finish_pending(mut self) {
        self.settle(true);
    }

    /// Settles as terminal; any pending wake is cleared before the release
    /// and redispatch, so a self-wake cannot requeue the task.
    pub(crate) fn finish_ready(mut self) {
        self.settle(false);
    }

    fn settle(&mut self, pending_request: bool) {
        if self.settled {
            return;
        }
        self.settled = true;
        let elapsed = self.at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let cost = elapsed.max(1);
        self.cell.settle_turn(self.id, self.token, cost, pending_request);
    }
}

impl Drop for PollingGuard {
    fn drop(&mut self) {
        self.settle(false);
    }
}
