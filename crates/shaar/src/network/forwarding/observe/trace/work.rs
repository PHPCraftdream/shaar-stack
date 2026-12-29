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
use std::task::{Context, Poll};

use crate::network::cleanup::ActivityLease;
use crate::startup::facade::{TaskHandle, WorkLane, WorkRoute};

/// A future whose each poll — and its destruction on completion or on
/// cancellation — runs under one captured role context. The held activity
/// lease counts the wrapped future as live role work until it is really
/// dropped, after the inner future's own destruction. The `Plain` variant
/// is the ungated wrapper; `Gated` additionally charges the role's work
/// account when the gate is live (this module).
pub(crate) enum ContextFuture<F> {
    Plain {
        context: super::SinkContext,
        future: Option<Pin<Box<F>>>,
        _lease: ActivityLease,
    },
    Gated(GatedFuture<F>),
}

#[cfg(test)]
impl<F> ContextFuture<F> {
    pub(crate) fn gated_task(&self) -> (&TaskHandle, &std::sync::Arc<std::task::Waker>) {
        let Self::Gated(gated) = self else {
            panic!("expected gated wrapper")
        };
        (
            gated.task.as_ref().expect("registered"),
            gated.outer_waker.as_ref().expect("cached outer"),
        )
    }
}

impl<F: Future> Future for ContextFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.get_mut() {
            ContextFuture::Plain {
                context,
                future,
                _lease,
            } => {
                let future = future
                    .as_mut()
                    .expect("a wrapped future is polled before its drop");
                let _guard = context.enter();
                future.as_mut().poll(cx)
            }
            ContextFuture::Gated(gated) => gated.poll(cx),
        }
    }
}

impl<F> Drop for ContextFuture<F> {
    fn drop(&mut self) {
        match self {
            ContextFuture::Plain {
                context, future, ..
            } => {
                if let Some(future) = future.take() {
                    let _guard = context.enter();
                    drop(future);
                }
            }
            ContextFuture::Gated(gated) => gated.drop_inner(),
        }
    }
}

/// The gated half of [`ContextFuture`].
pub(crate) struct GatedFuture<F> {
    context: super::SinkContext,
    route: WorkRoute,
    lane: WorkLane,
    future: Option<Pin<Box<F>>>,
    _lease: ActivityLease,
    task: Option<TaskHandle>,
    outer_waker: Option<std::sync::Arc<std::task::Waker>>,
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
            _lease: lease,
            task: None,
            outer_waker: None,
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
            self.outer_waker = None;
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
        let outer_changed = self
            .outer_waker
            .as_ref()
            .is_none_or(|cached| !cached.will_wake(cx.waker()));
        if outer_changed {
            self.outer_waker = Some(std::sync::Arc::new(cx.waker().clone()));
        }
        let outer = std::sync::Arc::clone(self.outer_waker.as_ref().expect("cached waker"));
        let Poll::Ready(guard) = self.route.cell.acquire_cached(
            self.task.as_ref().expect("the task is registered"),
            self.lane,
            outer,
        ) else {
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
            self.outer_waker = None;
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
}

impl<F> GatedFuture<F> {
    /// Declared for EVERY `F`: the `Drop` impl of [`ContextFuture`] destroys
    /// wrapped futures that are not `Future` (never constructed, but the
    /// bound is the enum's), so destruction must not require it.
    pub(crate) fn drop_inner(&mut self) {
        let _guard = self.context.enter();
        self.task.take();
        drop(self.future.take());
    }
}
