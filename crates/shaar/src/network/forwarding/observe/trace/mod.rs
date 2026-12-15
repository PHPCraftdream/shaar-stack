//! Further operator trace lines (leaf FIX-2): the record lookup, the direct attempts of one
//! dial and the NAT port mapping. Counts and typed tokens only: never keys or addresses.

use shaar_p2p::HitSilence;

pub(crate) mod work;

use std::{
    cell::RefCell,
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use crate::startup::facade::{WorkLane, WorkRoute};
use work::GatedFuture;

/// Receives one synchronous telemetry line from an SDK instance.
///
/// One sink is installed for one SDK role: its role thread calls it, its runtime
/// workers call it with the context scoped per poll, and only its blocking
/// closures explicitly wrapped with `SinkContext::wrap_blocking` carry the
/// context to it; blocking submissions do not automatically inherit it. Calls occur
/// once per line and in production order on each calling thread; different
/// role threads may call concurrently. Tasks an application handler spawns
/// on its own runtime are not SDK children and carry no sink scope. A
/// successful joined shutdown/wait releases the sink and makes further
/// callbacks impossible. Dropping a running handle only requests best-effort
/// shutdown, so callbacks may continue until its role thread ends. Keep
/// callbacks quick, nonblocking, and nonpanicking; do not call back into the
/// same instance.
pub trait LogSink: Send + Sync + 'static {
    fn line(&self, line: &str);
}

impl<F> LogSink for F
where
    F: Fn(&str) + Send + Sync + 'static,
{
    fn line(&self, line: &str) {
        self(line);
    }
}

#[derive(Clone)]
pub(crate) struct SinkHandle(Arc<dyn LogSink>);

impl SinkHandle {
    pub(crate) fn new(sink: impl LogSink) -> Self {
        Self(Arc::new(sink))
    }

    #[cfg(test)]
    pub(crate) fn shared(sink: Arc<dyn LogSink>) -> Self {
        Self(sink)
    }
}

impl fmt::Debug for SinkHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogSink(..)")
    }
}

thread_local! {
    static CURRENT_SINK: RefCell<Option<SinkHandle>> = const { RefCell::new(None) };
    /// The current role's work-gate route, propagated with the sink so a
    /// captured descendant context joins the gate of its admitting role.
    static CURRENT_WORK: RefCell<Option<WorkRoute>> = const { RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn install_sink(sink: Option<SinkHandle>) {
    CURRENT_SINK.with(|slot| *slot.borrow_mut() = sink);
}

pub(crate) fn current_sink() -> Option<SinkHandle> {
    CURRENT_SINK.with(|slot| slot.borrow().clone())
}

/// The current role's work-gate route, if any.
fn current_work() -> Option<WorkRoute> {
    CURRENT_WORK.with(|slot| slot.borrow().clone())
}

/// A snapshot of the current role's sink and its cleanup queue, carried
/// across Tokio task and blocking boundaries. The queue half is what makes
/// the per-role session-close facility reachable from wrapped descendants
/// and blocking jobs; a context captured without a role queue carries the
/// sink only. Wrapping a future or a blocking closure additionally acquires
/// one per-role activity lease on the carried queue, so the role runtime
/// quiesces still-running wrapped SDK descendants and blocking closures
/// before its final drain. Tasks an application spawns as raw Tokio tasks on
/// its own runtime are NOT SDK children: they carry no context and no lease
/// and are explicitly outside the role's ownership.
#[derive(Clone, Default)]
pub(crate) struct SinkContext(
    Option<SinkHandle>,
    Option<crate::network::cleanup::Queue>,
    Option<WorkRoute>,
);

impl SinkContext {
    pub(crate) fn capture() -> Self {
        Self(
            current_sink(),
            crate::network::cleanup::current(),
            current_work(),
        )
    }

    #[cfg(test)]
    pub(crate) fn from_sink(sink: SinkHandle) -> Self {
        Self(Some(sink), None, None)
    }

    pub(crate) fn from_sink_option(sink: Option<SinkHandle>) -> Self {
        Self(sink, None, None)
    }

    /// Attaches one role's cleanup queue, making this context composite: its
    /// every scope also makes `cleanup::submit` queue into that role's queue.
    pub(crate) fn for_role(mut self, queue: crate::network::cleanup::Queue) -> Self {
        self.1 = Some(queue);
        self
    }

    /// Attaches this role's work-gate route: its covered polls charge the
    /// role's account once the gate is active, committed and not retired.
    pub(crate) fn for_work(mut self, route: Option<WorkRoute>) -> Self {
        self.2 = route;
        self
    }

    /// Enters this context on the current thread for one scope: the sink and,
    /// when present, the role cleanup queue replace the thread values, and
    /// both are restored on guard drop.
    pub(crate) fn enter(&self) -> SinkGuard {
        let previous =
            CURRENT_SINK.with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.0.clone()));
        let work =
            CURRENT_WORK.with(|slot| std::mem::replace(&mut *slot.borrow_mut(), self.2.clone()));
        let cleanup = self.1.as_ref().map(crate::network::cleanup::enter);
        SinkGuard {
            sink: Some(previous),
            work: Some(work),
            _cleanup: cleanup,
        }
    }

    /// Carries this context for each poll, including migration between runtime worker threads.
    /// The wrapped future's destruction — on completion or on cancellation —
    /// runs inside the composite context too, and the wrap acquires one
    /// per-role activity lease: still-running wrapped descendants count as
    /// live wrapped work of the role until they are really dropped.
    pub(crate) fn wrap<F: Future>(self, future: F) -> ContextFuture<F> {
        let lease = crate::network::cleanup::acquire_lease(self.1.as_ref());
        ContextFuture::Plain {
            context: self,
            future: Some(Box::pin(future)),
            _lease: lease,
        }
    }

    /// The explicit gated entry: like [`Self::wrap`], but the wrapped task
    /// registers with the role's work account when the gate is live. An
    /// arena-full registration fails OPEN (that one task runs ungated and
    /// the fail-open counter increments once); this never refuses.
    pub(crate) fn wrap_gated<F: Future>(self, future: F, lane: WorkLane) -> ContextFuture<F> {
        match self.2.clone() {
            Some(route) => ContextFuture::Gated(GatedFuture::new(self, future, lane, route)),
            None => self.wrap(future),
        }
    }

    /// Carries this context through a blocking closure and restores a reused thread afterward.
    /// The construction acquires one per-role activity lease. The closure's
    /// captured values always drop UNDER the role scope — both when the
    /// closure is dropped before it ever runs and at the end of a real
    /// invocation — and the lease is released only after the thread values
    /// are restored and every captured sink context is gone, so the role's
    /// quiescence never signals while a sink context survives.
    pub(crate) fn wrap_blocking<F, R>(self, job: F) -> impl FnOnce() -> R + Send + 'static
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let lease = crate::network::cleanup::acquire_lease(self.1.as_ref());
        // The holder has NO `Drop` impl, so an invocation can destructure it
        // by value; the un-invoked drop path is owned by the `ScopedJob`
        // field, whose destructor enters the role scope around the captured
        // closure's own values. Holder fields drop in declaration order:
        // context, scoped job (under its own role scope), lease last.
        let scoped_context = self.clone();
        let guarded = GuardedJob {
            context: self,
            job: Some(ScopedJob {
                context: scoped_context,
                job: Some(job),
            }),
            lease,
        };
        move || {
            let GuardedJob {
                context,
                job,
                lease,
            } = guarded;
            let job = job
                .expect("a blocking closure is invoked at most once")
                .into_inner();
            let result = {
                let _scope = context.enter();
                job()
                // The guard restores the thread's sink and queue on drop
                // here, and the consumed `job`'s captured values are gone
                // once the call returned — still under the scope.
            };
            // The captured context clone drops BEFORE the lease: the role's
            // quiescence is signalled only when no sink context of this
            // closure survives and the thread values are restored.
            drop(context);
            // Released last: the role's wrapped activity ends only after
            // the restoration and the context release above.
            drop(lease);
            result
        }
    }

    /// The role teardown's own future wrapper: like [`Self::wrap`], each
    /// poll — and the inner future's destruction — runs under the captured
    /// context, but WITHOUT an activity lease, so the drain never counts as
    /// wrapped activity of the very role it is draining and no TLS guard
    /// ever lives across an `.await`.
    pub(crate) fn wrap_scope<F: Future>(self, future: F) -> ScopeFuture<F> {
        ScopeFuture {
            context: self,
            future: Some(Box::pin(future)),
        }
    }

    /// Emits with the captured sink, independent of the callback thread's current role.
    pub(crate) fn emit(&self, line: String) {
        emit_with(&self.0, &line);
    }
}

/// Restores the context that was active before a scoped poll or closure.
pub(crate) struct SinkGuard {
    sink: Option<Option<SinkHandle>>,
    /// The thread's previous work-gate route, restored on drop.
    work: Option<Option<WorkRoute>>,
    _cleanup: Option<crate::network::cleanup::CleanupGuard>,
}

impl Drop for SinkGuard {
    fn drop(&mut self) {
        // The cleanup guard restores its queue first; the work route and
        // the sink value follow.
        drop(self._cleanup.take());
        if let Some(previous) = self.work.take() {
            CURRENT_WORK.with(|slot| *slot.borrow_mut() = previous);
        }
        if let Some(previous) = self.sink.take() {
            CURRENT_SINK.with(|slot| *slot.borrow_mut() = previous);
        }
    }
}

/// A future whose each poll — and its destruction on completion or on
/// cancellation — runs under one captured role context. The held activity
/// lease counts the wrapped future as live role work until it is really
/// dropped, after the inner future's own destruction. The `Plain` variant
/// is the ungated wrapper; `Gated` additionally charges the role's work
/// account when the gate is live (`trace/work.rs`).
pub(crate) enum ContextFuture<F> {
    Plain {
        context: SinkContext,
        future: Option<Pin<Box<F>>>,
        _lease: crate::network::cleanup::ActivityLease,
    },
    Gated(GatedFuture<F>),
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
            ContextFuture::Plain { context, future, .. } => {
                if let Some(future) = future.take() {
                    let _guard = context.enter();
                    drop(future);
                }
            }
            ContextFuture::Gated(gated) => gated.drop_inner(),
        }
    }
}

/// The lease-less companion of [`ContextFuture`]: the drain of a role's
/// cleanup queue runs under the role context per poll (and under it on
/// destruction), while staying invisible to the role's own quiescence
/// count.
pub(crate) struct ScopeFuture<F> {
    context: SinkContext,
    future: Option<Pin<Box<F>>>,
}

impl<F: Future> Future for ScopeFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let future = this
            .future
            .as_mut()
            .expect("a scoped future is polled before its drop");
        let _guard = this.context.enter();
        future.as_mut().poll(cx)
    }
}

impl<F> Drop for ScopeFuture<F> {
    fn drop(&mut self) {
        if let Some(future) = self.future.take() {
            let _guard = self.context.enter();
            drop(future);
        }
    }
}

/// The captured blocking closure of [`SinkContext::wrap_blocking`], held so
/// a drop BEFORE invocation still releases the captured closure's own
/// values under the role scope.
struct ScopedJob<F> {
    context: SinkContext,
    job: Option<F>,
}

impl<F> ScopedJob<F> {
    /// Takes the closure out for a real invocation (no scope is entered).
    fn into_inner(mut self) -> F {
        self.job.take().expect("the closure is still held")
    }
}

impl<F> Drop for ScopedJob<F> {
    fn drop(&mut self) {
        // The captured closure's own values drop under the role scope, so a
        // sink-carrying capture observes the composite context even when the
        // wrapping closure was dropped before it ever ran.
        let _scope = self.context.enter();
        drop(self.job.take());
    }
}

/// The context, the captured closure and the activity lease of one wrapped
/// blocking closure. No `Drop` impl: an invocation destructures it by
/// value, while an un-invoked drop relies on the field order (context,
/// scoped job, lease last).
struct GuardedJob<F> {
    context: SinkContext,
    job: Option<ScopedJob<F>>,
    lease: crate::network::cleanup::ActivityLease,
}

pub fn emit(line: String) {
    emit_str(&line);
}

/// The single stderr fallback of the crate: no sink is installed on this thread.
#[allow(clippy::print_stderr)]
pub(crate) fn emit_str(line: &str) {
    emit_with(&current_sink(), line);
}

#[allow(clippy::print_stderr)]
fn emit_with(sink: &Option<SinkHandle>, line: &str) {
    if let Some(sink) = sink {
        sink.0.line(line);
    } else {
        eprintln!("{line}");
    }
}

/// The client's line when one record lookup has finished. `outcome` is `found`, `not-found` or
/// `failed:<token>`; `record` counts the addresses the record held; `late` says that the route
/// decision had already stopped waiting for this lookup.
pub fn client_lookup(outcome: &str, record: usize, late: bool, elapsed_ms: u64) -> String {
    format!(
        "shaar-client: record lookup outcome={outcome} record={record} late={} elapsed_ms={elapsed_ms}",
        yes_no(late)
    )
}

/// The client's line after the direct-candidate phase of one dial attempt: how many candidates
/// it tried, how many of them were private or local, and whether one of them connected.
pub fn client_direct(listed: usize, local: usize, connected: bool, elapsed_ms: u64) -> String {
    format!(
        "shaar-client: direct attempts candidates={listed} local={local} connected={} elapsed_ms={elapsed_ms}",
        yes_no(connected)
    )
}

/// The client's line when its native link ended (leaf LOST-1). `age_ms` is the time since a hit
/// session was established (`-` for any other session); `reason` is a typed token, never text
/// from the peer. The silence of a hit session (leaves SILENCE-1 and SILENCE-2: the longest gap
/// between two datagrams, the time since the last one and the datagrams of another source) is
/// named by `silence`; every field reads `-` for a session that no hit made.
pub(crate) fn client_native_lost(
    age_ms: Option<u64>,
    reason: &str,
    silence: Option<HitSilence>,
) -> String {
    format!(
        "shaar-client: native link lost age_ms={} reason={reason} {}",
        ms_or_dash(age_ms),
        silence_fields(silence)
    )
}

/// The fields of the silence of a hit path, or dashes for a session that no hit made.
fn silence_fields(silence: Option<HitSilence>) -> String {
    match silence {
        Some(silence) => format!(
            "max_gap_ms={} silent_ms={} quic_foreign={}",
            ms_or_dash(silence.max_gap_ms),
            ms_or_dash(silence.silent_ms),
            silence.foreign
        ),
        None => "max_gap_ms=- silent_ms=- quic_foreign=-".to_owned(),
    }
}

/// The line of one resume of a lost hit session over its kept socket (leaf RESUME-1): `ok` or
/// `failed:<token>` of the handover, and the time it took.
pub fn native_resume_line(outcome: Result<(), &str>, elapsed_ms: u64) -> String {
    match outcome {
        Ok(()) => format!("shaar: native resume outcome=ok elapsed_ms={elapsed_ms}"),
        Err(token) => {
            format!("shaar: native resume outcome=failed:{token} elapsed_ms={elapsed_ms}")
        }
    }
}

/// A number of milliseconds, or `-` when it was not measured.
fn ms_or_dash(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_owned(), |ms| ms.to_string())
}

/// The Server's line when one publication of its signed record has finished. `outcome` is `ok`
/// or `failed:<token>`; `retries` counts the failed publications before this one.
pub fn server_publication(outcome: &str, retries: usize) -> String {
    format!("shaar-server: record publication outcome={outcome} retries={retries}")
}

/// The Server's line when a newer list waits behind an active publication.
pub fn server_publication_queued(changed: bool) -> String {
    format!(
        "shaar-server: record publication queued changed={}",
        yes_no(changed)
    )
}

/// The word for why a QUIC connection ended, for the operator trace: never an address, a key, an
/// error code or text. A variant that is not named reads `other`.
pub(crate) fn close_cause(reason: &iroh::endpoint::ConnectionError) -> &'static str {
    use iroh::endpoint::ConnectionError;
    match reason {
        ConnectionError::ApplicationClosed(_) => "peer-application",
        ConnectionError::ConnectionClosed(_) => "peer-transport",
        ConnectionError::Reset => "stateless-reset",
        ConnectionError::TimedOut => "timed-out",
        ConnectionError::LocallyClosed => "locally-closed",
        ConnectionError::VersionMismatch => "version-mismatch",
        ConnectionError::TransportError(_) => "transport-error",
        ConnectionError::CidsExhausted => "cids-exhausted",
        #[allow(unreachable_patterns)]
        _ => "other",
    }
}

/// The line of a forward that failed on its connection (leaf FWD-CAUSE-1): the cause token and
/// nothing else.
pub fn forward_lost_line(cause: &str) -> String {
    format!("shaar: forward lost cause={cause}")
}

/// The line of a served connection that ended (leaf SERVE-CAUSE-1): the cause token and, for a
/// session that a hit made, how long its path was silent and how many datagrams of another source
/// it dropped (leaves SILENCE-1 and SILENCE-2), nothing else.
pub(crate) fn serve_ended_line(cause: &str, silence: Option<HitSilence>) -> String {
    format!(
        "shaar: serve ended cause={cause} {}",
        silence_fields(silence)
    )
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Whether the NAT kept the local port in the address the DHT nodes saw for the Mainline
/// socket. A trace token: the ports themselves are never printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortMapping {
    Unknown,
    Kept,
    Changed,
}

impl PortMapping {
    /// Compares the address the DHT nodes saw with the socket's own address.
    pub fn of(seen: Option<std::net::SocketAddrV4>, local: std::net::SocketAddrV4) -> Self {
        match seen {
            Some(seen) if seen.port() == local.port() => Self::Kept,
            Some(_) => Self::Changed,
            None => Self::Unknown,
        }
    }

    /// The trace line, or `None` while nothing was observed.
    pub fn line(self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::Kept => Some("shaar: reflexive port mapping=kept"),
            Self::Changed => Some("shaar: reflexive port mapping=changed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn the_lookup_line_carries_tokens_counts_and_a_time_only() {
        assert_eq!(
            client_lookup("found", 2, true, 8_410),
            "shaar-client: record lookup outcome=found record=2 late=yes elapsed_ms=8410"
        );
        assert_eq!(
            client_lookup("failed:undecodable", 0, false, 640),
            "shaar-client: record lookup outcome=failed:undecodable record=0 late=no elapsed_ms=640"
        );
    }

    #[test]
    fn the_publication_line_names_the_outcome_and_the_retries() {
        assert_eq!(
            server_publication("ok", 0),
            "shaar-server: record publication outcome=ok retries=0"
        );
        assert_eq!(
            server_publication("failed:resource:CandidateLimit", 2),
            "shaar-server: record publication outcome=failed:resource:CandidateLimit retries=2"
        );
    }

    #[test]
    fn the_queued_publication_line_names_a_newer_list_waiting_behind_the_flight() {
        assert_eq!(
            server_publication_queued(true),
            "shaar-server: record publication queued changed=yes"
        );
        assert_eq!(
            server_publication_queued(false),
            "shaar-server: record publication queued changed=no"
        );
    }

    #[test]
    fn the_direct_attempts_line_counts_candidates_and_the_result() {
        assert_eq!(
            client_direct(3, 1, false, 2_990),
            "shaar-client: direct attempts candidates=3 local=1 connected=no elapsed_ms=2990"
        );
        assert_eq!(
            client_direct(1, 0, true, 40),
            "shaar-client: direct attempts candidates=1 local=0 connected=yes elapsed_ms=40"
        );
    }

    #[test]
    fn the_resume_line_names_the_outcome_and_the_time() {
        assert_eq!(
            native_resume_line(Ok(()), 412),
            "shaar: native resume outcome=ok elapsed_ms=412"
        );
        assert_eq!(
            native_resume_line(Err("deadline"), 3_001),
            "shaar: native resume outcome=failed:deadline elapsed_ms=3001"
        );
    }

    #[test]
    fn the_lost_link_line_has_the_age_or_a_dash_and_a_token() {
        assert_eq!(
            client_native_lost(Some(2_239), "timed-out", None),
            "shaar-client: native link lost age_ms=2239 reason=timed-out max_gap_ms=- silent_ms=- quic_foreign=-"
        );
        assert_eq!(
            client_native_lost(None, "paths-gone", None),
            "shaar-client: native link lost age_ms=- reason=paths-gone max_gap_ms=- silent_ms=- quic_foreign=-"
        );
        // A hit session names how long its path was silent (leaf SILENCE-1).
        assert_eq!(
            client_native_lost(
                Some(40_648),
                "timed-out",
                Some(HitSilence {
                    max_gap_ms: Some(2_011),
                    silent_ms: Some(5_013),
                    foreign: 0
                })
            ),
            "shaar-client: native link lost age_ms=40648 reason=timed-out max_gap_ms=2011 silent_ms=5013 quic_foreign=0"
        );
    }

    #[test]
    fn the_port_mapping_is_kept_changed_or_unknown_and_prints_no_port() {
        let local = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 49_142);
        let seen = |port| Some(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), port));
        assert_eq!(PortMapping::of(seen(49_142), local), PortMapping::Kept);
        assert_eq!(PortMapping::of(seen(61_000), local), PortMapping::Changed);
        assert_eq!(PortMapping::of(None, local), PortMapping::Unknown);
        let kept = PortMapping::Kept.line().unwrap();
        assert_eq!(kept, "shaar: reflexive port mapping=kept");
        assert!(!kept.contains("49142") && !kept.contains("61000"));
        assert_eq!(PortMapping::Unknown.line(), None);
    }

    #[test]
    fn a_closed_connection_gets_one_cause_token_and_the_line_has_one_grammar() {
        use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};
        let application = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(0),
            reason: "secret text".into(),
        });
        for (reason, token) in [
            (application, "peer-application"),
            (ConnectionError::Reset, "stateless-reset"),
            (ConnectionError::TimedOut, "timed-out"),
            (ConnectionError::LocallyClosed, "locally-closed"),
            (ConnectionError::VersionMismatch, "version-mismatch"),
            (ConnectionError::CidsExhausted, "cids-exhausted"),
        ] {
            assert_eq!(close_cause(&reason), token, "{reason:?}");
            assert_eq!(
                forward_lost_line(close_cause(&reason)),
                format!("shaar: forward lost cause={token}")
            );
            assert_eq!(
                serve_ended_line(close_cause(&reason), None),
                format!("shaar: serve ended cause={token} max_gap_ms=- silent_ms=- quic_foreign=-")
            );
        }
        assert_eq!(
            serve_ended_line(
                "timed-out",
                Some(HitSilence {
                    max_gap_ms: Some(1_998),
                    silent_ms: None,
                    foreign: 3
                })
            ),
            "shaar: serve ended cause=timed-out max_gap_ms=1998 silent_ms=- quic_foreign=3"
        );
        // The line carries the token and nothing of the close's own text.
        assert_eq!(
            forward_lost_line("open-failed"),
            "shaar: forward lost cause=open-failed"
        );
    }
}
