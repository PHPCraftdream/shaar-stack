//! Composed client loop and retained route leases.

#![forbid(unsafe_code)]

use super::*;
use crate::network::observe::SinkContext;
use crate::startup::facade::WorkLane;

/// Pause after a failed local accept (for example descriptor exhaustion, which
/// fails again immediately): 10 ms doubling to 1 s, reset by a successful accept.
#[derive(Default)]
struct AcceptBackoff(u32);

impl AcceptBackoff {
    const BASE: std::time::Duration = std::time::Duration::from_millis(10);
    const CAP: std::time::Duration = std::time::Duration::from_secs(1);

    fn failed(&mut self) -> std::time::Duration {
        let delay = Self::BASE
            .saturating_mul(1_u32 << self.0.min(16))
            .min(Self::CAP);
        self.0 = self.0.saturating_add(1);
        delay
    }

    fn succeeded(&mut self) {
        self.0 = 0;
    }
}

/// [`AcceptBackoff`] for a loop that keeps serving other events during the pause:
/// the pause is part of the next accept, not of the loop.
#[derive(Default)]
pub(in crate::startup) struct PacedAccept {
    backoff: AcceptBackoff,
    resume: Option<tokio::time::Instant>,
}

impl PacedAccept {
    /// cancel-safe: YES if `accept` is; the end of the pause is kept.
    pub(in crate::startup) async fn wait<T>(
        &self,
        accept: impl std::future::Future<Output = std::io::Result<T>>,
    ) -> std::io::Result<T> {
        if let Some(at) = self.resume {
            tokio::time::sleep_until(at).await;
        }
        accept.await
    }

    /// The accepted value, or `None` after a failure, which starts the next pause.
    pub(in crate::startup) fn settle<T>(&mut self, accepted: std::io::Result<T>) -> Option<T> {
        match accepted {
            Ok(value) => {
                self.backoff.succeeded();
                self.resume = None;
                Some(value)
            }
            Err(_) => {
                crate::network::observe::emit_str("shaar: local accept failed");
                self.resume = Some(tokio::time::Instant::now() + self.backoff.failed());
                None
            }
        }
    }
}

/// One admitted ingress event: an accepted local TCP connection or one
/// tracked SDK open request (`None` = the tracked receiver closed).
enum Ingress {
    Tcp(std::io::Result<(TcpStream, SocketAddr)>),
    Tracked(Option<OpenReply>),
}

/// Waits for the next ingress event. When both sources are enabled the
/// default (fair) select chooses between ready sources; a closed tracked
/// receiver disables only that source. Both primitives are cancel-safe.
async fn next_ingress(
    listener: Option<&mut TcpListener>,
    openings: &mut Option<tokio::sync::mpsc::Receiver<OpenReply>>,
) -> Ingress {
    let accept = async {
        match listener {
            Some(listener) => listener.accept().await,
            None => std::future::pending().await,
        }
    };
    match openings.as_mut() {
        Some(openings) => {
            tokio::select! {
                accepted = accept => Ingress::Tcp(accepted),
                request = openings.recv() => Ingress::Tracked(request),
            }
        }
        None => Ingress::Tcp(accept.await),
    }
}

/// The live lease and the worker set: borrowed field by field, because the
/// owned pump keeps `parts.payload` borrowed across the whole loop.
type Lease = Option<(PathKind, Arc<dyn RouteLink>)>;
type Workers = JoinSet<(PathKind, Result<ForwardStats, ForwardError>)>;

/// Admits one TCP stream under the live lease and the worker cap.
fn spawn_tcp_forward(
    lease: &Lease,
    workers: &mut Workers,
    stream: TcpStream,
    context: &SinkContext,
) {
    if let Some((kind, link)) = lease.as_ref() {
        let link = Arc::clone(link);
        let kind = *kind;
        let context = context.clone();
        workers.spawn(context.wrap_gated(
            async move {
                let result = link.forward(LocalForward::Tcp(stream)).await;
                (kind, result)
            },
            WorkLane::Worker,
        ));
    }
}

/// Admits one tracked SDK open request: the captured lease is re-checked,
/// already-cancelled callers are skipped, and a missing lease answers
/// `PathUnavailable` — never a remembered kind. No `ForwardStarted` is
/// emitted: only raw TCP probes count as forward starts.
fn spawn_tracked_forward(
    lease: &Lease,
    workers: &mut Workers,
    reply: OpenReply,
    context: &SinkContext,
) {
    if reply.is_closed() {
        return;
    }
    match lease.as_ref() {
        Some((kind, link)) => {
            let link = Arc::clone(link);
            let kind = *kind;
            let context = context.clone();
            workers.spawn(context.wrap_gated(
                async move {
                    let result = link.forward(LocalForward::Tracked { kind, reply }).await;
                    (kind, result)
                },
                WorkLane::Worker,
            ));
        }
        None => {
            let _ = reply.send(Err(ForwardError::PathUnavailable));
        }
    }
}

/// Answers every queued open with why the role ends and takes no more.
fn refuse_openings(
    openings: &mut Option<tokio::sync::mpsc::Receiver<OpenReply>>,
    why: ForwardError,
) {
    if let Some(openings) = openings.as_mut() {
        openings.close();
        while let Ok(reply) = openings.try_recv() {
            let _ = reply.send(Err(why));
        }
    }
}

impl ClientRole {
    /// Installs the facade builder's in-memory address key for sealed address records.
    pub(crate) fn with_address_key(mut self, key: AddressKey) -> Self {
        self.address_key = Some(key);
        self
    }

    /// Resolves to `None` on the first poll if no listener is configured.
    /// Otherwise waits for the bound address, returning `None` if the role
    /// is dropped first. The future can be polled alongside [`Self::run`].
    pub fn listening(&self) -> impl std::future::Future<Output = Option<SocketAddr>> + use<> {
        let ready = self.config.listen().map(|_| self.listening.subscribe());
        async move {
            let mut ready = ready?;
            let bound = ready.wait_for(Option::is_some).await.ok()?;
            *bound
        }
    }
}

/// The live role loop over retained parts (biased select, same arm order and emission points as
/// before). Once the outcome is set, `run` returns that error immediately; `Ok` closes nothing.
/// cancel-safe: YES — parts retain all owners; cancelling drops borrowed waiters only.
pub(super) async fn run_parts(
    parts: &mut ClientParts,
    listen: Option<SocketAddr>,
    listening: &tokio::sync::watch::Sender<Option<SocketAddr>>,
    denied: Option<&std::sync::atomic::AtomicBool>,
    shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<(), StartupError> {
    // The loop runs inside the role's own poll scope, so this is the role's context.
    let context = SinkContext::capture();
    #[cfg(test)]
    emit_payload_acquired(parts.events.as_ref(), parts.payload.is_some());
    // Split borrow of the owned pump for the select arm.
    let mut pump = parts.payload.as_mut().map(|(_, pump)| pump);
    let client_idle = parts.resources.client_idle_sender();
    let mut accept_backoff = AcceptBackoff::default();
    loop {
        // Reap finished forward workers without blocking on the other arms.
        while let Some(joined) = parts.workers.try_join_next() {
            match joined {
                Ok((kind, outcome)) => {
                    observe::emit(observe::session_line(
                        observe::Product::Client,
                        observe::RoutePath::from_kind(kind),
                        observe::SessionOutcome::of_worker(&outcome),
                    ));
                    if matches!(outcome, Err(ForwardError::TaskFailure)) {
                        parts.outcome = Some(StartupError::Close {
                            stage: "forward-serve",
                        });
                    }
                }
                Err(_) => {
                    parts.outcome = Some(StartupError::Close {
                        stage: "forward-serve",
                    });
                }
            }
        }
        // Terminal: caller must call `shutdown` for the joined close.
        if let Some(error) = parts.outcome.clone() {
            return Err(error);
        }
        // Bind failure is terminal.
        if parts.listener.is_none()
            && let Some(listen) = listen
        {
            let listener = match TcpListener::bind(listen).await {
                Ok(listener) => listener,
                Err(_) => {
                    let error = StartupError::Listener;
                    parts.outcome = Some(error.clone());
                    return Err(error);
                }
            };
            if let Ok(address) = listener.local_addr() {
                listening.send_replace(Some(address));
            }
            #[cfg(test)]
            if let Ok(address) = listener.local_addr() {
                emit(parts.events.as_ref(), RoleEvent::ListenerReady(address));
            }
            #[cfg(test)]
            emit(parts.events.as_ref(), RoleEvent::Admitted);
            parts.listener = Some(listener);
        }
        tokio::select! {
            biased;
            () = &mut *shutdown => break,
            advanced = async {
                // Deferred: the stop wins without polling the owner.
                let owner = parts
                    .owner
                    .as_mut()
                    .expect("live parts retain the path owner");
                owner.follow(&mut parts.lease, client_idle.as_ref()).await
            } => match advanced {
                Ok(kind) => {
                    // The lease owns its `Arc<Session>`: switching routes never
                    // aborts in-flight forward workers.
                    parts.lease = parts
                        .owner
                        .as_ref()
                        .expect("live parts retain the path owner")
                        .route()
                        .map(|route| (kind, route));
                    #[cfg(test)]
                    emit(parts.events.as_ref(), RoleEvent::RouteActive(kind));
                    #[cfg(test)]
                    if kind == PathKind::Native {
                        emit(
                            parts.events.as_ref(),
                            RoleEvent::NativeRouteActive(tokio::time::Instant::now()),
                        );
                    }
                }
                // The owner is closed; end the loop cleanly.
                Err(StandbyError::Closed) => break,
                // The denial is the answer of every open that waits.
                Err(StandbyError::Denied) => {
                    if let Some(denied) = denied {
                        denied.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    refuse_openings(&mut parts.openings, ForwardError::AccessDenied);
                    let error = StartupError::AccessDenied;
                    parts.outcome = Some(error.clone());
                    return Err(error);
                }
                // Truthful exhaustion of the attempt budget.
                Err(_) => {
                    refuse_openings(&mut parts.openings, ForwardError::PathUnavailable);
                    let error = StartupError::Exhausted;
                    parts.outcome = Some(error.clone());
                    return Err(error);
                }
            },
            ingress = next_ingress(
                parts.listener.as_mut(),
                &mut parts.openings,
            ),
                if parts.lease.is_some() && parts.workers.len() < MAX_FORWARDS => {
                // A new stream may shorten the wait for the next direct attempt.
                if matches!(ingress, Ingress::Tcp(Ok(_)) | Ingress::Tracked(Some(_))) {
                    let owner = parts.owner.as_mut().expect("live parts retain the path owner");
                    owner.stream_opened();
                }
                match ingress {
                    Ingress::Tcp(accepted) => match accepted {
                        Ok((stream, _)) => {
                            accept_backoff.succeeded();
                            spawn_tcp_forward(&parts.lease, &mut parts.workers, stream, &context);
                            #[cfg(test)]
                            if let Some((kind, _)) = parts.lease.as_ref() {
                                emit(parts.events.as_ref(), RoleEvent::ForwardStarted(*kind));
                            }
                        }
                        // Local accept hiccups never kill the client; the retry is
                        // paced so a persistent failure cannot spin the loop.
                        Err(_) => {
                            crate::network::observe::emit_str("shaar: local accept failed");
                            tokio::select! {
                                biased;
                                () = &mut *shutdown => break,
                                () = tokio::time::sleep(accept_backoff.failed()) => {}
                            }
                        }
                    },
                    Ingress::Tracked(request) => match request {
                        Some(reply) => {
                            spawn_tracked_forward(
                                &parts.lease,
                                &mut parts.workers,
                                reply,
                                &context,
                            );
                        }
                        // A closed tracked receiver disables only that ingress.
                        None => parts.openings = None,
                    },
                }
            }
            result = parts.workers.join_next(), if !parts.workers.is_empty() => {
                match result {
                    Some(Ok((kind, outcome))) => {
                        observe::emit(observe::session_line(
                            observe::Product::Client,
                            observe::RoutePath::from_kind(kind),
                            observe::SessionOutcome::of_worker(&outcome),
                        ));
                        if matches!(outcome, Err(ForwardError::TaskFailure)) {
                            let error = StartupError::Close {
                                stage: "forward-serve",
                            };
                            parts.outcome = Some(error.clone());
                            return Err(error);
                        }
                    }
                    Some(Err(_)) => {
                        let error = StartupError::Close {
                            stage: "forward-serve",
                        };
                        parts.outcome = Some(error.clone());
                        return Err(error);
                    }
                    None => {}
                }
            }
            driven = async {
                pump.as_mut()
                    .expect("pump arm is guarded")
                    .run()
                    .await
            }, if pump.is_some() && !parts.pump_finished => {
                parts.pump_finished = true;
                if driven.is_err() {
                    crate::network::observe::emit_str("shaar: ygg pump stopped");
                }
            },
        }
    }
    // A denial the held session already received stays the answer, whichever
    // break ended the loop; no lease stays an ambiguous loss.
    if parts
        .lease
        .as_ref()
        .is_some_and(|(_, link)| link.reports_denial())
    {
        if let Some(denied) = denied {
            denied.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        refuse_openings(&mut parts.openings, ForwardError::AccessDenied);
        let error = StartupError::AccessDenied;
        parts.outcome = Some(error.clone());
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod refuse_openings_tests {
    use super::{ForwardError, OpenReply, refuse_openings};

    #[test]
    fn queued_opens_are_answered_with_the_reason_and_no_more_are_taken() {
        let (opener, receiver) = tokio::sync::mpsc::channel::<OpenReply>(2);
        let mut openings = Some(receiver);
        let mut answers = Vec::new();
        for _ in 0..2 {
            let (reply, answer) = tokio::sync::oneshot::channel();
            opener.try_send(reply).expect("the queue has room");
            answers.push(answer);
        }
        refuse_openings(&mut openings, ForwardError::AccessDenied);
        for mut answer in answers {
            let answered = answer.try_recv().expect("answered at once");
            assert!(matches!(answered, Err(ForwardError::AccessDenied)));
        }
        assert!(opener.is_closed());
    }
}

#[cfg(test)]
mod accept_backoff_tests {
    use super::{AcceptBackoff, PacedAccept};
    use std::io::{Error, Result};
    use std::time::Duration;
    use tokio::time::{Instant, timeout};

    /// The pause delays the next accept only, outlives a dropped waiter and ends
    /// with a success.
    #[tokio::test(start_paused = true)]
    async fn a_failed_accept_paces_the_next_one_across_dropped_waiters() {
        let mut accepts = PacedAccept::default();
        let failed: Result<()> = Err(Error::other("no descriptors"));
        let started = Instant::now();
        assert!(accepts.settle(failed).is_none());
        let early = timeout(Duration::from_millis(5), accepts.wait(async { Ok(()) })).await;
        assert!(early.is_err(), "the accept waits for the pause");
        accepts.wait(async { Ok(()) }).await.unwrap();
        let paused = started.elapsed();
        assert!(paused >= Duration::from_millis(10), "{paused:?}");
        assert!(paused < Duration::from_millis(15), "{paused:?}");
        assert_eq!(accepts.settle(Ok(7)), Some(7));
        let resumed = Instant::now();
        accepts.wait(async { Ok(()) }).await.unwrap();
        assert_eq!(resumed.elapsed(), Duration::ZERO);
    }

    #[test]
    fn failed_accepts_back_off_to_a_cap_and_success_resets() {
        let mut backoff = AcceptBackoff::default();
        let delays: Vec<Duration> = (0..12).map(|_| backoff.failed()).collect();
        assert_eq!(delays[0], Duration::from_millis(10));
        assert_eq!(delays[1], Duration::from_millis(20));
        assert!(delays.windows(2).all(|pair| pair[0] <= pair[1]));
        assert_eq!(delays[11], Duration::from_secs(1));
        assert!(delays.iter().all(|delay| *delay <= Duration::from_secs(1)));
        backoff.succeeded();
        assert_eq!(backoff.failed(), Duration::from_millis(10));
    }

    #[test]
    fn a_very_long_failure_run_never_overflows_or_exceeds_the_cap() {
        let mut backoff = AcceptBackoff(u32::MAX);
        assert_eq!(backoff.failed(), Duration::from_secs(1));
        assert_eq!(backoff.failed(), Duration::from_secs(1));
    }
}

/// The answer channel of one tracked open, as the test reads it.
#[cfg(test)]
type OpenAnswer = tokio::sync::oneshot::Receiver<Result<(ServiceStream, PathKind), ForwardError>>;

/// A ready stop over a denied held lease keeps the typed answer; over no lease
/// it stays a clean end.
#[cfg(test)]
mod shutdown_denial_tests {
    use super::*;

    /// A lease double: the branch reads only its denial report.
    struct Scripted(bool);

    impl RouteLink for Scripted {
        fn forward(
            &self,
            input: LocalForward,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<ForwardStats, ForwardError>> + Send + '_>,
        > {
            if let LocalForward::Tracked { reply, .. } = input {
                let _ = reply.send(Err(ForwardError::PathUnavailable));
            }
            Box::pin(std::future::ready(Err(ForwardError::PathUnavailable)))
        }

        fn reports_denial(&self) -> bool {
            self.0
        }
    }

    fn parts(
        lease: Option<(PathKind, Arc<dyn RouteLink>)>,
    ) -> (
        ClientParts,
        OpenAnswer,
        tokio::sync::mpsc::Sender<OpenReply>,
    ) {
        let (openings, receiver) = tokio::sync::mpsc::channel::<OpenReply>(4);
        let (reply, answer) = tokio::sync::oneshot::channel();
        openings.try_send(reply).expect("the queue has room");
        let parts = ClientParts {
            start: SharedResources::detached_start_for_tests(),
            resources: SharedResources::detached_for_tests(),
            owner: None,
            native: None,
            payload: None,
            listener: None,
            lease,
            workers: tokio::task::JoinSet::new(),
            openings: Some(receiver),
            pump_finished: false,
            outcome: None,
            joined: false,
            mapping: None,
            #[cfg(test)]
            events: None,
        };
        (parts, answer, openings)
    }

    async fn stopped(
        parts: &mut ClientParts,
        denied: &std::sync::atomic::AtomicBool,
    ) -> Result<(), StartupError> {
        let (listening, _) = tokio::sync::watch::channel(None);
        let mut shutdown = std::pin::pin!(std::future::ready(()));
        run_parts(parts, None, &listening, Some(denied), &mut shutdown).await
    }

    #[tokio::test]
    async fn a_ready_stop_over_a_denied_lease_keeps_the_answer() {
        let lease = Some((
            PathKind::Native,
            Arc::new(Scripted(true)) as Arc<dyn RouteLink>,
        ));
        let (mut parts, answer, _openings) = parts(lease);
        let denied = std::sync::atomic::AtomicBool::new(false);
        let outcome = stopped(&mut parts, &denied).await;
        assert!(matches!(outcome, Err(StartupError::AccessDenied)));
        let refused = answer.await.expect("the tracked open is answered");
        assert!(matches!(refused, Err(ForwardError::AccessDenied)));
    }

    #[tokio::test]
    async fn a_ready_stop_over_no_lease_stays_a_clean_end() {
        let (mut parts, answer, _openings) = parts(None);
        drop(answer);
        let denied = std::sync::atomic::AtomicBool::new(false);
        let outcome = stopped(&mut parts, &denied).await;
        assert!(outcome.is_ok());
        assert!(!denied.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A ready stop over a denied lease publishes the denial flag and takes no
    /// more opens before the facade resumes.
    #[tokio::test]
    async fn a_ready_stop_publishes_denial_and_closes_the_queue() {
        let lease = Some((
            PathKind::Native,
            Arc::new(Scripted(true)) as Arc<dyn RouteLink>,
        ));
        let (mut parts, answer, openings) = parts(lease);
        let denied = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // A waker registered on the sender's `closed()` proves the flag is
        // already published exactly when the queue closes: waking it loads
        // the flag once.
        struct Snapshot(
            Arc<std::sync::atomic::AtomicBool>,
            std::sync::atomic::AtomicBool,
        );
        impl std::task::Wake for Snapshot {
            fn wake(self: Arc<Self>) {
                self.1.store(
                    self.0.load(std::sync::atomic::Ordering::SeqCst),
                    std::sync::atomic::Ordering::SeqCst,
                );
            }
        }
        let snapshot = Arc::new(Snapshot(
            denied.clone(),
            std::sync::atomic::AtomicBool::new(false),
        ));
        let waker = std::task::Waker::from(snapshot.clone());
        let mut context = std::task::Context::from_waker(&waker);
        let mut closed = std::pin::pin!(openings.closed());
        assert!(matches!(
            closed.as_mut().poll(&mut context),
            std::task::Poll::Pending
        ));
        let outcome = stopped(&mut parts, &denied).await;
        assert!(matches!(outcome, Err(StartupError::AccessDenied)));
        assert!(snapshot.1.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            denied.load(std::sync::atomic::Ordering::SeqCst),
            "the flag is published before the facade resumes"
        );
        let (reply, _answer) = tokio::sync::oneshot::channel();
        assert!(
            openings.try_send(reply).is_err(),
            "a denial takes no more opens"
        );
        let refused = answer.await.expect("the tracked open is answered");
        assert!(matches!(refused, Err(ForwardError::AccessDenied)));
    }
}
