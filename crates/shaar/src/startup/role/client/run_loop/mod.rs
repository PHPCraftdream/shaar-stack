//! Composed client loop, retained route leases and the joined close.

#![forbid(unsafe_code)]

pub(in crate::startup) mod actions;
pub(in crate::startup) mod direct;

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

pub(in crate::startup) use direct::PacedAccept;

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

/// Resolves at `at`; never without one. cancel-safe: YES — the instant is the caller's.
async fn due(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

impl ClientRole {
    /// The command-line Client's choice: a spent attempt budget starts a pause and then a new
    /// round of attempts instead of ending the role with `Exhausted`.
    #[doc(hidden)]
    #[must_use]
    pub fn retrying_after_exhaustion(mut self) -> Self {
        self.rounds = Some(Rounds::new(self.policy));
        self
    }

    /// Read-only observation for cross-crate command-line tests: whether the
    /// retry-on-exhaustion rounds are installed.
    #[doc(hidden)]
    #[must_use]
    pub fn retries_after_exhaustion(&self) -> bool {
        self.rounds.is_some()
    }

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
    parts: &mut LiveParts,
    listen: Option<SocketAddr>,
    listening: &tokio::sync::watch::Sender<Option<SocketAddr>>,
    mut rounds: Option<&mut Rounds>,
    client_idle: Option<tokio::sync::watch::Sender<bool>>,
    denied: Option<&std::sync::atomic::AtomicBool>,
    shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<(), StartupError> {
    // The loop runs inside the role's own poll scope, so this is the role's context.
    let context = SinkContext::capture();
    #[cfg(test)]
    emit_payload_acquired(parts.events.as_ref(), parts.payload.is_some());
    // Split borrow of the owned pump for the select arm.
    let mut pump = parts.payload.as_mut().map(|(_, pump)| pump);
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
        let (resume_at, settle_at) = rounds.as_deref().map_or((None, None), |rounds| {
            (rounds.resume_at(), rounds.settle_at())
        });
        let paused = resume_at.is_some();
        if parts.lease.is_some()
            && parts.workers.len() < MAX_FORWARDS
            && let Some(stream) = parts.waiting.take()
        {
            parts.owner.as_mut().expect("live").stream_opened();
            spawn_tcp_forward(&parts.lease, &mut parts.workers, stream, &context);
            #[cfg(test)]
            if let Some((kind, _)) = parts.lease.as_ref() {
                emit(parts.events.as_ref(), RoleEvent::ForwardStarted(*kind));
            }
        }
        tokio::select! {
            biased;
            () = &mut *shutdown => break,
            action = actions::next(&mut parts.actions) => {
                if let Some(action) = action {
                    // Close worker-only sessions before interrupting opens. The owner
                    // then closes both installed sides; acknowledge only after drain.
                    if let ClientAction::Disconnect(reason, _, _) = &action {
                        parts.actions.as_mut().expect("received action").close_routes(reason);
                    }
                    let disconnect = action.interrupt_opens();
                    let owner = parts.owner.as_deref_mut().expect("live owner");
                    let answer = action.apply(owner).await;
                    if disconnect {
                        parts.lease = None;
                        parts.waiting = None;
                        if let Some(openings) = parts.openings.as_mut() {
                            while openings.try_recv().is_ok() {}
                        }
                        parts.workers.shutdown().await;
                        if let Some(observe) = &parts.path_observer {
                            observe(None);
                        }
                    }
                    answer();
                } else {
                    parts.actions = None;
                }
            }
            advanced = async {
                // Deferred: the stop wins without polling the owner.
                let owner = parts.owner.as_mut().expect("live parts retain the path owner");
                if paused {
                    owner.wait_for_ready().await.transpose()
                } else {
                    Some(owner.follow_with_path(
                        &mut parts.lease,
                        client_idle.as_ref(),
                        parts.path_observer.as_deref(),
                    ).await)
                }
            } => match advanced {
                None => {
                    rounds.as_deref_mut().expect("paused").resumed();
                    parts.owner.as_mut().expect("live").new_round();
                }
                Some(Ok(kind)) => {
                    // The lease owns its `Arc<Session>`: switching routes never
                    // aborts in-flight forward workers.
                    parts.lease = parts
                        .owner
                        .as_ref()
                        .expect("live parts retain the path owner")
                        .lease_for_forwarding(parts.actions.as_mut())
                        .map(|route| (kind, route));
                    if let Some(rounds) = rounds.as_deref_mut() {
                        rounds.resumed();
                        rounds.routed();
                    }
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
                Some(Err(StandbyError::Closed)) => break,
                // The denial is the answer of every open that waits.
                Some(Err(StandbyError::Denied)) => {
                    if let Some(denied) = denied {
                        denied.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    refuse_openings(&mut parts.openings, ForwardError::AccessDenied);
                    let error = StartupError::AccessDenied;
                    parts.outcome = Some(error.clone());
                    return Err(error);
                }
                // Truthful exhaustion of the attempt budget: the end of a round, or of the role.
                Some(Err(_)) => match rounds.as_deref_mut() {
                    Some(rounds) => {
                        parts.lease = None;
                        parts.waiting = None;
                        observe::emit(rounds.pause());
                        #[cfg(test)]
                        emit(parts.events.as_ref(), RoleEvent::RoundPaused);
                    }
                    None => {
                        refuse_openings(&mut parts.openings, ForwardError::PathUnavailable);
                        let error = StartupError::Exhausted;
                        parts.outcome = Some(error.clone());
                        return Err(error);
                    }
                },
            },
            () = due(resume_at), if paused => {
                if let Some(rounds) = rounds.as_deref_mut() {
                    rounds.resumed();
                }
                parts.owner.as_mut().expect("live parts retain the path owner").new_round();
            }
            () = due(settle_at), if settle_at.is_some() => {
                if let Some(rounds) = rounds.as_deref_mut() {
                    rounds.settled(parts.lease.is_some());
                }
            }
            ingress = next_ingress(
                parts.listener.as_mut(),
                &mut parts.openings,
            ),
                if paused || (parts.lease.is_some() && parts.workers.len() < MAX_FORWARDS) => {
                // A new stream may shorten the wait for the next direct attempt.
                if !paused && matches!(ingress, Ingress::Tcp(Ok(_)) | Ingress::Tracked(Some(_))) {
                    let owner = parts.owner.as_mut().expect("live parts retain the path owner");
                    owner.stream_opened();
                }
                match ingress {
                    Ingress::Tcp(Ok((stream, _))) if paused => {
                        accept_backoff.succeeded();
                        if let Some(rounds) = rounds.as_deref_mut()
                            .filter(|rounds| rounds.demand_due())
                        {
                            parts.waiting = Some(stream);
                            rounds.resumed();
                            parts.owner.as_mut().expect("live").new_round();
                        }
                    }
                    Ingress::Tracked(Some(reply)) if paused => {
                        let _ = reply.send(Err(ForwardError::PathUnavailable));
                    }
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

/// Owns forward drain, owner close, restore and canonical ordered resource close.
/// Never closes a live endpoint itself.
pub(super) async fn close_parts(mut parts: ClientParts) -> Result<(), StartupError> {
    // Tracked-open ingress and its queued replies end before the ordered close.
    parts.live.openings.take();
    parts.live.actions.take();
    parts.live.waiting = None;
    let mut first_error = parts.live.outcome.take();
    // Abort+join workers; every worker emits its line, the first fatal error
    // is kept; cancelled joins are self-induced shutdown.
    parts.live.workers.abort_all();
    while let Some(joined) = parts.live.workers.join_next().await {
        match joined {
            Ok((kind, outcome)) => {
                observe::emit(observe::session_line(
                    observe::Product::Client,
                    observe::RoutePath::from_kind(kind),
                    observe::SessionOutcome::of_worker(&outcome),
                ));
                if matches!(outcome, Err(ForwardError::TaskFailure)) {
                    first_error.get_or_insert(StartupError::Close {
                        stage: "forward-drain",
                    });
                }
            }
            Err(join_error) if !join_error.is_cancelled() => {
                first_error.get_or_insert(StartupError::Close {
                    stage: "forward-drain",
                });
            }
            Err(_) => {}
        }
    }
    // Joins both dialer sides; `drop(owner)` releases the dialers and their Arc clones before the exclusive unwraps.
    if let Some(mut owner) = parts.live.owner.take() {
        // The links are closed by name first: the end of a punched one is sent only when asked.
        let _ = owner.disconnect("").await;
        if owner.close().await.is_err() {
            first_error.get_or_insert(StartupError::Close {
                stage: "path-owner",
            });
        }
        drop(owner);
    }
    parts.live.lease = None;
    crate::network::closes_sent().await;
    // Delete the router mapping of the endpoint's port, within the keeper's short bound.
    if let Some(keeper) = parts.mapping.take() {
        keeper.stop().await;
    }
    // Restore as OWNED values; unwraps succeed on the normal two-Arc path, failure is a pending orphan.
    let endpoint = match parts.native.take() {
        Some(arc) => match Arc::try_unwrap(arc) {
            Ok(endpoint) => Some(endpoint),
            Err(arc) => {
                parts.resources.record_orphan_native(arc);
                first_error.get_or_insert(StartupError::Close {
                    stage: "native-close",
                });
                None
            }
        },
        None => None,
    };
    let payload = match parts.live.payload.take() {
        Some((arc, pump)) => match Arc::try_unwrap(arc) {
            Ok(ygg) => Some((ygg, pump)),
            Err(arc) => {
                parts.resources.record_orphan_ygg((arc, pump));
                first_error.get_or_insert(StartupError::Close { stage: "ygg-close" });
                None
            }
        },
        None => None,
    };
    parts.resources.restore_live_owners(endpoint, payload);
    // Canonical composition close: watcher stop + publication withdraw +
    // Mainline close before native endpoint close, payload before bridge.
    // An incomplete attempt keeps routes owned by `parts.start`; this SAME
    // continuation retries every second until terminal, so a cancelled
    // waiter resumes the same operation and the phase terminalizes only
    // when cleanup finishes.
    loop {
        let result = parts.start.shutdown().await;
        match result {
            Ok(()) => {
                parts.joined = true;
                return match first_error {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
            Err(error) => {
                if parts.start.shutdown_pending() {
                    // Incomplete: retain the first error truthfully and retry;
                    // joined completion has NOT happened yet.
                    first_error.get_or_insert(error);
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
                // Terminal: cleanup finished, possibly with a recorded
                // persistent close error.
                parts.joined = true;
                first_error.get_or_insert(error);
                return match first_error {
                    Some(error) => Err(error),
                    None => Ok(()),
                };
            }
        }
    }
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

#[cfg(test)]
mod disconnect_tests;
#[cfg(test)]
mod shutdown_denial_tests;
