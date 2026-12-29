//! Maintenance handle: construction, status and resolve queries, and joined stop.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::{EndpointAddr, Watcher};
use iroh_base::EndpointId;
use tokio::sync::{mpsc, oneshot, watch};

use crate::config::PublishAddress;
use crate::native_discovery::runtime::owner::{ResolvedAddresses, RuntimeError, RuntimeOwner};
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::network::observe::SinkContext;

use super::super::{OuterAddress, SharedResources};
use super::replacement::Restart;
use super::{COMMANDS, Event, Maintenance, MaintenanceCommand, maintain};

impl SharedResources {
    /// Returns successful Ygg listener URIs while the retained start is present.
    /// The values may include private bind addresses and must not enter diagnostics.
    pub(crate) fn ygg_bound_listeners(&self) -> Vec<String> {
        let slot = super::super::slot_lock(&self.shared.slot);
        slot.resources
            .as_ref()
            .and_then(|resources| resources.ygg.as_ref())
            .and_then(|ygg| ygg.start.as_ref())
            .map(|start| start.bound_listeners())
            .unwrap_or_default()
    }

    /// Hands a live TCP mapping watch to signed Ygg listener publication.
    /// The receiver is absent for Off; this handoff does not alter address publication.
    pub(crate) fn hand_ygg_mapping_watch(
        &mut self,
        scheme: &'static str,
        watch: tokio::sync::watch::Receiver<crate::network::signaling::ports::mapping::State>,
    ) -> bool {
        if !matches!(scheme, "tcp" | "tls") {
            return false;
        }
        let slot = super::super::slot_lock(&self.shared.slot);
        slot.resources
            .as_ref()
            .and_then(|resources| resources.maintenance.as_ref())
            .is_some_and(|maintenance| maintenance.hand_ygg_mapping_watch(scheme, watch))
    }
}

impl Maintenance {
    pub(crate) fn hand_ygg_mapping_watch(
        &self,
        scheme: &'static str,
        mapping: tokio::sync::watch::Receiver<crate::network::signaling::ports::mapping::State>,
    ) -> bool {
        self.ygg_mapping.send_replace(Some((scheme, mapping)));
        true
    }
}

/// Complete a non-discarded flight using its pre-transition retry step.
pub(super) fn finish_publication(
    publication: &mut super::Publication,
    events: &super::PublicationEvents,
    result: &Result<(), RuntimeError>,
) -> Result<(), PublicationControlError> {
    let empty = publication.current().is_some_and(Vec::is_empty);
    report(events, result, publication.retry_step(), empty);
    match result {
        Ok(()) => {
            // An empty list writes no record and cannot complete a resume.
            publication.succeeded();
            if empty {
                return Err(PublicationControlError::NoAddress);
            }
            Ok(())
        }
        Err(error) => {
            publication.failed(tokio::time::Instant::now());
            Err(super::publication_control_error(error))
        }
    }
}

fn report(
    events: &super::PublicationEvents,
    result: &Result<(), RuntimeError>,
    retry_step: usize,
    empty: bool,
) {
    use crate::PublicationOutcome;
    use crate::native_discovery::runtime::publisher::fault::is_clock_error;
    use crate::network::observe::{emit, server_publication};

    let (outcome, token) = match result {
        Ok(()) => (
            (!empty).then_some(PublicationOutcome::Published),
            "ok".to_owned(),
        ),
        // The owner reports a clock fault once, including faults outside a PUT.
        Err(error) if is_clock_error(error) => return,
        Err(error) => (
            Some(PublicationOutcome::Failing { retry_step }),
            format!("failed:{}", error.trace_token()),
        ),
    };
    if let Some(outcome) = outcome {
        events.report(outcome);
    }
    emit(server_publication(&token, retry_step));
}

pub(crate) trait EndpointWatch: Send {
    fn initial(&mut self) -> EndpointAddr;
    fn updated(&mut self) -> impl std::future::Future<Output = Result<EndpointAddr, ()>> + Send;
}

impl<T: Watcher<Value = EndpointAddr> + Send> EndpointWatch for T {
    fn initial(&mut self) -> EndpointAddr {
        Watcher::get(self)
    }

    async fn updated(&mut self) -> Result<EndpointAddr, ()> {
        Watcher::updated(self).await.map_err(|_| ())
    }
}

#[cfg(test)]
pub(crate) struct TestEndpoints(pub(crate) watch::Receiver<EndpointAddr>);

#[cfg(test)]
impl EndpointWatch for TestEndpoints {
    fn initial(&mut self) -> EndpointAddr {
        self.0.borrow_and_update().clone()
    }

    async fn updated(&mut self) -> Result<EndpointAddr, ()> {
        self.0.changed().await.map_err(|_| ())?;
        Ok(self.0.borrow().clone())
    }
}

pub(crate) struct MaintenanceExit {
    pub(crate) owner: RuntimeOwner,
    pub(crate) faulted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MaintenanceJoinFailure {
    Cancelled,
    Panicked,
}

pub(crate) enum MaintenanceJoin {
    /// Boxed: the exit payload carries the whole retained RuntimeOwner, and
    /// a join is a one-shot lifecycle event — one bounded allocation instead
    /// of moving a ~300-byte enum through every close-path observation.
    Exit(Box<MaintenanceExit>),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Detailed join failure is retained for lifecycle contract tests"
        )
    )]
    Failed(MaintenanceJoinFailure),
}

impl Maintenance {
    /// A maintenance that keeps its first owner, also after a clock fault.
    #[cfg(test)]
    pub(crate) fn spawn(
        owner: RuntimeOwner,
        watcher: impl EndpointWatch + 'static,
        publish: PublishAddress,
        withheld: bool,
    ) -> Self {
        Self::spawn_replacing(owner, watcher, publish, withheld, None)
    }

    /// With `restart`, an owner that faulted on the clock is replaced after a pause.
    pub(crate) fn spawn_replacing(
        owner: RuntimeOwner,
        watcher: impl EndpointWatch + 'static,
        publish: PublishAddress,
        withheld: bool,
        restart: Option<Restart>,
    ) -> Self {
        Self::spawn_loop(owner, watcher, publish, (withheld, true), restart)
    }

    /// The maintenance of a plain Client: lookups and owner replacement, never a record.
    pub(crate) fn spawn_dial_only(
        owner: RuntimeOwner,
        watcher: impl EndpointWatch + 'static,
        restart: Option<Restart>,
    ) -> Self {
        Self::spawn_loop(owner, watcher, PublishAddress::Off, (false, false), restart)
    }

    fn spawn_loop(
        owner: RuntimeOwner,
        watcher: impl EndpointWatch + 'static,
        publish: PublishAddress,
        birth: (bool, bool),
        restart: Option<Restart>,
    ) -> Self {
        let (renewed_tx, renewed) = watch::channel(None);
        let (commands, rx) = mpsc::channel(COMMANDS);
        let (stop, stopped) = oneshot::channel();
        let (watcher_stopped_tx, watcher_stopped) = oneshot::channel();
        let (mapping_watch, install) = watch::channel(None);
        let (ygg_mapping, ygg_mapping_install) = watch::channel(None);
        let (chain_watch, chain_install) = watch::channel(None);
        let (client_idle, idle) = watch::channel(false);
        let votes = owner.public_address_watch();
        let hint = owner.punch_hint_watch();
        let outer = OuterAddress::default();
        let loop_outer = outer.clone();
        // SDK child: capture the role's sink now (this constructor runs inside the
        // wrapped startup task) and carry it into the maintenance task's polls, so
        // its `emit` lines reach the same sink; JoinHandle ownership is unchanged.
        let task = tokio::spawn(SinkContext::capture().wrap_worker(async move {
            // A fault unwinds only to the poll-boundary containment below, so
            // the owner is always handed back for the joined close.
            let mut owner = owner;
            let votes = (publish != PublishAddress::Off).then(|| owner.public_address_watch());
            let outcome = {
                let mut loop_future = std::pin::pin!(maintain(
                    &mut owner,
                    watcher,
                    publish,
                    rx,
                    stopped,
                    (install, chain_install, idle),
                    ygg_mapping_install,
                    votes,
                    birth,
                    (restart, renewed_tx),
                    loop_outer,
                ));
                std::future::poll_fn(|cx| {
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        loop_future.as_mut().poll(cx)
                    })) {
                        Ok(poll) => poll.map(Ok),
                        Err(payload) => std::task::Poll::Ready(Err(payload)),
                    }
                })
                .await
            };
            // Truthful stop progress on BOTH exits: the loop future is
            // finished here and the watcher handle is already dropped (by
            // maintain on the normal exit, by unwinding on a fault), so the
            // acknowledgement describes a real stop, not a fault-seam preack.
            let _ = watcher_stopped_tx.send(());
            MaintenanceExit {
                owner,
                faulted: outcome.is_err(),
            }
        }));
        Self {
            commands,
            votes,
            hint,
            outer,
            renewed,
            stop: Some(stop),
            task: Some(task),
            watcher_stopped: Some(watcher_stopped),
            mapping_watch,
            ygg_mapping,
            chain_watch,
            client_idle,
            terminal_failure: None,
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "Retained readiness query contract")
    )]
    pub(crate) async fn query_status(
        commands: &mpsc::Sender<MaintenanceCommand>,
    ) -> Option<PublicationStatus> {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Status(reply))
            .await
            .ok()?;
        response.await.ok().flatten()
    }

    /// Resolves with an explicit absolute deadline (leaf LOOKUP-RETRY-1): the walk stops at
    /// the caller's cutoff, capped by the owner's own per-walk lookup bound.
    pub(crate) async fn resolve_until(
        commands: &mpsc::Sender<MaintenanceCommand>,
        key: EndpointId,
        fresh: bool,
        deadline: tokio::time::Instant,
    ) -> Result<ResolvedAddresses, RuntimeError> {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Resolve(key, fresh, deadline, reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        response.await.map_err(|_| RuntimeError::Closed)?
    }

    #[cfg(test)]
    pub(crate) async fn submit_for_tests(
        commands: &mpsc::Sender<MaintenanceCommand>,
        address: EndpointAddr,
    ) -> Result<(), RuntimeError> {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Submit(address, reply))
            .await
            .map_err(|_| RuntimeError::Closed)?;
        response.await.map_err(|_| RuntimeError::Closed)?
    }

    #[cfg(test)]
    pub(crate) async fn fault_for_tests(commands: &mpsc::Sender<MaintenanceCommand>) {
        let (reply, response) = oneshot::channel();
        commands
            .send(MaintenanceCommand::Fault(reply))
            .await
            .expect("maintenance route");
        response
            .await
            .expect("fault acknowledged before the loop unwinds");
    }

    #[cfg(test)]
    pub(crate) async fn resolve_idle_for_tests(
        commands: &mpsc::Sender<MaintenanceCommand>,
    ) -> bool {
        let (reply, response) = oneshot::channel();
        if commands
            .send(MaintenanceCommand::ResolveIdle(reply))
            .await
            .is_err()
        {
            return false;
        }
        response.await.unwrap_or(false)
    }

    pub(crate) fn signal_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }

    pub(crate) async fn wait_watcher_stopped(&mut self) -> bool {
        match self.watcher_stopped.as_mut() {
            Some(stopped) => {
                let acknowledged = stopped.await.is_ok();
                self.watcher_stopped = None;
                acknowledged
            }
            None => true,
        }
    }

    /// Only a genuinely pending join is retained; a consumed handle is never
    /// re-polled (a completed JoinHandle would panic on re-await). A terminal
    /// failure is cached and replayed on every later observation. An Exit
    /// always carries the owner back (faulted=true after a caught loop
    /// fault); a JoinError remains possible only if the whole task is aborted.
    pub(crate) async fn join_task(&mut self) -> Option<MaintenanceJoin> {
        if let Some(failure) = self.terminal_failure {
            return Some(MaintenanceJoin::Failed(failure));
        }
        let task = self.task.as_mut()?;
        let result = task.await;
        self.task = None;
        match result {
            Ok(exit) => Some(MaintenanceJoin::Exit(Box::new(exit))),
            Err(error) => {
                let failure = if error.is_cancelled() {
                    MaintenanceJoinFailure::Cancelled
                } else {
                    MaintenanceJoinFailure::Panicked
                };
                self.terminal_failure = Some(failure);
                Some(MaintenanceJoin::Failed(failure))
            }
        }
    }
}

/// Why a publication pause or resume request did not complete.
#[derive(Clone, Debug)]
pub(crate) enum PublicationControlError {
    /// The maintenance loop or the publisher owner is closed or terminal.
    Closed,
    /// A later pause overtook this resume before its publication finished.
    Superseded,
    /// The request did not complete within its bound.
    Timeout,
    /// The publisher returned an error for the request.
    Failed,
    /// The composed list holds no address, so there is no record.
    NoAddress,
}

/// Crate-private cloneable control handle for pausing and resuming the
/// publication of one composition. Each call sends one bounded command and
/// awaits the maintenance task's owned result.
#[derive(Clone)]
pub(crate) struct PublicationControl {
    commands: mpsc::Sender<MaintenanceCommand>,
    withheld: Option<Withheld>,
}

/// Whether the newest request of the caller is a pause. The caller writes it
/// before it sends a command; the maintenance task reads it on receipt.
pub(super) type Withheld = Arc<AtomicBool>;

/// The loop's event for a received command. A pause or resume whose opposite was
/// asked for since is answered here and changes nothing, so the record follows
/// the newest request whatever order the two commands arrived in.
pub(super) fn received(command: Option<MaintenanceCommand>) -> Event {
    match command {
        Some(MaintenanceCommand::Pause(reply, Some(withheld)))
            if !withheld.load(Ordering::SeqCst) =>
        {
            let _ = reply.send(Ok(()));
            Event::Overtaken
        }
        Some(MaintenanceCommand::Resume(reply, Some(withheld)))
            if withheld.load(Ordering::SeqCst) =>
        {
            let _ = reply.send(Err(PublicationControlError::Superseded));
            Event::Overtaken
        }
        command => Event::Command(command),
    }
}

/// Resolves once a caller of one of `waiters` gave up.
pub(super) async fn abandoned<T>(waiters: &mut [oneshot::Sender<T>]) {
    std::future::poll_fn(|cx| {
        if waiters
            .iter_mut()
            .any(|waiter| waiter.poll_closed(cx).is_ready())
        {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static OBSERVE_ACK_SUPPRESSED: bool;
}

impl PublicationControl {
    pub(crate) async fn observe(
        &self,
        sender: tokio::sync::broadcast::WeakSender<crate::ServerEvent>,
    ) -> Result<(), PublicationControlError> {
        use crate::native_discovery::runtime::publisher::fault::PublicationEvents;

        let observer = PublicationEvents(Some(sender));
        let (installed, ready) = oneshot::channel();
        #[cfg(test)]
        let installed = if OBSERVE_ACK_SUPPRESSED
            .try_with(|value| *value)
            .unwrap_or(false)
        {
            drop(installed);
            oneshot::channel().0
        } else {
            installed
        };
        self.commands
            .send(MaintenanceCommand::Observe(observer, installed))
            .await
            .map_err(|_| PublicationControlError::Closed)?;
        ready.await.map_err(|_| PublicationControlError::Closed)
    }

    /// Runs `future` with [`OBSERVE_ACK_SUPPRESSED`] set to `value`.
    #[cfg(test)]
    pub(crate) fn suppressed_ack_scope<T: std::future::Future>(
        value: bool,
        future: T,
    ) -> impl std::future::Future<Output = T::Output> {
        OBSERVE_ACK_SUPPRESSED.scope(value, future)
    }

    pub(crate) fn from_commands(commands: mpsc::Sender<MaintenanceCommand>) -> Self {
        Self {
            commands,
            withheld: None,
        }
    }

    /// Makes later commands give way to the newest request recorded in `withheld`.
    pub(crate) fn following(mut self, withheld: Arc<AtomicBool>) -> Self {
        self.withheld = Some(withheld);
        self
    }

    /// Pauses publication: the maintenance task marks itself withheld and
    /// cancels the in-flight publication with a bounded withdraw; it resolves
    /// only after the withdraw result. Idempotent.
    pub(crate) async fn pause(&self) -> Result<(), PublicationControlError> {
        self.request(MaintenanceCommand::Pause).await
    }

    /// Resumes publication: the maintenance task forces a fresh publication
    /// from its current inputs and resolves with the publish result. When it is
    /// not withheld, `Ok` still means that the last publication succeeded: a
    /// running or waiting one is awaited, and a failed one is tried again at
    /// once; only an idle, published loop answers without a publication. An empty
    /// list publishes nothing and is `NoAddress`. The publisher's later refreshes
    /// of a published record are not reported here: a failed one leaves `Ok`.
    pub(crate) async fn resume(&self) -> Result<(), PublicationControlError> {
        self.request(MaintenanceCommand::Resume).await
    }

    async fn request(
        &self,
        build: impl FnOnce(
            oneshot::Sender<Result<(), PublicationControlError>>,
            Option<Withheld>,
        ) -> MaintenanceCommand,
    ) -> Result<(), PublicationControlError> {
        let (reply, response) = oneshot::channel();
        self.commands
            .send(build(reply, self.withheld.clone()))
            .await
            .map_err(|_| PublicationControlError::Closed)?;
        response
            .await
            .map_err(|_| PublicationControlError::Closed)?
    }
}

#[cfg(test)]
#[test]
fn injected_failures_report_the_pre_backoff_step_and_recovery() {
    use super::{PublicationEvents, tests};
    use crate::{PublicationOutcome, ServerEvent};
    use tokio::sync::broadcast;

    let (sender, mut events) = broadcast::channel(8);
    let observer = PublicationEvents(Some(sender.downgrade()));
    let mut publication = tests::started();
    for retry_step in 0..3 {
        let control =
            finish_publication(&mut publication, &observer, &Err(RuntimeError::PutFailed));
        assert!(matches!(control, Err(PublicationControlError::Failed)));
        assert!(publication.retry_at().is_some());
        assert!(publication.begin().is_none());
        assert_eq!(
            events.try_recv().expect("failure"),
            ServerEvent::Publication(PublicationOutcome::Failing { retry_step })
        );
        publication.retry_elapsed();
        assert_eq!(publication.begin(), Some(tests::list(1)));
    }
    assert_eq!(publication.retry_step(), 3);
    finish_publication(&mut publication, &observer, &Ok(())).expect("successful retry");
    assert_eq!(publication.retry_step(), 0);
    assert_eq!(
        events.try_recv().expect("recovery"),
        ServerEvent::Publication(PublicationOutcome::Published)
    );
    report(&observer, &Err(RuntimeError::Clock), 0, false);
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
}

#[cfg(test)]
#[tokio::test]
async fn observer_waits_for_capacity_and_installation_or_reports_closure() {
    use std::future::Future;
    use std::task::{Context, Waker};

    let (commands, mut queue) = mpsc::channel(1);
    let (reply, _status) = oneshot::channel();
    assert!(commands.try_send(MaintenanceCommand::Status(reply)).is_ok());
    let control = PublicationControl::from_commands(commands);
    let (sender, _events) = tokio::sync::broadcast::channel(1);
    let mut observe = Box::pin(control.observe(sender.downgrade()));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(observe.as_mut().poll(&mut cx).is_pending());
    assert!(matches!(
        queue.try_recv(),
        Ok(MaintenanceCommand::Status(_))
    ));
    assert!(observe.as_mut().poll(&mut cx).is_pending());
    let Ok(MaintenanceCommand::Observe(_, installed)) = queue.try_recv() else {
        panic!("observer was not queued after capacity returned");
    };
    installed.send(()).expect("registration still waiting");
    assert!(matches!(
        observe.as_mut().poll(&mut cx),
        std::task::Poll::Ready(Ok(()))
    ));
    drop(queue);
    assert!(matches!(
        control.observe(sender.downgrade()).await,
        Err(PublicationControlError::Closed)
    ));
}

#[cfg(test)]
#[tokio::test]
async fn empty_success_keeps_the_ok_trace_without_a_publication_event() {
    use super::{Publication, PublicationEvents};
    use crate::network::observe::SinkHandle;
    use tokio::sync::broadcast;

    let (sender, mut events) = broadcast::channel(4);
    let observer = PublicationEvents(Some(sender.downgrade()));
    let mut publication = Publication::new(Vec::new());
    assert_eq!(publication.begin(), Some(Vec::new()));
    publication.failed(tokio::time::Instant::now());
    publication.retry_elapsed();
    assert_eq!(publication.begin(), Some(Vec::new()));
    let (lines, mut trace) = mpsc::unbounded_channel();
    let sink = SinkHandle::new(move |line: &str| {
        lines.send(line.to_owned()).expect("trace receiver");
    });
    let result = SinkContext::from_sink(sink)
        .wrap(async { finish_publication(&mut publication, &observer, &Ok(())) })
        .await;
    assert!(matches!(result, Err(PublicationControlError::NoAddress)));
    assert_eq!(publication.retry_step(), 0);
    assert!(publication.retry_at().is_none());
    assert!(!publication.active());
    assert_eq!(
        trace.try_recv().expect("operator trace"),
        "shaar-server: record publication outcome=ok retries=1"
    );
    assert!(matches!(
        events.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
}
