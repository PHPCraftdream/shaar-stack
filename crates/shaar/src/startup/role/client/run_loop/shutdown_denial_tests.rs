//! A ready stop over a denied held lease keeps the typed answer; over no lease
//! it stays a clean end.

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

pub(super) fn parts(
    lease: Option<(PathKind, Arc<dyn RouteLink>)>,
) -> (LiveParts, OpenAnswer, tokio::sync::mpsc::Sender<OpenReply>) {
    let (openings, receiver) = tokio::sync::mpsc::channel::<OpenReply>(4);
    let (reply, answer) = tokio::sync::oneshot::channel();
    openings.try_send(reply).expect("the queue has room");
    let parts = LiveParts {
        path_observer: None,
        owner: None,
        payload: None,
        listener: None,
        waiting: None,
        lease,
        workers: tokio::task::JoinSet::new(),
        openings: Some(receiver),
        actions: None,
        pump_finished: false,
        outcome: None,
        #[cfg(test)]
        events: None,
    };
    (parts, answer, openings)
}

async fn stopped(
    parts: &mut LiveParts,
    denied: &std::sync::atomic::AtomicBool,
) -> Result<(), StartupError> {
    let (listening, _) = tokio::sync::watch::channel(None);
    let mut shutdown = std::pin::pin!(std::future::ready(()));
    run_parts(
        parts,
        None,
        &listening,
        None,
        None,
        Some(denied),
        &mut shutdown,
    )
    .await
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
