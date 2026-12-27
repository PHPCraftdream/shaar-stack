//! Startup regression tests.

/// Bounded child-process runner shared by the startup suites' spawned-test
/// cases; also self-tests the runner contract below.
pub(crate) mod child_support {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// Poll cadence for `try_wait`; bounded by the caller's deadline.
    const POLL: Duration = Duration::from_millis(50);
    /// Default bound for one spawned child test process.
    pub(super) const CHILD_DEADLINE: Duration = Duration::from_secs(90);
    const SUCCESS_CHILD: &str = "startup::tests::child_support::bounded_child_helper_success_child";
    const FAILING_CHILD: &str = "startup::tests::child_support::bounded_child_helper_failing_child";
    const SLEEPING_CHILD: &str =
        "startup::tests::child_support::bounded_child_helper_sleeping_child";

    /// Spawns the caller-configured command, drains stdout and stderr on two
    /// reader threads, polls `try_wait` and kills the child after `deadline`,
    /// then fails with the child name and both captured outputs (including
    /// on the deadline). The harness exactly-one-passing-test summary is
    /// asserted here so every call site keeps that contract.
    pub(crate) fn run_bounded_child(command: &mut Command, name: &str, deadline: Duration) {
        run_bounded_child_stderr(command, name, deadline);
    }

    pub(crate) fn run_bounded_child_stderr(
        command: &mut Command,
        name: &str,
        deadline: Duration,
    ) -> String {
        let mut child = command.spawn().expect("spawn the child test process");
        let mut stdout_pipe = child.stdout.take().expect("piped stdout");
        let mut stderr_pipe = child.stderr.take().expect("piped stderr");
        let stdout_reader = std::thread::spawn(move || {
            let mut buffer = Vec::new();
            let _ = std::io::Read::read_to_end(&mut stdout_pipe, &mut buffer);
            buffer
        });
        let stderr_reader = std::thread::spawn(move || {
            let mut buffer = Vec::new();
            std::io::Read::read_to_end(&mut stderr_pipe, &mut buffer).expect("read child stderr");
            buffer
        });
        let started = Instant::now();
        let mut timed_out = false;
        loop {
            match child.try_wait().expect("poll the child status") {
                Some(_) => break,
                None if started.elapsed() >= deadline => {
                    let _ = child.kill();
                    timed_out = true;
                    break;
                }
                None => std::thread::sleep(POLL),
            }
        }
        // Every path reaps the child; the cached status of a finished child is returned.
        let status = child.wait().expect("reap the child");
        // The kill (or normal exit) closes the pipes, so both readers see EOF.
        let stdout_vec = stdout_reader.join().expect("stdout reader");
        let stderr_vec = stderr_reader.join().expect("stderr reader");
        let stdout = String::from_utf8_lossy(&stdout_vec).into_owned();
        let stderr = String::from_utf8_lossy(&stderr_vec).into_owned();
        let summary = stdout
            .lines()
            .find(|line| line.contains(" passed;") && line.contains(" failed;"));
        assert!(
            !timed_out
                && status.success()
                && summary.is_some_and(|line| line
                    .trim_start()
                    .starts_with("test result: ok. 1 passed; 0 failed;")),
            "child {name} did not run exactly one passing test (timed_out={timed_out}, \
             status={status}): stdout={stdout}; stderr={stderr}"
        );
        stderr
    }

    /// A harness invocation for exactly one ignored child test.
    fn child_command(name: &str) -> Command {
        let mut command =
            Command::new(std::env::current_exe().expect("locate the harness executable"));
        command
            .args(["--ignored", "--exact", name, "--nocapture"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    #[test]
    fn bounded_child_helper_accepts_an_exactly_passing_child() {
        run_bounded_child(
            &mut child_command(SUCCESS_CHILD),
            SUCCESS_CHILD,
            CHILD_DEADLINE,
        );
    }

    #[test]
    #[should_panic(expected = "did not run exactly one passing test")]
    fn bounded_child_helper_fails_a_failing_child_with_both_outputs() {
        run_bounded_child(
            &mut child_command(FAILING_CHILD),
            FAILING_CHILD,
            CHILD_DEADLINE,
        );
    }

    #[test]
    #[should_panic(expected = "timed_out=true")]
    fn bounded_child_helper_fails_on_a_short_deadline() {
        // The child sleeps 400 ms; a 100 ms deadline must kill it and the
        // report must name the timeout with both captured outputs.
        run_bounded_child(
            &mut child_command(SLEEPING_CHILD),
            SLEEPING_CHILD,
            Duration::from_millis(100),
        );
    }

    #[test]
    #[ignore = "runs only as a spawned child process"]
    fn bounded_child_helper_success_child() {}

    #[test]
    #[ignore = "runs only as a spawned child process"]
    fn bounded_child_helper_failing_child() {
        panic!("the failing helper child fails on purpose");
    }

    #[test]
    #[ignore = "runs only as a spawned child process"]
    fn bounded_child_helper_sleeping_child() {
        // Deliberately outlives the parent's fractional-second deadline.
        std::thread::sleep(Duration::from_millis(400));
    }
}

mod preflight_tests;
pub(super) mod resources;
mod role_tests;
mod ygg_start_tests;

/// cfg(test) route probe for `ClientRole::observe_path`: a test registers the
/// receiving end of a bounded channel under one Client key; the probe task
/// then owns the exact registered callback, serves the scripted `PathKind`
/// commands through it and acknowledges each. The probe never touches the
/// status watch itself.
pub(crate) mod path_probe {
    use std::collections::HashMap;
    use std::rc::Rc;
    use std::sync::{LazyLock, Mutex};

    use tokio::sync::{mpsc, oneshot};

    use crate::identity::Identity;
    use crate::path::PathKind;

    /// One scripted command: the path kind to report and the acknowledgement.
    pub(crate) type Script = (PathKind, oneshot::Sender<()>);

    static SCRIPTS: LazyLock<Mutex<HashMap<[u8; 32], mpsc::Receiver<Script>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    /// Registers the receiving end of this Client key's command channel.
    pub(crate) fn install(key: [u8; 32], rx: mpsc::Receiver<Script>) {
        SCRIPTS.lock().expect("path probe lock").insert(key, rx);
    }

    /// Aborts the probe task when the role's observer is dropped.
    struct ProbeGuard(tokio::task::JoinHandle<()>);

    impl Drop for ProbeGuard {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// Keeps the production observer for unregistered keys; for a registered
    /// key, spawns a probe task owning the same callback and returns a closure
    /// that holds it, so the role's behavior stays identical.
    pub(crate) fn attach(
        identity: &Identity,
        observe: impl Fn(Option<PathKind>) + 'static,
    ) -> impl Fn(Option<PathKind>) + 'static {
        let rx = SCRIPTS
            .lock()
            .expect("path probe lock")
            .remove(&identity.public_key_bytes());
        let scripted = Rc::new(observe);
        let driven = Rc::clone(&scripted);
        let guard = rx.map(|mut rx| {
            ProbeGuard(tokio::task::spawn_local(async move {
                while let Some((kind, ack)) = rx.recv().await {
                    driven(Some(kind));
                    let _ = ack.send(());
                }
            }))
        });
        move |kind| {
            if guard.is_none() {
                scripted(kind);
            }
        }
    }
}
