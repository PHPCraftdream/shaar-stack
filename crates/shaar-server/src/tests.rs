#![forbid(unsafe_code)]

use shaar::network::{Endpoint, ForwardError, ServeReport};
use tokio::task::JoinSet;

#[path = "tests/admission.rs"]
mod admission;
#[path = "tests/allowlist.rs"]
mod allowlist;
#[path = "tests/capacity.rs"]
mod capacity;
#[path = "tests/composed.rs"]
mod composed;
#[path = "tests/production_join.rs"]
mod production_join;
#[path = "tests/runtime.rs"]
mod runtime;
#[path = "tests/shutdown.rs"]
mod shutdown;

/// Runs a spawned-test child process and requires exactly one passing test.
fn run_bounded_child(
    command: &mut std::process::Command,
    name: &str,
    deadline: std::time::Duration,
) {
    use std::io::Read;
    use std::time::Instant;
    // Poll cadence for `try_wait`; bounded by the caller's deadline.
    const POLL: std::time::Duration = std::time::Duration::from_millis(50);
    let mut child = command.spawn().expect("spawn the child test process");
    let mut stdout_pipe = child.stdout.take().expect("piped stdout");
    let mut stderr_pipe = child.stderr.take().expect("piped stderr");
    let stdout_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buffer);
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
}

/// The gated loop with a task set of its own.
async fn server_loop(
    endpoint: &mut Endpoint,
    target: std::net::SocketAddr,
    session_limit: usize,
    shutdown: &mut std::pin::Pin<Box<impl std::future::Future<Output = std::io::Result<()>>>>,
    program: &'static str,
) -> Result<(), String> {
    server_loop_with_sessions(
        endpoint,
        target,
        session_limit,
        shutdown,
        JoinSet::new(),
        program,
    )
    .await
}

/// The gated loop over the caller's task set.
async fn server_loop_with_sessions(
    endpoint: &mut Endpoint,
    target: std::net::SocketAddr,
    session_limit: usize,
    shutdown: &mut std::pin::Pin<Box<impl std::future::Future<Output = std::io::Result<()>>>>,
    mut sessions: JoinSet<Result<ServeReport, ForwardError>>,
    program: &'static str,
) -> Result<(), String> {
    super::server_loop_with_gate(
        endpoint,
        target,
        session_limit,
        shutdown,
        &mut sessions,
        || std::future::ready(()),
        program,
    )
    .await
}
