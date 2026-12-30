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

const CLOSED_CHILD: &str = "tests::closed_output_command_child";
const CLOSED_STDERR: &str = "SHAAR_CLOSED_STDERR_CHILD";

/// Child fixture of the closed-pipe cases: it runs real commands once the parent has closed
/// the output, and ends with the code of the last one.
#[test]
#[ignore = "child fixture launched by the closed-pipe cases"]
fn closed_output_command_child() {
    use std::process::ExitCode;
    let run = |args: &[&str]| {
        let args = std::iter::once("shaar-server").chain(args.iter().copied());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("make child runtime")
            .block_on(super::run_as(
                "shaar-server",
                args.map(Into::into).collect(),
            ))
    };
    if std::env::var_os(CLOSED_STDERR).is_some() {
        let usage = run(&["key", "--no-such-option"]);
        assert_eq!(usage, ExitCode::from(2), "a usage error keeps its code");
        println!("USAGE_ERROR_KEPT");
        return;
    }
    eprintln!("CLOSED_STDOUT_READY");
    std::io::Read::read_exact(&mut std::io::stdin(), &mut [0])
        .expect("wait until the parent closes stdout");
    let folder = std::env::temp_dir().join(format!("shaar-closed-stdout-{}", std::process::id()));
    let help = run(&["init", "--help"]);
    let init = run(&["init", "--private", "--dir", folder.to_str().expect("text")]);
    let made = folder.exists();
    let _ = std::fs::remove_dir_all(&folder);
    let expected = made && [help, init] == [ExitCode::FAILURE; 2];
    std::process::exit(if expected { 1 } else { 3 });
}

#[test]
fn a_usage_error_keeps_its_code_when_stderr_is_closed() {
    use std::process::{Command, Stdio};
    let (reader, writer) = std::io::pipe().expect("make a pipe");
    drop(reader);
    let output = Command::new(std::env::current_exe().expect("locate test harness"))
        .args([
            "--quiet",
            "--ignored",
            "--exact",
            CLOSED_CHILD,
            "--nocapture",
        ])
        .env(CLOSED_STDERR, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(writer)
        .output()
        .expect("run the child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{}: {stdout}", output.status);
    assert!(stdout.contains("USAGE_ERROR_KEPT"), "{stdout}");
}

#[test]
fn command_handles_closed_stdout_without_panicking_or_writing_stderr() {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::process::{Command, Stdio};

    let mut child = Command::new(std::env::current_exe().expect("locate test harness"))
        .args([
            "--quiet",
            "--ignored",
            "--exact",
            CLOSED_CHILD,
            "--nocapture",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn closed-stdout command child");
    let mut stderr = std::io::BufReader::new(child.stderr.take().expect("piped stderr"));
    let mut ready = String::new();
    stderr
        .read_line(&mut ready)
        .expect("read child ready marker");
    assert_eq!(ready, "CLOSED_STDOUT_READY\n");
    drop(child.stdout.take().expect("piped stdout"));
    child
        .stdin
        .take()
        .expect("piped child stdin")
        .write_all(b"x")
        .expect("release command after closing stdout");
    let status = child.wait().expect("wait for command child");
    assert_eq!(status.code(), Some(1), "closed-stdout CLI should fail");
    let mut extra_stderr = String::new();
    stderr
        .read_to_string(&mut extra_stderr)
        .expect("read remaining child stderr");
    assert!(
        extra_stderr.is_empty(),
        "closed stdout wrote unexpected stderr: {extra_stderr}"
    );
}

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
