#![forbid(unsafe_code)]

use shaar::identity::Identity;

#[test]
fn composed_banner_names_own_key_and_pinned_server_key_separately() {
    let own = Identity::from_seed([7; 32]);
    let server = "ab".repeat(32);
    let own_hex: String = own
        .public_key_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let banner = super::composed_banner(&own, &server, "signal", "none");
    assert_eq!(
        banner,
        format!(
            "composed startup: public_key={own_hex} server={server} fallback=signal server_address=none"
        )
    );
    assert!(!banner.contains(&format!("public_key={server}")));
}

/// Child fixture: arms the real shutdown signal and waits for SIGTERM.
#[cfg(unix)]
#[tokio::test]
#[ignore = "child fixture launched by the SIGTERM regression"]
async fn sigterm_child_fixture() {
    use std::{future::Future, future::poll_fn, task::Poll, time::Duration};
    let mut signal = Box::pin(super::shutdown_signal());
    // The first poll registers the handlers; SIGTERM would kill the process without one.
    assert!(poll_fn(|cx| Poll::Ready(signal.as_mut().poll(cx).is_pending())).await);
    println!("SIGTERM_FIXTURE_READY");
    tokio::time::timeout(Duration::from_secs(20), signal)
        .await
        .expect("SIGTERM must complete the shutdown signal")
        .expect("signal handler failed");
}

#[cfg(unix)]
#[test]
fn sigterm_stops_a_process_gracefully() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "operator_tests::sigterm_child_fixture",
            "--nocapture",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let ready = lines
        .by_ref()
        .any(|line| line.is_ok_and(|line| line.contains("SIGTERM_FIXTURE_READY")));
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        panic!("fixture child never armed its signal handler");
    }
    let sent = Command::new("/bin/kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(sent.success());
    let status = child.wait().unwrap();
    drop(lines);
    assert!(
        status.success(),
        "SIGTERM must stop the process gracefully: {status}"
    );
}

const CLOSED_CHILD: &str = "operator_tests::closed_output_command_child";
const CLOSED_STDERR: &str = "SHAAR_CLOSED_STDERR_CHILD";

/// Child fixture of the closed-pipe cases: it runs real commands once the parent has closed
/// the output, and ends with the code of the last one.
#[test]
#[ignore = "child fixture launched by the closed-pipe cases"]
fn closed_output_command_child() {
    use std::process::ExitCode;
    let run = |args: &[&str]| {
        let args = std::iter::once("shaar-client").chain(args.iter().copied());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("make child runtime")
            .block_on(super::run_as(
                "shaar-client",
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
    let server = shaar::PeerKey::of(&Identity::from_seed([7; 32])).to_string();
    let help = run(&["init", "--help"]);
    let init = run(&[
        "init",
        &server,
        "--private",
        "--address",
        "127.0.0.1:9",
        "--dir",
        folder.to_str().expect("text"),
    ]);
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
