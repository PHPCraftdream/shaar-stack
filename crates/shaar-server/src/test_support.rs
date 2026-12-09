use shaar::identity::PeerKey;
use std::path::Path;
use tokio::io::AsyncReadExt;

pub async fn read_allowlist(path: &Path) -> Result<Vec<PeerKey>, String> {
    const MAX_ALLOWLIST_BYTES: usize = 256 * 66;
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| "could not read allowlist".to_owned())?;
    let mut text = String::new();
    file.take((MAX_ALLOWLIST_BYTES + 1) as u64)
        .read_to_string(&mut text)
        .await
        .map_err(|_| "could not read allowlist".to_owned())?;
    if text.len() > MAX_ALLOWLIST_BYTES {
        return Err(format!(
            "allowlist file exceeds {MAX_ALLOWLIST_BYTES} bytes"
        ));
    }
    let mut keys = Vec::new();
    for (line_number, line) in text.lines().enumerate() {
        let value = line.trim();
        if value.is_empty() || value.starts_with('#') {
            continue;
        }
        if keys.len() == 256 {
            return Err("allowlist exceeds 256 entries".to_owned());
        }
        let bytes = decode_hex(value)
            .ok_or_else(|| format!("invalid allowlist key on line {}", line_number + 1))?;
        keys.push(
            PeerKey::from_bytes(bytes)
                .map_err(|_| format!("invalid allowlist key on line {}", line_number + 1))?,
        );
    }
    Ok(keys)
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |value: u8| match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        };
        bytes[index] = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Some(bytes)
}

/// Composed startup admits at most `max` distinct keys (the signaling and
/// Yggdrasil peer set); fails before any network I/O naming the field.
pub fn check_composed_limit(keys: &[PeerKey], max: usize) -> Result<(), String> {
    let mut distinct = keys.to_vec();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() > max {
        return Err(format!(
            "invalid configuration value for field `allowlist_path` (TooMany): \
             {} distinct keys exceed the composed-shape limit of {max}",
            distinct.len()
        ));
    }
    Ok(())
}

/// Bounded child-process runner for the spawned-test cases (test-only; the
/// production CLI compiles this module without it).
#[cfg(test)]
pub fn run_bounded_child(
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
    let mut status = None;
    let mut timed_out = false;
    while status.is_none() {
        match child.try_wait().expect("poll the child status") {
            Some(done) => status = Some(done),
            None if started.elapsed() >= deadline => {
                let _ = child.kill();
                status = Some(child.wait().expect("reap the killed child"));
                timed_out = true;
            }
            None => std::thread::sleep(POLL),
        }
    }
    // The kill (or normal exit) closes the pipes, so both readers see EOF.
    let stdout_vec = stdout_reader.join().expect("stdout reader");
    let stderr_vec = stderr_reader.join().expect("stderr reader");
    let stdout = String::from_utf8_lossy(&stdout_vec).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_vec).into_owned();
    let status = status.expect("a terminal child status");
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
