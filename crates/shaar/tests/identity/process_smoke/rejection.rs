use super::*;

/// Terminal imports prompt once and hide input. Piped imports never prompt.
/// Both store the supplied key without printing it.
#[cfg(target_os = "linux")]
pub(super) async fn terminal_imports(
    temp: &Temp,
    client: &str,
    server: &str,
) -> Result<(), String> {
    use shaar::identity::AddressKey;

    const IDENTITY: &str =
        r#"exec "$IMPORT_EXE" ${IMPORT_ROLE:+"$IMPORT_ROLE"} key import --dir terminal"#;
    const ADDRESS: &str =
        r#"exec "$IMPORT_EXE" ${IMPORT_ROLE:+"$IMPORT_ROLE"} address-key import terminal.address"#;

    for (role, exe, dir) in [
        (Role::Client, client, "client"),
        (Role::Server, server, "server"),
    ] {
        let identity = Identity::generate();
        let text = identity
            .export_text()
            .map_err(|_| "identity export failed")?;
        terminal_import(temp, role, exe, IDENTITY, &text)
            .await
            .map_err(|error| format!("{dir} key import: {error}"))?;
        piped_import(temp, role, exe, &["key", "import", "--dir", "piped"], &text)
            .await
            .map_err(|error| format!("{dir} piped key import: {error}"))?;
        for source in ["terminal", "piped"] {
            let path = temp.0.join(source).join(dir).join("shaar.key");
            let stored = Identity::load(path)
                .await
                .map_err(|_| format!("{dir} {source}: missing or invalid identity"))?;
            if stored.public_key_bytes() != identity.public_key_bytes() {
                return Err(format!("{dir} {source} stored a different identity"));
            }
        }
        piped_encryption(temp, role, exe, dir, &identity)
            .await
            .map_err(|error| format!("{dir} piped key encrypt: {error}"))?;
        piped_decryption(temp, role, exe, dir, &identity)
            .await
            .map_err(|error| format!("{dir} piped key decrypt: {error}"))?;
    }

    let text = AddressKey::generate()
        .export_text()
        .map_err(|_| "address export failed")?;
    terminal_import(temp, Role::Client, client, ADDRESS, &text)
        .await
        .map_err(|error| format!("client address-key import: {error}"))?;
    piped_import(
        temp,
        Role::Client,
        client,
        &["address-key", "import", "piped.address"],
        &text,
    )
    .await
    .map_err(|error| format!("client piped address-key import: {error}"))?;
    for name in ["terminal.address", "piped.address"] {
        let stored = AddressKey::load(temp.0.join(name))
            .await
            .map_err(|_| format!("{name}: missing or invalid address key"))?;
        let actual = stored
            .export_text()
            .map_err(|_| "address re-export failed")?;
        if actual.as_str() != text.as_str() {
            return Err(format!("{name}: client stored a different address key"));
        }
    }
    Ok(())
}

/// One CRLF ends the password. An extra carriage return must leave the plain key intact.
#[cfg(target_os = "linux")]
async fn piped_encryption(
    temp: &Temp,
    role: Role,
    exe: &str,
    dir: &str,
    identity: &Identity,
) -> Result<(), String> {
    let path = temp.0.join("piped").join(dir).join("shaar.key");
    let plain = fs::read(&path).map_err(|_| "cannot read plain key")?;
    let program = if role.prefix()?.is_some() {
        format!("shaar {dir}")
    } else {
        format!("shaar-{dir}")
    };
    let diagnostic = format!(
        "{program}: password: new password must not start with a BOM, contain line breaks, \
         or have leading or trailing whitespace\n"
    );
    for input in [b"pw\r\r\n".as_slice(), b"pw\r\n"] {
        let mut command = Command::new("setsid");
        command.arg("--").arg(exe);
        role.apply(&mut command)?;
        let mut child = command
            .args(["key", "encrypt", "--dir", "piped"])
            .args(["--memory-kib", "19456", "--passes", "2"])
            .env_remove(shaar::identity::PASSWORD_ENV)
            .env_remove(shaar::identity::NEW_PASSWORD_ENV)
            .current_dir(&temp.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| "cannot launch encryption")?;
        let output = timeout(Duration::from_secs(20), async {
            let mut stdin = child.stdin.take().ok_or("missing stdin")?;
            stdin.write_all(input).await.map_err(|_| "write failed")?;
            drop(stdin);
            child.wait_with_output().await.map_err(|_| "wait failed")
        })
        .await
        .map_err(|_| "encryption deadline")??;
        if input == b"pw\r\r\n" {
            if output.status.code() != Some(1)
                || !output.stdout.is_empty()
                || output.stderr != diagnostic.as_bytes()
            {
                return Err("unexpected password rejection status or diagnostic".into());
            }
            if fs::read(&path).map_err(|_| "missing key after rejection")? != plain {
                return Err("rejection changed the plain key".into());
            }
        } else if !output.status.success() {
            return Err("CRLF password refused".into());
        }
    }
    if !Identity::is_encrypted(&path)
        .await
        .map_err(|_| "invalid key")?
    {
        return Err("key remained plain".into());
    }
    let opened = Identity::load_with_password(&path, "pw")
        .await
        .map_err(|_| "cannot unlock with the supplied password")?;
    if opened.public_key_bytes() != identity.public_key_bytes() {
        return Err("encryption changed the identity".into());
    }
    Ok(())
}

/// An existing password piped with an extra CR before the CRLF still decrypts the sealed key.
#[cfg(target_os = "linux")]
async fn piped_decryption(
    temp: &Temp,
    role: Role,
    exe: &str,
    dir: &str,
    identity: &Identity,
) -> Result<(), String> {
    let path = temp.0.join("piped").join(dir).join("shaar.key");
    let mut command = Command::new("setsid");
    command.arg("--").arg(exe);
    role.apply(&mut command)?;
    let mut child = command
        .args(["key", "decrypt", "--dir", "piped"])
        .env_remove(shaar::identity::PASSWORD_ENV)
        .current_dir(&temp.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "cannot launch decryption")?;
    let output = timeout(Duration::from_secs(20), async {
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
        stdin
            .write_all(b"pw\r\r\n")
            .await
            .map_err(|_| "write failed")?;
        drop(stdin);
        child.wait_with_output().await.map_err(|_| "wait failed")
    })
    .await
    .map_err(|_| "decryption deadline")??;
    if !output.status.success() {
        return Err("existing password with an extra CR was refused".into());
    }
    if Identity::is_encrypted(&path)
        .await
        .map_err(|_| "invalid key")?
    {
        return Err("decrypt left the key sealed".into());
    }
    let recovered = Identity::load(&path)
        .await
        .map_err(|_| "cannot load the decrypted key")?;
    if recovered.public_key_bytes() != identity.public_key_bytes() {
        return Err("decryption changed the identity".into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn piped_import(
    temp: &Temp,
    role: Role,
    exe: &str,
    args: &[&str],
    text: &str,
) -> Result<(), String> {
    // A pipe alone leaves the parent's controlling terminal accessible via /dev/tty.
    let mut command = Command::new("setsid");
    command.arg("--").arg(exe);
    role.apply(&mut command)?;
    let mut child = command
        .args(args)
        .current_dir(&temp.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "cannot launch piped import")?;
    let result = timeout(IO_TIMEOUT, async {
        let mut input = child.stdin.take().ok_or("missing stdin")?;
        input
            .write_all(text.as_bytes())
            .await
            .map_err(|_| "key write failed")?;
        drop(input);
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let stderr = child.stderr.take().ok_or("missing stderr")?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut stdout = stdout.take(4097);
        let mut stderr = stderr.take(4097);
        tokio::try_join!(stdout.read_to_end(&mut out), stderr.read_to_end(&mut err))
            .map_err(|_| "output read failed")?;
        for bytes in [out, err] {
            let contains = |key: &[u8]| bytes.windows(key.len()).any(|part| part == key);
            if bytes.len() > 4096 {
                return Err("excessive output");
            }
            if contains(b"Key text:") {
                return Err("unexpected prompt");
            }
            if contains(text.as_bytes()) {
                return Err("import exposed key text");
            }
        }
        if !child.wait().await.map_err(|_| "wait failed")?.success() {
            return Err("import failed");
        }
        Ok(())
    })
    .await
    .unwrap_or(Err("piped import deadline"));
    if result.is_err() && child.id().is_some() {
        let _ = child.start_kill();
        timeout(CLEANUP_TIMEOUT, child.wait())
            .await
            .map_err(|_| "import reap deadline")?
            .map_err(|_| "import reap failed")?;
    }
    result.map_err(String::from)
}

#[cfg(target_os = "linux")]
async fn terminal_import(
    temp: &Temp,
    role: Role,
    exe: &str,
    command: &'static str,
    text: &str,
) -> Result<(), String> {
    let mut child = Command::new("script")
        .args(["--echo", "always", "-qefc", command, "/dev/null"])
        .env("SHELL", "/bin/sh")
        .env("IMPORT_EXE", exe)
        .env("IMPORT_ROLE", role.prefix()?.unwrap_or_default())
        .current_dir(&temp.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("cannot launch script: {error}"))?;
    let result = timeout(IO_TIMEOUT, terminal_exchange(&mut child, text))
        .await
        .unwrap_or(Err("terminal import deadline"));
    if result.is_err() && child.id().is_some() {
        let _ = child.start_kill();
        timeout(CLEANUP_TIMEOUT, child.wait())
            .await
            .map_err(|_| "script reap deadline")?
            .map_err(|_| "script reap failed")?;
    }
    result.map_err(String::from)
}

#[cfg(target_os = "linux")]
async fn terminal_exchange(child: &mut Child, text: &str) -> Result<(), &'static str> {
    const PROMPT: &[u8] = b"Key text: ";
    let mut output = child.stdout.take().ok_or("missing terminal output")?;
    let mut first = [0; PROMPT.len()];
    output
        .read_exact(&mut first)
        .await
        .map_err(|_| "missing prompt")?;
    if first.as_slice() != PROMPT {
        return Err("unexpected output before key input");
    }
    wait_for_hidden_input(child.id().ok_or("script exited")?).await?;
    let input = child.stdin.as_mut().ok_or("missing terminal input")?;
    input
        .write_all(text.as_bytes())
        .await
        .map_err(|_| "key write failed")?;
    input
        .write_all(b"\n")
        .await
        .map_err(|_| "newline write failed")?;

    let mut rest = Vec::new();
    output
        .take(4097)
        .read_to_end(&mut rest)
        .await
        .map_err(|_| "terminal read failed")?;
    let contains = |bytes: &[u8]| rest.windows(bytes.len()).any(|part| part == bytes);
    if rest.len() > 4096 || contains(PROMPT) {
        return Err("excessive output or repeated prompt");
    }
    if contains(text.as_bytes()) {
        return Err("terminal exposed key text");
    }
    let status = child.wait().await.map_err(|_| "script wait failed")?;
    if !status.success() || !contains(b"imported: ") {
        return Err("terminal import did not report success");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn wait_for_hidden_input(script: u32) -> Result<(), &'static str> {
    // script starts with echo enabled. The prompt can precede the reader's mode
    // change, so inspect the exec'd CLI's slave before sending any key bytes.
    let children = fs::read_to_string(format!("/proc/{script}/task/{script}/children"))
        .map_err(|_| "cannot inspect script child")?;
    let pid = children
        .trim()
        .parse::<u32>()
        .map_err(|_| "expected one script child")?;
    let tty = format!("/proc/{pid}/fd/0");
    for _ in 0..32 {
        let mode = Command::new("stty")
            .args(["-F", &tty, "-a"])
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|_| "cannot launch stty")?;
        if !mode.status.success() {
            return Err("cannot inspect terminal mode");
        }
        if String::from_utf8_lossy(&mode.stdout)
            .split_ascii_whitespace()
            .any(|flag| flag.trim_end_matches(';') == "-echo")
        {
            return Ok(());
        }
    }
    Err("terminal echo remained enabled")
}

pub(super) async fn rejection_scenario(
    temp: &Temp,
    processes: &mut Processes,
    wrong_pin: bool,
) -> Result<(), String> {
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let target_addr = target.local_addr().map_err(|error| error.to_string())?;
    let server = Identity::from_seed([0x31; 32]);
    let client = Identity::from_seed([0x72; 32]);
    let server_key = hex(&server.public_key_bytes());
    let client_key = hex(&client.public_key_bytes());
    let pinned_key = if wrong_pin {
        hex(&Identity::from_seed([0x44; 32]).public_key_bytes())
    } else {
        server_key.clone()
    };
    key_file(&temp.0.join("server.key"), [0x31; 32]).map_err(|error| error.to_string())?;
    key_file(&temp.0.join("client.key"), [0x72; 32]).map_err(|error| error.to_string())?;
    let allowlist = if wrong_pin {
        format!("{client_key}\n")
    } else {
        String::new()
    };
    fs::write(temp.0.join("allowed.txt"), allowlist).map_err(|error| error.to_string())?;
    let server_config = temp.0.join("server.ktav");
    let client_config = temp.0.join("client.ktav");
    fs::write(&server_config, format!("target: {target_addr}\nbind: 127.0.0.1:0\nkey_file:: server.key\nallowlist_path:: allowed.txt\nfallback: signal\n")).map_err(|error| error.to_string())?;
    let server_exe = std::env::var("SHAAR_SERVER_EXE").map_err(|error| error.to_string())?;
    let client_exe = std::env::var("SHAAR_CLIENT_EXE").map_err(|error| error.to_string())?;
    let server_index = processes.spawn(Role::Server, &server_exe, &server_config, &temp.0)?;
    let line = ready_line(&mut processes.0[server_index].stdout).await?;
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() != 2
        || !fields[0].starts_with("bound=")
        || fields[1] != format!("public_key={server_key}")
    {
        return Err("invalid server readiness output".into());
    }
    let bound: SocketAddr = fields[0]
        .trim_start_matches("bound=")
        .parse()
        .map_err(|error: std::net::AddrParseError| error.to_string())?;
    if !bound.ip().is_loopback() || bound.port() == 0 {
        return Err("unexpected server bind address".into());
    }
    let direct_address = SocketAddr::from(([127, 0, 0, 1], bound.port()));
    fs::write(&client_config, format!("server: {pinned_key}\nserver_address: {direct_address}\nlisten: 127.0.0.1:0\nkey_file:: client.key\nfallback: signal\n")).map_err(|error| error.to_string())?;
    let client_index = processes.spawn(Role::Client, &client_exe, &client_config, &temp.0)?;
    let line = ready_line(&mut processes.0[client_index].stdout).await?;
    let client_addr: SocketAddr = line
        .trim()
        .strip_prefix("listening=")
        .ok_or("invalid client readiness output")?
        .parse()
        .map_err(|error: std::net::AddrParseError| error.to_string())?;
    if !client_addr.ip().is_loopback() || client_addr.port() == 0 {
        return Err("unexpected client bind address".into());
    }
    let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(client_addr))
        .await
        .map_err(|_| "client connect deadline")?
        .map_err(|error| error.to_string())?;
    stream
        .write_all(REQUEST)
        .await
        .map_err(|error| error.to_string())?;
    let mut byte = [0; 1];
    tokio::select! {
        biased;
        accepted = target.accept() => match accepted {
            Ok(_) => return Err("rejected peer reached target".into()),
            Err(error) => return Err(error.to_string()),
        },
        terminal = stream.read(&mut byte) => match terminal {
            Ok(0) => {},
            Ok(_) => return Err("rejected peer received application bytes".into()),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {},
            Err(error) => return Err(format!("client terminal read failed: {error}")),
        },
    }
    for index in [server_index, client_index] {
        if processes.0[index]
            .child
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err("process exited before rejection was observed".into());
        }
    }
    processes.0[server_index]
        .child
        .start_kill()
        .map_err(|error| error.to_string())?;
    timeout(CLEANUP_TIMEOUT, processes.0[server_index].child.wait())
        .await
        .map_err(|_| "server reap deadline")?
        .map_err(|error| error.to_string())?;
    let target = target.into_std().map_err(|error| error.to_string())?;
    match target.accept() {
        Ok(_) => Err("rejected peer reached target before server exit".into()),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}
