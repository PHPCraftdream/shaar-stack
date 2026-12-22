#![forbid(unsafe_code)]
//! CI probe of one `Peer` process for the controlled network, on the public SDK only; not a
//! product.
//!
//! `shaar-peer-probe <server.ktav>` starts a [`Peer`] over that Server configuration and reads
//! one command per line on standard input: `DIAL <key> <request-hex>`, `ALLOW <key>` or `STOP`.
//! `DIAL` and `ALLOW` answer one result line on standard output; `STOP` and the end of the input
//! stop the Peer and end the process. The SDK's operator lines go to standard error. A result
//! carries no key, address or error text.

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use shaar::network::ForwardError;
use shaar::{Peer, PeerError, PeerKey, PeerTarget, SdkError, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// The longest command line, without its newline.
const MAX_LINE: usize = 1024;
/// The most bytes of one request and of one reply.
const MAX_PAYLOAD: usize = 256;
/// One bound over the lookup, the open and the exchange of one `DIAL`.
const DIAL_BOUND: Duration = Duration::from_secs(40);

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Dial { key: PeerKey, request: Vec<u8> },
    Allow(PeerKey),
    Stop,
}

/// The next command, `None` at the end of the input, or why the input is refused.
type Input = Result<Option<Command>, &'static str>;

fn nibble(digit: u8) -> Option<u8> {
    char::from(digit).to_digit(16).map(|value| value as u8)
}

/// `1..=MAX_PAYLOAD` bytes written as hex.
fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.as_bytes();
    if text.is_empty() || !text.len().is_multiple_of(2) || text.len() > 2 * MAX_PAYLOAD {
        return None;
    }
    let (pairs, _) = text.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[high, low]| Some((nibble(high)? << 4) | nibble(low)?))
        .collect()
}

/// A key written as exactly 64 hex digits.
fn key(word: &str) -> Option<PeerKey> {
    (word.len() == 64).then(|| word.parse().ok()).flatten()
}

fn parse(line: &str) -> Option<Command> {
    let mut words = line.split(' ');
    let command = match words.next()? {
        "DIAL" => Command::Dial {
            key: key(words.next()?)?,
            request: unhex(words.next()?)?,
        },
        "ALLOW" => Command::Allow(key(words.next()?)?),
        "STOP" => Command::Stop,
        _ => return None,
    };
    words.next().is_none().then_some(command)
}

/// Reads one newline-terminated command into the reused `line`.
fn read_command(input: &mut impl BufRead, line: &mut Vec<u8>) -> Input {
    line.clear();
    let read = Read::take(input, MAX_LINE as u64 + 1)
        .read_until(b'\n', line)
        .map_err(|_| "input")?;
    if read == 0 {
        return Ok(None);
    }
    // Over-long, or cut before its newline.
    if line.pop() != Some(b'\n') {
        return Err("line");
    }
    std::str::from_utf8(line)
        .ok()
        .and_then(parse)
        .map(Some)
        .ok_or("command")
}

/// Feeds the commands of `input` to the loop until the first one that ends it.
fn read_input(mut input: impl BufRead, send: &mpsc::Sender<Input>) {
    let mut line = Vec::with_capacity(MAX_LINE + 1);
    loop {
        let next = read_command(&mut input, &mut line);
        let more = matches!(next, Ok(Some(Command::Dial { .. } | Command::Allow(_))));
        if send.blocking_send(next).is_err() || !more {
            return;
        }
    }
}

/// The closed error token of a failure; no upstream text.
fn class(error: &SdkError) -> &'static str {
    match error {
        SdkError::Forward(ForwardError::AccessDenied) => "stream:access-denied",
        SdkError::Forward(ForwardError::Deadline) => "stream:deadline",
        SdkError::Forward(ForwardError::PathUnavailable) => "stream:path-unavailable",
        SdkError::Forward(_) => "stream:other",
        SdkError::Peer(PeerError::NotFound) => "lookup:not-found",
        SdkError::Peer(PeerError::LookupFailed) => "lookup:failed",
        SdkError::Peer(_) => "peer",
        SdkError::Config(_) => "config",
        SdkError::Startup(_) => "startup",
        SdkError::Closed => "closed",
        _ => "other",
    }
}

/// Opens a stream by key, sends `request`, half-closes and reads the reply to its end.
/// cancel-safe: NO — the bound abandons the open or the exchange.
async fn dial(
    peer: &Peer,
    key: PeerKey,
    request: &[u8],
) -> Result<(&'static str, Vec<u8>), &'static str> {
    let exchange = async {
        let opened = peer
            .connect(PeerTarget::by_key(key))
            .await
            .map_err(|error| class(&error))?;
        let path = opened.path().as_str();
        let mut stream = opened.into_stream();
        stream.write_all(request).await.map_err(|_| "io")?;
        stream.shutdown().await.map_err(|_| "io")?;
        let mut reply = Vec::with_capacity(MAX_PAYLOAD + 1);
        stream
            .take(MAX_PAYLOAD as u64 + 1)
            .read_to_end(&mut reply)
            .await
            .map_err(|_| "io")?;
        if reply.len() > MAX_PAYLOAD {
            return Err("reply-too-long");
        }
        Ok::<_, &'static str>((path, reply))
    };
    tokio::time::timeout(DIAL_BOUND, exchange)
        .await
        .unwrap_or(Err("bound"))
}

fn dial_line(outcome: Result<(&'static str, Vec<u8>), &'static str>) -> String {
    match outcome {
        Ok((path, reply)) => {
            let hex: String = reply.iter().map(|byte| format!("{byte:02x}")).collect();
            format!(r#"{{"op":"dial","ok":true,"path":"{path}","reply_hex":"{hex}"}}"#)
        }
        Err(error) => format!(r#"{{"op":"dial","ok":false,"error":"{error}"}}"#),
    }
}

fn allow_line(allowed: bool) -> &'static str {
    if allowed {
        r#"{"op":"allow","ok":true}"#
    } else {
        r#"{"op":"allow","ok":false,"error":"access"}"#
    }
}

fn emit(out: &mut impl Write, label: &str, body: &str) -> Result<(), &'static str> {
    writeln!(out, "{label} {body}")
        .and_then(|()| out.flush())
        .map_err(|_| "output")
}

/// Answers the commands in order until `STOP` or the end of the input.
async fn serve(
    peer: &Peer,
    mut commands: mpsc::Receiver<Input>,
    out: &mut impl Write,
) -> Result<(), &'static str> {
    while let Some(input) = commands.recv().await {
        let result = match input? {
            None | Some(Command::Stop) => return Ok(()),
            Some(Command::Dial { key, request }) => dial_line(dial(peer, key, &request).await),
            Some(Command::Allow(key)) => {
                allow_line(peer.server_control().allow_key(key).is_ok()).to_owned()
            }
        };
        emit(out, "SHAAR_NAT_RESULT", &result)?;
    }
    Err("input")
}

/// cancel-safe: NO — the controller owns this process and verifies its bounded end.
async fn run(config: OsString) -> Result<(), &'static str> {
    let server = Server::from_config_file(config)
        .await
        .map_err(|error| class(&error))?;
    let mut peer = Peer::start(server).await.map_err(|error| class(&error))?;
    let (send, commands) = mpsc::channel(1);
    // Standard input blocks, so it has a thread of its own.
    std::thread::spawn(move || read_input(std::io::stdin().lock(), &send));
    let mut out = std::io::stdout();
    let ready = format!(r#"{{"role":"peer-probe","pid":{}}}"#, std::process::id());
    let served = match emit(&mut out, "SHAAR_NAT_READY", &ready) {
        Ok(()) => serve(&peer, commands, &mut out).await,
        Err(error) => Err(error),
    };
    peer.request_stop();
    let stopped = peer.wait().await.map_err(|error| class(&error));
    served.and(stopped)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut arguments = std::env::args_os().skip(1);
    let outcome = match (arguments.next(), arguments.next()) {
        (Some(config), None) => run(config).await,
        _ => Err("usage"),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(stage) => {
            eprintln!("shaar-peer-probe: {stage}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use shaar::identity::Identity;
    use shaar::{AllowList, ServiceStream};

    use super::*;

    fn test_key(seed: u8) -> PeerKey {
        PeerKey::of(&Identity::from_seed([seed; 32]))
    }

    #[test]
    fn each_command_parses_and_nothing_else_does() {
        let (hex, other) = (test_key(1).to_string(), test_key(1));
        assert_eq!(
            parse(&format!("DIAL {hex} 00ff10")),
            Some(Command::Dial {
                key: other,
                request: vec![0, 255, 16],
            })
        );
        assert_eq!(parse(&format!("ALLOW {hex}")), Some(Command::Allow(other)));
        assert_eq!(parse("STOP"), Some(Command::Stop));
        let longest = "ab".repeat(MAX_PAYLOAD);
        assert!(parse(&format!("DIAL {hex} {longest}")).is_some());
        for line in [
            String::new(),
            "stop".to_owned(),
            "STOP now".to_owned(),
            "STOP ".to_owned(),
            "ALLOW".to_owned(),
            "ALLOW abcd".to_owned(),
            format!("ALLOW {}", "g".repeat(64)),
            format!("ALLOW {hex} {hex}"),
            format!("DIAL {hex}"),
            format!("DIAL {hex} "),
            format!("DIAL {hex} 0"),
            format!("DIAL {hex} zz"),
            format!("DIAL  {hex} 00"),
            format!("DIAL {hex} {longest}ab"),
        ] {
            assert_eq!(parse(&line), None, "{line:?}");
        }
    }

    #[test]
    fn the_input_is_bounded_and_every_line_must_be_terminated() {
        let mut line = Vec::new();
        let mut input: &[u8] = b"STOP\n";
        assert_eq!(read_command(&mut input, &mut line), Ok(Some(Command::Stop)));
        assert_eq!(read_command(&mut input, &mut line), Ok(None));
        let over = [vec![b'A'; MAX_LINE + 1], b"\n".to_vec()].concat();
        for (bytes, refusal) in [
            (b"STOP".as_slice(), "line"),
            (over.as_slice(), "line"),
            (b"NOPE\n".as_slice(), "command"),
            (b"\xff\n".as_slice(), "command"),
        ] {
            let mut input = bytes;
            assert_eq!(read_command(&mut input, &mut line), Err(refusal));
        }
    }

    #[test]
    fn the_reader_ends_at_the_first_command_that_ends_the_loop() {
        let allow = format!("ALLOW {}\n", test_key(1));
        for (tail, last) in [
            ("STOP\n", Ok(Some(Command::Stop))),
            ("", Ok(None)),
            ("NOPE\n", Err("command")),
        ] {
            let text = format!("{allow}{tail}");
            let (send, mut commands) = mpsc::channel(4);
            read_input(text.as_bytes(), &send);
            drop(send);
            assert_eq!(
                commands.try_recv(),
                Ok(Ok(Some(Command::Allow(test_key(1)))))
            );
            assert_eq!(commands.try_recv(), Ok(last));
            assert!(commands.try_recv().is_err());
        }
    }

    #[test]
    fn results_are_closed_lines_without_keys_or_error_text() {
        assert_eq!(
            dial_line(Ok(("native", vec![0, 255]))),
            r#"{"op":"dial","ok":true,"path":"native","reply_hex":"00ff"}"#
        );
        assert_eq!(
            dial_line(Err("stream:deadline")),
            r#"{"op":"dial","ok":false,"error":"stream:deadline"}"#
        );
        for (error, token) in [
            (SdkError::Forward(ForwardError::Deadline), "stream:deadline"),
            (
                SdkError::Forward(ForwardError::PathUnavailable),
                "stream:path-unavailable",
            ),
            (
                SdkError::Forward(ForwardError::AccessDenied),
                "stream:access-denied",
            ),
            (SdkError::Forward(ForwardError::Protocol), "stream:other"),
            (SdkError::Peer(PeerError::NotFound), "lookup:not-found"),
            (SdkError::Peer(PeerError::LookupFailed), "lookup:failed"),
            (SdkError::Peer(PeerError::NotComposed), "peer"),
            (SdkError::Closed, "closed"),
        ] {
            assert_eq!(class(&error), token);
        }
    }

    #[tokio::test]
    async fn the_loop_answers_each_command_over_a_started_peer_and_ends_at_stop() {
        let (own, friend) = (test_key(0x61), test_key(0x62));
        let server = Server::builder(Identity::from_seed([0x61; 32]))
            .allow(AllowList::new([friend]).expect("one key"))
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .handler(|_: PeerKey, _: ServiceStream| async {})
            .build()
            .expect("a Direct Server");
        let mut peer = Peer::start(server).await.expect("a started Peer");
        let (send, commands) = mpsc::channel(4);
        for command in [
            Command::Allow(friend),
            Command::Allow(own),
            // A Direct Peer has no lookup, so a dial by key is refused without a network.
            Command::Dial {
                key: friend,
                request: vec![1],
            },
            Command::Stop,
        ] {
            send.try_send(Ok(Some(command))).expect("a free place");
        }
        let mut out = Vec::new();
        assert_eq!(serve(&peer, commands, &mut out).await, Ok(()));
        let lines = String::from_utf8(out).expect("text");
        assert_eq!(
            lines.lines().collect::<Vec<_>>(),
            [
                r#"SHAAR_NAT_RESULT {"op":"allow","ok":true}"#,
                r#"SHAAR_NAT_RESULT {"op":"allow","ok":false,"error":"access"}"#,
                r#"SHAAR_NAT_RESULT {"op":"dial","ok":false,"error":"peer"}"#,
            ]
        );
        // A refused input and an input that just goes away are both failures.
        let (send, commands) = mpsc::channel(1);
        send.try_send(Err("command")).expect("a free place");
        assert_eq!(
            serve(&peer, commands, &mut Vec::new()).await,
            Err("command")
        );
        let (send, commands) = mpsc::channel(1);
        drop(send);
        assert_eq!(serve(&peer, commands, &mut Vec::new()).await, Err("input"));
        peer.request_stop();
        peer.wait().await.expect("a joined stop");
    }

    #[tokio::test]
    async fn an_unreadable_configuration_is_refused_before_anything_starts() {
        let missing = OsString::from("shaar-peer-probe-no-such-config.ktav");
        assert_eq!(run(missing).await, Err("config"));
    }
}
