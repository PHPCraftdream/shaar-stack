//! Timed lines for the punch and trial messages of one signaling link, so that the logs of the two
//! ends can be paired by the round (the epoch already on the wire). Only fixed tokens, counts and
//! times: never addresses, ports, keys or trial tokens.

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::time::Instant;

use super::emit;
use crate::network::signaling::{punch, spray};

/// Lines per round for each message and direction: the first copies only. One side of a link
/// (the offering or the answering one) has four such slots, so a round gives it at most 12 lines.
const COPIES: u8 = 3;
/// A side takes a new round no sooner than this, so a peer cannot renew the budget at will.
const ROUND_GAP: Duration = Duration::from_millis(500);
/// A round held this long is over: a new run of the peer counts its rounds from 1 again, on a
/// link that lives on.
const ROUND_TTL: Duration = Duration::from_secs(30);

/// Numbers the links of this process, to tell their lines apart without naming the peer.
static LINKS: AtomicU32 = AtomicU32::new(1);

/// What carries the messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Via {
    Ygg,
    Carrier,
}

impl Via {
    const fn token(self) -> &'static str {
        match self {
            Self::Ygg => "ygg",
            Self::Carrier => "carrier",
        }
    }
}

/// The budget of one round of one side.
#[derive(Clone, Copy)]
struct Round {
    epoch: u32,
    opened: Instant,
    /// Indexed by punch or trial, then Offer or Answer (each has one direction per side).
    used: [u8; 4],
}

#[derive(Default)]
struct State {
    /// Whether the line that names the start was written.
    named: bool,
    /// The offering side (Offer out, Answer in) and the answering side, each with its newest round
    /// and the one before, so that a late message of the previous round is still logged.
    rounds: [[Option<Round>; 2]; 2],
}

/// One admitted line, without its outcome.
struct Entry {
    role: &'static str,
    message: &'static str,
    direction: &'static str,
    round: u32,
    copy: u8,
    t_ms: u128,
    start: Option<String>,
}

/// The log of one link; clones share its start and budget.
#[derive(Clone)]
pub(crate) struct SignalLog {
    via: Via,
    link: u32,
    started: Instant,
    unix_ms: u128,
    /// Held for the bookkeeping alone, never across an await or a sink call.
    state: Arc<Mutex<State>>,
}

impl SignalLog {
    /// The start of the log is now: the moment the link is set up.
    pub(crate) fn new(via: Via) -> Self {
        Self {
            via,
            link: LINKS.fetch_add(1, Ordering::Relaxed),
            started: Instant::now(),
            unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_millis()),
            state: Arc::default(),
        }
    }

    /// One datagram that arrived; anything but a punch or trial Offer or Answer is not logged.
    pub(crate) fn received(&self, bytes: &[u8]) {
        if let Some(mut entry) = self.admit(bytes, false) {
            self.write(&mut entry, "");
        }
    }

    /// One datagram about to be sent. The line is written by [`Sending::done`], or with
    /// `result=cancelled` when the send is dropped before it ends.
    pub(crate) fn sending(&self, bytes: &[u8]) -> Sending<'_> {
        Sending {
            log: self,
            began: Instant::now(),
            entry: self.admit(bytes, true),
        }
    }

    fn admit(&self, bytes: &[u8], out: bool) -> Option<Entry> {
        let (trial, offer, epoch) = classify(bytes)?;
        let offering = offer == out;
        let slot = usize::from(trial) * 2 + usize::from(!offer);
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let held = &mut state.rounds[usize::from(!offering)];
        let live =
            |round: Round| round.epoch == epoch && now.duration_since(round.opened) < ROUND_TTL;
        let at = match held.iter().position(|round| round.is_some_and(live)) {
            Some(at) => at,
            None => {
                if held[0].is_some_and(|round| now.duration_since(round.opened) < ROUND_GAP) {
                    return None;
                }
                let next = Round {
                    epoch,
                    opened: now,
                    used: [0; 4],
                };
                *held = [Some(next), held[0]];
                0
            }
        };
        let round = held[at].as_mut()?;
        if round.used[slot] >= COPIES {
            return None;
        }
        round.used[slot] += 1;
        let copy = round.used[slot];
        let start = (!std::mem::replace(&mut state.named, true)).then(|| {
            format!(
                "shaar: signal via={} link={} start=link unix_ms={}",
                self.via.token(),
                self.link,
                self.unix_ms
            )
        });
        Some(Entry {
            role: if offering { "client" } else { "server" },
            message: match (trial, offer) {
                (false, true) => "punch-offer",
                (false, false) => "punch-answer",
                (true, true) => "spray-offer",
                (true, false) => "spray-answer",
            },
            direction: if out { "out" } else { "in" },
            round: epoch,
            copy,
            t_ms: now.duration_since(self.started).as_millis(),
            start,
        })
    }

    fn write(&self, entry: &mut Entry, outcome: &str) {
        if let Some(start) = entry.start.take() {
            emit(start);
        }
        emit(format!(
            "shaar: {} signal via={} link={} msg={} dir={} round={} copy={} t_ms={}{outcome}",
            entry.role,
            self.via.token(),
            self.link,
            entry.message,
            entry.direction,
            entry.round,
            entry.copy,
            entry.t_ms,
        ));
    }
}

/// (trial, Offer, epoch) of a message that is logged.
fn classify(bytes: &[u8]) -> Option<(bool, bool, u32)> {
    if let Some(message) = spray::decode(bytes) {
        return match message.kind {
            spray::Kind::Offer => Some((true, true, message.epoch)),
            spray::Kind::Answer => Some((true, false, message.epoch)),
            spray::Kind::Hit => None,
        };
    }
    let message = punch::decode(bytes)?;
    Some((false, message.kind == punch::Kind::Offer, message.epoch))
}

/// A send in progress.
pub(crate) struct Sending<'a> {
    log: &'a SignalLog,
    began: Instant,
    entry: Option<Entry>,
}

impl Sending<'_> {
    /// `result` is a fixed token: how the transport took the datagram.
    pub(crate) fn done(mut self, result: &'static str) {
        self.finish(result);
    }

    fn finish(&mut self, result: &'static str) {
        if let Some(mut entry) = self.entry.take() {
            let took = self.began.elapsed().as_millis();
            self.log
                .write(&mut entry, &format!(" result={result} took_ms={took}"));
        }
    }
}

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        self.finish("cancelled");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::observe::{SinkHandle, install_sink};
    use std::io::{Read as _, Write as _};

    #[test]
    fn a_closed_stderr_child_does_not_panic_when_emitting() {
        const ENV: &str = "SHAAR_EMIT_CLOSED_STDERR_CHILD";
        const DONE: &str = "CLOSED_STDERR_EMIT_COMPLETED";
        const TEST: &str = "network::forwarding::observe::trace::signal::tests::a_closed_stderr_child_does_not_panic_when_emitting";
        use std::process::{Command, Stdio};

        if std::env::var_os(ENV).is_some() {
            let mut stdin = std::io::stdin();
            let mut marker = [0; 3];
            stdin.read_exact(&mut marker).unwrap();
            assert_eq!(&marker, b"go\n");
            super::super::emit_str("closed-stderr regression marker");
            println!("{DONE}");
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(ENV, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stderr.take().unwrap());
        child.stdin.take().unwrap().write_all(b"go\n").unwrap();
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert!(
            stdout.contains(DONE),
            "child omitted post-emit marker: {stdout}"
        );
    }

    fn punch_bytes(kind: punch::Kind, epoch: u32) -> Vec<u8> {
        punch::encode(&punch::PunchMessage {
            kind,
            epoch,
            candidates: vec!["203.0.113.77:45678".parse().unwrap()],
        })
        .unwrap()
    }

    fn trial_bytes(kind: spray::Kind, epoch: u32) -> Vec<u8> {
        spray::encode(&spray::SprayMessage {
            kind,
            epoch,
            token: [0xAB; spray::TOKEN_LEN],
            role: spray::Role::Easy,
            address: "203.0.113.77:45678".parse().unwrap(),
            planned: 100,
        })
        .unwrap()
    }

    fn capture() -> Arc<Mutex<Vec<String>>> {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        install_sink(Some(SinkHandle::new(move |line: &str| {
            sink.lock().unwrap().push(line.to_owned());
        })));
        lines
    }

    #[tokio::test(start_paused = true)]
    async fn the_lines_name_the_start_and_carry_nothing_of_the_message() {
        let lines = capture();
        let log = SignalLog::new(Via::Ygg);
        let link = log.link;
        tokio::time::advance(Duration::from_millis(40)).await;
        let sending = log.sending(&punch_bytes(punch::Kind::Offer, 7));
        tokio::time::advance(Duration::from_millis(3)).await;
        sending.done("refused");
        log.received(&punch_bytes(punch::Kind::Answer, 7));
        log.received(&trial_bytes(spray::Kind::Offer, 9));
        drop(log.sending(&trial_bytes(spray::Kind::Answer, 9)));
        log.received(&trial_bytes(spray::Kind::Hit, 9));
        log.received(b"not a message");
        install_sink(None);

        let lines = lines.lock().unwrap();
        let start = format!("shaar: signal via=ygg link={link} start=link unix_ms=");
        let unix_ms = lines[0].strip_prefix(&start).expect("the start line");
        assert!(
            unix_ms.bytes().all(|byte| byte.is_ascii_digit()),
            "{unix_ms}"
        );
        let client = format!("shaar: client signal via=ygg link={link}");
        let server = format!("shaar: server signal via=ygg link={link}");
        assert_eq!(
            lines[1..],
            [
                format!(
                    "{client} msg=punch-offer dir=out round=7 copy=1 t_ms=40 result=refused took_ms=3"
                ),
                format!("{client} msg=punch-answer dir=in round=7 copy=1 t_ms=43"),
                format!("{server} msg=spray-offer dir=in round=9 copy=1 t_ms=43"),
                format!(
                    "{server} msg=spray-answer dir=out round=9 copy=1 t_ms=43 result=cancelled took_ms=0"
                ),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_round_is_bounded_and_cannot_be_renewed_at_will() {
        let lines = capture();
        let log = SignalLog::new(Via::Carrier);
        let all = |epoch: u32| {
            for _ in 0..10 {
                log.sending(&punch_bytes(punch::Kind::Offer, epoch))
                    .done("sent");
                log.received(&punch_bytes(punch::Kind::Answer, epoch));
                log.sending(&trial_bytes(spray::Kind::Offer, epoch))
                    .done("sent");
                log.received(&trial_bytes(spray::Kind::Answer, epoch));
            }
        };
        let count = || lines.lock().unwrap().len();
        all(1);
        assert_eq!(count(), 1 + 12, "the start line and one full round");
        all(2);
        assert_eq!(count(), 1 + 12, "another round at once is not logged");
        tokio::time::advance(ROUND_GAP).await;
        all(2);
        assert_eq!(count(), 1 + 24);
        log.received(&punch_bytes(punch::Kind::Answer, 1));
        assert_eq!(count(), 1 + 24, "the previous round keeps its spent budget");
        tokio::time::advance(ROUND_GAP).await;
        log.sending(&punch_bytes(punch::Kind::Offer, 3))
            .done("sent");
        tokio::time::advance(ROUND_GAP).await;
        log.sending(&punch_bytes(punch::Kind::Offer, 4))
            .done("sent");
        log.received(&punch_bytes(punch::Kind::Answer, 3));
        assert_eq!(
            count(),
            1 + 27,
            "a late answer of the previous round is logged"
        );
        // A held number after a long time is a new run of the peer, with all its lines: the
        // old round had one copy of its Offer spent.
        tokio::time::advance(ROUND_TTL).await;
        all(4);
        assert_eq!(count(), 1 + 39);
        install_sink(None);
    }
}
