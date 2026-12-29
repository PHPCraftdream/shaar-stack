//! The outer address that a connected device of the owner sees for our QUIC socket: when it is
//! asked for, how long it is kept, and what the punch candidates take from it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::SharedResources;
use crate::config::address_scope::is_public_ip;
use crate::identity::PeerKey;
use crate::network::NetworkError;
use crate::network::signaling::punch;

/// The shortest time between two questions to one key.
const ASK_PAUSE: Duration = Duration::from_secs(60);
/// The pause after a refusal: an older Server refuses the unknown question as it refuses every
/// malformed one, and a busy one closes with the same code.
const REFUSED_PAUSE: Duration = Duration::from_secs(3600);
/// How many keys the schedule remembers.
const MAX_ASKED: usize = 32;

/// The last answer and the schedule of the questions of one composition, shared by its dialers:
/// a rebuilt lane keeps both.
#[derive(Clone, Default)]
pub(crate) struct OuterAddress(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// Counts the network changes: an answer from before one is dropped.
    generation: u64,
    seen: Option<SocketAddr>,
    asked: Vec<Asked>,
}

struct Asked {
    peer: PeerKey,
    busy: bool,
    /// No question to this key before it.
    next: Instant,
}

impl OuterAddress {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The question to `peer`, when one is due: none is under way and its pause is over. A full
    /// schedule gives up an entry whose pause is over; without one nothing is asked.
    pub(crate) fn ask(&self, peer: PeerKey) -> Option<Question> {
        let now = Instant::now();
        let mut state = self.state();
        let next = now + ASK_PAUSE;
        if let Some(asked) = state.asked.iter_mut().find(|asked| asked.peer == peer) {
            if asked.busy || now < asked.next {
                return None;
            }
            (asked.busy, asked.next) = (true, next);
        } else {
            if state.asked.len() >= MAX_ASKED {
                let over = |asked: &Asked| !asked.busy && now >= asked.next;
                let free = state.asked.iter().position(over)?;
                state.asked.swap_remove(free);
            }
            let busy = true;
            state.asked.push(Asked { peer, busy, next });
        }
        Some(Question {
            owner: self.clone(),
            peer,
            generation: state.generation,
        })
    }

    /// Forgets the answer after a network change, and any answer still under way.
    pub(crate) fn network_changed(&self) {
        let mut state = self.state();
        state.generation = state.generation.wrapping_add(1);
        state.seen = None;
    }

    pub(crate) fn seen(&self) -> Option<SocketAddr> {
        self.state().seen
    }
}

/// One question under way; dropping it lets the next one be asked after the pause.
pub(crate) struct Question {
    owner: OuterAddress,
    peer: PeerKey,
    generation: u64,
}

impl Question {
    /// Takes the answer: only a public address of the present network is kept.
    pub(crate) fn finish(self, answer: Result<SocketAddr, NetworkError>) {
        let mut state = self.owner.state();
        match answer {
            Ok(seen) => {
                let seen = SocketAddr::new(seen.ip().to_canonical(), seen.port());
                if state.generation == self.generation
                    && seen.port() != 0
                    && is_public_ip(seen.ip())
                {
                    state.seen = Some(seen);
                }
            }
            Err(NetworkError::Protocol) => {
                let asked = state.asked.iter_mut().find(|asked| asked.peer == self.peer);
                if let Some(asked) = asked {
                    asked.next = Instant::now() + REFUSED_PAUSE;
                }
            }
            Err(_) => {}
        }
    }
}

impl Drop for Question {
    fn drop(&mut self) {
        let mut state = self.owner.state();
        if let Some(asked) = state.asked.iter_mut().find(|asked| asked.peer == self.peer) {
            asked.busy = false;
        }
    }
}

impl SharedResources {
    /// The outer address of this composition; `None` before its maintenance runs and once closed.
    pub(crate) fn outer_address(&self) -> Option<OuterAddress> {
        let slot = super::slot_lock(&self.shared.slot);
        let maintenance = slot.resources.as_ref()?.maintenance.as_ref()?;
        Some(maintenance.outer.clone())
    }

    /// The candidates of one punch over the socket bound to `local`. The answer of a device adds
    /// its port only when the vote of the DHT or the hint names the same address, so a false
    /// answer can name another port of our own address and nothing else.
    pub(crate) fn punch_candidates(&self, local: SocketAddr) -> Vec<SocketAddr> {
        let reflexive = self.punch_address();
        let mut candidates = punch::local_candidates(local, reflexive);
        if let Some(seen) = self.outer_address().and_then(|outer| outer.seen())
            && reflexive.is_some_and(|ip| ip.to_canonical() == seen.ip())
            && candidates.len() < punch::MAX_CANDIDATES
            && !candidates.contains(&seen)
        {
            candidates.push(seen);
        }
        // Two devices behind one router reach each other only by these, and a firewall that
        // closes unsolicited packets opens to one that this side has just sent to. Alone it is
        // not offered: an exchange takes one answer, which would then miss the public address.
        if local.ip().is_unspecified()
            && !candidates.is_empty()
            && candidates.len() < punch::MAX_CANDIDATES
            && let Some(home) = home_address()
        {
            let home = SocketAddr::new(home.into(), local.port());
            if punch::candidate_allowed(home) && !candidates.contains(&home) {
                candidates.push(home);
            }
        }
        candidates
    }
}

/// The IPv4 address of this host toward its router: the source that the system picks for a
/// foreign address. The socket is only connected, so nothing is sent. Asked anew each time, it
/// follows a change of the network; `None` without a route.
pub(crate) fn home_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // TEST-NET-1: routed as any foreign address, owned by nobody.
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() && !ip.is_loopback() => Some(ip),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    fn key() -> PeerKey {
        PeerKey::of(&Identity::generate())
    }

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("a socket address")
    }

    fn answered(outer: &OuterAddress, answer: &str) {
        let question = outer.ask(key()).expect("a new key is asked");
        question.finish(Ok(address(answer)));
    }

    #[tokio::test(start_paused = true)]
    async fn one_key_is_asked_once_at_a_time_and_again_after_a_minute() {
        let outer = OuterAddress::default();
        let peer = key();
        let question = outer.ask(peer).expect("the first question");
        tokio::time::advance(2 * ASK_PAUSE).await;
        assert!(outer.ask(peer).is_none(), "one is under way");
        drop(question);
        let question = outer.ask(peer).expect("the first one ended");
        question.finish(Err(NetworkError::Deadline));
        tokio::time::advance(ASK_PAUSE - Duration::from_millis(1)).await;
        assert!(outer.ask(peer).is_none(), "less than a minute");
        assert!(outer.ask(key()).is_some(), "another key has its own pause");
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(outer.ask(peer).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_refuses_the_question_is_left_alone_for_an_hour() {
        let outer = OuterAddress::default();
        let peer = key();
        let question = outer.ask(peer).expect("the first question");
        question.finish(Err(NetworkError::Protocol));
        tokio::time::advance(REFUSED_PAUSE - Duration::from_secs(1)).await;
        assert!(outer.ask(peer).is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(outer.ask(peer).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_schedule_asks_a_new_key_only_when_a_pause_is_over() {
        let outer = OuterAddress::default();
        for _ in 0..MAX_ASKED {
            drop(outer.ask(key()).expect("a free entry"));
        }
        assert!(outer.ask(key()).is_none());
        tokio::time::advance(ASK_PAUSE).await;
        assert!(outer.ask(key()).is_some());
        assert_eq!(outer.state().asked.len(), MAX_ASKED);
    }

    #[test]
    fn only_a_public_address_with_a_port_is_kept() {
        let outer = OuterAddress::default();
        for refused in [
            "10.0.0.1:4000",
            "100.64.0.1:4000",
            "127.0.0.1:4000",
            "8.9.10.11:0",
        ] {
            answered(&outer, refused);
            assert_eq!(outer.seen(), None, "{refused}");
        }
        answered(&outer, "[::ffff:8.9.10.11]:4000");
        assert_eq!(outer.seen(), Some(address("8.9.10.11:4000")));
    }

    #[test]
    fn a_network_change_drops_the_answer_and_one_that_comes_late() {
        let outer = OuterAddress::default();
        answered(&outer, "8.9.10.11:4000");
        let late = outer.ask(key()).expect("a new key is asked");
        outer.network_changed();
        assert_eq!(outer.seen(), None);
        late.finish(Ok(address("8.9.10.11:4001")));
        assert_eq!(outer.seen(), None);
        answered(&outer, "8.9.10.11:4002");
        assert_eq!(outer.seen(), Some(address("8.9.10.11:4002")));
    }
}
