//! The outer address that a connected device of the owner sees for our QUIC socket: when it is
//! asked for, how long it is kept, and what the punch candidates take from it.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::SharedResources;
use crate::config::address_scope::{beside, is_public_ip, is_public_ipv4};
use crate::identity::PeerKey;
use crate::network::signaling::punch;
use crate::network::{NetworkError, home_address};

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

    /// The candidates that an Offer over the socket bound to `local` names. Before the outer
    /// address is known the one toward the router goes alone: a peer in the same network then
    /// sends to it and opens its own firewall, and a later round names the rest.
    pub(crate) fn punch_candidates(&self, local: SocketAddr) -> Vec<SocketAddr> {
        let mut candidates = self.known_candidates(local);
        push_home(&mut candidates, local, own_home(local));
        candidates
    }

    /// The candidates of the Answer to an Offer that named `offered`. An exchange takes one
    /// Answer, so the address toward the router goes alone only where it can be reached: to a
    /// peer in the same network, or when it is public. Any other peer hears nothing and asks
    /// again until the outer address is known.
    pub(crate) fn answer_candidates(
        &self,
        local: SocketAddr,
        offered: &[SocketAddr],
    ) -> Vec<SocketAddr> {
        let mut candidates = self.known_candidates(local);
        let home = own_home(local).filter(|home| {
            !candidates.is_empty()
                || is_public_ipv4(*home)
                || offered.iter().any(|address| beside(address, *home))
        });
        push_home(&mut candidates, local, home);
        candidates
    }

    /// The outer and the bound address. The answer of a device adds its port only when the vote
    /// of the DHT or the hint names the same address, so a false answer can name another port of
    /// our own address and nothing else.
    fn known_candidates(&self, local: SocketAddr) -> Vec<SocketAddr> {
        let reflexive = self.punch_address();
        let mut candidates = punch::local_candidates(local, reflexive);
        if let Some(seen) = self.outer_address().and_then(|outer| outer.seen())
            && reflexive.is_some_and(|ip| ip.to_canonical() == seen.ip())
            && candidates.len() < punch::MAX_CANDIDATES
            && !candidates.contains(&seen)
        {
            candidates.push(seen);
        }
        candidates
    }
}

/// The address of this host toward its router, as the punch over the socket at `local` knows it.
fn own_home(local: SocketAddr) -> Option<Ipv4Addr> {
    #[cfg(test)]
    if hidden_home::is(local.port()) {
        return None;
    }
    #[cfg(not(test))]
    let _ = local;
    home_address()
}

/// Test seam: two devices of one case share a machine, so they meet at its home address. A case
/// whose direct path must stay closed hides that address from the one that dials.
#[cfg(test)]
pub(crate) mod hidden_home {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use crate::identity::{Identity, PeerKey};

    static HIDDEN: Mutex<(Vec<PeerKey>, Vec<u16>)> = Mutex::new((Vec::new(), Vec::new()));

    fn hidden() -> MutexGuard<'static, (Vec<PeerKey>, Vec<u16>)> {
        HIDDEN.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every endpoint that `key` binds later does not know its home address.
    pub(crate) fn hide(key: PeerKey) {
        hidden().0.push(key);
    }

    /// The endpoint bound to `port` knows it again.
    pub(crate) fn show(port: u16) {
        hidden().1.retain(|hidden| *hidden != port);
    }

    /// `identity` took `port`, which an endpoint of another case may have held before.
    pub(crate) fn bound(identity: &Identity, port: u16) {
        show(port);
        let mut hidden = hidden();
        if hidden.0.contains(&PeerKey::of(identity)) {
            hidden.1.push(port);
        }
    }

    pub(super) fn is(port: u16) -> bool {
        hidden().1.contains(&port)
    }
}

/// Adds the address of this host toward its router for a socket on all addresses. Two devices
/// behind one router reach each other only by these, and a firewall that closes unsolicited
/// packets opens to one that this side has just sent to.
fn push_home(candidates: &mut Vec<SocketAddr>, local: SocketAddr, home: Option<Ipv4Addr>) {
    if let Some(home) = home
        && local.ip().is_unspecified()
        && candidates.len() < punch::MAX_CANDIDATES
    {
        let home = SocketAddr::new(home.into(), local.port());
        if punch::candidate_allowed(home) && !candidates.contains(&home) {
            candidates.push(home);
        }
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
