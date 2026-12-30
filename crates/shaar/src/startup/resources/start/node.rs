//! The states of the two listeners that make a Server a node of its owner.

use std::sync::Arc;

use tokio::sync::watch;

/// The state of one listener of a node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenerState {
    /// Not asked for.
    #[default]
    Off,
    /// It takes connections. Of several Yggdrasil listeners at least one does.
    Listening,
    /// Its address could not be bound; nothing tries again before the next start.
    BindFailed,
    /// It listened and has ended, by itself or with its Server.
    Ended,
}

/// The listeners of a Server beside its own endpoint, read through
/// [`ServerControl::node`](crate::ServerControl::node).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeStatus {
    /// The Yggdrasil listeners (`network.ygg.listen`).
    pub yggdrasil: ListenerState,
    /// The relay (`network.own_relay` or a [`RelayService`](crate::RelayService)).
    pub relay: ListenerState,
}

/// Where the parts of a Server write the states of its listeners.
#[derive(Clone, Default)]
pub(in crate::startup) struct NodeBoard(Arc<watch::Sender<NodeStatus>>);

impl NodeBoard {
    pub(in crate::startup) fn subscribe(&self) -> watch::Receiver<NodeStatus> {
        self.0.subscribe()
    }

    /// What the start of the Yggdrasil listeners came to; call it for a Server that has some.
    pub(in crate::startup) fn yggdrasil_started(&self, bound: bool) {
        self.0
            .send_modify(|node| node.yggdrasil = ListenerState::started(bound));
    }

    /// What the start of the relay came to. An end that was told before stands.
    pub(super) fn relay_started(&self, bound: bool) {
        self.0.send_modify(|node| {
            if node.relay != ListenerState::Ended {
                node.relay = ListenerState::started(bound);
            }
        });
    }

    pub(super) fn relay_ended(&self) {
        self.0.send_modify(|node| node.relay = ListenerState::Ended);
    }

    /// The Server is over, and with it what listened.
    pub(in crate::startup) fn ended(&self) {
        self.0.send_if_modified(|node| {
            let before = *node;
            for state in [&mut node.yggdrasil, &mut node.relay] {
                if *state == ListenerState::Listening {
                    *state = ListenerState::Ended;
                }
            }
            *node != before
        });
    }
}

impl ListenerState {
    fn started(bound: bool) -> Self {
        if bound {
            Self::Listening
        } else {
            Self::BindFailed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_end_stands_whatever_is_told_after_it_and_the_end_of_all_keeps_a_failure() {
        let board = NodeBoard::default();
        let seen = board.subscribe();
        board.relay_ended();
        board.relay_started(true);
        assert_eq!(seen.borrow().relay, ListenerState::Ended);

        let board = NodeBoard::default();
        let mut seen = board.subscribe();
        board.yggdrasil_started(false);
        board.relay_started(true);
        board.ended();
        let node = *seen.borrow_and_update();
        assert_eq!(node.yggdrasil, ListenerState::BindFailed);
        assert_eq!(node.relay, ListenerState::Ended);
        board.ended();
        assert!(!seen.has_changed().unwrap(), "nothing changed again");
    }
}
