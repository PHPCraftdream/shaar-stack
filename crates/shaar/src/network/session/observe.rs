//! Read-only, demand-driven observation of a live QUIC connection.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use iroh::endpoint::{Connection, WeakConnectionHandle};

use crate::path::StreamPath;

/// Failure to perform an explicit connection action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionActionError {
    /// The role that owns the connection has ended or was asked to stop.
    Ended,
    /// The role runs, and there is no connection to act on.
    NotConnected,
    /// The owner is currently performing another action.
    Busy,
    /// A native link is already connected.
    AlreadyDirect,
    /// Direct requests exceeded the spacing or rolling limit.
    RateLimited,
    /// The disconnect reason is invalid.
    InvalidReason,
    /// The requested payload path is not supported by this owner.
    UnsupportedPath,
}

/// Whether a view has a link now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionState {
    /// At least one link is open.
    Open,
    /// No link is open now; the role that owns the view still runs and may open one.
    Waiting,
    /// The connection or its role is gone for good.
    Ended,
}

/// What is known about a connection at one moment. A value that is not known is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectionSnapshot {
    pub state: ConnectionState,
    /// Printable prefix of the last remote application close, absent while open.
    pub last_close_reason: Option<String>,
    /// The path in use. On the side that opens streams this is the path of the next one. A
    /// Server does not choose it: there it is Native while a direct session of the key is
    /// open, else the standby, and the newest session within that path.
    pub path: Option<StreamPath>,
    /// The paths that have an open link.
    pub usable_paths: Vec<StreamPath>,
    /// The round trip of the path in use.
    pub rtt: Option<Duration>,
    /// Datagrams sent on the link of the path in use since it was opened.
    pub tx_datagrams: Option<u64>,
    /// Datagrams received on the link of the path in use since it was opened.
    pub rx_datagrams: Option<u64>,
    /// How long ago a sample last saw the received counter move, counted from the start of the
    /// link. It is as exact as the samples are frequent.
    pub silence: Option<Duration>,
}

impl ConnectionSnapshot {
    fn without_link(state: ConnectionState) -> Self {
        Self {
            state,
            last_close_reason: None,
            path: None,
            usable_paths: Vec::new(),
            rtt: None,
            tx_datagrams: None,
            rx_datagrams: None,
            silence: None,
        }
    }

    /// Whether at least one link is open.
    pub fn is_open(&self) -> bool {
        self.state == ConnectionState::Open
    }
}

struct State {
    close: Option<(Instant, String)>,
    inbound: Option<History>,
    shared: Option<History>,
    logical: Option<History>,
    children: Vec<ConnectionObserver>,
    last_rx: u64,
    last_change: Instant,
}

/// The path that a route owner uses now and the views of all links it holds.
pub(crate) type RouteLinks = (Option<StreamPath>, Vec<(StreamPath, ConnectionObserver)>);

type DynamicRead = dyn Fn() -> Option<RouteLinks> + Send + Sync + 'static;

/// The views to ask in turn; `None` once their owner is gone.
type ContactRead = dyn Fn() -> Option<Vec<ConnectionObserver>> + Send + Sync + 'static;

enum Source {
    Connection(WeakConnectionHandle),
    /// The links of one route owner and the path it uses.
    Dynamic(Arc<DynamicRead>),
    /// Several views of one contact: the first open one answers.
    Contact(Arc<ContactRead>),
}

/// A weak observer handle. Sampling and waiting are caller-driven; it spawns no task.
#[derive(Clone)]
pub struct ConnectionObserver {
    source: Arc<Source>,
    state: Arc<Mutex<State>>,
    history: History,
    explicit_path: Option<StreamPath>,
}

impl std::fmt::Debug for ConnectionObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionObserver").finish_non_exhaustive()
    }
}

impl ConnectionObserver {
    pub(crate) fn attach(connection: &Connection) -> Self {
        let now = Instant::now();
        let rx = connection.stats().udp_rx.datagrams;
        Self {
            source: Arc::new(Source::Connection(connection.weak_handle())),
            state: Arc::new(Mutex::new(State {
                close: None,
                inbound: None,
                shared: None,
                logical: None,
                children: Vec::new(),
                last_rx: rx,
                last_change: now,
            })),
            history: History::default(),
            explicit_path: None,
        }
    }

    /// Composes ordered, weak link observers without retaining their owners.
    pub(crate) fn dynamic(read: impl Fn() -> Option<RouteLinks> + Send + Sync + 'static) -> Self {
        let observer = Self::composed(Source::Dynamic(Arc::new(read)));
        observer.refresh();
        observer
    }

    pub(crate) fn dynamic_with_history(
        read: impl Fn() -> Option<RouteLinks> + Send + Sync + 'static,
        history: History,
    ) -> Self {
        let mut observer = Self::composed(Source::Dynamic(Arc::new(read)));
        observer.history = history;
        observer.refresh();
        observer
    }

    /// One view over several views of a contact, asked anew at every snapshot.
    pub(crate) fn contact(
        read: impl Fn() -> Option<Vec<ConnectionObserver>> + Send + Sync + 'static,
    ) -> Self {
        let observer = Self::composed(Source::Contact(Arc::new(read)));
        observer.refresh();
        observer
    }

    /// [`Self::contact`] that keeps the last reason in `history`.
    pub(crate) fn contact_with_history(
        read: impl Fn() -> Option<Vec<ConnectionObserver>> + Send + Sync + 'static,
        history: History,
    ) -> Self {
        let mut observer = Self::composed(Source::Contact(Arc::new(read)));
        observer.history = history;
        observer.refresh();
        observer
    }

    /// The view of a connection that never comes.
    pub(crate) fn ended() -> Self {
        Self::contact(|| None)
    }

    fn composed(source: Source) -> Self {
        Self {
            source: Arc::new(source),
            state: Arc::new(Mutex::new(State {
                close: None,
                inbound: None,
                shared: None,
                logical: None,
                children: Vec::new(),
                last_rx: 0,
                last_change: Instant::now(),
            })),
            history: History::default(),
            explicit_path: None,
        }
    }

    /// Classifies this observer as a particular composed link.
    pub(crate) fn with_path(&self, path: crate::path::StreamPath) -> Self {
        let mut result = self.clone();
        result.explicit_path = Some(path);
        result
    }

    /// Samples current state without sending traffic or creating a background task.
    pub fn snapshot(&self) -> ConnectionSnapshot {
        let mut sample = self.sample();
        if !sample.is_open() {
            sample.last_close_reason = self.retained().map(|(_, text)| text);
        }
        sample
    }

    fn sample(&self) -> ConnectionSnapshot {
        match self.source.as_ref() {
            Source::Connection(weak) => {
                let Some(connection) = weak.upgrade() else {
                    return ConnectionSnapshot::without_link(ConnectionState::Ended);
                };
                if let Some(error) = connection.close_reason() {
                    self.remember_close(&error);
                    return ConnectionSnapshot::without_link(ConnectionState::Ended);
                }

                // Read backend stats and timestamp under the same state lock so concurrent samples
                // cannot reorder counter/time observations.
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let stats = connection.stats();
                let now = Instant::now();
                let rx = stats.udp_rx.datagrams;
                if state.last_rx != rx {
                    state.last_rx = rx;
                    state.last_change = now;
                }
                let silence = Some(now.saturating_duration_since(state.last_change));
                drop(state);

                let paths = connection.paths();
                let selected = paths.iter().find(|path| path.is_selected());
                let path = self
                    .explicit_path
                    .or_else(|| selected.as_ref().map(|_| StreamPath::Native));
                let has_usable_path = paths.iter().any(|candidate| match candidate.remote_addr() {
                    iroh_base::TransportAddr::Ip(address) => {
                        super::super::admission::native_ip(address.ip())
                    }
                    iroh_base::TransportAddr::Custom(_) => self.explicit_path.is_some(),
                    _ => false,
                });
                let usable_paths = if has_usable_path {
                    vec![self.explicit_path.unwrap_or(StreamPath::Native)]
                } else {
                    Vec::new()
                };
                let rtt = selected.as_ref().map(|path| path.rtt());

                ConnectionSnapshot {
                    state: ConnectionState::Open,
                    last_close_reason: None,
                    path,
                    usable_paths,
                    rtt,
                    tx_datagrams: Some(stats.udp_tx.datagrams),
                    rx_datagrams: Some(rx),
                    silence,
                }
            }
            Source::Dynamic(read) => {
                let Some((selected, links)) = read() else {
                    return ConnectionSnapshot::without_link(ConnectionState::Ended);
                };

                self.replace_children(links.iter().map(|(_, view)| view.clone()).collect());
                let mut usable_paths = Vec::new();
                let mut selected_snapshot = None;
                for (path, observer) in links {
                    let snapshot = observer.with_path(path).snapshot();
                    if !snapshot.is_open() {
                        continue;
                    }
                    if !usable_paths.contains(&path) {
                        usable_paths.push(path);
                    }
                    if selected_snapshot.is_none() && selected == Some(path) {
                        selected_snapshot = Some(snapshot);
                    }
                }

                if usable_paths.is_empty() {
                    return ConnectionSnapshot::without_link(ConnectionState::Waiting);
                }
                let mut result = selected_snapshot
                    .unwrap_or_else(|| ConnectionSnapshot::without_link(ConnectionState::Open));
                result.usable_paths = usable_paths;
                result
            }
            Source::Contact(read) => {
                let Some(views) = read() else {
                    return ConnectionSnapshot::without_link(ConnectionState::Ended);
                };
                self.replace_children(views.clone());
                let mut open = views
                    .iter()
                    .map(ConnectionObserver::snapshot)
                    .filter(ConnectionSnapshot::is_open);
                let Some(mut result) = open.next() else {
                    return ConnectionSnapshot::without_link(ConnectionState::Waiting);
                };
                for other in open {
                    for path in other.usable_paths {
                        if !result.usable_paths.contains(&path) {
                            result.usable_paths.push(path);
                        }
                    }
                }
                result
            }
        }
    }
}

impl crate::startup::facade::RunningClient {
    /// One sample of this Client's connection to its Server.
    pub fn connection_snapshot(&self) -> ConnectionSnapshot {
        self.watch_connection().snapshot()
    }

    /// The view of this Client's connection. It follows the connection from path to path, keeps
    /// nothing alive and ends with the Client.
    pub fn watch_connection(&self) -> ConnectionObserver {
        let observer = self.connection_observer();
        observer.refresh();
        observer
    }
}

impl ConnectionObserver {
    /// Waits until something other than the growing silence changes, and returns at once when the
    /// view has ended. It samples four times a second while it is polled and never otherwise: the
    /// transport tells nobody when its counters move.
    pub async fn changed(&mut self) -> ConnectionSnapshot {
        let previous = self.snapshot();
        if previous.state == ConnectionState::Ended {
            return previous;
        }
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let mut current = self.snapshot();
            let silence = std::mem::replace(&mut current.silence, previous.silence);
            if current != previous {
                current.silence = silence;
                return current;
            }
        }
    }
}

fn printable_prefix(bytes: &[u8]) -> Option<String> {
    let text: String = bytes
        .iter()
        .copied()
        .take(64)
        .take_while(|byte| (0x20..=0x7e).contains(byte))
        .map(char::from)
        .collect();
    (!text.is_empty()).then_some(text)
}

#[derive(Clone, Default)]
pub(crate) struct History(Arc<Mutex<Option<(Instant, String)>>>);

impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("History(..)")
    }
}

type WeakHistory = std::sync::Weak<Mutex<Option<(Instant, String)>>>;
type PeerHistories = std::collections::BTreeMap<crate::identity::PeerKey, WeakHistory>;

// Only published observers keep a history alive. A replacement on the same admission
// pool can report its close even if it disappeared between two owner samples.
#[derive(Clone, Default)]
pub(in crate::network) struct Histories(Arc<Mutex<PeerHistories>>);

impl Histories {
    pub(in crate::network) fn history(&self, key: crate::identity::PeerKey) -> History {
        let mut peers = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        peers.retain(|_, weak| weak.strong_count() != 0);
        let history = peers
            .get(&key)
            .and_then(WeakHistory::upgrade)
            .map(History)
            .unwrap_or_default();
        peers.insert(key, Arc::downgrade(&history.0));
        history
    }
}

impl ConnectionObserver {
    pub(super) fn bind(&self, histories: &Histories, key: crate::identity::PeerKey) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.shared.is_some() {
            return;
        }
        let history = histories.history(key);
        history.remember(state.close.clone());
        state.shared = Some(history);
    }
}

impl History {
    pub(crate) fn publish(&self, links: &RouteLinks) {
        for (_, observer) in &links.1 {
            observer.bind_logical_history(self.clone());
        }
    }

    fn latest(&self) -> Option<(Instant, String)> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn remember(&self, event: Option<(Instant, String)>) {
        if let Some(event) = event {
            let mut last = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if last.as_ref().is_none_or(|old| old.0 < event.0) {
                *last = Some(event);
            }
        }
    }
}

impl ConnectionObserver {
    pub(in crate::network) fn remember_close(&self, error: &iroh::endpoint::ConnectionError) {
        if let iroh::endpoint::ConnectionError::ApplicationClosed(close) = error
            && let Some(text) = printable_prefix(&close.reason)
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let event = state
                .close
                .get_or_insert_with(|| (Instant::now(), text))
                .clone();
            self.history.remember(Some(event.clone()));
            if let Some(inbound) = &state.inbound {
                inbound.remember(Some(event.clone()));
            }
            if let Some(logical) = &state.logical {
                logical.remember(Some(event.clone()));
            }
            if let Some(shared) = &state.shared {
                shared.remember(Some(event));
            }
        }
    }

    pub(crate) fn bind_logical_history(&self, history: History) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.remember(state.close.clone());
        state.logical = Some(history);
    }

    pub(crate) fn bind_shared_history(&self, history: History) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.remember(state.close.clone());
        state.shared = Some(history);
    }

    pub(in crate::network) fn with_history(mut self, history: History) -> Self {
        if matches!(self.source.as_ref(), Source::Connection(_)) {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            history.remember(state.close.clone());
            state.inbound = Some(history.clone());
        }
        self.history = history;
        self
    }

    // Retain weak views of the last publication, not the transport or its owner.
    fn replace_children(&self, children: Vec<Self>) {
        let previous = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if children.is_empty() {
                return;
            }
            std::mem::replace(&mut state.children, children)
        };
        for child in previous {
            self.history.remember(child.retained());
        }
    }

    fn retained(&self) -> Option<(Instant, String)> {
        let children = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .children
            .clone();
        for child in children {
            self.history.remember(child.retained());
        }
        let shared = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .shared
            .clone();
        self.history
            .latest()
            .into_iter()
            .chain(shared.and_then(|history| history.latest()))
            .max_by_key(|event| event.0)
    }

    fn refresh(&self) {
        match self.source.as_ref() {
            Source::Dynamic(read) => {
                if let Some((_, links)) = read() {
                    self.replace_children(links.into_iter().map(|(_, view)| view).collect());
                }
            }
            Source::Contact(read) => {
                if let Some(views) = read() {
                    self.replace_children(views);
                }
            }
            Source::Connection(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ConnectionObserver, printable_prefix};

    #[test]
    fn local_close_carries_no_remote_reason() {
        let view = ConnectionObserver::ended();
        view.remember_close(&iroh::endpoint::ConnectionError::LocallyClosed);
        assert_eq!(view.snapshot().last_close_reason, None);
    }

    #[test]
    fn wire_reason_stops_at_first_non_printable_byte() {
        assert_eq!(printable_prefix(b""), None);
        assert_eq!(printable_prefix(b"\xffhidden"), None);
        for invalid in [0, 10, 31, 127, 128, 255] {
            assert_eq!(
                printable_prefix(&[32, 126, invalid, 65]).as_deref(),
                Some(" ~")
            );
        }
    }

    #[test]
    fn wire_reason_is_bounded() {
        for length in [63, 64, 65, 1024] {
            assert_eq!(
                printable_prefix(&vec![65; length]),
                Some("A".repeat(length.min(64)))
            );
        }
    }
}
