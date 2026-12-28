//! Read-only, demand-driven observation of a live QUIC connection.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use iroh::endpoint::{Connection, WeakConnectionHandle};

use crate::StreamPath;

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
                last_rx: rx,
                last_change: now,
            })),
            explicit_path: None,
        }
    }

    /// Composes ordered, weak link observers without retaining their owners.
    pub(crate) fn dynamic(read: impl Fn() -> Option<RouteLinks> + Send + Sync + 'static) -> Self {
        Self::composed(Source::Dynamic(Arc::new(read)))
    }

    /// One view over several views of a contact, asked anew at every snapshot.
    pub(crate) fn contact(
        read: impl Fn() -> Option<Vec<ConnectionObserver>> + Send + Sync + 'static,
    ) -> Self {
        Self::composed(Source::Contact(Arc::new(read)))
    }

    /// The view of a connection that never comes.
    pub(crate) fn ended() -> Self {
        Self::contact(|| None)
    }

    fn composed(source: Source) -> Self {
        Self {
            source: Arc::new(source),
            state: Arc::new(Mutex::new(State {
                last_rx: 0,
                last_change: Instant::now(),
            })),
            explicit_path: None,
        }
    }

    /// Classifies this observer as a particular composed link.
    pub(crate) fn with_path(&self, path: crate::StreamPath) -> Self {
        let mut result = self.clone();
        result.explicit_path = Some(path);
        result
    }

    /// Samples current state without sending traffic or creating a background task.
    pub fn snapshot(&self) -> ConnectionSnapshot {
        match self.source.as_ref() {
            Source::Connection(weak) => {
                let Some(connection) = weak.upgrade() else {
                    return ConnectionSnapshot::without_link(ConnectionState::Ended);
                };
                if connection.close_reason().is_some() {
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
        self.connection_observer()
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
