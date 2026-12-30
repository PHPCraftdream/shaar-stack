//! Key-addressed datagram transport over one lifecycle-patched Yggdrasil core.
//!
//! The adapter adds no datagram queue: bounds and backpressure are the core's own
//! (receive queue 512, protocol queue 64). Datagrams stay unreliable by contract.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ed25519_dalek::SigningKey;
use ironwood::Addr;
use yggdrasil::config::Config;
use yggdrasil::core::{Core, KeyGate};

use crate::phases::{Phase, Phases};
use crate::registry::KeyClaim;
use crate::validate::validate;

mod links;

pub use links::LinkWatch;

/// Settings for one transport. The seed and group password are secrets and are
/// never printed or echoed in errors.
#[derive(Clone)]
pub struct YggConfig {
    /// Ed25519 seed; the public key is the node's identity and address.
    pub seed: [u8; 32],
    /// Listen URIs such as `tcp://127.0.0.1:9001`.
    pub listen: Vec<String>,
    /// Peer URIs dialed at start.
    pub peers: Vec<String>,
    /// When non-empty, only these public keys may peer.
    pub allowed_public_keys: Vec<[u8; 32]>,
    /// Closed-network group password; `None` for an open network. `Some("")` is
    /// rejected: the core treats an empty password as open, so say `None` instead.
    pub group_password: Option<String>,
}

impl fmt::Debug for YggConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YggConfig")
            .field("seed", &"<redacted>")
            .field("listen", &self.listen.len())
            .field("peers", &self.peers.len())
            .field("allowed_public_keys", &self.allowed_public_keys.len())
            .field(
                "group_password",
                &self.group_password.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Best-effort in-memory erasure of the seed when the temporary configuration is
/// dropped, covering the copy held by [`YggTransport::start`] for the whole of
/// startup. Zeroize is best-effort, not an OS/swap/compiler-proof guarantee; copies
/// inside external cryptographic dependencies (for example ed25519-dalek signing-key
/// internals) are out of scope and no erasure is claimed for them.
impl Drop for YggConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
    }
}

/// Transport failures. The adapter's own messages never contain secrets; the core's
/// tracing output is outside this guarantee and can mention peer URIs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum YggError {
    /// The transport was closed.
    Closed,
    /// A setting is invalid; only the field is named, never its value.
    InvalidConfig { field: &'static str },
    /// Another live transport in this process already uses this key.
    KeyInUse,
    /// The payload exceeds the transport MTU; nothing was sent.
    Oversize { len: usize, mtu: usize },
    /// The receive buffer cannot hold an MTU-sized payload.
    BufferTooSmall { len: usize, needed: usize },
    /// Starting failed at the named stage and the partly started core was closed.
    /// The upstream text is dropped on purpose: it can echo peer URIs with secrets.
    Start { stage: &'static str },
    /// Any other failure reported by the core.
    Io(String),
}

impl fmt::Display for YggError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(f, "transport closed"),
            Self::Oversize { len, mtu } => write!(f, "payload of {len} bytes exceeds mtu {mtu}"),
            Self::BufferTooSmall { len, needed } => {
                write!(
                    f,
                    "receive buffer of {len} bytes is below the required {needed}"
                )
            }
            Self::InvalidConfig { field } => write!(f, "invalid configuration: {field}"),
            Self::KeyInUse => write!(f, "key already in use by a live transport"),
            Self::Start { stage } => write!(f, "start failed at {stage}"),
            Self::Io(reason) => write!(f, "core error: {reason}"),
        }
    }
}

impl std::error::Error for YggError {}

fn map_core_error(error: ironwood::Error) -> YggError {
    match error {
        ironwood::Error::Closed => YggError::Closed,
        other => YggError::Io(other.to_string()),
    }
}

/// The longest wait between two dials of a peer that stays unreachable, in seconds. The core's
/// default is 4096 s and nothing wakes its reconnect loops, so after a long outage the peering
/// would sleep that long after the network came back.
const PEER_MAX_BACKOFF_SECS: u32 = 60;

/// The peer URI with the default backoff limit; a URI that names its own limit keeps it.
pub fn bounded_peer_uri(uri: &str) -> String {
    let query = uri.split_once('?').map(|(_, query)| query);
    let named = query.is_some_and(|query| {
        query
            .split('&')
            .any(|pair| pair.split('=').next() == Some("maxbackoff"))
    });
    if named {
        return uri.to_owned();
    }
    let separator = if query.is_some() { '&' } else { '?' };
    format!("{uri}{separator}maxbackoff={PEER_MAX_BACKOFF_SECS}")
}

fn hex_key(key: &[u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A running transport. Call [`YggTransport::close`] to stop the core tasks.
pub struct YggTransport {
    core: Arc<Core>,
    claim: KeyClaim,
    closed: AtomicBool,
    /// The configured peer URIs in order, to name a link by its index.
    peers: Arc<[String]>,
    /// Whether at least one optional listener failed to bind during best-effort startup.
    listen_failed: bool,
    /// Listener URIs whose binds succeeded, in configuration order.
    bound_listeners: Vec<String>,
    phases: Arc<Phases>,
}

impl YggTransport {
    /// Start the core, listen on every listen URI and dial every peer URI.
    /// Await it to completion: dropping the future early can leave the core running.
    pub async fn start(config: YggConfig) -> Result<Self, YggError> {
        Self::start_inner(config, false, None).await
    }

    /// Product-server startup: listener binds are best-effort; failures are retained as a
    /// redacted boolean while peer dials and the transport remain available.
    pub async fn start_best_effort_listen(config: YggConfig) -> Result<Self, YggError> {
        Self::start_inner(config, true, None).await
    }

    /// [`Self::start_best_effort_listen`] whose listeners ask `admits` about each peer instead of
    /// `allowed_public_keys`. A link that is up is asked about only by
    /// [`LinkWatch::close_inbound`].
    pub async fn start_gated_listen(
        config: YggConfig,
        admits: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
    ) -> Result<Self, YggError> {
        Self::start_inner(config, true, Some(Box::new(admits))).await
    }

    async fn start_inner(
        config: YggConfig,
        best_effort_listen: bool,
        gate: Option<KeyGate>,
    ) -> Result<Self, YggError> {
        let phases = Arc::new(Phases::new());
        validate(&config)?;
        let signing_key = SigningKey::from_bytes(&config.seed);
        let claim =
            KeyClaim::acquire(signing_key.verifying_key().to_bytes()).ok_or(YggError::KeyInUse)?;
        let core_config = Config {
            allowed_public_keys: config.allowed_public_keys.iter().map(hex_key).collect(),
            group_password: config.group_password.clone().unwrap_or_default(),
            multicast_interfaces: Vec::new(),
            if_name: "none".to_string(),
            ..Config::default()
        };
        let core = Core::new(signing_key, core_config);
        if let Some(gate) = gate {
            core.set_key_gate(gate);
        }
        core.init_links().await;
        // The links are watched by these same texts, so the dialled form is the stored one.
        let peers: Arc<[String]> = config
            .peers
            .iter()
            .map(|uri| bounded_peer_uri(uri))
            .collect();
        let mut transport = Self {
            core,
            claim,
            closed: AtomicBool::new(false),
            peers: Arc::clone(&peers),
            listen_failed: false,
            bound_listeners: Vec::new(),
            phases,
        };
        let mut listen_failed = false;
        let mut bound_listeners = Vec::new();
        for uri in &config.listen {
            if transport.core.listen(uri).await.is_err() {
                if best_effort_listen {
                    // Do not preserve or print upstream error text: it may contain the URI.
                    listen_failed = true;
                    continue;
                }
                let _ = transport.close().await;
                return Err(YggError::Start { stage: "listen" });
            }
            bound_listeners.push(uri.clone());
        }
        transport.listen_failed = listen_failed;
        transport.bound_listeners = bound_listeners;
        for uri in peers.iter() {
            if transport.core.add_peer(uri).await.is_err() {
                let _ = transport.close().await;
                return Err(YggError::Start { stage: "peer" });
            }
        }
        transport.phases.mark(Phase::CoreReady);
        Ok(transport)
    }

    /// Whether at least one best-effort listener failed. Does not reveal a URI or OS error.
    pub fn listen_failed(&self) -> bool {
        self.listen_failed
    }

    /// Listener URIs whose binds succeeded, in configuration order.
    /// The returned values are the configured URI texts and may include private
    /// bind addresses; callers must not expose them in diagnostics.
    pub fn bound_listeners(&self) -> &[String] {
        &self.bound_listeners
    }

    /// A view of this node's links. Drop it before closing the transport.
    pub fn link_watch(&self) -> LinkWatch {
        LinkWatch::new(
            Arc::clone(&self.core),
            Arc::clone(&self.peers),
            Arc::clone(&self.phases),
        )
    }

    /// Whether this base URI already has a startup entry with its own options.
    pub fn configured_peer(&self, uri: &str) -> bool {
        self.peers
            .iter()
            .any(|peer| peer.split('?').next() == Some(uri))
    }

    /// Add one outbound peer using the supplied URI and options.
    pub async fn add_peer(&self, uri: &str) -> Result<(), YggError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(YggError::Closed);
        }
        self.core
            .add_peer(uri)
            .await
            .map_err(|_| YggError::Io("peer addition failed".into()))
    }

    /// Remove one outbound peer. An already absent entry is a success.
    pub async fn remove_peer(&self, uri: &str) -> Result<(), YggError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(YggError::Closed);
        }
        if self.core.remove_peer(uri).await.is_err() && self.has_peer(uri).await {
            return Err(YggError::Io("peer removal failed".into()));
        }
        Ok(())
    }

    /// Whether an exact URI is present, even if disconnected.
    pub async fn has_peer(&self, uri: &str) -> bool {
        self.core
            .get_peers()
            .await
            .iter()
            .any(|peer| peer.uri == uri)
    }

    /// Configured and learned outbound entries in the core, including disconnected peers.
    pub async fn peer_counts(&self) -> (usize, usize) {
        let mut configured = 0;
        let mut learned = 0;
        for peer in self.core.get_peers().await {
            if peer.inbound {
                continue;
            }
            if self.peers.contains(&peer.uri) {
                configured += 1;
            } else {
                learned += 1;
            }
        }
        (configured, learned)
    }

    /// This node's public key, which is also its address.
    pub fn public_key(&self) -> [u8; 32] {
        *self.core.public_key()
    }

    /// Largest payload `send_to` accepts, in bytes.
    pub fn mtu(&self) -> usize {
        usize::try_from(self.core.mtu()).unwrap_or(usize::MAX)
    }

    /// Send one datagram to the node with the given public key.
    pub async fn send_to(&self, peer: &[u8; 32], payload: &[u8]) -> Result<(), YggError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(YggError::Closed);
        }
        let mtu = self.mtu();
        if payload.len() > mtu {
            return Err(YggError::Oversize {
                len: payload.len(),
                mtu,
            });
        }
        self.phases.mark(Phase::FirstSend);
        self.core
            .write_to(payload, &Addr(*peer))
            .await
            .map(|_| ())
            .map_err(map_core_error)
    }

    /// Receive one datagram into `buf` and return its length and the sender's key.
    /// `buf` must hold `mtu() + 1` bytes. Cancel-safe: a dropped future loses no datagram.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<(usize, [u8; 32]), YggError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(YggError::Closed);
        }
        let needed = self.mtu() + 1;
        if buf.len() < needed {
            return Err(YggError::BufferTooSmall {
                len: buf.len(),
                needed,
            });
        }
        let (range, sender) = self.core.read_from(buf).await.map_err(map_core_error)?;
        self.phases.mark(Phase::FirstRecv);
        let len = range.len();
        buf.copy_within(range, 0);
        Ok((len, sender.0))
    }

    /// Stop every task of the core and release its sockets. Idempotent.
    /// The key is released for reuse once the core has stopped.
    /// After it starts, every `send_to` and `recv` reports `Closed`, whatever the arguments.
    pub async fn close(&self) -> Result<(), YggError> {
        self.closed.store(true, Ordering::SeqCst);
        let result = self.core.close().await.map_err(map_core_error);
        self.claim.release();
        result
    }
}

#[cfg(test)]
mod tests;
