//! The scripted network behind gates that hold a start or a toggle back.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use shaar::identity::Identity;
use shaar::{AccessError, AllowList, ControlError, PeerKey, SdkError, ServingState};
use tokio::io::DuplexStream;
use tokio::sync::watch;

use crate::core::proto::Dialer;
use crate::runtime::Runtime;
use crate::runtime::data::{MemoryClock, MemoryPicker};
use crate::runtime::net::{Host, Inbox, Net};
use crate::runtime::tests::scripted::{Call, ScriptHost, ScriptNet};
use crate::runtime::tests::{App, TestJournal, TestKeys, lock};

/// Calls wait here while it is shut.
#[derive(Clone)]
pub(super) struct Gate(Arc<watch::Sender<bool>>);

impl Default for Gate {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(true)))
    }
}

impl Gate {
    pub(super) fn shut(&self) {
        self.0.send_replace(false);
    }

    pub(super) fn open(&self) {
        self.0.send_replace(true);
    }

    async fn pass(&self) {
        let mut state = self.0.subscribe();
        // The gate holds the sender, so the wait cannot fail.
        let _ = state.wait_for(|open| *open).await;
    }
}

/// The scripted network with its gates and a view of the hosts that exist.
#[derive(Clone, Default)]
pub(super) struct GatedNet {
    pub(super) inner: ScriptNet,
    pub(super) starts: Gate,
    pub(super) toggles: Gate,
    /// While true, a toggle and a join fail.
    pub(super) broken: Arc<AtomicBool>,
    /// The status of every host started and not joined.
    hosts: Arc<Mutex<HashMap<PeerKey, watch::Receiver<ServingState>>>>,
    /// The allow list of the last start of each key.
    admitted: Arc<Mutex<HashMap<PeerKey, Vec<PeerKey>>>>,
}

impl GatedNet {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: ScriptNet::with_capacity(capacity),
            ..Self::default()
        }
    }

    /// What the host of `key` does, when there is one.
    pub(super) fn host(&self, key: PeerKey) -> Option<ServingState> {
        lock(&self.hosts).get(&key).map(|status| *status.borrow())
    }

    pub(super) fn admitted(&self, key: PeerKey) -> Option<Vec<PeerKey>> {
        lock(&self.admitted).get(&key).cloned()
    }

    pub(super) fn calls(&self) -> Vec<Call> {
        self.inner.calls()
    }

    /// Waits for the gate of a toggle, then fails it when the network is broken.
    async fn toggle_gate(&self) -> Result<(), ControlError> {
        self.toggles.pass().await;
        if self.broken.load(SeqCst) {
            return Err(ControlError::State(ServingState::Starting));
        }
        Ok(())
    }
}

impl Net for GatedNet {
    type Stream = DuplexStream;
    type Host = GatedHost;

    fn key_capacity(&self) -> usize {
        self.inner.key_capacity()
    }

    async fn start(
        &self,
        identity: Identity,
        allow: AllowList,
        start_paused: bool,
        inbox: Inbox<DuplexStream>,
    ) -> Result<GatedHost, SdkError> {
        let key = PeerKey::of(&identity);
        lock(&self.admitted).insert(key, allow.keys().to_vec());
        self.starts.pass().await;
        let inner = self
            .inner
            .start(identity, allow, start_paused, inbox)
            .await?;
        lock(&self.hosts).insert(key, inner.status());
        Ok(GatedHost {
            net: self.clone(),
            key,
            inner,
        })
    }
}

pub(super) struct GatedHost {
    net: GatedNet,
    key: PeerKey,
    inner: ScriptHost,
}

impl Dialer for GatedHost {
    type Stream = DuplexStream;

    async fn open(&self, key: PeerKey) -> Result<DuplexStream, SdkError> {
        self.inner.open(key).await
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        self.inner.release(key).await
    }
}

impl Host for GatedHost {
    fn allow(&self, key: PeerKey) -> Result<(), AccessError> {
        self.inner.allow(key)
    }

    fn remove(&self, key: PeerKey) -> Result<(), AccessError> {
        self.inner.remove(key)
    }

    fn status(&self) -> watch::Receiver<ServingState> {
        self.inner.status()
    }

    fn request_stop(&self) {
        self.inner.request_stop();
    }

    async fn pause(&self) -> Result<(), ControlError> {
        self.net.toggle_gate().await?;
        self.inner.pause().await
    }

    async fn resume(&self) -> Result<(), ControlError> {
        self.net.toggle_gate().await?;
        self.inner.resume().await
    }

    async fn join(self) -> Result<(), SdkError> {
        lock(&self.net.hosts).remove(&self.key);
        self.inner.join().await?;
        if self.net.broken.load(SeqCst) {
            return Err(SdkError::Closed);
        }
        Ok(())
    }
}

pub(super) fn boot(net: &GatedNet, keys: Arc<TestKeys>, journal: Arc<TestJournal>) -> App {
    let handle = Runtime::start(
        net.clone(),
        Arc::clone(&keys),
        Arc::clone(&journal),
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    App {
        handle,
        keys,
        journal,
        sent: 0,
    }
}
