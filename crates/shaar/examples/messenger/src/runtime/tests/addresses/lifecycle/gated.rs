//! The scripted network and the key store behind gates that hold their calls back.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use shaar::identity::Identity;
use shaar::{AccessError, AllowList, ControlError, PeerKey, SdkError, ServingState};
use tokio::io::DuplexStream;
use tokio::sync::watch;

use crate::core::contacts::KeyLabel;
use crate::core::proto::Dialer;
use crate::runtime::Runtime;
use crate::runtime::data::{KeyStore, MemoryClock, MemoryPicker, StoreError};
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
    /// Holds the key store back, before `Net::start` is called.
    pub(super) loads: Gate,
    pub(super) starts: Gate,
    pub(super) toggles: Gate,
    /// Holds a resume back after its host has opened, as publishing the record does.
    pub(super) publishes: Gate,
    pub(super) joins: Gate,
    /// While true, a toggle and a join fail.
    pub(super) broken: Arc<AtomicBool>,
    /// While true, a start, a toggle and a join panic.
    pub(super) panics: Arc<AtomicBool>,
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

    fn may_panic(&self) {
        assert!(!self.panics.load(SeqCst), "the scripted panic");
    }

    /// Waits for the gate of a toggle, then fails it when the network is broken.
    async fn toggle_gate(&self) -> Result<(), ControlError> {
        self.toggles.pass().await;
        self.may_panic();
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
        places: Vec<PeerKey>,
        start_paused: bool,
        router_mapping: bool,
        inbox: Inbox<DuplexStream>,
    ) -> Result<GatedHost, SdkError> {
        let key = PeerKey::of(&identity);
        lock(&self.admitted).insert(key, allow.keys().to_vec());
        self.starts.pass().await;
        self.may_panic();
        let inner = self
            .inner
            .start(identity, allow, places, start_paused, router_mapping, inbox)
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
        self.inner.resume().await?;
        self.net.publishes.pass().await;
        // As the SDK answers a resume that a pause has overtaken.
        let serving = *self.inner.status().borrow();
        if serving == ServingState::Paused {
            return Err(ControlError::Superseded);
        }
        Ok(())
    }

    async fn join(self) -> Result<(), SdkError> {
        self.net.joins.pass().await;
        lock(&self.net.hosts).remove(&self.key);
        self.net.may_panic();
        self.inner.join().await?;
        if self.net.broken.load(SeqCst) {
            return Err(SdkError::Closed);
        }
        Ok(())
    }
}

/// The key store of a case behind the gate of loads.
struct GatedKeys {
    inner: Arc<TestKeys>,
    loads: Gate,
}

impl KeyStore for GatedKeys {
    async fn create(&self) -> Result<(KeyLabel, Identity), StoreError> {
        self.inner.create().await
    }

    async fn put(&self, identity: Identity) -> Result<KeyLabel, StoreError> {
        self.inner.put(identity).await
    }

    async fn load(&self, label: &KeyLabel) -> Result<Identity, StoreError> {
        self.loads.pass().await;
        self.inner.load(label).await
    }

    async fn delete(&self, label: &KeyLabel) -> Result<(), StoreError> {
        self.inner.delete(label).await
    }
}

pub(super) fn boot(net: &GatedNet, keys: Arc<TestKeys>, journal: Arc<TestJournal>) -> App {
    let store = GatedKeys {
        inner: Arc::clone(&keys),
        loads: net.loads.clone(),
    };
    let handle = Runtime::start(
        net.clone(),
        store,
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
