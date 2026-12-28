//! The scripted network: [`Net`] over in-memory duplex streams, with recorded calls,
//! scripted outcomes and a status the test drives.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use shaar::identity::Identity;
use shaar::startup::StartupError;
use shaar::{
    AccessError, AddressError, AllowList, ControlError, MAX_PEERS, PeerError, PeerKey, SdkError,
    ServingState, StreamPath,
};
use tokio::io::{DuplexStream, copy_bidirectional, duplex};
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;

use super::{ended, exchange, identity, key, lock, start, within};
use crate::core::contacts::KeyLabel;
use crate::core::proto::Dialer;
use crate::core::state::AddressId;
use crate::runtime::data::{KeyStore, MemoryKeys, StoreError};
use crate::runtime::net::{Host, Inbox, Net};

/// Bytes one scripted stream buffers in each direction.
const PIPE: usize = 64 * 1024;

/// One call of the script; `host` is the caller's own key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Call {
    Start { host: PeerKey, paused: bool },
    Open { host: PeerKey, key: PeerKey },
    Release { host: PeerKey, key: PeerKey },
    Allow { host: PeerKey, key: PeerKey },
    Remove { host: PeerKey, key: PeerKey },
    Pause(PeerKey),
    Resume(PeerKey),
    Stop(PeerKey),
    Join(PeerKey),
}

/// A scripted outcome of one open.
pub(super) enum Dial {
    Fail(fn() -> SdkError),
    /// Never answers.
    Hang,
}

struct Entry {
    allow: HashSet<PeerKey>,
    /// The keys dialed and not released.
    lanes: HashSet<PeerKey>,
    inbox: Inbox<DuplexStream>,
    status: watch::Sender<ServingState>,
}

/// One live stream: aborting its pump ends both ends.
struct Link {
    from: PeerKey,
    to: PeerKey,
    pump: AbortHandle,
}

#[derive(Default)]
struct Script {
    joins: HashMap<PeerKey, tokio::sync::oneshot::Receiver<()>>,
    refusals: HashMap<PeerKey, (Vec<(PeerKey, u64)>, u64)>,
    hosts: HashMap<PeerKey, Entry>,
    links: Vec<Link>,
    dials: HashMap<PeerKey, VecDeque<Dial>>,
    failed_starts: HashMap<PeerKey, fn() -> SdkError>,
    /// What the last start of each host named for the places.
    places: HashMap<PeerKey, Vec<PeerKey>>,
    calls: Vec<Call>,
    /// What an open names as its path, by the dialing host and the dialed key.
    paths: HashMap<(PeerKey, PeerKey), StreamPath>,
}

fn is_ending(state: ServingState) -> bool {
    matches!(state, ServingState::Stopping | ServingState::Stopped)
}

impl Script {
    /// The entry of a host that was not asked to stop.
    fn running(&mut self, host: PeerKey) -> Option<&mut Entry> {
        self.hosts
            .get_mut(&host)
            .filter(|entry| !is_ending(*entry.status.borrow()))
    }

    fn cut(&mut self, matches: impl Fn(&Link) -> bool) {
        self.links.retain(|link| {
            let cut = matches(link);
            if cut {
                link.pump.abort();
            }
            !cut
        });
    }

    /// Publishes `state`; an ending state closes what the host admitted.
    fn publish(&mut self, host: PeerKey, state: ServingState) {
        if let Some(entry) = self.hosts.get(&host) {
            entry
                .status
                .send_if_modified(|current| std::mem::replace(current, state) != state);
        }
        if is_ending(state) {
            self.cut(|link| link.to == host);
        }
    }

    fn toggle(&mut self, host: PeerKey, state: ServingState) -> Result<(), ControlError> {
        if self.running(host).is_none() {
            return Err(ControlError::Closed);
        }
        self.publish(host, state);
        Ok(())
    }

    fn connect(&mut self, from: PeerKey, to: PeerKey) -> Result<DuplexStream, SdkError> {
        let Some(dialer) = self.running(from) else {
            return Err(SdkError::Closed);
        };
        if !dialer.lanes.contains(&to) && dialer.lanes.len() >= MAX_PEERS {
            return Err(SdkError::Peer(PeerError::LimitReached { limit: MAX_PEERS }));
        }
        let Some(remote) = self.hosts.get(&to) else {
            return Err(SdkError::Peer(PeerError::NotFound));
        };
        let state = *remote.status.borrow();
        let allowed = remote.allow.contains(&from);
        // A pause refuses new sessions; a held one still opens streams.
        let held = self
            .links
            .iter()
            .any(|link| link.from == from && link.to == to);
        match state {
            ServingState::Serving if allowed => {}
            ServingState::Paused if allowed && held => {}
            ServingState::Serving | ServingState::Paused => {
                return Err(SdkError::AccessDenied);
            }
            _ => return Err(SdkError::Peer(PeerError::PeerDown)),
        }
        let (near, mut dialed) = duplex(PIPE);
        let (far, mut admitted) = duplex(PIPE);
        let pump = tokio::spawn(async move {
            let _ = copy_bidirectional(&mut dialed, &mut admitted).await;
        })
        .abort_handle();
        remote.inbox.deliver(from, far);
        self.links.push(Link { from, to, pump });
        if let Some(dialer) = self.hosts.get_mut(&from) {
            dialer.lanes.insert(to);
        }
        Ok(near)
    }
}

/// The scripted [`Net`]; clones share one script.
#[derive(Clone)]
pub(super) struct ScriptNet {
    script: Arc<Mutex<Script>>,
    capacity: usize,
}

impl Default for ScriptNet {
    /// The capacity of the Direct shape.
    fn default() -> Self {
        Self::with_capacity(256)
    }
}

impl ScriptNet {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            script: Arc::default(),
            capacity,
        }
    }

    /// Queues the outcome of an open of `key`, by any host.
    pub(super) fn script_dial(&self, key: PeerKey, dial: Dial) {
        self.lock().dials.entry(key).or_default().push_back(dial);
    }

    /// Fails the next start of `host`.
    pub(super) fn fail_start(&self, host: PeerKey, error: fn() -> SdkError) {
        self.lock().failed_starts.insert(host, error);
    }

    /// Names the path of every later stream that `host` dials to `key`.
    pub(super) fn set_path(&self, host: PeerKey, key: PeerKey, path: StreamPath) {
        self.lock().paths.insert((host, key), path);
    }

    /// Publishes `state` as the status of `host`, as if its Server had changed on its own.
    pub(super) fn drive(&self, host: PeerKey, state: ServingState) {
        self.lock().publish(host, state);
    }

    /// Cuts every live stream, as a lost network does.
    pub(super) fn sever(&self) {
        self.lock().cut(|_| true);
    }

    /// Makes the host of `host` admit `key` behind its owner's back, as a host does that
    /// admitted a stream just before a block.
    pub(super) fn force_allow(&self, host: PeerKey, key: PeerKey) {
        if let Some(entry) = self.lock().hosts.get_mut(&host) {
            entry.allow.insert(key);
        }
    }

    /// The keys the last start of `host` named for the places.
    pub(super) fn places(&self, host: PeerKey) -> Option<Vec<PeerKey>> {
        self.lock().places.get(&host).cloned()
    }

    pub(super) fn hold_join(&self, host: PeerKey) -> tokio::sync::oneshot::Sender<()> {
        let (release, wait) = tokio::sync::oneshot::channel();
        assert!(self.lock().joins.insert(host, wait).is_none());
        release
    }

    /// One observer drain from a running host.
    pub(super) fn knocks(&self, host: PeerKey, rows: Vec<(PeerKey, u64)>, overflow: u64) {
        let mut script = self.lock();
        assert!(script.hosts.contains_key(&host));
        assert!(script.refusals.insert(host, (rows, overflow)).is_none());
    }

    /// Every call so far, in order.
    pub(super) fn calls(&self) -> Vec<Call> {
        self.lock().calls.clone()
    }

    /// The keys the host of `host` admits now, in ascending order.
    pub(super) fn allowed(&self, host: PeerKey) -> Vec<PeerKey> {
        let script = self.lock();
        let entry = script.hosts.get(&host).into_iter();
        let mut keys: Vec<PeerKey> = entry
            .flat_map(|entry| entry.allow.iter().copied())
            .collect();
        keys.sort_unstable();
        keys
    }

    fn lock(&self) -> MutexGuard<'_, Script> {
        self.script.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Net for ScriptNet {
    type Stream = DuplexStream;
    type Host = ScriptHost;

    fn key_capacity(&self) -> usize {
        self.capacity
    }

    async fn start(
        &self,
        identity: Identity,
        allow: AllowList,
        places: Vec<PeerKey>,
        start_paused: bool,
        _router_mapping: bool,
        inbox: Inbox<DuplexStream>,
    ) -> Result<ScriptHost, SdkError> {
        let key = PeerKey::of(&identity);
        let mut script = self.lock();
        script.calls.push(Call::Start {
            host: key,
            paused: start_paused,
        });
        script.places.insert(key, places);
        if let Some(error) = script.failed_starts.remove(&key) {
            return Err(error());
        }
        if script.hosts.contains_key(&key) {
            return Err(SdkError::Address(AddressError::KeyInUse));
        }
        if allow.len() > self.capacity {
            let count = allow.len();
            return Err(SdkError::Startup(StartupError::TooManyAppPeers { count }));
        }
        let state = if start_paused {
            ServingState::Paused
        } else {
            ServingState::Serving
        };
        let (status, _) = watch::channel(state);
        let entry = Entry {
            allow: allow.keys().iter().copied().collect(),
            lanes: HashSet::new(),
            inbox,
            status,
        };
        script.hosts.insert(key, entry);
        Ok(ScriptHost {
            net: self.clone(),
            key,
        })
    }
}

/// One scripted address; dropping it ends it at once.
pub(super) struct ScriptHost {
    net: ScriptNet,
    key: PeerKey,
}

impl Dialer for ScriptHost {
    type Stream = DuplexStream;

    async fn open(&self, key: PeerKey) -> Result<DuplexStream, SdkError> {
        let scripted = {
            let mut script = self.net.lock();
            script.calls.push(Call::Open {
                host: self.key,
                key,
            });
            if script.running(self.key).is_none() {
                return Err(SdkError::Closed);
            }
            script.dials.get_mut(&key).and_then(VecDeque::pop_front)
        };
        match scripted {
            Some(Dial::Fail(error)) => Err(error()),
            Some(Dial::Hang) => std::future::pending().await,
            None => self.net.lock().connect(self.key, key),
        }
    }

    async fn open_on(&self, key: PeerKey) -> Result<(DuplexStream, Option<StreamPath>), SdkError> {
        let stream = self.open(key).await?;
        let path = self.net.lock().paths.get(&(self.key, key)).copied();
        Ok((stream, path))
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        let host = self.key;
        let mut script = self.net.lock();
        script.calls.push(Call::Release { host, key });
        if let Some(entry) = script.hosts.get_mut(&host) {
            entry.lanes.remove(&key);
        }
        script.cut(|link| link.from == host && link.to == key);
        Ok(())
    }
}

impl Host for ScriptHost {
    fn refusals(&self) -> (Vec<(PeerKey, u64)>, u64) {
        self.net
            .lock()
            .refusals
            .remove(&self.key)
            .unwrap_or_default()
    }

    fn allow(&self, key: PeerKey) -> Result<(), AccessError> {
        let host = self.key;
        let limit = self.net.capacity;
        let mut script = self.net.lock();
        script.calls.push(Call::Allow { host, key });
        let entry = script.running(host).ok_or(AccessError::Closed)?;
        if key == host {
            return Err(AccessError::OwnKey);
        }
        if !entry.allow.contains(&key) && entry.allow.len() >= limit {
            return Err(AccessError::KeyLimit { limit });
        }
        entry.allow.insert(key);
        Ok(())
    }

    fn remove(&self, key: PeerKey) -> Result<(), AccessError> {
        let host = self.key;
        let mut script = self.net.lock();
        script.calls.push(Call::Remove { host, key });
        let entry = script.running(host).ok_or(AccessError::Closed)?;
        entry.allow.remove(&key);
        script.cut(|link| link.from == key && link.to == host);
        Ok(())
    }

    fn status(&self) -> watch::Receiver<ServingState> {
        self.net.lock().hosts[&self.key].status.subscribe()
    }

    fn request_stop(&self) {
        let mut script = self.net.lock();
        script.calls.push(Call::Stop(self.key));
        script.publish(self.key, ServingState::Stopped);
    }

    async fn pause(&self) -> Result<(), ControlError> {
        let mut script = self.net.lock();
        script.calls.push(Call::Pause(self.key));
        script.toggle(self.key, ServingState::Paused)
    }

    async fn resume(&self) -> Result<(), ControlError> {
        let mut script = self.net.lock();
        script.calls.push(Call::Resume(self.key));
        script.toggle(self.key, ServingState::Serving)
    }

    async fn join_observed(self) -> (Result<(), SdkError>, (Vec<(PeerKey, u64)>, u64)) {
        let net = self.net.clone();
        let key = self.key;
        let joined = self.join().await;
        let batch = net.lock().refusals.remove(&key).unwrap_or_default();
        (joined, batch)
    }

    async fn join(self) -> Result<(), SdkError> {
        let wait = {
            let mut script = self.net.lock();
            script.calls.push(Call::Join(self.key));
            script.joins.remove(&self.key)
        };
        if let Some(wait) = wait {
            let _ = wait.await;
        }
        drop(self);
        Ok(())
    }
}

impl Drop for ScriptHost {
    fn drop(&mut self) {
        let host = self.key;
        let mut script = self.net.lock();
        script.publish(host, ServingState::Stopped);
        script.cut(|link| link.from == host);
        script.hosts.remove(&host);
    }
}

#[tokio::test]
async fn every_call_is_recorded_in_order() {
    let net = ScriptNet::default();
    let a = start(&net, 31, 1, &[]).await;
    let b = start(&net, 31, 2, &[]).await;
    let (ka, kb) = (a.key, b.key);
    b.host.allow(ka).expect("the key is allowed");
    drop(a.dial(kb).await);
    b.host.remove(ka).expect("the key is removed");
    a.release(kb).await;
    within(b.host.pause()).await.expect("the pause");
    within(b.host.resume()).await.expect("the resume");
    b.host.request_stop();
    b.join().await;
    let started = |host| Call::Start {
        host,
        paused: false,
    };
    assert_eq!(
        net.calls(),
        [
            started(ka),
            started(kb),
            Call::Allow { host: kb, key: ka },
            Call::Open { host: ka, key: kb },
            Call::Remove { host: kb, key: ka },
            Call::Release { host: ka, key: kb },
            Call::Pause(kb),
            Call::Resume(kb),
            Call::Stop(kb),
            Call::Join(kb),
        ]
    );
    a.join().await;
}

#[tokio::test]
async fn scripted_outcomes_apply_once_each_and_in_order() {
    let net = ScriptNet::default();
    let a = start(&net, 32, 1, &[]).await;
    let mut b = start(&net, 32, 2, &[a.key]).await;
    net.script_dial(
        b.key,
        Dial::Fail(|| SdkError::Peer(PeerError::LookupFailed)),
    );
    net.script_dial(b.key, Dial::Hang);
    assert!(matches!(
        within(a.host.open(b.key)).await,
        Err(SdkError::Peer(PeerError::LookupFailed))
    ));
    tokio::select! {
        biased;
        _ = a.host.open(b.key) => panic!("a hanging open answered"),
        () = std::future::ready(()) => {}
    }
    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    exchange(&mut dialed, &mut inbound.stream).await;
    a.join().await;
    b.join().await;
}

#[tokio::test]
async fn a_scripted_start_failure_applies_once() {
    let net = ScriptNet::default();
    net.fail_start(key(33, 1), || SdkError::Closed);
    let (sender, _inbound) = mpsc::channel(1);
    let inbox = Inbox::new(AddressId::new(1), sender);
    let failed = within(net.start(
        identity(33, 1),
        AllowList::empty(),
        Vec::new(),
        false,
        false,
        inbox,
    ))
    .await;
    assert!(matches!(failed, Err(SdkError::Closed)));
    start(&net, 33, 1, &[]).await.join().await;
}

#[tokio::test]
async fn a_driven_end_is_seen_and_closes_what_the_host_admitted() {
    let net = ScriptNet::default();
    let a = start(&net, 34, 1, &[]).await;
    let mut b = start(&net, 34, 2, &[a.key]).await;
    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    let mut status = b.host.status();
    net.drive(b.key, ServingState::Stopped);
    assert!(status.has_changed().expect("the host is held"));
    assert_eq!(*status.borrow_and_update(), ServingState::Stopped);
    ended(&mut dialed).await;
    ended(&mut inbound.stream).await;
    assert_eq!(b.host.allow(a.key), Err(AccessError::Closed));
    a.join().await;
    b.join().await;
}

#[tokio::test]
async fn dialed_keys_are_bounded_as_the_lanes_of_a_peer_are() {
    let net = ScriptNet::default();
    let a = start(&net, 35, 0, &[]).await;
    let mut others = Vec::new();
    for index in 1..=17 {
        others.push(start(&net, 35, index, &[a.key]).await);
    }
    for other in &others[..MAX_PEERS] {
        drop(a.dial(other.key).await);
    }
    let last = others[MAX_PEERS].key;
    assert!(matches!(
        within(a.host.open(last)).await,
        Err(SdkError::Peer(PeerError::LimitReached { limit: MAX_PEERS }))
    ));
    // A held key still opens; a released one frees its place.
    drop(a.dial(others[0].key).await);
    a.release(others[0].key).await;
    drop(a.dial(last).await);
}

#[tokio::test]
async fn a_start_list_above_the_capacity_is_refused_as_the_composed_shape_does() {
    let net = ScriptNet::with_capacity(16);
    assert_eq!(net.key_capacity(), 16);
    let allow = AllowList::new((1..=17).map(|index| key(36, index))).expect("the list is valid");
    let (sender, _inbound) = mpsc::channel(1);
    let inbox = Inbox::new(AddressId::new(1), sender);
    let refused = within(net.start(identity(36, 0), allow, Vec::new(), false, false, inbox)).await;
    assert!(matches!(
        refused,
        Err(SdkError::Startup(StartupError::TooManyAppPeers {
            count: 17
        }))
    ));
}

/// The key store of the owner cases: a gate on creation, faults and a record of calls.
pub(super) struct TestKeys {
    pub(super) memory: MemoryKeys,
    /// Creations wait while this is false.
    pub(super) open: watch::Sender<bool>,
    pub(super) failing: AtomicBool,
    /// Every later key repeats the first one, under a new label.
    pub(super) repeating: AtomicBool,
    pub(super) first: Mutex<Option<Identity>>,
    pub(super) created: AtomicUsize,
    pub(super) deleted: Mutex<Vec<String>>,
}

impl Default for TestKeys {
    fn default() -> Self {
        Self {
            memory: MemoryKeys::default(),
            open: watch::Sender::new(true),
            failing: AtomicBool::new(false),
            repeating: AtomicBool::new(false),
            first: Mutex::default(),
            created: AtomicUsize::new(0),
            deleted: Mutex::default(),
        }
    }
}

impl KeyStore for Arc<TestKeys> {
    async fn create(&self) -> Result<(KeyLabel, Identity), StoreError> {
        let number = self.created.fetch_add(1, SeqCst);
        let mut open = self.open.subscribe();
        open.wait_for(|open| *open)
            .await
            .map(drop)
            .map_err(|_| StoreError::Failed)?;
        if self.failing.load(SeqCst) {
            return Err(StoreError::Failed);
        }
        let first = lock(&self.first).clone();
        if let Some(identity) = first
            && self.repeating.load(SeqCst)
        {
            let label = KeyLabel::new(&format!("repeat-{number}")).expect("the label is valid");
            return Ok((label, identity));
        }
        let (label, identity) = self.memory.create().await?;
        lock(&self.first).get_or_insert_with(|| identity.clone());
        Ok((label, identity))
    }

    async fn put(&self, identity: Identity) -> Result<KeyLabel, StoreError> {
        if self.failing.load(SeqCst) {
            return Err(StoreError::Failed);
        }
        self.memory.put(identity).await
    }

    async fn load(&self, label: &KeyLabel) -> Result<Identity, StoreError> {
        self.memory.load(label).await
    }

    async fn delete(&self, label: &KeyLabel) -> Result<(), StoreError> {
        lock(&self.deleted).push(label.as_str().to_owned());
        self.memory.delete(label).await
    }
}
