//! The rotation seam: the `Rotator` of one [`SdkNet`](super::SdkNet), the application's own
//! copy of its view, and the running Servers it asks about.
//!
//! The Rotator sees the hosts of its network only, never the owner. A target is served by the
//! host of the key its plan names, and not by one that is paused, so that an advance does not
//! open it again.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Duration;

use shaar::{
    ContactProgress, JournalSeal, PeerKey, RotationHost, RotationOffer, RotationPlan,
    RotationStage, RotationView, Rotator, RotatorError, ServerBuilder, ServerControl, SessionClose,
    TargetFailure, TargetRequest, TargetServer,
};
use tokio::sync::watch;

use crate::core::rotation::{GroupFacts, Progress, RotationFacts, RotationId};

/// `None` for a state that this build does not know: such a contact is left out.
fn progress_of(progress: ContactProgress) -> Option<Progress> {
    match progress {
        ContactProgress::Planned => Some(Progress::Planned),
        ContactProgress::Offered => Some(Progress::Offered),
        ContactProgress::WindowClosed => Some(Progress::WindowClosed),
        ContactProgress::Moved => Some(Progress::Moved),
        ContactProgress::Cancelled => Some(Progress::Cancelled),
        ContactProgress::Cut => Some(Progress::Cut),
        ContactProgress::MovedCut => Some(Progress::MovedCut),
        _ => None,
    }
}

/// The contacts of a rotation that move to one key. `Debug` prints no key.
#[derive(Clone, Eq, PartialEq)]
pub struct KeyGroup {
    /// The new key, once it was offered or when the plan named it.
    pub target: Option<PeerKey>,
    /// No Server of the target is known to be serving.
    pub target_down: bool,
    /// The last advance could not serve the target.
    pub failed: bool,
    /// The contacts and where each stands.
    pub contacts: Vec<(PeerKey, Progress)>,
}

impl fmt::Debug for KeyGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let progress = self.contacts.iter().map(|&(_, progress)| progress);
        f.debug_struct("KeyGroup")
            .field("target_down", &self.target_down)
            .field("failed", &self.failed)
            .field("contacts", &progress.collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

/// One rotation. `Debug` prints no key and no id.
#[derive(Clone, Eq, PartialEq)]
pub struct Rotation {
    /// The id that [`Rotations::begin`] gave.
    pub id: RotationId,
    /// The key the contacts move away from.
    pub source: PeerKey,
    /// No Server of the source is known to be serving.
    pub source_down: bool,
    /// The Unix second at which the offers close.
    pub window_end: u64,
    /// Nothing is planned and no offer is open.
    pub finished: bool,
    /// The groups, in the order of the plan.
    pub groups: Vec<KeyGroup>,
}

impl Rotation {
    /// What the pure rules read of it at the Unix second `now`.
    pub fn facts(&self, now: u64) -> RotationFacts {
        let groups = self.groups.iter().map(|group| GroupFacts {
            target: group.target,
            contacts: group.contacts.clone(),
        });
        RotationFacts {
            id: self.id,
            source: self.source,
            lapsed: self.window_end <= now,
            groups: groups.collect(),
        }
    }
}

impl fmt::Debug for Rotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rotation")
            .field("source_down", &self.source_down)
            .field("finished", &self.finished)
            .field("groups", &self.groups)
            .finish_non_exhaustive()
    }
}

fn copy(view: &RotationView) -> Vec<Rotation> {
    view.rotations
        .iter()
        .map(|found| Rotation {
            id: found.id,
            source: found.source,
            source_down: found.source_down,
            window_end: found.window_end,
            finished: found.stage == RotationStage::Finished,
            groups: found
                .groups
                .iter()
                .map(|group| KeyGroup {
                    target: group.target,
                    target_down: group.target_down,
                    failed: group.failure.is_some(),
                    contacts: group
                        .contacts
                        .iter()
                        .filter_map(|&(key, progress)| Some((key, progress_of(progress)?)))
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

/// Signals that the view changed; [`Rotations::view`] reads it.
pub struct ViewChanges(watch::Receiver<Arc<RotationView>>);

impl ViewChanges {
    /// The next change; `false` when no further one can come.
    ///
    /// cancel-safe: YES.
    pub async fn changed(&mut self) -> bool {
        self.0.changed().await.is_ok()
    }
}

/// The rotations of one program. Clones share one journal, for the calls made on spawned
/// tasks; the last one [`close`](Rotations::close)s it.
///
/// A window that ends changes nothing by itself: read the [`view`](Rotations::view) then.
#[derive(Clone)]
pub struct Rotations {
    rotator: Arc<Rotator>,
    stopped: watch::Sender<bool>,
    found: bool,
    hosts: Hosts,
}

impl Rotations {
    /// Whether the journal file was there when it was opened; a new one has none yet.
    pub fn found(&self) -> bool {
        self.found
    }

    /// Records `plan`, whose offers close `window` from now; nothing is offered yet.
    ///
    /// cancel-safe: NO: the rotation may be recorded.
    pub async fn begin(
        &self,
        plan: RotationPlan,
        window: Duration,
    ) -> Result<RotationId, RotatorError> {
        self.unless_stopped(self.rotator.begin(plan, window)).await
    }

    /// Serves the targets and offers them to the contacts; see `Rotator::advance`.
    ///
    /// cancel-safe: NO: the offers may be recorded; repeat the call.
    pub async fn advance(&self, id: RotationId) -> Result<(), RotatorError> {
        self.unless_stopped(self.rotator.advance(id)).await
    }

    /// Withdraws the offers of `contacts`; gives the positions of the moved and cut ones,
    /// which stay.
    ///
    /// cancel-safe: NO: the cancel may be recorded; repeat the call.
    pub async fn cancel(
        &self,
        id: RotationId,
        contacts: &[PeerKey],
    ) -> Result<Vec<usize>, RotatorError> {
        self.unless_stopped(self.rotator.cancel(id, contacts)).await
    }

    /// Removes `contact` from the old key and closes its live sessions there.
    ///
    /// cancel-safe: NO: the cut may be recorded; repeat the call.
    pub async fn cut(&self, id: RotationId, contact: PeerKey) -> Result<(), RotatorError> {
        let cut = self.rotator.cut(id, contact, SessionClose::CloseLive);
        self.unless_stopped(cut).await
    }

    /// Drops a finished rotation, and with it what it remembers of moved and cut contacts.
    ///
    /// cancel-safe: NO: it may be recorded.
    pub async fn forget(&self, id: RotationId) -> Result<(), RotatorError> {
        self.unless_stopped(self.rotator.forget(id)).await
    }

    /// Gives the running Server of `source` the open offer of `contact` again. A Server
    /// drops the offer of a key that leaves its allow list, and allowing the key again
    /// brings none back; the record still holds it, and is not changed here. A source that
    /// is not running gets it at its start.
    pub fn offer_again(&self, source: PeerKey, contact: PeerKey) {
        let Some(server) = self.hosts.source(source) else {
            return;
        };
        let Some(offer) = self.open_offer(source, contact) else {
            return;
        };
        // The journal shows a withdrawal before it tells the Server: one that this look
        // still misses reaches the Server after the offer, and one it sees is made here.
        // A refusal is of a Server that is stopping.
        if server.offer_rotation(contact, offer).is_ok()
            && self.open_offer(source, contact) != Some(offer)
        {
            let _ = server.withdraw_rotation(contact, offer.rotation_id);
        }
    }

    /// The offer that the record holds open for `contact` on `source`.
    fn open_offer(&self, source: PeerKey, contact: PeerKey) -> Option<RotationOffer> {
        let view = self.rotator.watch();
        let view = view.borrow();
        let here = view.rotations.iter().filter(|found| found.source == source);
        here.flat_map(|found| found.groups.iter().map(move |group| (found, group)))
            .find_map(|(found, group)| {
                let open = (contact, ContactProgress::Offered);
                Some(RotationOffer {
                    rotation_id: found.id,
                    target: group.target.filter(|_| group.contacts.contains(&open))?,
                    window_end: found.window_end,
                })
            })
    }

    /// Every rotation as it stands now.
    pub fn view(&self) -> Vec<Rotation> {
        copy(&self.rotator.watch().borrow())
    }

    /// Watches the changes of the view from now on.
    pub fn changes(&self) -> ViewChanges {
        ViewChanges(self.rotator.watch())
    }

    /// For the shutdown: every call in flight, and every later one, answers `Closed`. A
    /// write that had begun still ends before the journal does.
    pub fn stop(&self) {
        self.stopped.send_replace(true);
    }

    /// Ends the journal and releases its files. Call it on the last clone: while another
    /// one lives this does nothing.
    ///
    /// cancel-safe: NO: the journal may still be ending.
    pub async fn close(self) {
        if let Some(rotator) = Arc::into_inner(self.rotator) {
            rotator.close().await;
        }
    }

    async fn unless_stopped<T>(
        &self,
        call: impl Future<Output = Result<T, RotatorError>>,
    ) -> Result<T, RotatorError> {
        let mut stopped = self.stopped.subscribe();
        tokio::select! {
            biased;
            () = async { let _ = stopped.wait_for(|stopped| *stopped).await; } => {
                Err(RotatorError::Closed)
            }
            done = call => done,
        }
    }
}

/// What a `SdkNet` made with a journal file keeps; its clones share it.
pub(super) struct Shelf {
    /// The file and its seal, until the journal is opened.
    unopened: Mutex<Option<(PathBuf, Sealed)>>,
    /// Gone once the handle that [`Shelf::open`] gave is closed.
    rotator: OnceLock<Weak<Rotator>>,
    pub(super) hosts: Hosts,
}

impl Shelf {
    pub(super) fn new(path: PathBuf, seal: impl JournalSeal) -> Self {
        Self {
            unopened: Mutex::new(Some((path, Sealed(Box::new(seal))))),
            rotator: OnceLock::new(),
            hosts: Hosts::default(),
        }
    }

    /// Opens the journal; `None` when it was asked before.
    pub(super) async fn open(&self) -> Option<Result<Rotations, RotatorError>> {
        let (path, seal) = lock(&self.unopened).take()?;
        let file = path.clone();
        // A file that cannot be looked at counts as there: the open then tells.
        let found = tokio::task::spawn_blocking(move || file.try_exists().unwrap_or(true))
            .await
            .unwrap_or(true);
        let opened = Rotator::open_sealed(path, self.hosts.clone(), seal).await;
        Some(opened.map(|rotator| {
            let rotator = Arc::new(rotator);
            // Set once: the journal is opened once.
            let _ = self.rotator.set(Arc::downgrade(&rotator));
            Rotations {
                rotator,
                stopped: watch::Sender::new(false),
                found,
                hosts: self.hosts.clone(),
            }
        }))
    }

    /// Puts what the journal records of its key on a Server about to start; unchanged when
    /// no journal is open.
    pub(super) async fn attach(
        &self,
        builder: ServerBuilder,
    ) -> Result<ServerBuilder, RotatorError> {
        match self.rotator.get().and_then(Weak::upgrade) {
            Some(rotator) => rotator.attach(builder).await,
            None => Ok(builder),
        }
    }
}

/// A seal whose type was erased.
struct Sealed(Box<dyn JournalSeal>);

impl JournalSeal for Sealed {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.0.seal(plain)
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        self.0.open(sealed)
    }
}

/// The running Servers of one network. The lock is held for one lookup or change only.
#[derive(Clone, Default)]
pub(super) struct Hosts(Arc<Mutex<Table>>);

#[derive(Default)]
struct Table {
    /// Hosts listed so far.
    listed: u64,
    running: HashMap<PeerKey, Running>,
}

struct Running {
    serial: u64,
    control: ServerControl,
    /// Resumed, or started open, and not paused since.
    open: bool,
}

impl Hosts {
    /// Enters a started Server; dropping the entry takes it out.
    pub(super) fn list(&self, key: PeerKey, control: ServerControl, open: bool) -> Listed {
        let mut table = lock(&self.0);
        table.listed += 1;
        let serial = table.listed;
        let running = Running {
            serial,
            control,
            open,
        };
        table.running.insert(key, running);
        Listed {
            hosts: self.clone(),
            key,
            serial,
        }
    }
}

impl RotationHost for Hosts {
    fn source(&self, key: PeerKey) -> Option<ServerControl> {
        let table = lock(&self.0);
        table.running.get(&key).map(|found| found.control.clone())
    }

    fn target(
        &self,
        request: TargetRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TargetServer, TargetFailure>> + Send>> {
        // The application names every new key in its plan.
        let found = request.expected.and_then(|key| {
            let table = lock(&self.0);
            let running = table.running.get(&key).filter(|found| found.open)?;
            let control = running.control.clone();
            Some(TargetServer { key, control })
        });
        Box::pin(std::future::ready(found.ok_or(TargetFailure)))
    }
}

/// The entry of one host. A later host of the same key has an entry of its own, which this
/// one does not touch.
pub(super) struct Listed {
    hosts: Hosts,
    key: PeerKey,
    serial: u64,
}

impl Listed {
    /// Records a resume (`true`) or a pause of the host.
    pub(super) fn set_open(&self, open: bool) {
        let mut table = lock(&self.hosts.0);
        if let Some(running) = table.running.get_mut(&self.key)
            && running.serial == self.serial
        {
            running.open = open;
        }
    }

    /// Takes the host out: it is stopping or gone.
    pub(super) fn retire(&self) {
        let mut table = lock(&self.hosts.0);
        if table
            .running
            .get(&self.key)
            .is_some_and(|running| running.serial == self.serial)
        {
            table.running.remove(&self.key);
        }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        self.retire();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
