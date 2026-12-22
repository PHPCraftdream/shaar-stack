//! The owner task: a crash before and after every write step and effect of one
//! scenario, and the fake disk and Servers of the owner tests.

mod owner;

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::task::JoinHandle;

use super::super::file::{Disk, SystemDisk};
use super::super::owner::{Effects, JournalHandle, QUEUE};
use super::file::Scratch;
use super::*;
use crate::network::{RotationOffer, RotationOfferError, RotationPhase};
use crate::{AccessError, RotationConfirm, SessionClose};

/// The commands of the swept scenario.
const COMMANDS: usize = 6;
/// Its write steps and effects: five writes of five steps and six effects, and
/// nothing for the acceptance that is sent again.
const STEPS: usize = 31;
/// The rename of the last write; its directory sync and the removal follow.
const CUT_RENAME: usize = STEPS - 3;

fn on_disk(path: &Path) -> Journal {
    let text = fs::read_to_string(path).expect("journal file");
    Journal::decode(&text).expect("journal decodes")
}

fn offer_of(group: u16) -> RotationOffer {
    RotationOffer {
        rotation_id: ID,
        target: target(group),
        window_end: END,
    }
}

fn two_groups() -> RotationPlan {
    let [a, b, c, d] = [0, 1, 2, 3].map(contact);
    let grouping = Grouping::Partition(vec![vec![a, b], vec![c, d]]);
    plan(source(), &[a, b, c, d], grouping)
}

/// What a Server observes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Seen {
    Offer(PeerKey, PeerKey, RotationId, PeerKey, u64),
    Withdraw(PeerKey, PeerKey, RotationId),
    Remove(PeerKey, PeerKey, bool),
    Moved(PeerKey, PeerKey, RotationId, PeerKey),
}

#[derive(Default)]
struct Trace {
    /// The step at which the process dies, and whether that step is performed.
    crash: Option<(usize, bool)>,
    steps: usize,
    dead: bool,
    /// A rename whose directory is not synced yet.
    unsynced: bool,
    effects: BTreeSet<Seen>,
    /// Effects seen without a durable record that justifies them.
    unjustified: Vec<Seen>,
}

/// The disk and the Servers of one journal, with one crash plan.
struct World {
    path: PathBuf,
    trace: Mutex<Trace>,
}

impl World {
    fn new(scratch: &Scratch) -> Arc<Self> {
        Arc::new(Self {
            path: scratch.journal(),
            trace: Mutex::new(Trace::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Trace> {
        self.trace.lock().expect("trace")
    }

    /// Counts the steps anew; `None` also revives a dead process.
    fn arm(&self, crash: Option<(usize, bool)>) {
        let mut trace = self.lock();
        trace.crash = crash;
        trace.steps = 0;
        trace.dead = false;
    }

    /// Counts one step: whether to perform it and whether the process survives it.
    fn enter(&self) -> (bool, bool) {
        let mut trace = self.lock();
        if trace.dead {
            return (false, false);
        }
        let at = trace.steps;
        trace.steps += 1;
        match trace.crash {
            Some((step, performed)) if step == at => {
                trace.dead = true;
                (performed, false)
            }
            _ => (true, true),
        }
    }

    fn step<T>(&self, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let (perform, survive) = self.enter();
        match perform.then(action) {
            Some(done) if survive => done,
            _ => Err(io::ErrorKind::Interrupted.into()),
        }
    }

    /// Whether the record on the disk says what `seen` does.
    fn justifies(&self, seen: Seen) -> bool {
        let journal = on_disk(&self.path);
        type Entry = (Option<PeerKey>, u64, MemberState);
        let entry = |id: RotationId, source: PeerKey, contact: PeerKey| -> Option<Entry> {
            let rotation = journal.rotations.get(&id)?;
            let (group, state) = rotation.member(&contact)?;
            (rotation.source == source).then(|| {
                let target = rotation.groups[group].target;
                (target, rotation.not_after, state)
            })
        };
        match seen {
            Seen::Offer(source, contact, id, target, end) => {
                entry(id, source, contact) == Some((Some(target), end, MemberState::Offered))
            }
            Seen::Withdraw(source, contact, id) => {
                matches!(
                    entry(id, source, contact),
                    Some((_, _, MemberState::Cancelled))
                )
            }
            Seen::Moved(source, contact, id, target) => matches!(
                entry(id, source, contact),
                Some((Some(held), _, MemberState::Moved)) if held == target
            ),
            Seen::Remove(source, contact, _) => journal.rotations.keys().any(|&id| {
                matches!(
                    entry(id, source, contact),
                    Some((_, _, MemberState::Cut | MemberState::MovedCut))
                )
            }),
        }
    }

    /// One effect; `false` when the process dies around it.
    fn effect(&self, seen: Seen) -> bool {
        let (perform, survive) = self.enter();
        if perform {
            let justified = self.justifies(seen);
            let mut trace = self.lock();
            if !justified || trace.unsynced {
                trace.unjustified.push(seen);
            }
            trace.effects.insert(seen);
        }
        survive
    }
}

impl Disk for World {
    fn create(&self, path: &Path) -> io::Result<fs::File> {
        self.step(|| SystemDisk.create(path))
    }

    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        self.step(|| SystemDisk.write(file, bytes))
    }

    fn sync(&self, file: &fs::File) -> io::Result<()> {
        self.step(|| SystemDisk.sync(file))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.step(|| {
            SystemDisk.rename(from, to)?;
            self.lock().unsynced = true;
            Ok(())
        })
    }

    fn sync_directory(&self, directory: &Path, target: &Path) -> io::Result<()> {
        self.step(|| {
            SystemDisk.sync_directory(directory, target)?;
            self.lock().unsynced = false;
            Ok(())
        })
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.step(|| SystemDisk.remove(path))
    }
}

impl Effects for Arc<World> {
    fn offer(
        &self,
        source: PeerKey,
        contact: PeerKey,
        offer: RotationOffer,
    ) -> Result<(), RotationOfferError> {
        let seen = Seen::Offer(
            source,
            contact,
            offer.rotation_id,
            offer.target,
            offer.window_end,
        );
        self.effect(seen)
            .then_some(())
            .ok_or(RotationOfferError::NotActive)
    }

    fn withdraw(
        &self,
        source: PeerKey,
        contact: PeerKey,
        rotation_id: RotationId,
    ) -> Result<(), RotationOfferError> {
        self.effect(Seen::Withdraw(source, contact, rotation_id))
            .then_some(())
            .ok_or(RotationOfferError::Confirming)
    }

    fn remove(
        &self,
        source: PeerKey,
        contact: PeerKey,
        close: SessionClose,
    ) -> Result<(), AccessError> {
        let closed = close == SessionClose::CloseLive;
        self.effect(Seen::Remove(source, contact, closed))
            .then_some(())
            .ok_or(AccessError::UnknownKey)
    }

    fn reapply(
        &self,
        source: PeerKey,
        contact: PeerKey,
        offer: RotationOffer,
        phase: RotationPhase,
    ) -> Result<(), RotationOfferError> {
        let RotationOffer {
            rotation_id,
            target,
            window_end,
        } = offer;
        let seen = match phase {
            RotationPhase::Offered => Seen::Offer(source, contact, rotation_id, target, window_end),
            RotationPhase::Moved => Seen::Moved(source, contact, rotation_id, target),
        };
        self.effect(seen)
            .then_some(())
            .ok_or(RotationOfferError::NotActive)
    }

    /// No step of its own: a live Server's state dies with the process anyway.
    fn moved(&self, source: PeerKey, contact: PeerKey, offer: RotationOffer) {
        let seen = Seen::Moved(source, contact, offer.rotation_id, offer.target);
        let justified = self.justifies(seen);
        let mut trace = self.lock();
        if trace.dead {
            return;
        }
        if !justified || trace.unsynced {
            trace.unjustified.push(seen);
        }
        trace.effects.insert(seen);
    }
}

async fn start(
    scratch: &Scratch,
    disk: Arc<dyn Disk>,
    world: &Arc<World>,
    queue: usize,
) -> (JournalHandle, JoinHandle<()>) {
    JournalHandle::start(
        scratch.journal(),
        disk,
        Box::new(Arc::clone(world)),
        Arc::new(|| NOW),
        queue,
    )
    .await
    .expect("journal owner")
}

/// Begins and offers the two groups.
async fn offer_two_groups(handle: &JournalHandle) {
    handle.begin(two_groups(), ID, END).await.expect("begin");
    let targets = vec![Some(target(0)), Some(target(1))];
    handle.offer_all(ID, targets).await.expect("offer");
}

/// One command of the scenario; `true` when it succeeded.
async fn command(
    handle: &JournalHandle,
    hook: &impl RotationConfirm,
    world: &World,
    index: usize,
) -> bool {
    match index {
        0 => handle.begin(two_groups(), ID, END).await.is_ok(),
        1 => {
            let targets = vec![Some(target(0)), Some(target(1))];
            handle.offer_all(ID, targets).await.is_ok()
        }
        // The acceptance, and the same one sent again.
        2 | 3 => {
            let accepted = hook.confirm(contact(0), offer_of(0)).await;
            if accepted {
                let held = state_of(&on_disk(&world.path), ID, contact(0));
                assert_eq!(held, Some(MemberState::Moved));
                assert!(!world.lock().unsynced);
            }
            accepted
        }
        4 => handle.cancel(ID, vec![contact(2)]).await == Ok(Vec::new()),
        _ => {
            let close = SessionClose::CloseLive;
            handle.cut(ID, contact(0), close).await.is_ok()
        }
    }
}

/// Runs the commands from `first`; the index of the first that does not succeed.
async fn run(handle: &JournalHandle, world: &World, first: usize) -> Option<usize> {
    let hook = handle.confirm_hook(source());
    for index in first..COMMANDS {
        if !command(handle, &hook, world, index).await {
            return Some(index);
        }
    }
    None
}

/// The scenario with one crash, reopened and finished: the file, the effects and
/// the steps of the first run.
async fn scenario(crash: Option<(usize, bool)>) -> (String, BTreeSet<Seen>, usize) {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let (handle, task) = start(&scratch, world.clone(), &world, QUEUE).await;
    world.arm(crash);
    let failed = run(&handle, &world, 0).await;
    let steps = world.lock().steps;
    drop(handle);
    task.await.expect("owner ends");
    assert_eq!(failed.is_some(), crash.is_some(), "{crash:?}");

    if let Some(first) = failed {
        world.arm(None);
        let (handle, task) = start(&scratch, world.clone(), &world, QUEUE).await;
        assert!(!scratch.staged().exists(), "{crash:?}");
        // Before anything is repeated, a written cut is known to the next start,
        // also when the key was never removed.
        if first == COMMANDS - 1 {
            let (step, performed) = crash.expect("a crashed run");
            let written = (step, performed) >= (CUT_RENAME, true);
            let expected = if written {
                vec![contact(0)]
            } else {
                Vec::new()
            };
            let journal = handle.snapshot().await.expect("snapshot");
            assert_eq!(journal.cuts(source()), expected, "{crash:?}");
        }
        assert_eq!(run(&handle, &world, first).await, None, "{crash:?}");
        drop(handle);
        task.await.expect("owner ends");
    }

    let text = fs::read_to_string(scratch.journal()).expect("journal file");
    let trace = world.lock();
    assert_eq!(trace.unjustified, Vec::new(), "{crash:?}");
    (text, trace.effects.clone(), steps)
}

#[tokio::test]
async fn a_crash_at_any_step_and_a_repeat_reach_the_uncrashed_end() {
    let (text, effects, steps) = scenario(None).await;
    assert_eq!(steps, STEPS);
    assert_eq!(effects.len(), 7);
    for step in 0..steps {
        for performed in [false, true] {
            let (crashed_text, crashed_effects, _) = scenario(Some((step, performed))).await;
            assert_eq!(crashed_text, text, "step {step}, performed {performed}");
            assert_eq!(
                crashed_effects, effects,
                "step {step}, performed {performed}"
            );
        }
    }
}
