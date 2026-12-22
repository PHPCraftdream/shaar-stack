//! The hook, the queue, the refusals and the shutdown of the owner task.

use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};

use tokio::sync::mpsc;

use super::super::super::file::{Disk, FileError, Step, SystemDisk};
use super::super::super::owner::{EffectError, Effects, JournalHandle, QUEUE, RunError};
use super::super::file::{Failing, Scratch};
use super::*;

#[tokio::test]
async fn a_cancel_and_an_acceptance_in_either_order() {
    for cancel_first in [true, false] {
        let scratch = Scratch::create();
        let world = World::new(&scratch);
        let (handle, _task) = start(&scratch, Arc::new(SystemDisk), &world, QUEUE).await;
        offer_two_groups(&handle).await;
        let hook = handle.confirm_hook(source());
        let withdrawn = Seen::Withdraw(source(), contact(0), ID);
        let held = if cancel_first {
            assert_eq!(handle.cancel(ID, vec![contact(0)]).await, Ok(Vec::new()));
            assert!(!hook.confirm(contact(0), offer_of(0)).await);
            MemberState::Cancelled
        } else {
            assert!(hook.confirm(contact(0), offer_of(0)).await);
            assert_eq!(handle.cancel(ID, vec![contact(0)]).await, Ok(vec![0]));
            MemberState::Moved
        };
        let journal = on_disk(&scratch.journal());
        assert_eq!(state_of(&journal, ID, contact(0)), Some(held));
        assert_eq!(world.lock().effects.contains(&withdrawn), cancel_first);
    }
}

#[tokio::test]
async fn the_hook_refuses_after_a_failed_write_and_accepts_the_retry() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let disk = Arc::new(Failing::default());
    let (handle, _task) = start(&scratch, disk.clone(), &world, QUEUE).await;
    offer_two_groups(&handle).await;
    let hook = handle.confirm_hook(source());
    for step in [Step::Create, Step::Write, Step::Sync, Step::Rename] {
        disk.arm(&[step]);
        assert!(!hook.confirm(contact(0), offer_of(0)).await, "{step:?}");
        let journal = handle.snapshot().await.expect("snapshot");
        assert_eq!(*journal, on_disk(&scratch.journal()));
        assert_eq!(
            state_of(&journal, ID, contact(0)),
            Some(MemberState::Offered)
        );
    }
    assert!(hook.confirm(contact(0), offer_of(0)).await);
    // Another target, another source and a stranger are refused.
    assert!(!hook.confirm(contact(1), offer_of(1)).await);
    assert!(!hook.confirm(contact(9), offer_of(0)).await);
    let other = handle.confirm_hook(target(5));
    assert!(!other.confirm(contact(1), offer_of(0)).await);
}

#[tokio::test]
async fn an_unsynced_write_is_repaired_before_any_effect() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let disk = Arc::new(Failing::default());
    let (handle, _task) = start(&scratch, disk.clone(), &world, QUEUE).await;
    disk.arm(&[Step::SyncDirectory]);
    let denied = FileError::Io(Step::SyncDirectory, io::ErrorKind::PermissionDenied);
    assert_eq!(
        handle.begin(two_groups(), ID, END).await,
        Err(RunError::File(denied))
    );
    assert_ne!(on_disk(&scratch.journal()), Journal::default());
    // Changes nothing in the memory, which still wins over the file.
    assert_eq!(handle.forget(ID).await, Ok(()));
    assert_eq!(on_disk(&scratch.journal()), Journal::default());
    offer_two_groups(&handle).await;
    assert_eq!(world.lock().effects.len(), 4);
}

#[tokio::test]
async fn the_record_refuses_with_its_own_error_and_forget_drops_a_finished_one() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let (handle, _task) = start(&scratch, Arc::new(SystemDisk), &world, QUEUE).await;
    offer_two_groups(&handle).await;
    assert_eq!(
        handle.begin(two_groups(), ID, END + 1).await,
        Err(RunError::Journal(JournalError::IdInUse))
    );
    assert_eq!(
        handle.forget(ID).await,
        Err(RunError::Journal(JournalError::Unfinished))
    );
    assert_eq!(
        handle.cancel(OTHER, Vec::new()).await,
        Err(RunError::Journal(JournalError::UnknownRotation))
    );
    let all = [0, 1, 2, 3].map(contact).to_vec();
    assert_eq!(handle.cancel(ID, all).await, Ok(Vec::new()));
    assert_eq!(handle.forget(ID).await, Ok(()));
    assert_eq!(handle.forget(ID).await, Ok(()));
    let journal = handle.snapshot().await.expect("snapshot");
    assert_eq!(*journal, Journal::default());
    assert_eq!(on_disk(&scratch.journal()), Journal::default());
}

/// Servers that answer every call as told, and count the calls.
#[derive(Default)]
struct Answering {
    refusal: Mutex<Option<(RotationOfferError, AccessError)>>,
    calls: AtomicUsize,
}

impl Answering {
    fn answer(&self) -> Option<(RotationOfferError, AccessError)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.refusal.lock().expect("refusal")
    }

    fn set(&self, refusal: Option<(RotationOfferError, AccessError)>) {
        *self.refusal.lock().expect("refusal") = refusal;
    }
}

impl Effects for Arc<Answering> {
    fn offer(&self, _: PeerKey, _: PeerKey, _: RotationOffer) -> Result<(), RotationOfferError> {
        self.answer().map_or(Ok(()), |(error, _)| Err(error))
    }

    fn withdraw(&self, _: PeerKey, _: PeerKey, _: RotationId) -> Result<(), RotationOfferError> {
        self.answer().map_or(Ok(()), |(error, _)| Err(error))
    }

    fn remove(&self, _: PeerKey, _: PeerKey, _: SessionClose) -> Result<(), AccessError> {
        self.answer().map_or(Ok(()), |(_, error)| Err(error))
    }

    fn reapply(
        &self,
        _: PeerKey,
        _: PeerKey,
        _: RotationOffer,
        _: RotationPhase,
    ) -> Result<(), RotationOfferError> {
        self.answer().map_or(Ok(()), |(error, _)| Err(error))
    }

    fn moved(&self, _: PeerKey, _: PeerKey, _: RotationOffer) {}
}

#[tokio::test]
async fn a_failed_lift_write_keeps_the_cut_and_a_repeat_succeeds() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let disk = Arc::new(Failing::default());
    let (handle, task) = start(&scratch, disk.clone(), &world, QUEUE).await;
    offer_two_groups(&handle).await;
    let close = SessionClose::KeepLive;
    assert_eq!(handle.cut(ID, contact(0), close).await, Ok(()));
    let effects = world.lock().effects.clone();
    for step in [Step::Create, Step::Write, Step::Sync, Step::Rename] {
        disk.arm(&[step]);
        let lifted = handle.lift_cut(ID, contact(0)).await;
        assert!(matches!(lifted, Err(RunError::File(_))), "{step:?}");
        let journal = handle.snapshot().await.expect("snapshot");
        assert_eq!(*journal, on_disk(&scratch.journal()));
        assert_eq!(state_of(&journal, ID, contact(0)), Some(MemberState::Cut));
    }
    drop(handle);
    task.await.expect("owner ends");

    // A restart still finds the cut, and the repeat lifts it.
    let (handle, _task) = start(&scratch, disk, &world, QUEUE).await;
    let journal = handle.snapshot().await.expect("snapshot");
    assert_eq!(journal.cuts(source()), [contact(0)]);
    assert_eq!(handle.lift_cut(ID, contact(0)).await, Ok(()));
    assert_eq!(handle.lift_cut(ID, contact(0)).await, Ok(()));
    let journal = on_disk(&scratch.journal());
    assert_eq!(
        state_of(&journal, ID, contact(0)),
        Some(MemberState::Cancelled)
    );
    assert_eq!(world.lock().effects, effects, "a lift has no effect");
    assert_eq!(
        handle.lift_cut(OTHER, contact(0)).await,
        Err(RunError::Journal(JournalError::UnknownRotation))
    );
}

#[tokio::test]
async fn a_failed_reapply_is_reported_after_every_contact_and_writes_nothing() {
    let scratch = Scratch::create();
    let servers = Arc::new(Answering::default());
    let disk = Arc::new(Failing::default());
    let (handle, _task) = JournalHandle::start(
        scratch.journal(),
        disk.clone(),
        Box::new(Arc::clone(&servers)),
        Arc::new(|| NOW),
        QUEUE,
    )
    .await
    .expect("journal owner");
    offer_two_groups(&handle).await;
    let calls = || servers.calls.load(Ordering::SeqCst);
    let before = calls();
    let written = fs::read(scratch.journal()).expect("journal file");
    disk.arm(&[Step::Create]);
    let all = [0, 1, 2, 9].map(contact).to_vec();

    servers.set(Some((RotationOfferError::Closed, AccessError::Closed)));
    assert_eq!(handle.reapply(source(), all.clone()).await, Ok(()));
    assert_eq!(calls(), before + 3);
    let refusal = (RotationOfferError::NotActive, AccessError::UnknownKey);
    servers.set(Some(refusal));
    let failed = RunError::Effect(EffectError::Rotation(refusal.0));
    assert_eq!(handle.reapply(source(), all.clone()).await, Err(failed));
    assert_eq!(calls(), before + 6);
    assert_eq!(handle.reapply(target(5), all).await, Ok(()));
    assert_eq!(calls(), before + 6);
    assert_eq!(fs::read(scratch.journal()).expect("journal file"), written);
}

#[tokio::test]
async fn a_failed_effect_is_reported_and_a_repeat_performs_it_again() {
    let scratch = Scratch::create();
    let servers = Arc::new(Answering::default());
    let (handle, _task) = JournalHandle::start(
        scratch.journal(),
        Arc::new(SystemDisk),
        Box::new(Arc::clone(&servers)),
        Arc::new(|| NOW),
        QUEUE,
    )
    .await
    .expect("journal owner");
    let calls = || servers.calls.load(Ordering::SeqCst);
    let targets = || vec![Some(target(0)), Some(target(1))];
    let close = SessionClose::KeepLive;

    // A stopping Server is not an error.
    servers.set(Some((RotationOfferError::Closed, AccessError::Closed)));
    offer_two_groups(&handle).await;
    assert_eq!(handle.cancel(ID, vec![contact(2)]).await, Ok(Vec::new()));
    assert_eq!(handle.cut(ID, contact(0), close).await, Ok(()));
    assert_eq!(calls(), 6);

    let refusal = (RotationOfferError::NotActive, AccessError::UnknownKey);
    servers.set(Some(refusal));
    let offer = RunError::Effect(EffectError::Rotation(refusal.0));
    let access = RunError::Effect(EffectError::Access(refusal.1));
    // Every open offer is tried: contacts 1 and 3.
    assert_eq!(handle.offer_all(ID, targets()).await, Err(offer));
    assert_eq!(calls(), 8);
    assert_eq!(handle.cancel(ID, vec![contact(3)]).await, Err(offer));
    assert_eq!(handle.cut(ID, contact(0), close).await, Err(access));
    let journal = on_disk(&scratch.journal());
    assert_eq!(
        state_of(&journal, ID, contact(3)),
        Some(MemberState::Cancelled)
    );

    servers.set(None);
    assert_eq!(handle.cancel(ID, vec![contact(3)]).await, Ok(Vec::new()));
    assert_eq!(handle.cut(ID, contact(0), close).await, Ok(()));
    assert_eq!(calls(), 12);
}

/// Panics in the next write once armed.
#[derive(Default)]
struct Panicking(AtomicBool);

impl Disk for Panicking {
    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        assert!(!self.0.swap(false, Ordering::SeqCst), "armed write");
        SystemDisk.write(file, bytes)
    }
}

#[tokio::test]
async fn a_panic_in_a_write_is_reported_and_the_next_command_writes() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let disk = Arc::new(Panicking::default());
    let (handle, _task) = start(&scratch, disk.clone(), &world, QUEUE).await;
    offer_two_groups(&handle).await;
    disk.0.store(true, Ordering::SeqCst);
    assert_eq!(
        handle.cancel(ID, vec![contact(2)]).await,
        Err(RunError::Writer)
    );
    assert!(scratch.staged().exists());
    assert_eq!(handle.cancel(ID, vec![contact(2)]).await, Ok(Vec::new()));
    assert!(!scratch.staged().exists());
    let journal = on_disk(&scratch.journal());
    assert_eq!(
        state_of(&journal, ID, contact(2)),
        Some(MemberState::Cancelled)
    );
}

/// Holds one write until released.
struct Gate {
    held: AtomicBool,
    entered: mpsc::UnboundedSender<()>,
    release: Mutex<std_mpsc::Receiver<()>>,
}

impl Gate {
    fn new() -> (Arc<Self>, mpsc::UnboundedReceiver<()>, std_mpsc::Sender<()>) {
        let (entered, inside) = mpsc::unbounded_channel();
        let (release, released) = std_mpsc::channel();
        let gate = Arc::new(Self {
            held: AtomicBool::new(false),
            entered,
            release: Mutex::new(released),
        });
        (gate, inside, release)
    }

    fn hold(&self) {
        self.held.store(true, Ordering::SeqCst);
    }
}

impl Disk for Gate {
    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        if self.held.swap(false, Ordering::SeqCst) {
            let _ = self.entered.send(());
            // A dropped sender releases too, so a failed test does not hang.
            let _ = self.release.lock().expect("release").recv();
        }
        SystemDisk.write(file, bytes)
    }
}

#[tokio::test]
async fn a_full_queue_refuses_the_hook_and_the_commands() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let (gate, mut inside, release) = Gate::new();
    let (handle, _task) = start(&scratch, gate.clone(), &world, 1).await;
    offer_two_groups(&handle).await;
    let hook = handle.confirm_hook(source());
    gate.hold();
    let first = hook.confirm(contact(0), offer_of(0));
    inside.recv().await.expect("the first write");
    let second = hook.confirm(contact(1), offer_of(0));
    assert!(!hook.confirm(contact(2), offer_of(1)).await);
    assert_eq!(handle.snapshot().await, Err(RunError::Busy));
    release.send(()).expect("release");
    assert!(first.await);
    assert!(second.await);
    let journal = on_disk(&scratch.journal());
    assert_eq!(
        state_of(&journal, ID, contact(2)),
        Some(MemberState::Offered)
    );
}

#[tokio::test]
async fn a_queued_acceptance_is_judged_at_the_time_of_its_call() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let (gate, mut inside, release) = Gate::new();
    let time = Arc::new(AtomicU64::new(NOW));
    let clock = {
        let time = Arc::clone(&time);
        move || time.load(Ordering::SeqCst)
    };
    let (handle, _task) = JournalHandle::start(
        scratch.journal(),
        gate.clone(),
        Box::new(world),
        Arc::new(clock),
        QUEUE,
    )
    .await
    .expect("journal owner");
    offer_two_groups(&handle).await;
    let hook = handle.confirm_hook(source());
    gate.hold();
    let first = hook.confirm(contact(0), offer_of(0));
    inside.recv().await.expect("the first write");
    let second = hook.confirm(contact(1), offer_of(0));
    time.store(END, Ordering::SeqCst);
    release.send(()).expect("release");
    assert!(first.await);
    assert!(second.await);
    assert!(!hook.confirm(contact(2), offer_of(1)).await);
    // A moved contact is confirmed also after the window.
    assert!(hook.confirm(contact(0), offer_of(0)).await);
}

#[tokio::test]
async fn a_dropped_hook_future_is_still_written_and_the_retry_accepts() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let (gate, mut inside, release) = Gate::new();
    let (handle, _task) = start(&scratch, gate.clone(), &world, QUEUE).await;
    offer_two_groups(&handle).await;
    let hook = handle.confirm_hook(source());
    gate.hold();
    let first = hook.confirm(contact(0), offer_of(0));
    inside.recv().await.expect("the write");
    drop(first);
    release.send(()).expect("release");
    assert!(hook.confirm(contact(0), offer_of(0)).await);
    let journal = on_disk(&scratch.journal());
    assert_eq!(state_of(&journal, ID, contact(0)), Some(MemberState::Moved));
}

#[tokio::test]
async fn dropping_every_handle_ends_the_task_after_the_command_in_progress() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let (gate, mut inside, release) = Gate::new();
    let (handle, task) = start(&scratch, gate.clone(), &world, QUEUE).await;
    offer_two_groups(&handle).await;
    let hook = handle.confirm_hook(source());
    gate.hold();
    let first = hook.confirm(contact(0), offer_of(0));
    inside.recv().await.expect("the write");
    let second = hook.confirm(contact(1), offer_of(0));
    drop(hook);
    drop(handle);
    release.send(()).expect("release");
    task.await.expect("owner ends");
    assert!(first.await);
    assert!(!second.await);
    let journal = on_disk(&scratch.journal());
    assert_eq!(state_of(&journal, ID, contact(0)), Some(MemberState::Moved));
    assert_eq!(
        state_of(&journal, ID, contact(1)),
        Some(MemberState::Offered)
    );
    assert!(!scratch.staged().exists());
}

#[tokio::test]
async fn a_gone_owner_refuses_the_hook_and_the_commands() {
    let scratch = Scratch::create();
    let world = World::new(&scratch);
    let (handle, task) = start(&scratch, Arc::new(SystemDisk), &world, QUEUE).await;
    offer_two_groups(&handle).await;
    let hook = handle.confirm_hook(source());
    task.abort();
    assert!(task.await.expect_err("aborted").is_cancelled());
    assert!(!hook.confirm(contact(0), offer_of(0)).await);
    assert_eq!(handle.snapshot().await, Err(RunError::Closed));
    assert_eq!(handle.forget(ID).await, Err(RunError::Closed));
}

#[tokio::test]
async fn an_invalid_file_starts_no_owner() {
    let scratch = Scratch::create();
    fs::write(scratch.journal(), "version: [").expect("fixture file");
    let world = World::new(&scratch);
    let started = JournalHandle::start(
        scratch.journal(),
        Arc::new(SystemDisk),
        Box::new(world),
        Arc::new(|| NOW),
        QUEUE,
    )
    .await;
    assert_eq!(
        started.err(),
        Some(FileError::Content(JournalError::Malformed))
    );
}
