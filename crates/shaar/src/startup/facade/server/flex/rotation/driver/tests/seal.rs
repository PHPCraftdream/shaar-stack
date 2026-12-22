//! A sealed journal behind the driver: what is on disk, the reopening, and a seal
//! that stops sealing.

use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::super::super::desk::RotationConfirm;
use super::super::super::run::ToySeal;
use super::super::{JournalSeal, RotationStage, RotatorError};
use super::*;
use crate::RotationPhase;

const WINDOW: Duration = Duration::from_secs(600);

/// A `ToySeal` that can be told to seal nothing.
struct Switch(Arc<AtomicBool>);

impl JournalSeal for Switch {
    fn seal(&self, plain: &[u8]) -> Option<Vec<u8>> {
        if self.0.load(Ordering::SeqCst) {
            return None;
        }
        ToySeal(7).seal(plain)
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        ToySeal(7).open(sealed)
    }
}

async fn open(bench: &Bench, seal: impl JournalSeal) -> Result<Rotator, RotatorError> {
    let host = Arc::clone(&bench.script);
    Rotator::open_sealed(bench.scratch.journal(), host, seal).await
}

#[tokio::test]
async fn a_sealed_journal_reopens_to_the_same_view_and_only_with_its_seal() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[]);
    bench.script.run(target.server());
    bench.script.answer(0, target.server());
    let rotator = open(&bench, ToySeal(7)).await.expect("opens");
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    rotator.advance(id).await.expect("advanced");
    let offer = bench.source.offer_to(A).expect("offered");
    let hook = rotator.handle.confirm_hook(bench.source.key);
    assert!(hook.confirm(key(A), offer).await);
    let view = rotator.watch().borrow().clone();
    assert_eq!(view.rotations[0].stage, RotationStage::Finished);
    rotator.close().await;

    let written = fs::read(bench.scratch.journal()).expect("journal");
    for tag in [SOURCE, A, T0] {
        let hex: String = key(tag)
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        for secret in [hex.as_bytes(), key(tag).as_bytes().as_slice()] {
            let found = written.windows(secret.len()).any(|held| held == secret);
            assert!(!found, "the key {tag} is readable");
        }
    }

    let host = Arc::clone(&bench.script);
    let plain = Rotator::open(bench.scratch.journal(), host).await;
    assert_eq!(plain.err(), Some(RotatorError::Content));
    let other = open(&bench, ToySeal(8)).await;
    assert_eq!(other.err(), Some(RotatorError::Content));
    assert!(fs::read(bench.scratch.journal()).expect("journal") == written);

    // The refused calls released the file.
    let rotator = open(&bench, ToySeal(7)).await.expect("reopens");
    let again = rotator.watch().borrow().clone();
    assert_eq!(again, view);
    rotator.close().await;
}

#[tokio::test]
async fn a_seal_that_cannot_seal_records_nothing_and_tells_no_server() {
    let bench = Bench::new();
    let target = Fake::new(T0, &[]);
    bench.script.answer(0, target.server());
    let broken = Arc::new(AtomicBool::new(true));
    let rotator = open(&bench, Switch(Arc::clone(&broken)))
        .await
        .expect("opens");
    let failed = RotatorError::File(io::ErrorKind::Other);
    let read = || fs::read(bench.scratch.journal()).expect("journal");

    assert_eq!(rotator.begin(fresh(&[A]), WINDOW).await, Err(failed));
    assert!(rotator.watch().borrow().rotations.is_empty());
    assert!(!bench.scratch.journal().exists());

    broken.store(false, Ordering::SeqCst);
    let id = rotator.begin(fresh(&[A]), WINDOW).await.expect("begun");
    let held = read();
    broken.store(true, Ordering::SeqCst);
    assert_eq!(rotator.advance(id).await, Err(failed));
    assert_eq!(bench.source.offer_to(A), None);
    assert_eq!(progress(&rotator, id), [ContactProgress::Planned]);
    assert!(read() == held);

    broken.store(false, Ordering::SeqCst);
    rotator.advance(id).await.expect("advanced");
    let offer = bench.source.offer_to(A).expect("offered");
    let held = read();
    let hook = rotator.handle.confirm_hook(bench.source.key);
    broken.store(true, Ordering::SeqCst);
    assert!(!hook.confirm(key(A), offer).await);
    assert_eq!(progress(&rotator, id), [ContactProgress::Offered]);
    assert_eq!(
        bench.source.control.rotation(&key(A)),
        Some((offer, RotationPhase::Offered))
    );
    assert!(read() == held);

    broken.store(false, Ordering::SeqCst);
    assert!(hook.confirm(key(A), offer).await);
    assert_eq!(progress(&rotator, id), [ContactProgress::Moved]);
    rotator.close().await;
}
