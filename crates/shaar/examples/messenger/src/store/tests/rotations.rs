//! The seal of the rotation journal: what it opens and what it refuses.

use shaar::JournalSeal;

use super::vault::made;
use crate::store::Store;
use crate::store::disk::memory::MemoryDisk;
use crate::store::seal::NONCE_LEN;

const PLAIN: &[u8] = b"version: 1\nrotations: []\n";

fn seal_of(disk: &MemoryDisk) -> impl JournalSeal + use<> {
    let store = Store::unlock(disk.clone(), Some("pw")).expect("the store opens");
    store.rotation_seal()
}

#[test]
fn what_the_seal_made_opens_only_whole_and_only_with_its_store() {
    let disk = made(Some("pw"));
    let seal = seal_of(&disk);
    let first = seal.seal(PLAIN).expect("sealed");
    let second = seal.seal(PLAIN).expect("sealed");
    assert_ne!(first, second, "a new nonce each time");
    assert!(!first.windows(7).any(|held| held == b"version"));
    assert!(first.len() <= PLAIN.len() + 4096, "the SDK's allowance");
    drop(seal);

    // The same store after a reopen.
    let seal = seal_of(&disk);
    for sealed in [&first, &second] {
        assert_eq!(seal.open(sealed).as_deref(), Some(PLAIN));
    }
    assert_eq!(seal_of(&made(Some("pw"))).open(&first), None);
    for at in [0, NONCE_LEN, first.len() - 1] {
        let mut changed = first.clone();
        changed[at] ^= 1;
        assert_eq!(seal.open(&changed), None, "byte {at}");
    }
    for short in [&first[..first.len() - 1], &first[..NONCE_LEN], &[]] {
        assert_eq!(seal.open(short), None, "{} bytes", short.len());
    }
}
