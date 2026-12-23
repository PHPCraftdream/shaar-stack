//! The keys file: a round trip, the password, every changed or cut byte, the bounds of what a
//! file may hold, and keys that are put into a store.

use shaar::PeerKey;
use shaar::identity::Identity;

use super::{made, open, same};
use crate::core::DisplayName;
use crate::core::contacts::TrustState;
use crate::core::state::{Bundle, BundleAddress, BundleContact, CutState};
use crate::runtime::data::KeyStore;
use crate::store::keys::bundle::{BundleError, MAX_FILE_BYTES, open_bundle, seal_bundle};
use crate::store::tests::vault::CHEAP;

fn identity(number: u16) -> Identity {
    let mut seed = [3; 32];
    seed[..2].copy_from_slice(&number.to_be_bytes());
    Identity::from_seed(seed)
}

fn key(number: u16) -> PeerKey {
    PeerKey::of(&identity(number))
}

fn name(text: &str) -> DisplayName {
    DisplayName::new(text).unwrap()
}

fn contact() -> BundleContact {
    BundleContact {
        name: name("Боб \"b\""),
        keys: vec![key(10), key(11)],
        current: key(11),
        spent: vec![key(10)],
        trust: TrustState::Blocked,
        offered: Some((key(12), 0)),
    }
}

fn address(number: u16) -> BundleAddress {
    BundleAddress {
        name: name("Home"),
        identity: identity(number),
        contacts: vec![contact()],
        cuts: vec![(key(13), CutState::Cut), (key(14), CutState::LetBack)],
    }
}

fn bundle() -> Bundle {
    Bundle {
        addresses: vec![address(1), address(2)],
    }
}

fn refused(file: &[u8], password: &str) -> BundleError {
    open_bundle(file, password).expect_err("refused")
}

#[test]
fn a_bundle_opens_with_its_password_and_shows_nothing_without() {
    let file = seal_bundle(&bundle(), "pw", CHEAP).unwrap();
    assert_eq!(&file[..9], b"SHAARMXP\x01");
    assert_eq!((file.len() - 74) % 4096, 0);
    let secret = identity(1).export_text().unwrap();
    assert!(!file.windows(secret.len()).any(|at| at == secret.as_bytes()));
    assert!(!file.windows(4).any(|at| at == b"Home"));

    let opened = open_bundle(&file, "pw").unwrap();
    assert_eq!(opened.addresses.len(), 2);
    let (first, sent) = (&opened.addresses[0], address(1));
    assert!(same(&first.identity, &sent.identity));
    assert_eq!(first.name, sent.name);
    assert_eq!(first.cuts, sent.cuts);
    let (held, sent) = (&first.contacts[0], contact());
    assert_eq!(held.name, sent.name);
    assert_eq!(held.keys, sent.keys);
    assert_eq!(held.current, sent.current);
    assert_eq!(held.spent, sent.spent);
    assert_eq!(held.trust, sent.trust);
    assert_eq!(held.offered, sent.offered);
}

#[test]
fn a_wrong_password_a_changed_byte_and_a_cut_file_are_refused() {
    let file = seal_bundle(&bundle(), "pw", CHEAP).unwrap();
    for password in ["", "pW", "pw "] {
        assert_eq!(refused(&file, password), BundleError::WrongOrDamaged);
    }
    // Every byte of the header and the nonce, and some of the body and the tag.
    let changed = (0..58).chain([58, 100, file.len() - 16, file.len() - 1]);
    for at in changed.filter(|&at| at != 8) {
        let mut bad = file.clone();
        bad[at] ^= 0x01;
        assert_eq!(refused(&bad, "pw"), BundleError::WrongOrDamaged, "{at}");
    }
    for length in [0, 7, 8, 9, 34, 58, 74, file.len() - 1] {
        assert_eq!(refused(&file[..length], "pw"), BundleError::WrongOrDamaged);
    }
    let mut longer = file.clone();
    longer.push(0);
    assert_eq!(refused(&longer, "pw"), BundleError::WrongOrDamaged);
}

#[test]
fn a_newer_version_a_hostile_cost_and_a_huge_file_cost_no_derivation() {
    let file = seal_bundle(&bundle(), "pw", CHEAP).unwrap();
    let mut newer = file.clone();
    newer[8] = 2;
    assert_eq!(refused(&newer, "pw"), BundleError::Newer);
    let mut older = file.clone();
    older[8] = 0;
    assert_eq!(refused(&older, "pw"), BundleError::WrongOrDamaged);
    let mut hostile = file;
    hostile[9..13].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(refused(&hostile, "pw"), BundleError::WrongOrDamaged);
    let huge = vec![0; MAX_FILE_BYTES + 1];
    assert_eq!(refused(&huge, "pw"), BundleError::TooLarge);
}

#[test]
fn what_is_above_a_bound_or_contradicts_itself_is_refused() {
    let opens = |bundle: Bundle| {
        let file = seal_bundle(&bundle, "pw", CHEAP).unwrap();
        open_bundle(&file, "pw").map(drop)
    };
    let one = |address| Bundle {
        addresses: vec![address],
    };
    let mut many_keys = address(1);
    many_keys.contacts[0].keys = (100..117).map(key).collect();
    let mut many_contacts = address(1);
    many_contacts.contacts = vec![contact(); 257];
    let mut many_cuts = address(1);
    many_cuts.cuts = vec![(key(13), CutState::Cut); 4097];
    let mut stray_asker = address(1);
    stray_asker.contacts[0].offered = Some((key(12), 1));
    for bad in [many_keys, many_contacts, many_cuts, stray_asker] {
        assert_eq!(opens(one(bad)), Err(BundleError::WrongOrDamaged));
    }
    let twice = Bundle {
        addresses: vec![address(1), address(1)],
    };
    assert_eq!(opens(twice), Err(BundleError::WrongOrDamaged));
    let many = Bundle {
        addresses: (1..=33).map(address).collect(),
    };
    assert_eq!(opens(many), Err(BundleError::WrongOrDamaged));
    assert_eq!(opens(one(address(1))), Ok(()));
}

#[tokio::test]
async fn a_put_key_is_kept_across_a_reopen() {
    let disk = made(Some("pw"));
    let keys = open(&disk, "pw").keys();
    let label = keys.put(identity(1)).await.unwrap();
    let again = keys.put(identity(1)).await.unwrap();
    assert_ne!(label, again, "each put takes its own label");
    drop(keys);
    let keys = open(&disk, "pw").keys();
    assert!(same(&keys.load(&label).await.unwrap(), &identity(1)));
}
