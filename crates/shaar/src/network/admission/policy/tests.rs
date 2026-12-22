use super::places::FALLBACK_PLACES;
use super::*;
use crate::identity::Identity;
use crate::network::signaling::peer_id;
use crate::network::{RotationOffer, RotationPhase};

fn identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l3aT");
    seed[4] = tag;
    Identity::from_seed(seed)
}

fn key(tag: u8) -> PeerKey {
    PeerKey::of(&identity(tag))
}

#[test]
fn new_and_default_start_lists_snapshot_in_order_and_clones_share_one_table() {
    let (a, b, c) = (key(1), key(2), key(3));
    let list = Allowlist::new(&[c, a, b, c]).expect("in-limit list builds");
    let mut expected = vec![c, a, b];
    expected.sort_unstable();
    assert_eq!(list.keys().collect::<Vec<_>>(), expected);
    assert!(list.contains(&a) && list.contains(&b) && list.contains(&c));
    assert!(!list.contains(&key(4)));
    let empty = Allowlist::default();
    assert_eq!(empty.keys().count(), 0);
    assert!(!empty.contains(&a));
    let clone = list.clone();
    clone
        .remove(b, false)
        .expect("removing a listed key succeeds");
    assert!(!list.contains(&b), "a clone is the same live table");
    assert!(list.contains(&a));
    assert_eq!(format!("{list:?}"), "Allowlist(..)");
    assert!(
        !format!("{list:?}").contains(&a.to_string()),
        "Debug reveals no key"
    );
}

#[test]
fn allow_is_idempotent_and_never_reopens_a_refused_key() {
    let (a, b) = (key(1), key(2));
    let table = Allowlist::new(&[a]).expect("list builds");
    assert_eq!(table.allow(a), Ok(()), "a present key is idempotent");
    assert_eq!(table.allow(b), Ok(()));
    assert!(table.contains(&b));
    assert_eq!(
        table.set_access(b, KeyAccess::Refused),
        Ok(()),
        "a present key changes access"
    );
    assert!(!table.contains(&b), "a refused key is not contained");
    assert!(!table.keys().any(|listed| listed == b));
    assert_eq!(table.allow(b), Ok(()), "allow on a present key succeeds");
    assert!(!table.contains(&b), "allow does not reopen a refused key");
    assert_eq!(table.set_access(b, KeyAccess::Active), Ok(()));
    assert!(table.contains(&b), "explicit set_access reopens it");
    assert_eq!(table.keys().filter(|listed| *listed == b).count(), 1);
}

#[test]
fn remove_is_idempotent_and_capacity_refuses_a_new_key() {
    let (a, b, c) = (key(1), key(2), key(3));
    let table = Allowlist::live(&[a, b], 2, key(9), None).expect("limit-2 table builds");
    assert_eq!(table.allow(c), Err(AccessError::Full { limit: 2 }));
    assert_eq!(
        table.keys().count(),
        2,
        "the refused add keeps the list at its limit"
    );
    assert!(!table.contains(&c));
    assert_eq!(
        table.remove(a, false),
        Ok(()),
        "a removal of a listed key succeeds"
    );
    assert_eq!(
        table.remove(a, true),
        Ok(()),
        "a repeated removal is idempotent"
    );
    assert!(!table.contains(&a));
    assert_eq!(table.allow(c), Ok(()), "a removed entry frees its slot");
    assert_eq!(table.keys().count(), 2);
    assert_eq!(
        Allowlist::live(&[a, b, c], 2, key(9), None).unwrap_err(),
        NetworkError::AllowlistTooLarge,
        "a start list over capacity is refused"
    );
}

#[test]
fn set_access_on_an_absent_key_is_typed() {
    let table = Allowlist::new(&[key(1)]).expect("list builds");
    assert_eq!(
        table.set_access(key(2), KeyAccess::Active),
        Err(AccessError::Absent)
    );
    assert_eq!(
        table.set_access(key(2), KeyAccess::Refused),
        Err(AccessError::Absent)
    );
}

#[test]
fn own_and_reserved_keys_are_refused_mutations() {
    let own = key(1);
    let relay = key(2);
    let relay_peer = peer_id(&relay.to_iroh()).expect("an ed25519 key derives a peer id");
    let table = Allowlist::live(&[key(3)], 4, own, Some(relay_peer)).expect("live table builds");
    assert_eq!(table.allow(own), Err(AccessError::OwnKey));
    assert_eq!(
        table.set_access(own, KeyAccess::Refused),
        Err(AccessError::OwnKey)
    );
    assert_eq!(table.allow(relay), Err(AccessError::Reserved));
    assert_eq!(
        table.set_access(relay, KeyAccess::Active),
        Err(AccessError::Reserved)
    );
    assert_eq!(table.remove(own, false), Err(AccessError::OwnKey));
    assert_eq!(table.remove(relay, true), Err(AccessError::Reserved));
    assert!(!table.contains(&own) && !table.contains(&relay));
    let direct = Allowlist::live(&[], 4, own, None).expect("direct table builds");
    assert_eq!(direct.allow(relay), Ok(()), "a direct Server pins no relay");
    assert!(direct.contains(&relay));
    assert_eq!(direct.allow(own), Err(AccessError::OwnKey));
}

/// `count` distinct keys in ascending order.
fn sorted_keys(count: u8) -> Vec<PeerKey> {
    let mut keys: Vec<PeerKey> = (0..count).map(key).collect();
    keys.sort_unstable();
    keys
}

#[test]
fn places_are_the_first_sixteen_start_keys_in_key_order() {
    assert_eq!(FALLBACK_PLACES, 16);
    for count in [0, 1, 16, 17] {
        let mut keys = sorted_keys(count);
        let expected = keys[..keys.len().min(FALLBACK_PLACES)].to_vec();
        keys.reverse();
        let table = Allowlist::new(&keys).expect("list builds");
        assert_eq!(table.places(), expected, "{count} start keys");
    }
    let mut all: Vec<PeerKey> = (0..=u8::MAX).map(key).collect();
    let table = Allowlist::new(&all).expect("256 keys build");
    all.sort_unstable();
    assert_eq!(table.places(), all[..FALLBACK_PLACES].to_vec());
}

#[test]
fn places_follow_removal_and_refusal_and_never_the_key_value() {
    let keys = sorted_keys(19);
    let (low, start) = keys.split_first().expect("19 keys");
    let table = Allowlist::live(start, 19, key(200), None).expect("live table builds");
    assert_eq!(table.places(), start[..16].to_vec());

    // A removed key frees its place for the next one; added again, it goes last.
    assert_eq!(table.remove(start[0], false), Ok(()));
    assert_eq!(table.places(), start[1..17].to_vec());
    assert_eq!(table.allow(start[0]), Ok(()));
    assert_eq!(table.places(), start[1..17].to_vec());

    // A run-time key lower than every start key displaces none of them.
    assert_eq!(table.allow(*low), Ok(()));
    assert_eq!(table.places(), start[1..17].to_vec());
    assert_eq!(table.allow(key(100)), Err(AccessError::Full { limit: 19 }));
    assert_eq!(table.places(), start[1..17].to_vec());

    // A refused key leaves the places; reopened, it returns at its own rank.
    assert_eq!(table.set_access(start[1], KeyAccess::Refused), Ok(()));
    assert_eq!(table.places(), start[2..18].to_vec());
    assert_eq!(table.set_access(start[1], KeyAccess::Active), Ok(()));
    assert_eq!(table.places(), start[1..17].to_vec());

    // Run-time keys rank in the order they were added, not in key order.
    for gone in &start[1..] {
        assert_eq!(table.remove(*gone, false), Ok(()));
    }
    assert_eq!(table.places(), vec![start[0], *low]);
}

#[test]
fn a_moved_contact_holds_a_place_only_when_one_is_left_over() {
    let keys = sorted_keys(17);
    let table = Allowlist::live(&keys, 17, key(200), None).expect("live table builds");
    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: key(201),
        window_end: 0,
    };
    let offered = table.restore_rotation(keys[0], offer, RotationPhase::Offered, 0);
    assert_eq!(offered, Ok(()));
    assert_eq!(
        table.places(),
        keys[..16].to_vec(),
        "an offer keeps the place"
    );
    let moved = table.restore_rotation(keys[0], offer, RotationPhase::Moved, 0);
    assert_eq!(moved, Ok(()));
    assert_eq!(
        table.places(),
        keys[1..].to_vec(),
        "a moved contact ranks last"
    );
    assert_eq!(table.remove(keys[1], false), Ok(()));
    let mut expected = keys[2..].to_vec();
    expected.push(keys[0]);
    assert_eq!(table.places(), expected, "a free place goes to it");
}
