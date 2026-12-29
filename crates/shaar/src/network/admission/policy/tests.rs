use super::*;
use crate::identity::Identity;
use crate::network::signaling::peer_id;
use crate::network::{Confirmation, RotationOffer, RotationPhase};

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
fn a_key_removed_after_the_mark_stays_out_of_an_admission_that_read_earlier() {
    let (a, b, c) = (key(1), key(2), key(3));
    let table = Allowlist::new(&[a]).expect("list builds");
    let before = Allowlist::removal_mark();
    table.remove(a, false).expect("removed");
    assert_eq!(table.allow_unless_removed(a, before), Ok(false));
    assert!(!table.contains(&a));
    // A step that read after the removal admits it, as does one for another key.
    assert_eq!(table.allow_unless_removed(b, before), Ok(true));
    let after = Allowlist::removal_mark();
    assert_eq!(table.allow_unless_removed(a, after), Ok(true));
    table.remove(c, false).expect("an absent key");
    assert_eq!(table.allow_unless_removed(c, after), Ok(false));
    assert_eq!(table.allow(c), Ok(()), "the program calls for it");
    assert_eq!(table.allow_unless_removed(c, after), Ok(true));
    // A table of two keys keeps the two latest removals.
    let small = Allowlist::live(&[], 2, key(9), None).expect("list builds");
    let since = Allowlist::removal_mark();
    for gone in [a, b, a, c] {
        small.remove(gone, false).expect("removed");
    }
    assert_eq!(small.allow_unless_removed(a, since), Ok(false));
    assert_eq!(small.allow_unless_removed(c, since), Ok(false));
    assert_eq!(
        small.allow_unless_removed(b, since),
        Ok(true),
        "the oldest went"
    );
}

#[test]
fn contact_pause_is_transient_idempotent_and_independent_of_access_and_places() {
    let (a, b) = (key(1), key(2));
    let table = Allowlist::new(&[a, b]).expect("list builds");
    let places = table.places();
    assert!(!table.is_paused(a));
    assert_eq!(table.lookup(&a), KeyLookup::Active);

    assert_eq!(table.pause(a), Ok(()));
    assert_eq!(table.pause(a), Ok(()));
    assert!(table.is_paused(a));
    assert_eq!(table.lookup(&a), KeyLookup::Paused);
    assert_eq!(table.lookup(&b), KeyLookup::Active);
    let mut expected_keys = vec![a, b];
    expected_keys.sort_unstable();
    assert_eq!(table.keys().collect::<Vec<_>>(), expected_keys);
    assert_eq!(table.places(), places);

    assert_eq!(table.set_access(a, KeyAccess::Refused), Ok(()));
    assert_eq!(table.lookup(&a), KeyLookup::Paused);
    assert_eq!(table.resume(a), Ok(()));
    assert_eq!(table.lookup(&a), KeyLookup::Refused);
    assert_eq!(table.resume(a), Ok(()));
    assert_eq!(table.set_access(a, KeyAccess::Active), Ok(()));
    assert_eq!(table.lookup(&a), KeyLookup::Active);

    assert_eq!(table.pause(key(3)), Err(AccessError::Absent));
    assert_eq!(table.resume(key(3)), Err(AccessError::Absent));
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

#[test]
fn named_keys_take_the_first_places_in_the_order_given() {
    let keys = sorted_keys(19);
    let table = Allowlist::live(&keys[..18], 19, key(200), None).expect("live table builds");
    let changes = table.changes();
    table.prioritize(&[keys[0], keys[1]]);
    assert_eq!(*changes.borrow(), 0, "the order was that already");
    // A repeated name counts once; a name the table does not hold is skipped.
    let names = [keys[17], keys[16], keys[18], keys[17]];
    table.prioritize(&names);
    table.prioritize(&names);
    assert_eq!(*changes.borrow(), 1, "one change of the order, then none");
    let expected: Vec<PeerKey> = [keys[17], keys[16]]
        .into_iter()
        .chain(keys[..14].iter().copied())
        .collect();
    assert_eq!(table.places(), expected);
    assert_eq!(table.allow(keys[18]), Ok(()));
    assert_eq!(table.places(), expected, "a run-time key goes last");

    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: key(201),
        window_end: 0,
    };
    let moved = table.restore_rotation(keys[17], offer, RotationPhase::Moved, 0);
    assert_eq!(moved, Ok(()));
    let mut after = expected[1..].to_vec();
    after.push(keys[14]);
    assert_eq!(table.places(), after, "a named key that moved ranks last");
}

#[test]
fn the_generation_rises_once_per_effective_change() {
    let (a, b, c) = (key(1), key(2), key(3));
    let table = Allowlist::live(&[a], 2, key(9), None).expect("live table builds");
    let changes = table.changes();
    let generation = || *changes.borrow();
    assert_eq!(generation(), 0);

    table.allow(a).unwrap();
    assert_eq!(table.remove(c, false), Ok(()));
    assert_eq!(
        generation(),
        0,
        "a present or an absent key changes nothing"
    );
    table.allow(b).unwrap();
    assert_eq!(generation(), 1);
    assert!(table.allow(c).is_err() && table.allow(key(9)).is_err());
    assert!(table.set_access(c, KeyAccess::Refused).is_err());
    table.set_access(a, KeyAccess::Active).unwrap();
    assert_eq!(generation(), 1, "refused and repeated calls");
    table.set_access(a, KeyAccess::Refused).unwrap();
    table.set_access(a, KeyAccess::Refused).unwrap();
    assert_eq!(generation(), 2);
    table.set_access(a, KeyAccess::Active).unwrap();
    assert_eq!(generation(), 3);
    table.remove(b, true).unwrap();
    table.remove(b, true).unwrap();
    assert_eq!(generation(), 4);

    // Only a move changes the places; an offer and its withdrawal do not.
    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: c,
        window_end: 10,
    };
    table.offer_rotation(a, offer, 0).unwrap();
    table.withdraw_rotation(&a, offer.rotation_id).unwrap();
    table.offer_rotation(a, offer, 0).unwrap();
    assert_eq!(generation(), 4);
    table.mark_moved(&a, &offer);
    table.mark_moved(&a, &offer);
    assert_eq!(generation(), 5);
    let restore = |phase| table.restore_rotation(a, offer, phase, 0).unwrap();
    restore(RotationPhase::Moved);
    assert_eq!(generation(), 5);
    restore(RotationPhase::Offered);
    assert_eq!(generation(), 6);
}

#[test]
fn a_confirmed_move_raises_the_generation_once() {
    let (a, c) = (key(1), key(3));
    let offer = RotationOffer {
        rotation_id: [1; 16],
        target: c,
        window_end: 10,
    };
    // Whether the record moves the contact while the hook runs, and the hook's answer.
    for (recorded, confirmed, rises) in [(false, true, 1), (false, false, 0), (true, true, 1)] {
        let table = Allowlist::new(&[a]).expect("list builds");
        table.offer_rotation(a, offer, 0).unwrap();
        let changes = table.changes();
        let Confirmation::Lead(flight, _) = table.begin_confirmation(&a, &offer, 0) else {
            panic!("the first acceptance leads");
        };
        if recorded {
            table.mark_moved(&a, &offer);
        }
        table.finish_confirmation(&a, &flight, confirmed);
        assert_eq!(*changes.borrow(), rises, "{recorded} {confirmed}");
    }
}
