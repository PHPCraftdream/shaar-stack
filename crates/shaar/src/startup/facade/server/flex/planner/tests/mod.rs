//! Planner tests: every grouping, bound, fault and precedence, the contact
//! contract and the pure invariants.

use crate::identity::{Identity, PeerKey};
use crate::{
    Contact, ContactState, Grouping, PlanError, RotationBounds, RotationGroup, RotationPlan,
    RotationRequest, RotationTarget, plan_rotation,
};
use ContactState::{Active, Moved, Redirecting, Retired};
use Grouping::{OneNewKey, Partition, PerContact};
use PlanError::*;
use RotationTarget::{Fresh, Key};

mod faults;

fn key(tag: u32) -> PeerKey {
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(b"l7Pl");
    seed[4..8].copy_from_slice(&tag.to_be_bytes());
    PeerKey::of(&Identity::from_seed(seed))
}
fn s() -> PeerKey {
    key(0x01)
}
fn a() -> PeerKey {
    key(0x11)
}
fn b() -> PeerKey {
    key(0x12)
}
fn c() -> PeerKey {
    key(0x13)
}
fn d() -> PeerKey {
    key(0x14)
}
fn z() -> PeerKey {
    key(0x31)
}
fn n1() -> PeerKey {
    key(0x21)
}
fn n2() -> PeerKey {
    key(0x22)
}
fn n3() -> PeerKey {
    key(0x23)
}

fn active(tag: u32) -> Contact {
    Contact {
        key: key(tag),
        state: Active,
    }
}

fn listed(keys: &[PeerKey]) -> Vec<Contact> {
    keys.iter()
        .map(|&key| Contact { key, state: Active })
        .collect()
}

fn abcd() -> [Contact; 4] {
    [active(0x11), active(0x12), active(0x13), active(0x14)]
}

fn many(count: u32) -> (Vec<Contact>, Vec<PeerKey>) {
    let contacts: Vec<Contact> = (0..count).map(|index| active(0x100 + index)).collect();
    let chosen = contacts.iter().map(|contact| contact.key).collect();
    (contacts, chosen)
}

fn plan_with(
    source: PeerKey,
    contacts: &[Contact],
    chosen: &[PeerKey],
    grouping: Grouping,
    targets: &[RotationTarget],
    bounds: RotationBounds,
) -> Result<RotationPlan, PlanError> {
    plan_rotation(&RotationRequest {
        source,
        contacts,
        chosen,
        grouping,
        targets,
        bounds,
    })
}

fn plan(
    contacts: &[Contact],
    chosen: &[PeerKey],
    grouping: Grouping,
    targets: &[RotationTarget],
) -> Result<RotationPlan, PlanError> {
    plan_with(
        s(),
        contacts,
        chosen,
        grouping,
        targets,
        RotationBounds::DEFAULT,
    )
}

fn fail_with(
    contacts: &[Contact],
    chosen: &[PeerKey],
    grouping: Grouping,
    targets: &[RotationTarget],
    bounds: RotationBounds,
) -> PlanError {
    plan_with(s(), contacts, chosen, grouping, targets, bounds).expect_err("must fail")
}

fn fail(chosen: &[PeerKey], grouping: Grouping, targets: &[RotationTarget]) -> PlanError {
    let contacts = abcd();
    fail_with(
        &contacts,
        chosen,
        grouping,
        targets,
        RotationBounds::DEFAULT,
    )
}

fn assert_groups(plan: &RotationPlan, expected: &[(RotationTarget, Vec<PeerKey>)]) {
    assert_eq!(plan.groups().len(), expected.len());
    for (group, (target, contacts)) in plan.groups().iter().zip(expected) {
        let group: &RotationGroup = group;
        assert_eq!(group.target(), *target);
        assert_eq!(group.contacts(), contacts.as_slice());
    }
}

fn assert_single(group: &RotationGroup, expected: PeerKey) {
    assert_eq!(group.contacts(), std::slice::from_ref(&expected));
}

fn shows_hex_key(text: &str) -> bool {
    text.contains("0x")
        || text
            .split(|c: char| !c.is_ascii_hexdigit())
            .any(|run| run.len() >= 32)
}

#[test]
fn t1_owner_two_of_four_contacts_share_one_new_key() {
    let contacts = abcd();
    let plan = plan(&contacts, &[a(), c()], OneNewKey, &[Key(n1())]).expect("2 of 4 plans");
    assert_eq!(plan.source(), s());
    assert_groups(&plan, &[(Key(n1()), vec![a(), c()])]);
    assert_eq!(plan.target_of(&a()), Some(Key(n1())));
    assert_eq!(plan.target_of(&b()), None);
    assert_eq!(plan.target_of(&c()), Some(Key(n1())));
    assert_eq!(plan.target_of(&d()), None);
}

#[test]
fn t2_one_key_for_all_keeps_choice_order() {
    let contacts = abcd();
    let chosen = [a(), b(), c(), d()];
    let plan = plan(&contacts, &chosen, OneNewKey, &[Key(n1())]).expect("one key for all");
    assert_groups(&plan, &[(Key(n1()), chosen.to_vec())]);
}

#[test]
fn t3_per_contact_takes_one_target_per_contact_in_choice_order() {
    let contacts = abcd();
    let forward = plan(&contacts, &[a(), c()], PerContact, &[Key(n1()), Key(n2())])
        .expect("per-contact plans");
    assert_groups(&forward, &[(Key(n1()), vec![a()]), (Key(n2()), vec![c()])]);
    let reversed = plan(&contacts, &[a(), c()], PerContact, &[Key(n2()), Key(n1())])
        .expect("reversed targets plan");
    assert_groups(&reversed, &[(Key(n2()), vec![a()]), (Key(n1()), vec![c()])]);
}

#[test]
fn t4_partition_normalises_each_group_to_choice_order() {
    let contacts = abcd();
    let plan = plan(
        &contacts,
        &[a(), b(), c(), d()],
        Partition(vec![vec![c(), a()], vec![d(), b()]]),
        &[Key(n1()), Key(n2())],
    )
    .expect("mixed partition plans");
    assert_groups(
        &plan,
        &[(Key(n1()), vec![a(), c()]), (Key(n2()), vec![b(), d()])],
    );
}

#[test]
fn t5_one_contact_plans_with_a_key_or_a_fresh_target() {
    let contacts = [active(0x12)];
    let shared = plan(&contacts, &[b()], OneNewKey, &[Key(n1())]).expect("one key plans");
    assert_groups(&shared, &[(Key(n1()), vec![b()])]);
    let per_contact = plan(&contacts, &[b()], PerContact, &[Fresh]).expect("fresh plans");
    assert_groups(&per_contact, &[(Fresh, vec![b()])]);
}

#[test]
fn t6_fresh_targets_are_echoed_without_key_values() {
    let contacts = abcd();
    let shared = plan(&contacts, &[a(), b()], OneNewKey, &[Fresh]).expect("one fresh key");
    assert_groups(&shared, &[(Fresh, vec![a(), b()])]);
    let each = plan(&contacts, &[a(), b()], PerContact, &[Fresh, Fresh]).expect("fresh each");
    assert_groups(&each, &[(Fresh, vec![a()]), (Fresh, vec![b()])]);
    let mixed = plan(&contacts, &[a(), b()], PerContact, &[Key(n1()), Fresh]).expect("mixed");
    assert_groups(&mixed, &[(Key(n1()), vec![a()]), (Fresh, vec![b()])]);
}

#[test]
fn t7_contact_and_group_bounds_hold_at_their_edges() {
    let (contacts, chosen) = many(64);
    let ok = plan(&contacts, &chosen, OneNewKey, &[Key(n1())]).expect("64 fit the default");
    assert_eq!(ok.groups().len(), 1);
    assert_eq!(ok.groups()[0].contacts(), chosen.as_slice());
    let (contacts, chosen) = many(65);
    let error = fail_with(
        &contacts,
        &chosen,
        OneNewKey,
        &[Key(n1())],
        RotationBounds::DEFAULT,
    );
    assert_eq!(
        error,
        TooManyContacts {
            chosen: 65,
            bound: 64
        }
    );
    let (contacts, chosen) = many(256);
    let hard = plan_with(
        s(),
        &contacts,
        &chosen,
        OneNewKey,
        &[Key(n1())],
        RotationBounds::HARD,
    );
    let hard = hard.expect("256 fit the hard bound");
    assert_eq!(hard.groups().len(), 1);
    assert_eq!(hard.groups()[0].contacts(), chosen.as_slice());
    let (contacts, chosen) = many(257);
    let error = fail_with(
        &contacts,
        &chosen,
        OneNewKey,
        &[Key(n1())],
        RotationBounds::HARD,
    );
    assert_eq!(
        error,
        TooManyContacts {
            chosen: 257,
            bound: 256
        }
    );
    let (contacts, chosen) = many(32);
    let targets: [RotationTarget; 32] = std::array::from_fn(|_| Fresh);
    let each = plan(&contacts, &chosen, PerContact, &targets).expect("32 groups fit");
    assert_eq!(each.groups().len(), 32);
    for (group, key) in each.groups().iter().zip(&chosen) {
        assert_single(group, *key);
    }
    let (contacts, chosen) = many(33);
    let targets: [RotationTarget; 33] = std::array::from_fn(|_| Fresh);
    let error = fail_with(
        &contacts,
        &chosen,
        PerContact,
        &targets,
        RotationBounds::DEFAULT,
    );
    assert_eq!(
        error,
        TooManyGroups {
            groups: 33,
            bound: 32
        }
    );
}

#[test]
fn t8_per_contact_group_bound_follows_the_given_group_bound() {
    let (contacts, chosen) = many(9);
    let targets: [RotationTarget; 9] = std::array::from_fn(|_| Fresh);
    let tight = RotationBounds {
        contacts: 64,
        groups: 8,
    };
    let error = fail_with(&contacts, &chosen, PerContact, &targets, tight);
    assert_eq!(
        error,
        TooManyGroups {
            groups: 9,
            bound: 8
        }
    );
    let ok = plan(&contacts, &chosen, PerContact, &targets).expect("9 fit the default");
    assert_eq!(ok.groups().len(), 9);
}

#[test]
fn t19_planning_is_pure_and_order_dependent_only_as_documented() {
    let contacts = abcd();
    let chosen = [a(), b(), c(), d()];
    let grouping = Partition(vec![vec![c(), a()], vec![d(), b()]]);
    let targets = [Key(n1()), Key(n2())];
    let request = RotationRequest {
        source: s(),
        contacts: &contacts[..],
        chosen: &chosen[..],
        grouping: grouping.clone(),
        targets: &targets[..],
        bounds: RotationBounds::DEFAULT,
    };
    let first = plan_rotation(&request).expect("first plan");
    let second = plan_rotation(&request).expect("second plan");
    assert_eq!(first, second);
    let mut reversed_contacts = abcd();
    reversed_contacts.reverse();
    let reversed = plan(&reversed_contacts, &chosen, grouping, &targets).expect("plan");
    assert_eq!(reversed, first);
    let reordered = [d(), c(), b(), a()];
    let partition = Partition(vec![vec![c(), a()], vec![d(), b()]]);
    let ordered = plan(&contacts, &reordered, partition, &targets).expect("plan");
    assert_groups(
        &ordered,
        &[(Key(n1()), vec![c(), a()]), (Key(n2()), vec![d(), b()])],
    );
    for contact in [a(), b(), c(), d()] {
        assert_eq!(ordered.target_of(&contact), first.target_of(&contact));
        assert_eq!(first.target_of(&contact), reversed.target_of(&contact));
    }
    let forward_targets = [Key(n1())];
    let forward = plan(&contacts, &[a(), c()], OneNewKey, &forward_targets).expect("plan");
    let backward = plan(&contacts, &[c(), a()], OneNewKey, &forward_targets).expect("plan");
    assert_groups(&forward, &[(Key(n1()), vec![a(), c()])]);
    assert_groups(&backward, &[(Key(n1()), vec![c(), a()])]);
    for contact in [a(), c()] {
        assert_eq!(forward.target_of(&contact), Some(Key(n1())));
        assert_eq!(backward.target_of(&contact), Some(Key(n1())));
    }
}

#[test]
fn t20_every_subset_and_grouping_satisfies_the_plan_invariants() {
    let contacts = abcd();
    let universe = [a(), b(), c(), d()];
    let (mut checked_ok, mut checked_err) = (0usize, 0usize);
    for mask in 0..16u8 {
        let chosen: Vec<PeerKey> = universe
            .iter()
            .enumerate()
            .filter(|(index, _)| mask & (1u8 << *index) != 0)
            .map(|(_, key)| *key)
            .collect();
        let count = chosen.len();
        let groupings = [
            OneNewKey,
            PerContact,
            Partition(chosen.iter().rev().map(|contact| vec![*contact]).collect()),
        ];
        for grouping in groupings {
            let group_count = match &grouping {
                OneNewKey => 1,
                PerContact => count,
                Partition(partition) => partition.len(),
            };
            let targets: Vec<RotationTarget> = (0..group_count)
                .map(|index| Key(key(0x21 + index as u32)))
                .collect();
            let request = RotationRequest {
                source: s(),
                contacts: &contacts[..],
                chosen: &chosen[..],
                grouping: grouping.clone(),
                targets: &targets[..],
                bounds: RotationBounds::DEFAULT,
            };
            let snapshot = (contacts, chosen.clone(), grouping.clone(), targets.clone());
            let result = plan_rotation(&request);
            assert_eq!(
                (contacts, chosen.clone(), grouping.clone(), targets.clone()),
                snapshot
            );
            let valid = count > 0
                && count <= RotationBounds::DEFAULT.contacts
                && group_count <= RotationBounds::DEFAULT.groups
                && targets.len() == group_count;
            assert_eq!(result.is_ok(), valid, "mask {mask} {grouping:?}");
            let plan = match result {
                Ok(plan) => plan,
                Err(error) => {
                    assert_eq!(error, EmptyChoice, "mask {mask} {grouping:?}");
                    checked_err += 1;
                    continue;
                }
            };
            checked_ok += 1;
            let mut flat: Vec<PeerKey> = Vec::new();
            for group in plan.groups() {
                flat.extend_from_slice(group.contacts());
                assert!(group.contacts().iter().all(|key| chosen.contains(key)));
            }
            assert_eq!(flat.len(), count);
            flat.sort();
            let mut sorted = chosen.clone();
            sorted.sort();
            assert_eq!(flat, sorted);
            for contact in &universe {
                assert_eq!(plan.target_of(contact).is_some(), chosen.contains(contact));
            }
            assert_eq!(plan.groups().len(), group_count);
            for (group, expected) in plan.groups().iter().zip(&targets) {
                assert_eq!(group.target(), *expected);
            }
            assert_eq!(plan_rotation(&request).ok(), Some(plan.clone()));
            match &grouping {
                OneNewKey => assert_eq!(plan.groups()[0].contacts(), chosen.as_slice()),
                PerContact => {
                    for (group, contact) in plan.groups().iter().zip(&chosen) {
                        assert_single(group, *contact);
                    }
                }
                Partition(_) => {
                    for (index, group) in plan.groups().iter().enumerate() {
                        assert_single(group, chosen[count - 1 - index]);
                    }
                }
            }
            let mut keys: Vec<PeerKey> = Vec::new();
            for group in plan.groups() {
                if let Key(key) = group.target() {
                    assert_ne!(key, s());
                    assert!(!contacts.iter().any(|contact| contact.key == key));
                    assert!(!keys.contains(&key));
                    keys.push(key);
                }
            }
        }
    }
    assert_eq!((checked_ok, checked_err), (45, 3));
}
