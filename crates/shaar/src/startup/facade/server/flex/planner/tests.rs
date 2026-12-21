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
    Contact { key: key(tag), state: Active }
}

fn listed(keys: &[PeerKey]) -> Vec<Contact> {
    keys.iter().map(|&key| Contact { key, state: Active }).collect()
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
    plan_with(s(), contacts, chosen, grouping, targets, RotationBounds::DEFAULT)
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
    fail_with(&contacts, chosen, grouping, targets, RotationBounds::DEFAULT)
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
    assert_groups(&plan, &[(Key(n1()), vec![a(), c()]), (Key(n2()), vec![b(), d()])]);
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
    let error = fail_with(&contacts, &chosen, OneNewKey, &[Key(n1())], RotationBounds::DEFAULT);
    assert_eq!(error, TooManyContacts { chosen: 65, bound: 64 });
    let (contacts, chosen) = many(256);
    let hard = plan_with(s(), &contacts, &chosen, OneNewKey, &[Key(n1())], RotationBounds::HARD);
    let hard = hard.expect("256 fit the hard bound");
    assert_eq!(hard.groups().len(), 1);
    assert_eq!(hard.groups()[0].contacts(), chosen.as_slice());
    let (contacts, chosen) = many(257);
    let error = fail_with(&contacts, &chosen, OneNewKey, &[Key(n1())], RotationBounds::HARD);
    assert_eq!(error, TooManyContacts { chosen: 257, bound: 256 });
    let (contacts, chosen) = many(32);
    let targets: [RotationTarget; 32] = std::array::from_fn(|_| Fresh);
    let each = plan(&contacts, &chosen, PerContact, &targets).expect("32 groups fit");
    assert_eq!(each.groups().len(), 32);
    for (group, key) in each.groups().iter().zip(&chosen) {
        assert_single(group, *key);
    }
    let (contacts, chosen) = many(33);
    let targets: [RotationTarget; 33] = std::array::from_fn(|_| Fresh);
    let error = fail_with(&contacts, &chosen, PerContact, &targets, RotationBounds::DEFAULT);
    assert_eq!(error, TooManyGroups { groups: 33, bound: 32 });
}

#[test]
fn t8_per_contact_group_bound_follows_the_given_group_bound() {
    let (contacts, chosen) = many(9);
    let targets: [RotationTarget; 9] = std::array::from_fn(|_| Fresh);
    let tight = RotationBounds { contacts: 64, groups: 8 };
    let error = fail_with(&contacts, &chosen, PerContact, &targets, tight);
    assert_eq!(error, TooManyGroups { groups: 9, bound: 8 });
    let ok = plan(&contacts, &chosen, PerContact, &targets).expect("9 fit the default");
    assert_eq!(ok.groups().len(), 9);
}

#[test]
fn t9_bounds_outside_their_ranges_are_refused_in_order() {
    let cases = [
        (RotationBounds { contacts: 0, groups: 8 }, ContactsBoundRange),
        (RotationBounds { contacts: 257, groups: 8 }, ContactsBoundRange),
        (RotationBounds { contacts: 64, groups: 0 }, GroupsBoundRange),
        (RotationBounds { contacts: 64, groups: 33 }, GroupsBoundRange),
        (RotationBounds { contacts: 0, groups: 0 }, ContactsBoundRange),
    ];
    for (bounds, error) in cases {
        assert_eq!(fail_with(&abcd(), &[a()], OneNewKey, &[Key(n1())], bounds), error);
    }
}

#[test]
fn t10_empty_choice_is_refused_for_every_grouping() {
    for grouping in [OneNewKey, PerContact, Partition(Vec::new())] {
        assert_eq!(fail(&[], grouping, &[]), EmptyChoice);
    }
}

#[test]
fn t11_unknown_contacts_are_refused_before_group_checks() {
    let cases = [
        (vec![a(), z()], OneNewKey, UnknownContact(1)),
        (vec![z()], OneNewKey, UnknownContact(0)),
        (vec![a(), z()], Partition(vec![vec![a()]]), UnknownContact(1)),
    ];
    for (chosen, grouping, error) in cases {
        assert_eq!(fail(&chosen, grouping, &[Key(n1())]), error);
    }
}

#[test]
fn t12_repeated_chosen_contacts_are_refused_before_state_checks() {
    let targets = [Key(n1())];
    let cases = [
        (vec![a(), a()], DuplicateContact(1)),
        (vec![a(), b(), c(), a()], DuplicateContact(3)),
    ];
    for (chosen, error) in cases {
        assert_eq!(fail(&chosen, OneNewKey, &targets), error);
    }
    let mut retired = abcd();
    retired[0].state = Retired;
    let error = fail_with(&retired, &[a(), a()], OneNewKey, &targets, RotationBounds::DEFAULT);
    assert_eq!(error, DuplicateContact(1));
}

#[test]
fn t13_only_active_contacts_can_be_chosen() {
    let targets = [Key(n1())];
    let mut a_redirecting = abcd();
    a_redirecting[0].state = Redirecting;
    assert_eq!(plan(&a_redirecting, &[a()], OneNewKey, &targets), Err(ContactBusy(0)));
    assert_eq!(plan(&a_redirecting, &[b(), a()], OneNewKey, &targets), Err(ContactBusy(1)));
    let mut b_redirecting = abcd();
    b_redirecting[1].state = Redirecting;
    let disjoint = plan(&b_redirecting, &[a(), c()], OneNewKey, &targets).expect("disjoint");
    assert_groups(&disjoint, &[(Key(n1()), vec![a(), c()])]);
    assert_eq!(disjoint.target_of(&b()), None);
    for state in [Moved, Retired] {
        let mut contacts = abcd();
        contacts[0].state = state;
        assert_eq!(plan(&contacts, &[a()], OneNewKey, &targets), Err(ContactNotActive(0)));
    }
}

#[test]
fn t14_partition_faults_are_reported_in_validation_order() {
    let cases = [
        (vec![a()], vec![], ChoiceNotCovered(0)),
        (vec![a()], vec![vec![a()], vec![]], EmptyGroup(1)),
        (vec![a()], vec![vec![], vec![a()]], EmptyGroup(0)),
        (vec![a()], vec![vec![a(), z()]], UnknownGroupContact(0)),
        (vec![a()], vec![vec![a()], vec![a()]], GroupsOverlap(1)),
        (vec![a()], vec![vec![a(), a()]], GroupsOverlap(0)),
        (vec![a(), b(), c()], vec![vec![a()], vec![b()]], ChoiceNotCovered(2)),
        (vec![a()], vec![vec![a()], vec![b()]], UnknownGroupContact(1)),
    ];
    for (chosen, partition, error) in cases {
        assert_eq!(fail(&chosen, Partition(partition), &[]), error);
    }
}

#[test]
fn t15_target_count_must_match_the_group_count() {
    let cases = [
        (OneNewKey, vec![], TargetCount { groups: 1, targets: 0 }),
        (OneNewKey, vec![Key(n1()), Key(n2())], TargetCount { groups: 1, targets: 2 }),
        (PerContact, vec![], TargetCount { groups: 1, targets: 0 }),
    ];
    for (grouping, targets, error) in cases {
        assert_eq!(fail(&[a()], grouping, &targets), error);
    }
    let error = fail(&[a(), b()], Partition(vec![vec![a()]]), &[]);
    assert_eq!(error, ChoiceNotCovered(1));
}

#[test]
fn t16_target_keys_must_be_unused_distinct_and_not_the_source() {
    let contacts = abcd();
    let cases = [
        (s(), TargetIsSource(0)),
        (a(), TargetInUse(0)),
        (b(), TargetInUse(0)),
    ];
    for (key, error) in cases {
        assert_eq!(fail(&[b()], OneNewKey, &[Key(key)]), error);
    }
    let mut moved_away = abcd();
    moved_away[2].state = Retired;
    let error = fail_with(&moved_away, &[b()], OneNewKey, &[Key(c())], RotationBounds::DEFAULT);
    assert_eq!(error, TargetInUse(0));
    let pair = [a(), b()];
    let error = fail(&pair, PerContact, &[Key(n1()), Key(n1())]);
    assert_eq!(error, DuplicateTarget(1));
    let error = fail(&pair, PerContact, &[Key(s()), Key(n1())]);
    assert_eq!(error, TargetIsSource(0));
    let error = fail(&pair, PerContact, &[Key(a()), Key(n2())]);
    assert_eq!(error, TargetInUse(0));
    let triple = [a(), b(), c()];
    let targets = [Key(n1()), Key(n2()), Key(n3())];
    let distinct = plan(&contacts, &triple, PerContact, &targets).expect("distinct keys");
    assert_groups(
        &distinct,
        &[
            (Key(n1()), vec![a()]),
            (Key(n2()), vec![b()]),
            (Key(n3()), vec![c()]),
        ],
    );
    let unused = plan(&contacts, &[b()], OneNewKey, &[Key(n1())]).expect("unused key");
    assert_groups(&unused, &[(Key(n1()), vec![b()])]);
}

#[test]
fn t17_precedence_is_fixed() {
    let bounds = RotationBounds { contacts: 0, groups: 0 };
    let error = fail_with(&abcd(), &[], OneNewKey, &[], bounds);
    assert_eq!(error, ContactsBoundRange);
    let (six, chosen) = many(6);
    let bounds = RotationBounds { contacts: 5, groups: 8 };
    let error = fail_with(&six, &chosen, OneNewKey, &[Key(n1())], bounds);
    assert_eq!(error, TooManyContacts { chosen: 6, bound: 5 });
    let mut redirecting = abcd();
    redirecting[0].state = Redirecting;
    let error = fail_with(&redirecting, &[a(), a()], OneNewKey, &[Key(n1())], RotationBounds::DEFAULT);
    assert_eq!(error, DuplicateContact(1));
    let (nine, mut chosen) = many(9);
    chosen[8] = z();
    let targets: [RotationTarget; 9] = std::array::from_fn(|_| Fresh);
    let bounds = RotationBounds { contacts: 64, groups: 8 };
    let error = fail_with(&nine, &chosen, PerContact, &targets, bounds);
    assert_eq!(error, UnknownContact(8));
}

#[test]
fn t18_errors_render_fixed_text_without_key_material() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<PlanError>();
    let cases = [
        (ContactsBoundRange, "contacts bound is outside the allowed range", "ContactsBoundRange"),
        (GroupsBoundRange, "groups bound is outside the allowed range", "GroupsBoundRange"),
        (ContactIsSource(2), "contact at position 2 is the source key", "ContactIsSource(2)"),
        (
            RepeatedContact(3),
            "contact at position 3 repeats an earlier contact",
            "RepeatedContact(3)",
        ),
        (EmptyChoice, "no contacts were chosen", "EmptyChoice"),
        (
            TooManyContacts { chosen: 5, bound: 4 },
            "too many chosen contacts: 5 exceeds the bound of 4",
            "TooManyContacts { chosen: 5, bound: 4 }",
        ),
        (
            UnknownContact(1),
            "contact at position 1 is not a contact of the source",
            "UnknownContact(1)",
        ),
        (
            DuplicateContact(2),
            "contact at position 2 repeats an earlier chosen contact",
            "DuplicateContact(2)",
        ),
        (ContactBusy(0), "contact at position 0 is already redirecting", "ContactBusy(0)"),
        (ContactNotActive(1), "contact at position 1 is not active", "ContactNotActive(1)"),
        (
            TooManyGroups { groups: 9, bound: 8 },
            "too many groups: 9 exceeds the bound of 8",
            "TooManyGroups { groups: 9, bound: 8 }",
        ),
        (EmptyGroup(1), "group at position 1 is empty", "EmptyGroup(1)"),
        (
            UnknownGroupContact(2),
            "group at position 2 names a contact outside the chosen set",
            "UnknownGroupContact(2)",
        ),
        (GroupsOverlap(1), "group at position 1 repeats a contact", "GroupsOverlap(1)"),
        (ChoiceNotCovered(3), "chosen contact at position 3 is in no group", "ChoiceNotCovered(3)"),
        (
            TargetCount { groups: 1, targets: 2 },
            "target count 2 does not match the group count 1",
            "TargetCount { groups: 1, targets: 2 }",
        ),
        (TargetIsSource(0), "group at position 0 targets the source key", "TargetIsSource(0)"),
        (
            DuplicateTarget(1),
            "group at position 1 repeats an earlier target key",
            "DuplicateTarget(1)",
        ),
        (TargetInUse(2), "group at position 2 targets a contact key", "TargetInUse(2)"),
    ];
    for (error, display, debug) in cases {
        assert_eq!(error.to_string(), display);
        assert_eq!(format!("{error:?}"), debug);
        assert!(std::error::Error::source(&error).is_none());
        assert!(!shows_hex_key(display), "{display}");
    }
    for (error, field) in [
        (ContactsBoundRange, "contacts"),
        (GroupsBoundRange, "groups"),
        (TooManyContacts { chosen: 5, bound: 4 }, "contacts"),
        (TooManyGroups { groups: 9, bound: 8 }, "groups"),
    ] {
        assert!(error.to_string().contains(field));
    }
    for error in [ContactsBoundRange, GroupsBoundRange] {
        assert!(!error.to_string().chars().any(|c| c.is_ascii_digit()));
    }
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
    assert_groups(&ordered, &[(Key(n1()), vec![c(), a()]), (Key(n2()), vec![d(), b()])]);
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

#[test]
fn t21_contact_list_must_be_unique_and_exclude_the_source() {
    let targets = [Key(n1())];
    let cases = [
        (vec![a(), a()], vec![b()], RepeatedContact(1)),
        (vec![a(), b(), a()], vec![b()], RepeatedContact(2)),
        (vec![a(), s(), b()], vec![b()], ContactIsSource(1)),
        (vec![s(), s()], vec![], ContactIsSource(0)),
        (vec![a(), a()], vec![], RepeatedContact(1)),
        (vec![s()], vec![], ContactIsSource(0)),
    ];
    for (contacts, chosen, error) in cases {
        let got = fail_with(&listed(&contacts), &chosen, OneNewKey, &targets, RotationBounds::DEFAULT);
        assert_eq!(got, error);
    }
    let repeated = listed(&[a(), a()]);
    let bounds = [
        RotationBounds { contacts: 0, groups: 32 },
        RotationBounds { contacts: 64, groups: 0 },
    ];
    let errors = [ContactsBoundRange, GroupsBoundRange];
    for (bounds, error) in bounds.into_iter().zip(errors) {
        assert_eq!(fail_with(&repeated, &[], OneNewKey, &[], bounds), error);
    }
    let (long, chosen) = many(1000);
    let first = chosen[0];
    let planned = plan(&long, &[first], OneNewKey, &targets).expect("long list plans");
    assert_groups(&planned, &[(Key(n1()), vec![first])]);
    let mut with_repeat = long;
    with_repeat.push(active(0x100));
    let error = fail_with(&with_repeat, &[first], OneNewKey, &targets, RotationBounds::DEFAULT);
    assert_eq!(error, RepeatedContact(1000));
}
