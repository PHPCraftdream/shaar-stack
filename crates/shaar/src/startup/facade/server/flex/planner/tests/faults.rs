//! Every refused request: ranges, order of precedence, texts and the contact contract.

use super::*;

#[test]
fn t9_bounds_outside_their_ranges_are_refused_in_order() {
    let cases = [
        (
            RotationBounds {
                contacts: 0,
                groups: 8,
            },
            ContactsBoundRange,
        ),
        (
            RotationBounds {
                contacts: 257,
                groups: 8,
            },
            ContactsBoundRange,
        ),
        (
            RotationBounds {
                contacts: 64,
                groups: 0,
            },
            GroupsBoundRange,
        ),
        (
            RotationBounds {
                contacts: 64,
                groups: 33,
            },
            GroupsBoundRange,
        ),
        (
            RotationBounds {
                contacts: 0,
                groups: 0,
            },
            ContactsBoundRange,
        ),
    ];
    for (bounds, error) in cases {
        assert_eq!(
            fail_with(&abcd(), &[a()], OneNewKey, &[Key(n1())], bounds),
            error
        );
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
        (
            vec![a(), z()],
            Partition(vec![vec![a()]]),
            UnknownContact(1),
        ),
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
    let error = fail_with(
        &retired,
        &[a(), a()],
        OneNewKey,
        &targets,
        RotationBounds::DEFAULT,
    );
    assert_eq!(error, DuplicateContact(1));
}

#[test]
fn t13_only_active_contacts_can_be_chosen() {
    let targets = [Key(n1())];
    let mut a_redirecting = abcd();
    a_redirecting[0].state = Redirecting;
    assert_eq!(
        plan(&a_redirecting, &[a()], OneNewKey, &targets),
        Err(ContactBusy(0))
    );
    assert_eq!(
        plan(&a_redirecting, &[b(), a()], OneNewKey, &targets),
        Err(ContactBusy(1))
    );
    let mut b_redirecting = abcd();
    b_redirecting[1].state = Redirecting;
    let disjoint = plan(&b_redirecting, &[a(), c()], OneNewKey, &targets).expect("disjoint");
    assert_groups(&disjoint, &[(Key(n1()), vec![a(), c()])]);
    assert_eq!(disjoint.target_of(&b()), None);
    for state in [Moved, Retired] {
        let mut contacts = abcd();
        contacts[0].state = state;
        assert_eq!(
            plan(&contacts, &[a()], OneNewKey, &targets),
            Err(ContactNotActive(0))
        );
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
        (
            vec![a(), b(), c()],
            vec![vec![a()], vec![b()]],
            ChoiceNotCovered(2),
        ),
        (
            vec![a()],
            vec![vec![a()], vec![b()]],
            UnknownGroupContact(1),
        ),
    ];
    for (chosen, partition, error) in cases {
        assert_eq!(fail(&chosen, Partition(partition), &[]), error);
    }
}

#[test]
fn t15_target_count_must_match_the_group_count() {
    let cases = [
        (
            OneNewKey,
            vec![],
            TargetCount {
                groups: 1,
                targets: 0,
            },
        ),
        (
            OneNewKey,
            vec![Key(n1()), Key(n2())],
            TargetCount {
                groups: 1,
                targets: 2,
            },
        ),
        (
            PerContact,
            vec![],
            TargetCount {
                groups: 1,
                targets: 0,
            },
        ),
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
    let error = fail_with(
        &moved_away,
        &[b()],
        OneNewKey,
        &[Key(c())],
        RotationBounds::DEFAULT,
    );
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
    let bounds = RotationBounds {
        contacts: 0,
        groups: 0,
    };
    let error = fail_with(&abcd(), &[], OneNewKey, &[], bounds);
    assert_eq!(error, ContactsBoundRange);
    let (six, chosen) = many(6);
    let bounds = RotationBounds {
        contacts: 5,
        groups: 8,
    };
    let error = fail_with(&six, &chosen, OneNewKey, &[Key(n1())], bounds);
    assert_eq!(
        error,
        TooManyContacts {
            chosen: 6,
            bound: 5
        }
    );
    let mut redirecting = abcd();
    redirecting[0].state = Redirecting;
    let error = fail_with(
        &redirecting,
        &[a(), a()],
        OneNewKey,
        &[Key(n1())],
        RotationBounds::DEFAULT,
    );
    assert_eq!(error, DuplicateContact(1));
    let (nine, mut chosen) = many(9);
    chosen[8] = z();
    let targets: [RotationTarget; 9] = std::array::from_fn(|_| Fresh);
    let bounds = RotationBounds {
        contacts: 64,
        groups: 8,
    };
    let error = fail_with(&nine, &chosen, PerContact, &targets, bounds);
    assert_eq!(error, UnknownContact(8));
}

#[test]
fn t18_errors_render_fixed_text_without_key_material() {
    fn assert_copy<T: Copy>() {}
    assert_copy::<PlanError>();
    let cases = [
        (
            ContactsBoundRange,
            "contacts bound is outside the allowed range",
            "ContactsBoundRange",
        ),
        (
            GroupsBoundRange,
            "groups bound is outside the allowed range",
            "GroupsBoundRange",
        ),
        (
            ContactIsSource(2),
            "contact at position 2 is the source key",
            "ContactIsSource(2)",
        ),
        (
            RepeatedContact(3),
            "contact at position 3 repeats an earlier contact",
            "RepeatedContact(3)",
        ),
        (EmptyChoice, "no contacts were chosen", "EmptyChoice"),
        (
            TooManyContacts {
                chosen: 5,
                bound: 4,
            },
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
        (
            ContactBusy(0),
            "contact at position 0 is already redirecting",
            "ContactBusy(0)",
        ),
        (
            ContactNotActive(1),
            "contact at position 1 is not active",
            "ContactNotActive(1)",
        ),
        (
            TooManyGroups {
                groups: 9,
                bound: 8,
            },
            "too many groups: 9 exceeds the bound of 8",
            "TooManyGroups { groups: 9, bound: 8 }",
        ),
        (
            EmptyGroup(1),
            "group at position 1 is empty",
            "EmptyGroup(1)",
        ),
        (
            UnknownGroupContact(2),
            "group at position 2 names a contact outside the chosen set",
            "UnknownGroupContact(2)",
        ),
        (
            GroupsOverlap(1),
            "group at position 1 repeats a contact",
            "GroupsOverlap(1)",
        ),
        (
            ChoiceNotCovered(3),
            "chosen contact at position 3 is in no group",
            "ChoiceNotCovered(3)",
        ),
        (
            TargetCount {
                groups: 1,
                targets: 2,
            },
            "target count 2 does not match the group count 1",
            "TargetCount { groups: 1, targets: 2 }",
        ),
        (
            TargetIsSource(0),
            "group at position 0 targets the source key",
            "TargetIsSource(0)",
        ),
        (
            DuplicateTarget(1),
            "group at position 1 repeats an earlier target key",
            "DuplicateTarget(1)",
        ),
        (
            TargetInUse(2),
            "group at position 2 targets a contact key",
            "TargetInUse(2)",
        ),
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
        (
            TooManyContacts {
                chosen: 5,
                bound: 4,
            },
            "contacts",
        ),
        (
            TooManyGroups {
                groups: 9,
                bound: 8,
            },
            "groups",
        ),
    ] {
        assert!(error.to_string().contains(field));
    }
    for error in [ContactsBoundRange, GroupsBoundRange] {
        assert!(!error.to_string().chars().any(|c| c.is_ascii_digit()));
    }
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
        let got = fail_with(
            &listed(&contacts),
            &chosen,
            OneNewKey,
            &targets,
            RotationBounds::DEFAULT,
        );
        assert_eq!(got, error);
    }
    let repeated = listed(&[a(), a()]);
    let bounds = [
        RotationBounds {
            contacts: 0,
            groups: 32,
        },
        RotationBounds {
            contacts: 64,
            groups: 0,
        },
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
    let error = fail_with(
        &with_repeat,
        &[first],
        OneNewKey,
        &targets,
        RotationBounds::DEFAULT,
    );
    assert_eq!(error, RepeatedContact(1000));
}
