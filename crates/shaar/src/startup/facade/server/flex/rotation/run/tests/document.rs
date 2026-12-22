//! Each validation rule of the reader by one hand-made document.

use super::super::record::MAX_DOCUMENT_BYTES;
use super::JournalError as E;
use super::*;

const FIRST: &str = "abababababababababababababababab";
const SECOND: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

pub(super) fn entry(key: &str, state: &str) -> String {
    format!("{{\nkey:: {key}\nstate: {state}\n}}\n")
}

pub(super) fn group(target: Option<&str>, entries: &[String]) -> String {
    let target = target.map_or_else(String::new, |key| format!("target:: {key}\n"));
    format!("{{\n{target}contacts: [\n{}]\n}}\n", entries.concat())
}

pub(super) fn rotation(id: &str, source: &str, groups: &[String]) -> String {
    format!(
        "{{\nid:: {id}\nsource:: {source}\nnot_after: 2000\ngroups: [\n{}]\n}}\n",
        groups.concat()
    )
}

pub(super) fn document(rotations: &[String]) -> String {
    format!("version: 1\nrotations: [\n{}]\n", rotations.concat())
}

fn refusal(text: &str) -> Option<JournalError> {
    Journal::decode(text).err()
}

/// One rotation of the source A with the given groups.
fn one(groups: &[String]) -> String {
    document(&[rotation(FIRST, KEY_A, groups)])
}

#[test]
fn a_hand_made_document_reads() {
    for state in ["offered", "moved", "cancelled", "cut", "moved-cut"] {
        let text = one(&[group(Some(KEY_B), &[entry(KEY_C, state)])]);
        assert_eq!(refusal(&text), None, "{state}");
    }
    for state in ["planned", "cancelled"] {
        let text = one(&[group(None, &[entry(KEY_C, state)])]);
        assert_eq!(refusal(&text), None, "{state}");
    }
    assert_eq!(refusal("version: 1\nrotations: []\n"), None);
}

#[test]
fn the_schema_is_closed() {
    let good = one(&[group(Some(KEY_B), &[entry(KEY_C, "offered")])]);
    for text in [
        "not a document".to_owned(),
        String::new(),
        "version: 1\n".to_owned(),
        "version: 1\nrotations: []\nextra: 1\n".to_owned(),
        "version: 1\nversion: 1\nrotations: []\n".to_owned(),
        good.replace("not_after: 2000\n", "not_after: 2000\nseed: 1\n"),
        good.replace("contacts: [", "proof: x\ncontacts: ["),
        good.replace("state: offered\n", "state: offered\nsignature: x\n"),
        good.replace("state: offered", "state: lost"),
        good.replace("not_after: 2000", "not_after: -1"),
        good.replace("not_after: 2000\n", ""),
    ] {
        assert_eq!(refusal(&text), Some(E::Malformed), "{text}");
    }
}

#[test]
fn the_version_is_one() {
    assert_eq!(refusal("version: 2\nrotations: []\n"), Some(E::Version));
    assert_eq!(refusal("version: 0\nrotations: []\n"), Some(E::Version));
}

#[test]
fn ids_are_canonical_unique_and_not_zero() {
    let groups = [group(None, &[entry(KEY_C, "planned")])];
    let with = |id: &str| document(&[rotation(id, KEY_A, &groups)]);
    let upper = FIRST.to_uppercase();
    let signed = format!("+{}", &FIRST[1..]);
    for id in [upper.as_str(), &FIRST[1..], signed.as_str()] {
        assert_eq!(refusal(&with(id)), Some(E::BadId), "{id}");
    }
    let zero = "0".repeat(32);
    assert_eq!(refusal(&with(&zero)), Some(E::ZeroId));
    let twice = document(&[
        rotation(FIRST, KEY_A, &groups),
        rotation(FIRST, KEY_B, &groups),
    ]);
    assert_eq!(refusal(&twice), Some(E::RepeatedId));
}

#[test]
fn keys_are_canonical_public_keys() {
    let upper = KEY_C.to_uppercase();
    // y = 2 is not the y-coordinate of any curve point.
    let off_curve = format!("02{}", "0".repeat(62));
    for bad in [upper.as_str(), &KEY_C[2..], off_curve.as_str()] {
        for text in [
            document(&[rotation(
                FIRST,
                bad,
                &[group(None, &[entry(KEY_C, "planned")])],
            )]),
            one(&[group(Some(bad), &[entry(KEY_C, "offered")])]),
            one(&[group(None, &[entry(bad, "planned")])]),
        ] {
            assert_eq!(refusal(&text), Some(E::BadKey), "{bad}");
        }
    }
}

#[test]
fn rotations_and_groups_are_not_empty() {
    assert_eq!(refusal(&one(&[])), Some(E::EmptyRotation));
    assert_eq!(refusal(&one(&[group(None, &[])])), Some(E::EmptyGroup));
}

#[test]
fn a_contact_appears_once_and_is_not_the_source() {
    let planned = |key| entry(key, "planned");
    let in_one = one(&[group(None, &[planned(KEY_C), planned(KEY_C)])]);
    assert_eq!(refusal(&in_one), Some(E::RepeatedContact));
    let in_two = one(&[
        group(None, &[entry(KEY_C, "cancelled")]),
        group(None, &[entry(KEY_C, "cancelled")]),
    ]);
    assert_eq!(refusal(&in_two), Some(E::RepeatedContact));
    let source = one(&[group(None, &[planned(KEY_A)])]);
    assert_eq!(refusal(&source), Some(E::ContactIsSource));
}

#[test]
fn targets_are_distinct_and_foreign() {
    let offered = |target, key| group(Some(target), &[entry(key, "offered")]);
    let text = one(&[offered(KEY_A, KEY_C)]);
    assert_eq!(refusal(&text), Some(E::TargetIsSource));
    let text = one(&[offered(KEY_C, KEY_C)]);
    assert_eq!(refusal(&text), Some(E::TargetIsContact));
    let text = one(&[offered(KEY_D, KEY_C), offered(KEY_B, KEY_D)]);
    assert_eq!(refusal(&text), Some(E::TargetIsContact));
    let text = one(&[offered(KEY_B, KEY_C), offered(KEY_B, KEY_D)]);
    assert_eq!(refusal(&text), Some(E::RepeatedTarget));
}

#[test]
fn an_offered_moved_or_cut_contact_needs_a_target() {
    for state in ["offered", "moved", "cut", "moved-cut"] {
        let text = one(&[group(
            None,
            &[entry(KEY_C, "cancelled"), entry(KEY_D, state)],
        )]);
        assert_eq!(refusal(&text), Some(E::MissingTarget), "{state}");
    }
}

#[test]
fn nothing_is_planned_once_a_target_is_recorded() {
    let same_group = one(&[group(
        Some(KEY_B),
        &[entry(KEY_C, "planned"), entry(KEY_D, "offered")],
    )]);
    assert_eq!(refusal(&same_group), Some(E::PlannedAfterCommit));
    let other_group = one(&[
        group(Some(KEY_B), &[entry(KEY_C, "offered")]),
        group(None, &[entry(KEY_D, "planned")]),
    ]);
    assert_eq!(refusal(&other_group), Some(E::PlannedAfterCommit));
}

#[test]
fn a_source_holds_one_entry_of_a_contact_that_is_not_cancelled() {
    let pair = |first: &str, second_source, second: &str| {
        let held = |state: &str| {
            let target = (state != "planned").then_some(KEY_B);
            [group(target, &[entry(KEY_C, state)])]
        };
        document(&[
            rotation(FIRST, KEY_A, &held(first)),
            rotation(SECOND, second_source, &held(second)),
        ])
    };
    for (first, second) in [
        ("moved", "moved"),
        ("moved", "planned"),
        ("offered", "offered"),
        ("cut", "offered"),
        ("moved-cut", "offered"),
    ] {
        let text = pair(first, KEY_A, second);
        assert_eq!(refusal(&text), Some(E::ContactTwice), "{first} {second}");
        assert_eq!(refusal(&pair(first, KEY_D, second)), None);
    }
    assert_eq!(refusal(&pair("cancelled", KEY_A, "moved")), None);
}

#[test]
fn a_document_of_one_mebibyte_reads_and_one_byte_more_does_not() {
    let mut text = "version: 1\nrotations: []\n##".to_owned();
    let fill = MAX_DOCUMENT_BYTES - text.len() - 1;
    text.push_str(&"x".repeat(fill));
    text.push('\n');
    assert_eq!(text.len(), MAX_DOCUMENT_BYTES);
    assert_eq!(refusal(&text), None);
    text.push('\n');
    assert_eq!(refusal(&text), Some(E::TooLarge));
}
