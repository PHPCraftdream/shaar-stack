//! Journal tests: the fixed document text, redaction and the shared helpers.

mod bounds;
mod crash;
mod document;
mod events;
mod file;
mod walk;

use super::record::{Journal, JournalError, MemberState, RotationId};
use super::target_label;
use crate::identity::{Identity, PeerKey};
use crate::{
    Contact, ContactState, Grouping, RotationBounds, RotationPlan, RotationRequest, RotationTarget,
    plan_rotation,
};

const NOW: u64 = 1_000;
const END: u64 = 2_000;
const ID: RotationId = [0xAB; 16];
const OTHER: RotationId = [0xCD; 16];

// The public keys of the RFC 8032 test vectors.
const KEY_A: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const KEY_B: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const KEY_C: &str = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
const KEY_D: &str = "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf";
const KEY_E: &str = "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e";

fn key(tag: u16) -> PeerKey {
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(b"l8Jn");
    seed[4..6].copy_from_slice(&tag.to_be_bytes());
    PeerKey::of(&Identity::from_seed(seed))
}

fn source() -> PeerKey {
    key(1)
}

fn contact(index: u16) -> PeerKey {
    key(0x100 + index)
}

fn target(index: u16) -> PeerKey {
    key(0x1000 + index)
}

fn plan(source: PeerKey, chosen: &[PeerKey], grouping: Grouping) -> RotationPlan {
    let contacts: Vec<Contact> = chosen
        .iter()
        .map(|&key| Contact {
            key,
            state: ContactState::Active,
        })
        .collect();
    let groups = match &grouping {
        Grouping::OneNewKey => 1,
        Grouping::PerContact => chosen.len(),
        Grouping::Partition(partition) => partition.len(),
    };
    let targets = vec![RotationTarget::Fresh; groups];
    plan_rotation(&RotationRequest {
        source,
        contacts: &contacts,
        chosen,
        grouping,
        targets: &targets,
        bounds: RotationBounds::HARD,
    })
    .expect("fixture plan")
}

/// The rotation `ID` of `chosen` with one shared target, still planned.
fn planned(chosen: &[PeerKey]) -> Journal {
    let plan = plan(source(), chosen, Grouping::OneNewKey);
    Journal::default()
        .begin(&plan, ID, END, NOW)
        .expect("fixture begin")
}

/// The rotation `ID` of `chosen`, offered with `target(0)`.
fn offered(chosen: &[PeerKey]) -> Journal {
    planned(chosen)
        .offer_all(ID, &[Some(target(0))], NOW)
        .expect("fixture offer")
}

fn state_of(journal: &Journal, id: RotationId, contact: PeerKey) -> Option<MemberState> {
    let rotation = journal.rotations.get(&id)?;
    rotation.member(&contact).map(|(_, state)| state)
}

fn round_trip(journal: &Journal) {
    let text = journal.encode().expect("record encodes");
    assert_eq!(Journal::decode(&text).as_ref(), Ok(journal));
    assert_eq!(journal.encode(), Ok(text));
}

fn parsed(text: &str) -> PeerKey {
    text.parse().expect("fixture key")
}

/// Two groups: one offered and moved contact, and a cancelled group without target.
fn sample() -> Journal {
    let [a, b, c, d, e] = [KEY_A, KEY_B, KEY_C, KEY_D, KEY_E].map(parsed);
    let grouping = Grouping::Partition(vec![vec![c, d], vec![e]]);
    let plan = plan(a, &[c, d, e], grouping);
    let journal = Journal::default()
        .begin(&plan, ID, END, NOW)
        .expect("begin");
    let (journal, kept) = journal.cancel(ID, &[e]).expect("cancel");
    assert_eq!(kept, Vec::<usize>::new());
    let journal = journal.offer_all(ID, &[Some(b), None], NOW).expect("offer");
    journal.accept(a, c, ID, b, NOW).expect("accept")
}

const SAMPLE_TEXT: &str = "\
version: 1
rotations: [
    {
        id: abababababababababababababababab
        source: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
        not_after: 2000
        groups: [
            {
                target: 3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
                contacts: [
                    {
                        key: ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf
                        state: offered
                    }
                    {
                        key: fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025
                        state: moved
                    }
                ]
            }
            {
                contacts: [
                    {
                        key: 278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e
                        state: cancelled
                    }
                ]
            }
        ]
    }
]
";

#[test]
fn a_small_record_has_a_fixed_text_that_reads_back() {
    let journal = sample();
    assert_eq!(journal.encode().as_deref(), Ok(SAMPLE_TEXT));
    assert_eq!(Journal::decode(SAMPLE_TEXT), Ok(journal));
}

#[test]
fn the_empty_record_round_trips() {
    round_trip(&Journal::default());
}

#[test]
fn ids_that_look_like_numbers_stay_text() {
    let mut exponent = [0u8; 16];
    exponent[0] = 0x1e;
    let mut one = [0u8; 16];
    one[15] = 1;
    for id in [[0x12; 16], [0x99; 16], exponent, one] {
        let plan = plan(source(), &[contact(0)], Grouping::OneNewKey);
        let journal = Journal::default()
            .begin(&plan, id, END, NOW)
            .expect("begin");
        round_trip(&journal);
    }
}

#[test]
fn debug_and_errors_print_no_key_and_no_id() {
    let journal = sample();
    let mut printed = format!("{journal:?} {:?}", journal.served(NOW));
    for error in [
        Journal::decode(&SAMPLE_TEXT.replace("state: moved", "state: lost")),
        Journal::decode(&SAMPLE_TEXT.replace(KEY_C, KEY_D)),
        Journal::decode(&SAMPLE_TEXT.replace(KEY_B, KEY_A)),
        journal.accept(parsed(KEY_B), parsed(KEY_C), ID, parsed(KEY_B), NOW),
        journal.accept(parsed(KEY_A), parsed(KEY_C), OTHER, parsed(KEY_B), NOW),
    ] {
        let error = error.expect_err("refused");
        printed.push_str(&format!(" {error} {error:?}"));
    }
    let id = "abababababababababababababababab";
    let other = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    for secret in [KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, id, other, "PeerKey"] {
        assert!(!printed.contains(secret), "{printed}");
    }
}

#[test]
fn a_target_label_is_the_id_and_the_group() {
    assert_eq!(
        target_label(&ID, 31),
        "rabababababababababababababababab-31"
    );
    let mut id = [0u8; 16];
    id[15] = 0x0f;
    assert_eq!(target_label(&id, 0), "r0000000000000000000000000000000f-0");
}

#[test]
fn every_refusal_has_its_own_message() {
    use JournalError::*;
    let all = [
        TooLarge,
        Sealed,
        Malformed,
        Version,
        BadId,
        BadKey,
        ZeroId,
        RepeatedId,
        TooManyRotations,
        TooManyEntries,
        TooManyGroups,
        TooManyContacts,
        EmptyRotation,
        EmptyGroup,
        RepeatedContact,
        ContactTwice,
        ContactIsSource,
        TargetIsSource,
        TargetIsContact,
        RepeatedTarget,
        MissingTarget,
        PlannedAfterCommit,
        IdInUse,
        Window,
        ContactBusy(3),
        ContactNotActive(3),
        UnknownRotation,
        UnknownContact(3),
        WrongSource,
        GroupCount,
        AlreadyOffered,
        NotOffered,
        Cancelled,
        Cut,
        Stale,
        WindowClosed,
        Unfinished,
    ];
    let mut messages: Vec<String> = all.iter().map(ToString::to_string).collect();
    messages.sort();
    messages.dedup();
    assert_eq!(messages.len(), all.len());
}
