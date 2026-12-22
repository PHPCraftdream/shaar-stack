//! Each bound at its edge and one above, by events and by documents.

use super::super::record::{
    MAX_CONTACTS, MAX_DOCUMENT_BYTES, MAX_ENTRIES, MAX_GROUPS, MAX_ROTATIONS,
};
use super::JournalError as E;
use super::document::{document, entry, group, rotation};
use super::*;

fn id(index: usize) -> RotationId {
    u128::try_from(index + 1).expect("small index").to_be_bytes()
}

fn keys(first: u16, count: usize) -> Vec<PeerKey> {
    (first..).take(count).map(key).collect()
}

#[test]
fn the_largest_record_by_events_fits_the_document() {
    let chosen = keys(0x200, MAX_GROUPS);
    let targets: Vec<_> = keys(0x300, MAX_GROUPS).into_iter().map(Some).collect();
    let sources = keys(0x400, MAX_ROTATIONS + 1);
    let mut journal = Journal::default();
    for (index, &source) in sources[..MAX_ROTATIONS].iter().enumerate() {
        let request = plan(source, &chosen, Grouping::PerContact);
        journal = journal
            .begin(&request, id(index), END, NOW)
            .and_then(|next| next.offer_all(id(index), &targets))
            .and_then(|next| next.cancel(id(index), &chosen).map(|(next, _)| next))
            .expect("inside the bounds");
    }
    assert_eq!(journal.entries(), MAX_ENTRIES);
    let one_more = plan(sources[MAX_ROTATIONS], &chosen[..1], Grouping::OneNewKey);
    assert_eq!(
        journal.begin(&one_more, id(MAX_ROTATIONS), END, NOW),
        Err(E::TooManyRotations)
    );
    // `cancelled` is the longest state, and every group has a target.
    let text = journal.encode().expect("record encodes");
    assert!(text.len() < MAX_DOCUMENT_BYTES, "{}", text.len());
    assert_eq!(Journal::decode(&text), Ok(journal));
}

#[test]
fn begin_stops_at_the_entry_bound() {
    let chosen = keys(0x200, MAX_CONTACTS);
    let full = MAX_ENTRIES / MAX_CONTACTS;
    let sources = keys(0x400, full + 1);
    let mut journal = Journal::default();
    for (index, &source) in sources[..full].iter().enumerate() {
        let request = plan(source, &chosen, Grouping::OneNewKey);
        journal = journal
            .begin(&request, id(index), END, NOW)
            .expect("inside the bounds");
    }
    assert_eq!(journal.entries(), MAX_ENTRIES);
    round_trip(&journal);
    let one_more = plan(sources[full], &chosen[..1], Grouping::OneNewKey);
    assert_eq!(
        journal.begin(&one_more, id(full), END, NOW),
        Err(E::TooManyEntries)
    );
    // Forgetting a finished rotation makes room.
    let (journal, _) = journal.cancel(id(0), &chosen).expect("cancel");
    let journal = journal.forget(id(0), NOW).expect("forget");
    assert!(journal.begin(&one_more, id(full), END, NOW).is_ok());
}

fn refusal(text: &str) -> Option<JournalError> {
    Journal::decode(text).err()
}

/// `count` rotations of distinct sources, each one group of `contacts`.
fn rotations(count: usize, contacts: &[PeerKey]) -> Vec<String> {
    let entries: Vec<String> = contacts
        .iter()
        .map(|key| entry(&key.to_string(), "planned"))
        .collect();
    let groups = [group(None, &entries)];
    keys(0x400, count)
        .iter()
        .enumerate()
        .map(|(index, source)| {
            let id = format!("{:032x}", index + 1);
            rotation(&id, &source.to_string(), &groups)
        })
        .collect()
}

#[test]
fn the_reader_stops_at_the_rotation_bound() {
    let contacts = keys(0x200, 1);
    let text = document(&rotations(MAX_ROTATIONS, &contacts));
    assert_eq!(refusal(&text), None);
    let text = document(&rotations(MAX_ROTATIONS + 1, &contacts));
    assert_eq!(refusal(&text), Some(E::TooManyRotations));
}

#[test]
fn the_reader_stops_at_the_contact_and_entry_bounds() {
    let contacts = keys(0x200, MAX_CONTACTS + 1);
    let full = MAX_ENTRIES / MAX_CONTACTS;
    let at_edge = rotations(full, &contacts[..MAX_CONTACTS]);
    assert_eq!(refusal(&document(&at_edge)), None);
    let mut above = at_edge;
    let extra = entry(&contacts[0].to_string(), "planned");
    above.push(rotation(
        &"ab".repeat(16),
        KEY_A,
        &[group(None, &[extra])],
    ));
    assert_eq!(refusal(&document(&above)), Some(E::TooManyEntries));
    let text = document(&rotations(1, &contacts));
    assert_eq!(refusal(&text), Some(E::TooManyContacts));
}

#[test]
fn the_reader_stops_at_the_group_bound() {
    let groups: Vec<String> = keys(0x200, MAX_GROUPS + 1)
        .iter()
        .map(|key| group(None, &[entry(&key.to_string(), "planned")]))
        .collect();
    let with = |count: usize| document(&[rotation(&"ab".repeat(16), KEY_A, &groups[..count])]);
    assert_eq!(refusal(&with(MAX_GROUPS)), None);
    assert_eq!(refusal(&with(MAX_GROUPS + 1)), Some(E::TooManyGroups));
}
