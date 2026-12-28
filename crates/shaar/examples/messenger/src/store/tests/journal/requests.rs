//! The request deltas (#963.4): one bounded op per knock, no scan of the whole model per
//! knock, the compaction that keeps the rows, and a journal of an earlier version that
//! still recovers.

use super::*;

use crate::core::state::{MAX_REQUESTS_PER_ADDRESS, RequestRow};
use crate::store::journal::{Batch, Changes, CodecError, Mirror, PAD_BYTES, Replay};

fn request(space: u8, index: u8) -> PeerKey {
    let mut seed = [0u8; 32];
    seed[..3].copy_from_slice(&[b'R', b'Q', space]);
    seed[3] = index;
    PeerKey::of(&Identity::from_seed(seed))
}

/// Writes `changes` as one batch plaintext.
fn batched(changes: Changes) -> Vec<u8> {
    let mut batch = Batch::default();
    assert!(batch.push(&changes), "one delta always fits a frame");
    batch.finish().to_vec()
}

fn snapshot_texts(mirror: &mut Mirror) -> Vec<Vec<u8>> {
    let mut texts = Vec::new();
    mirror
        .snapshot(|plain| {
            texts.push(plain.to_vec());
            Ok::<(), CodecError>(())
        })
        .unwrap();
    texts
}

/// Reads `texts` back in order.
fn replayed(texts: &[Vec<u8>]) -> Mirror {
    let mut replay = Replay::default();
    for plain in texts {
        replay.read(plain).unwrap();
    }
    replay.finish().expect("a complete snapshot")
}

fn rows(mirror: &Mirror) -> Vec<RequestRow> {
    mirror
        .saved()
        .model
        .map(|model| model.requests)
        .unwrap_or_default()
}

#[test]
fn a_knock_is_one_bounded_delta_and_replays_without_a_full_model() {
    let mut mirror = Mirror::default();
    let label = KeyLabel::new("key").unwrap();
    mirror
        .append(vec![Record::Model(model(&[&label]))])
        .unwrap();
    let address = AddressId::new(1);
    let mut texts = snapshot_texts(&mut mirror);
    // The first knock writes; the same key again writes nothing: first time only.
    let first = mirror
        .request_put(RequestRow {
            address,
            key: request(1, 1),
            first: 111,
        })
        .unwrap()
        .expect("the first knock writes");
    assert_eq!(first.count(), 1);
    assert!(
        mirror
            .request_put(RequestRow {
                address,
                key: request(1, 1),
                first: 999,
            })
            .unwrap()
            .is_none()
    );
    texts.push(batched(first));
    // One delta per knock, and the bound holds with the mirror unchanged.
    for index in 2..=MAX_REQUESTS_PER_ADDRESS as u8 {
        let changes = mirror
            .request_put(RequestRow {
                address,
                key: request(1, index),
                first: u64::from(index),
            })
            .unwrap()
            .expect("each new knock writes");
        assert_eq!(changes.count(), 1);
        texts.push(batched(changes));
    }
    assert!(matches!(
        mirror.request_put(RequestRow {
            address,
            key: request(1, 40),
            first: 1,
        }),
        Err(CodecError::TooLarge)
    ));
    assert_eq!(rows(&mirror).len(), MAX_REQUESTS_PER_ADDRESS);
    // The switch writes one op, too, and keeps the rows.
    let switch = mirror.requests_switch(address, false).unwrap().unwrap();
    assert!(mirror.requests_switch(address, false).unwrap().is_none());
    assert_eq!(switch.count(), 1);
    texts.push(batched(switch));
    let found = replayed(&texts);
    let mut kept = rows(&mirror);
    kept.sort_by_key(|row| row.key);
    let mut read = rows(&found);
    read.sort_by_key(|row| row.key);
    assert_eq!(read, kept);
    let loaded = found.saved().model.unwrap();
    assert_eq!(loaded.requests.len(), MAX_REQUESTS_PER_ADDRESS);
    assert!(loaded.addresses.iter().all(|held| !held.requests_on));
    // An unknown row takes nothing.
    assert!(
        mirror
            .request_remove(address, request(1, 40))
            .unwrap()
            .is_none()
    );
    // The removal of an accepted row writes one op that removes.
    let taken = mirror
        .request_remove(address, request(1, 1))
        .unwrap()
        .expect("the accepted row writes");
    assert!(taken.removes());
    assert_eq!(rows(&mirror).len(), MAX_REQUESTS_PER_ADDRESS - 1);
    texts.push(batched(taken));
    assert_eq!(rows(&replayed(&texts)).len(), MAX_REQUESTS_PER_ADDRESS - 1);
    let replacement = mirror
        .request_put(RequestRow {
            address,
            key: request(1, 40),
            first: 222,
        })
        .unwrap()
        .expect("removal frees one slot");
    texts.push(batched(replacement));
    assert_eq!(rows(&replayed(&texts)), rows(&mirror));
}

#[test]
fn repeated_serialized_puts_keep_the_first_observation_not_the_minimum() {
    let mut mirror = Mirror::default();
    let snapshot = model(&[&KeyLabel::new("key").unwrap()]);
    mirror.append(vec![Record::Model(snapshot)]).unwrap();
    let mut texts = snapshot_texts(&mut mirror);
    let row = RequestRow {
        address: AddressId::new(1),
        key: request(3, 1),
        first: 50,
    };
    // Each encoder starts without the row so live deduplication cannot mask replay.
    let snapshot_len = texts.len();
    for first in [50, 90, 10] {
        let mut encoder = replayed(&texts[..snapshot_len]);
        let put = Record::RequestPut(RequestRow { first, ..row });
        texts.push(batched(encoder.append(vec![put]).unwrap()));
        assert_eq!(rows(&replayed(&texts)), [row]);
    }
}

#[tokio::test]
async fn standalone_request_records_survive_file_journal_reopens() {
    let disk = MemoryDisk::new();
    let journal = create(&disk).journal().unwrap();
    let mut durable = journal.durable();
    let mut expected = model(&[&KeyLabel::new("key").unwrap()]);
    let row = RequestRow {
        address: AddressId::new(1),
        key: request(4, 1),
        first: 42,
    };
    let base = journal.append(vec![Record::Model(expected.clone())]);
    assert!(saved(&mut durable, base).await);
    let put = journal.append(vec![Record::RequestPut(row)]);
    assert!(saved(&mut durable, put).await);
    let switch = journal.append(vec![Record::RequestsSwitch(row.address, false)]);
    assert!(saved(&mut durable, switch).await);
    assert_eq!(journal.close(), Ok(()));

    expected.requests.push(row);
    expected.addresses[0].requests_on = false;
    let journal = reopen(&disk).journal().unwrap();
    assert!(journal.load().await.unwrap().model == Some(expected.clone()));
    let mut durable = journal.durable();
    let remove = journal.append(vec![Record::RequestRemove(row.address, row.key)]);
    assert!(saved(&mut durable, remove).await);
    assert_eq!(journal.close(), Ok(()));

    expected.requests.clear();
    let journal = reopen(&disk).journal().unwrap();
    assert!(journal.load().await.unwrap().model == Some(expected));
    assert_eq!(journal.close(), Ok(()));
}

#[tokio::test]
async fn failed_acceptance_sync_can_recover_the_whole_accepted_model() {
    use crate::core::contacts::{ContactId, TrustState};

    let disk = MemoryDisk::new();
    let journal = create(&disk).journal().unwrap();
    let mut durable = journal.durable();
    let mut before = model(&[&KeyLabel::new("key").unwrap()]);
    let row = RequestRow {
        address: AddressId::new(1),
        key: request(5, 1),
        first: 17,
    };
    before.requests.push(row);
    let base = journal.append(vec![Record::Model(before.clone())]);
    assert!(saved(&mut durable, base).await);

    let mut model = Model::from_snapshot(before.clone()).unwrap();
    let contact = ContactId::new(1);
    model
        .apply(Command::AcceptRequest {
            contact,
            conversation: ConversationId::new(1),
            address: row.address,
            name: name("Visitor"),
            key: row.key,
        })
        .unwrap();
    model
        .apply(Command::SetTrust {
            contact,
            trust: TrustState::Accepted,
        })
        .unwrap();
    let accepted = model.snapshot();
    assert!(accepted.requests.is_empty());
    assert_eq!(accepted.contacts.len(), 1);
    assert_eq!(accepted.contacts[0].current, row.key);

    // The frame write succeeds; its sync fails before publication or compaction.
    disk.fail_nth(2, ErrorKind::StorageFull);
    let revision = journal.append(vec![Record::Model(accepted.clone())]);
    assert!(!saved(&mut durable, revision).await);
    assert_eq!(*durable.borrow(), base);
    assert_eq!(journal.close(), Err(StoreError::Failed));

    // The same failed sync permits either outcome, not a guaranteed rollback.
    assert!(found(&disk, Unsynced::Lost).await.model == Some(before));
    let recovered = found(&disk, Unsynced::Applied).await.model.unwrap();
    assert_eq!(recovered.contacts[0].trust, TrustState::Accepted);
    assert!(recovered == accepted);
}

#[test]
fn a_compaction_keeps_the_request_rows_and_the_switch() {
    let mut mirror = Mirror::default();
    let label = KeyLabel::new("key").unwrap();
    mirror
        .append(vec![Record::Model(model(&[&label]))])
        .unwrap();
    let address = AddressId::new(1);
    mirror
        .request_put(RequestRow {
            address,
            key: request(2, 1),
            first: 5,
        })
        .unwrap()
        .unwrap();
    mirror.requests_switch(address, false).unwrap().unwrap();
    // The snapshot covers the open batch, so the deltas are cut in with the rows.
    let found = replayed(&snapshot_texts(&mut mirror));
    let kept = rows(&mirror);
    assert_eq!(rows(&found), kept);
    assert!(!found.saved().model.unwrap().addresses[0].requests_on);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].first, 5);
}

#[test]
fn a_journal_written_before_the_requests_still_recovers() {
    // The plaintexts of an earlier version: no `requests_on` on the address and no
    // `requests` count in the end.
    let key = PeerKey::of(&Identity::from_seed([7; 32]));
    let address = format!(
        r#"{{"key_limit":{{"version":1,"limit":8}}}},{{"address_put":{{"id":1,"label":"Address","key":"{key}","key_label":"key","wanted":"stopped"}}}}"#
    );
    let mut part = format!(r#"{{"part":{{"n":0,"ops":[{address}]}}}}"#).into_bytes();
    let mut end = br#"{"end":{"parts":1,"model":true,"addresses":1,"contacts":0,"cuts":0,"rotations_expected":false,"removed_keys":0,"messages":0}}"#.to_vec();
    for text in [&mut part, &mut end] {
        let rem = text.len() % PAD_BYTES;
        let pad = if rem == 0 { 0 } else { PAD_BYTES - rem };
        text.extend(std::iter::repeat_n(b' ', pad));
    }
    let mut replay = Replay::default();
    replay.read(&part).unwrap();
    replay.read(&end).unwrap();
    let found = replay.finish().expect("a complete snapshot");
    let loaded = found.saved().model.unwrap();
    // Requests are on, as they are for every address, and no row was saved.
    assert!(loaded.addresses[0].requests_on);
    assert!(loaded.requests.is_empty());
    // And the mirror of the recovered state keeps writing the same texts: the new fields
    // stay unwritten while they hold their defaults.
    let mut again = Mirror::default();
    again.append(vec![Record::Model(loaded.clone())]).unwrap();
    let cut = snapshot_texts(&mut again);
    let mut replay = Replay::default();
    for text in &cut {
        let plain = String::from_utf8_lossy(text);
        assert!(
            !plain.contains("requests_on"),
            "a default of the switch is not written"
        );
        replay.read(text).unwrap();
    }
    assert!(replay.finish().unwrap().saved().model == Some(loaded));
}

#[test]
fn an_address_snapshot_written_with_the_requests_reads_back() {
    // The delta writer and the snapshot agree on the switch of one address.
    let mut mirror = Mirror::default();
    let label = KeyLabel::new("key").unwrap();
    let mut snapshot = model(&[&label]);
    snapshot.addresses[0].requests_on = false;
    let mut texts = snapshot_texts(&mut mirror);
    let changes = mirror
        .append(vec![Record::Model(snapshot.clone())])
        .unwrap();
    texts.push(batched(changes));
    let found = replayed(&texts);
    assert!(found.saved().model == Some(snapshot));
}
