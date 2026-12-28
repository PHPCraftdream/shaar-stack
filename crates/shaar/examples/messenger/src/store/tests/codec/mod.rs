//! The journal plaintexts: differences and parts replay to what the memory journal holds.
//! `refusals` covers what the writer and the decoder turn away.

mod refusals;

use std::mem;

use shaar::PeerKey;
use shaar::identity::Identity;

use crate::bridge::MessageDirection;
use crate::core::DisplayName;
use crate::core::contacts::{
    ContactId, ContactPhase, ContactSnapshot, ConversationId, KeyLabel, Offered, TrustState,
};
use crate::core::proto::{MessageId, MessageText, TEXT_MAX_BYTES};
use crate::core::state::{
    AddressId, AddressSnapshot, Command, CutMark, CutState, Model, RunState, SNAPSHOT_VERSION,
    Snapshot,
};
use crate::runtime::data::{
    DeliveryState, Entry, History, HistoryError, Journal, MAX_HISTORY_BYTES,
    MAX_HISTORY_PENDING_BYTES, MAX_PENDING_BYTES, MAX_PENDING_MESSAGES, MemoryJournal, Record,
    Saved,
};
use crate::store::journal::{
    Batch, CodecError, FRAME_BYTES, Mirror, PAD_BYTES, PART_BYTES, Replay,
};

fn key(number: u16) -> PeerKey {
    let mut seed = [7; 32];
    seed[..2].copy_from_slice(&number.to_be_bytes());
    PeerKey::of(&Identity::from_seed(seed))
}

fn name(text: &str) -> DisplayName {
    DisplayName::new(text).unwrap()
}

fn label(text: &str) -> KeyLabel {
    KeyLabel::new(text).unwrap()
}

fn id(number: u64) -> MessageId {
    MessageId::from_bytes(u128::from(number).to_be_bytes())
}

fn text(value: &str) -> MessageText {
    MessageText::new(value).unwrap()
}

/// The writer's side of one slot: its copy and the texts written since the last snapshot.
struct Log {
    mirror: Mirror,
    texts: Vec<Vec<u8>>,
    batch: Batch,
}

impl Log {
    fn new() -> Self {
        let mut log = Self {
            mirror: Mirror::default(),
            texts: Vec::new(),
            batch: Batch::default(),
        };
        log.compact();
        log
    }

    fn append(&mut self, records: Vec<Record>) {
        let changes = self.mirror.append(records).unwrap();
        if !self.batch.push(&changes) {
            self.flush();
            assert!(self.batch.push(&changes));
        }
    }

    fn flush(&mut self) {
        let batch = mem::take(&mut self.batch);
        if !batch.is_empty() {
            let plain = batch.finish();
            assert!(plain.len() <= FRAME_BYTES && plain.len().is_multiple_of(PAD_BYTES));
            self.texts.push(plain.to_vec());
        }
    }

    /// The snapshot covers what the open batch holds.
    fn compact(&mut self) {
        self.batch = Batch::default();
        self.texts = snapshot(&mut self.mirror);
    }

    fn replay(&mut self) -> Mirror {
        self.flush();
        replay(&self.texts).unwrap()
    }
}

fn snapshot(mirror: &mut Mirror) -> Vec<Vec<u8>> {
    let mut texts = Vec::new();
    mirror
        .snapshot(|plain| {
            assert!(plain.len() <= PART_BYTES && plain.len().is_multiple_of(PAD_BYTES));
            texts.push(plain.to_vec());
            Ok::<(), CodecError>(())
        })
        .unwrap();
    texts
}

fn replay(texts: &[Vec<u8>]) -> Result<Mirror, CodecError> {
    let mut replay = Replay::default();
    for plain in texts {
        replay.read(plain)?;
    }
    Ok(replay.finish().expect("a complete snapshot"))
}

fn conversations(history: &History) -> Vec<ConversationId> {
    let mut all: Vec<ConversationId> = history.conversations().collect();
    all.sort_unstable();
    all
}

fn assert_same(replayed: &Saved, held: &Saved) {
    assert_eq!(replayed.model, held.model);
    let (ours, theirs) = (&replayed.history, &held.history);
    assert_eq!(conversations(ours), conversations(theirs));
    for conversation in conversations(theirs) {
        assert!(ours.entries(conversation).eq(theirs.entries(conversation)));
        assert!(ours.pending(conversation).eq(theirs.pending(conversation)));
    }
    assert_eq!(ours.charged_bytes(), theirs.charged_bytes());
    assert_eq!(ours.pending_charged_bytes(), theirs.pending_charged_bytes());
    assert!(ours == theirs);
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D) % bound
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize].clone()
    }
}

/// A model command over a few ids, so that removed ids come back.
fn command(rng: &mut Rng, keys: &[PeerKey]) -> Command {
    const NAMES: [&str; 4] = ["Ada", "Ирина", "דנה", "a \"b\" \\c"];
    let address = AddressId::new(1 + rng.below(3));
    let contact = ContactId::new(1 + rng.below(6));
    let held = keys[4 + rng.below(8) as usize];
    let new_name = name(rng.pick(&NAMES));
    match rng.below(19) {
        0 | 1 => {
            let own = rng.below(4);
            Command::AddAddress {
                id: address,
                label: new_name,
                key: keys[own as usize],
                key_label: label(&format!("addr-{own}")),
            }
        }
        2 => Command::RemoveAddress { address },
        3 | 4 => Command::AddContact {
            id: contact,
            address,
            conversation: ConversationId::new(contact.get()),
            name: new_name,
            key: held,
        },
        5 => Command::RemoveContact { contact },
        6 => Command::RenameAddress {
            address,
            label: new_name,
        },
        7 => Command::RenameContact {
            contact,
            name: new_name,
        },
        8 => Command::SetTrust {
            contact,
            trust: rng.pick(&[TrustState::Accepted, TrustState::Blocked]),
        },
        9 => Command::AddKey { contact, key: held },
        10 => Command::RemoveKey { contact, key: held },
        11 => Command::SetCurrentKey { contact, key: held },
        12 => Command::SetKeyLimit {
            limit: 1 + rng.below(4) as usize,
        },
        13 => Command::SetWanted {
            address,
            wanted: rng.pick(&[RunState::Running, RunState::Paused, RunState::Stopped]),
        },
        14 => Command::BeginRedirect { contact },
        15 => Command::CutKey { address, key: held },
        16 => Command::LetBack { address, key: held },
        17 => Command::ExpectRotations,
        _ => Command::CancelRedirect { contact },
    }
}

/// The records of one history operation, as the owner gets them.
fn operation(rng: &mut Rng, history: &mut History, fresh: u64) -> Vec<Record> {
    const BODIES: [&str; 4] = ["hi", "two\nlines\t\"q\" \\", "שלום 🚀", "a\u{202E}b"];
    const STATES: [DeliveryState; 3] = [
        DeliveryState::Failed,
        DeliveryState::Delivered,
        DeliveryState::Read,
    ];
    let conversation = ConversationId::new(1 + rng.below(6));
    let held: Vec<MessageId> = history.entries(conversation).map(|e| e.id).collect();
    let body = text(rng.pick(&BODIES));
    match rng.below(20) {
        0..=6 => history
            .insert_outgoing(conversation, id(fresh), fresh, body)
            .ok()
            .flatten()
            .into_iter()
            .collect(),
        7..=11 => history
            .insert_incoming(conversation, id(fresh), fresh, body)
            .into_iter()
            .collect(),
        12..=15 if !held.is_empty() => history
            .advance(conversation, rng.pick(&held), rng.pick(&STATES))
            .into_iter()
            .collect(),
        16..=18 if !held.is_empty() => history.read_up_to(conversation, rng.pick(&held)),
        19 => history.remove(conversation).into_iter().collect(),
        _ => Vec::new(),
    }
}

#[tokio::test]
async fn a_seeded_sequence_replays_to_what_the_memory_journal_holds() {
    const STEPS: u64 = 6000;
    let keys: Vec<PeerKey> = (0..12).map(key).collect();
    let mut rng = Rng(0x5EED_0740);
    let journal = MemoryJournal::default();
    let mut log = Log::new();
    let mut model = Model::empty();
    let mut history = History::default();
    let (mut tombstoned, mut revived, mut restarts) = (0, 0, 0);
    for step in 1..=STEPS {
        let mut records = Vec::new();
        for _ in 0..=rng.below(2) {
            if rng.below(2) == 0 {
                if model.apply(command(&mut rng, &keys)).is_ok() {
                    records.push(Record::Model(model.snapshot()));
                }
            } else {
                records.extend(operation(&mut rng, &mut history, step));
            }
        }
        let before = log.mirror.removed_keys().len();
        journal.append(records.clone());
        log.append(records);
        let after = log.mirror.removed_keys().len();
        tombstoned += usize::from(after > before);
        revived += usize::from(after < before);
        if rng.below(4) == 0 {
            log.flush();
        }
        if rng.below(60) == 0 {
            log.compact();
        }
        if rng.below(100) == 0 || step == STEPS {
            let replayed = log.replay();
            assert_same(&replayed.saved(), &journal.load().await.unwrap());
            assert_eq!(replayed.removed_keys(), log.mirror.removed_keys());
            // A restart: the writer goes on from what it read.
            log.mirror = replayed;
            restarts += 1;
        }
    }
    assert!(tombstoned > 0 && revived > 0 && restarts > 10);
}

#[tokio::test]
async fn eviction_at_the_history_bounds_replays_the_same() {
    let journal = MemoryJournal::default();
    let mut log = Log::new();
    let mut history = History::default();
    // Quotes are the longest a text gets on disk.
    let long = text(&"\"".repeat(TEXT_MAX_BYTES));
    let short = text("x");
    let mut number = 0;
    // One past the count bound of a conversation, then past its bytes and those of all.
    let mut plan = vec![(1, 1100, &short), (2, 300, &long)];
    plan.extend((3..=10).map(|conversation| (conversation, 256, &long)));
    for (conversation, messages, body) in plan {
        let conversation = ConversationId::new(conversation);
        for _ in 0..messages {
            number += 1;
            let record = history.insert_incoming(conversation, id(number), number, body.clone());
            let records: Vec<Record> = record.into_iter().collect();
            journal.append(records.clone());
            log.append(records);
        }
        if conversation.get().is_multiple_of(4) {
            log.compact();
        }
    }
    assert!(history.charged_bytes() + 2 * TEXT_MAX_BYTES > MAX_HISTORY_BYTES);
    let held = journal.load().await.unwrap();
    assert_same(&log.replay().saved(), &held);
    log.compact();
    assert!(log.texts.len() > 60, "the snapshot is cut into parts");
    assert_same(&log.replay().saved(), &held);
}

#[tokio::test]
async fn pending_texts_at_their_bounds_and_passed_by_eviction_replay_the_same() {
    let journal = MemoryJournal::default();
    let mut log = Log::new();
    let mut history = History::default();
    let full = text(&"a".repeat(TEXT_MAX_BYTES));
    let mut number = 0;
    let mut add = |history: &mut History,
                   conversation,
                   body: &MessageText,
                   outgoing|
     -> Result<(), HistoryError> {
        number += 1;
        let conversation = ConversationId::new(conversation);
        let record = if outgoing {
            history.insert_outgoing(conversation, id(number), number, body.clone())?
        } else {
            history.insert_incoming(conversation, id(number), number, body.clone())
        };
        let records: Vec<Record> = record.into_iter().collect();
        journal.append(records.clone());
        log.append(records);
        Ok(())
    };
    // The oldest of all are pending, so every later eviction passes them: first at the
    // count bound of one conversation, then at the byte bounds of one and of all.
    for _ in 0..MAX_PENDING_MESSAGES {
        add(&mut history, 1, &text("x"), true).unwrap();
    }
    let refused = add(&mut history, 1, &text("x"), true);
    assert_eq!(refused, Err(HistoryError::PendingFull));
    for _ in 0..1100 {
        add(&mut history, 1, &text("y"), false).unwrap();
    }
    for conversation in 2..=5 {
        while add(&mut history, conversation, &full, true).is_ok() {}
    }
    for _ in 0..300 {
        add(&mut history, 2, &full, false).unwrap();
    }
    let pending = |conversation| history.pending(ConversationId::new(conversation)).count();
    assert_eq!(pending(1), MAX_PENDING_MESSAGES);
    assert_eq!(pending(2) * TEXT_MAX_BYTES, MAX_PENDING_BYTES);
    assert!(history.pending_charged_bytes() + 2 * TEXT_MAX_BYTES > MAX_HISTORY_PENDING_BYTES);

    log.compact();
    let mut replayed = log.replay();
    let held = journal.load().await.unwrap();
    assert_same(&replayed.saved(), &held);
    // Both go on alike: the next message evicts the same one.
    let next = history.insert_incoming(ConversationId::new(1), id(0), 0, text("z"));
    let records: Vec<Record> = next.into_iter().collect();
    journal.append(records.clone());
    assert!(replayed.append(records).is_ok());
    assert_same(&replayed.saved(), &journal.load().await.unwrap());
}

#[test]
fn the_largest_ids_and_times_survive() {
    let conversation = ConversationId::new(u64::MAX);
    let one = model(
        vec![AddressSnapshot {
            id: AddressId::new(u64::MAX),
            label: name("Address"),
            key: key(1),
            key_label: label("addr-max"),
            wanted: RunState::Paused,
            requests_on: true,
        }],
        vec![ContactSnapshot {
            id: ContactId::new(u64::MAX),
            conversation,
            address: AddressId::new(u64::MAX),
            name: name("Ada"),
            keys: vec![key(2)],
            current: key(2),
            trust: TrustState::Blocked,
            phase: ContactPhase::Active,
            spent: Vec::new(),
            offered: None,
        }],
    );
    let largest = MessageId::from_bytes([0xFF; 16]);
    let entry = Entry {
        id: largest,
        direction: MessageDirection::Incoming,
        text: text("x"),
        time: u64::MAX,
        state: DeliveryState::Delivered,
    };
    let mut log = Log::new();
    log.append(vec![
        Record::Model(one.clone()),
        Record::Appended(conversation, entry.clone()),
        Record::State(conversation, largest, DeliveryState::Read),
    ]);
    let read = Entry {
        state: DeliveryState::Read,
        ..entry
    };
    for _ in 0..2 {
        let saved = log.replay().saved();
        assert!(saved.model == Some(one.clone()));
        assert_eq!(saved.history.entry(conversation, largest), Some(&read));
        // The second time from a snapshot.
        log.compact();
    }
}

/// The count is not written: the states that earlier versions wrote give it.
#[test]
fn the_unread_count_follows_from_the_saved_message_states() {
    let talk = ConversationId::new(1);
    let mut history = History::default();
    let mut records: Vec<Record> = (1..=3)
        .filter_map(|number| history.insert_incoming(talk, id(number), 0, text("in")))
        .collect();
    records.extend(history.read_up_to(talk, id(1)));
    let mut log = Log::new();
    log.append(records);
    assert_eq!(log.replay().saved().history.unread(talk), 2);
    log.compact();
    assert_eq!(log.replay().saved().history.unread(talk), 2);

    // A text of the earlier format, as an earlier version wrote it.
    let entry = |id, state| {
        format!(
            r#"{{"appended":{{"conversation":1,"id":{id},"direction":"incoming","text":"in","time":0,"state":"{state}"}}}}"#
        )
    };
    let mut old = format!(
        r#"{{"batch":{{"ops":[{},{}]}}}}"#,
        entry(1, "read"),
        entry(2, "delivered")
    )
    .into_bytes();
    old.resize(old.len().next_multiple_of(PAD_BYTES), b' ');
    let mut texts = Log::new().texts;
    texts.push(old);
    let saved = replay(&texts).unwrap().saved();
    assert_eq!(saved.history.unread(talk), 1);
}

#[test]
fn an_offered_key_and_spent_keys_survive() {
    let mut held = contact(1, vec![key(2), key(3)]);
    held.spent = vec![key(3)];
    held.offered = Some(Offered {
        target: key(4),
        asker: AddressId::new(0),
    });
    let one = model(vec![address(0, "addr-0")], vec![held]);
    let mut log = Log::new();
    log.append(vec![Record::Model(one.clone())]);
    for _ in 0..2 {
        assert!(log.replay().saved().model == Some(one.clone()));
        // The second time from a snapshot.
        log.compact();
    }
}

fn contact(number: u16, keys: Vec<PeerKey>) -> ContactSnapshot {
    ContactSnapshot {
        id: ContactId::new(u64::from(number)),
        conversation: ConversationId::new(u64::from(number)),
        address: AddressId::new(u64::from(number / 256)),
        name: name(&"🚀".repeat(64)),
        current: keys[0],
        keys,
        trust: TrustState::Accepted,
        phase: ContactPhase::Redirecting,
        spent: Vec::new(),
        offered: None,
    }
}

fn address(number: u64, store: &str) -> AddressSnapshot {
    AddressSnapshot {
        id: AddressId::new(number),
        label: name("Address"),
        key: key(u16::try_from(number).unwrap()),
        key_label: label(store),
        wanted: RunState::Running,
        requests_on: true,
    }
}

fn model(addresses: Vec<AddressSnapshot>, contacts: Vec<ContactSnapshot>) -> Snapshot {
    Snapshot {
        version: SNAPSHOT_VERSION,
        key_limit: 16,
        addresses,
        contacts,
        cuts: Vec::new(),
        rotations_expected: false,
        router_mapping: false,
        language: None,
        requests: Vec::new(),
    }
}

#[test]
fn cut_marks_and_the_journal_flag_are_written_as_differences_and_replay() {
    let mark = |address, number, state| CutMark {
        address: AddressId::new(address),
        key: key(number),
        state,
    };
    // Marks stand ascending by key, then address.
    let marked = |mut cuts: Vec<CutMark>, expected| {
        cuts.sort_unstable_by_key(|mark| (mark.key, mark.address));
        let addresses = vec![address(1, "addr-a"), address(2, "addr-b")];
        Snapshot {
            cuts,
            rotations_expected: expected,
            ..model(addresses, Vec::new())
        }
    };
    let cut = vec![
        mark(1, 5, CutState::Cut),
        mark(2, 5, CutState::Cut),
        mark(1, 6, CutState::LetBack),
    ];
    let mut log = Log::new();
    let mut same = |snapshot: Snapshot| {
        log.append(vec![Record::Model(snapshot.clone())]);
        assert!(log.replay().saved().model == Some(snapshot.clone()));
        // And from the parts of a new snapshot.
        log.compact();
        assert!(log.replay().saved().model == Some(snapshot));
    };
    same(marked(Vec::new(), false));
    same(marked(cut.clone(), true));
    // A changed state and a removed mark.
    let mut left = cut.clone();
    left.remove(1);
    left[0].state = CutState::LetBack;
    same(marked(left, true));
    same(marked(Vec::new(), true));

    let mut mirror = Mirror::default();
    let first = vec![Record::Model(marked(cut.clone(), true))];
    assert!(mirror.append(first).is_ok());
    let unchanged = vec![Record::Model(marked(cut.clone(), true))];
    assert!(mirror.append(unchanged).unwrap().is_empty());
    let lifted = vec![Record::Model(marked(cut[..2].to_vec(), true))];
    let changes = mirror.append(lifted).unwrap();
    assert!(!changes.is_empty() && changes.removes());
}

#[test]
fn the_router_mapping_setting_replays_from_batches_and_parts() {
    let mut log = Log::new();
    for on in [false, true, false, true] {
        let snapshot = Snapshot {
            router_mapping: on,
            ..model(Vec::new(), Vec::new())
        };
        log.append(vec![Record::Model(snapshot.clone())]);
        assert!(log.replay().saved().model == Some(snapshot.clone()));
        log.compact();
        assert!(log.replay().saved().model == Some(snapshot));
    }
}

#[test]
fn a_model_at_its_bounds_is_cut_into_parts_and_put_together() {
    let pool: Vec<PeerKey> = (100..116).map(key).collect();
    let addresses: Vec<AddressSnapshot> = (0..32)
        .map(|number| address(number, &format!("addr-{number}")))
        .collect();
    let contacts: Vec<ContactSnapshot> = (0..8192u16)
        .map(|number| match number {
            0 => contact(number, pool.clone()),
            _ => contact(number, vec![pool[usize::from(number % 16)]]),
        })
        .collect();
    let full = model(addresses.clone(), contacts.clone());

    let refused = Mirror::default().append(vec![Record::Model(full.clone())]);
    assert_eq!(refused.err(), Some(CodecError::TooLarge));

    let mut log = Log::new();
    for count in (1024..=8192).step_by(1024) {
        let grown = model(addresses.clone(), contacts[..count].to_vec());
        log.append(vec![Record::Model(grown)]);
    }
    log.compact();
    assert!(log.texts.len() > 4);
    // Read back once: parsing thousands of keys is slow in a debug build.
    let mut replayed = log.replay();
    assert!(replayed.saved().model == Some(full));

    let left = model(addresses[1..].to_vec(), contacts[256..].to_vec());
    assert!(replayed.append(vec![Record::Model(left.clone())]).is_ok());
    assert!(replayed.saved().model == Some(left));
    assert_eq!(replayed.removed_keys(), [label("addr-0")]);
}

#[test]
fn a_removed_label_stays_until_it_is_named_again_or_forgotten() {
    let one = model(vec![address(1, "addr-a")], Vec::new());
    let none = model(Vec::new(), Vec::new());
    let mut log = Log::new();
    log.append(vec![Record::Model(none.clone())]);
    assert!(log.replay().saved().model == Some(none.clone()));

    log.append(vec![Record::Model(one.clone())]);
    log.append(vec![Record::Model(none.clone())]);
    assert_eq!(log.replay().removed_keys(), [label("addr-a")]);
    log.compact();
    assert_eq!(log.replay().removed_keys(), [label("addr-a")]);

    // The same id and label come back: its file must not be deleted.
    log.append(vec![Record::Model(one.clone())]);
    assert!(log.replay().removed_keys().is_empty());
    // The label moves to another id in one step: it was never free.
    let moved = model(vec![address(2, "addr-a")], Vec::new());
    log.append(vec![Record::Model(moved)]);
    assert!(log.replay().removed_keys().is_empty());
    // The id takes another label: the old file has no owner.
    let renamed = model(vec![address(2, "addr-b")], Vec::new());
    log.append(vec![Record::Model(renamed.clone())]);
    assert_eq!(log.replay().removed_keys(), [label("addr-a")]);
    // Gone and back within one append.
    log.append(vec![
        Record::Model(none.clone()),
        Record::Model(renamed.clone()),
    ]);
    assert_eq!(log.replay().removed_keys(), [label("addr-a")]);

    log.mirror.retain_removed_keys(|_| false);
    log.compact();
    let replayed = log.replay();
    assert!(replayed.removed_keys().is_empty());
    assert!(replayed.saved().model == Some(renamed));
}
