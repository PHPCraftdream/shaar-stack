//! The journal plaintexts: differences and parts replay to what the memory journal holds,
//! and a decoder refuses whatever it did not write.

use std::mem;

use shaar::PeerKey;
use shaar::identity::Identity;

use crate::bridge::MessageDirection;
use crate::core::DisplayName;
use crate::core::contacts::{
    ContactId, ContactPhase, ContactSnapshot, ConversationId, KeyLabel, TrustState,
};
use crate::core::proto::{MessageId, MessageText, TEXT_MAX_BYTES};
use crate::core::state::{
    AddressId, AddressSnapshot, Command, Model, RunState, SNAPSHOT_VERSION, Snapshot,
};
use crate::runtime::data::{
    DeliveryState, Entry, History, Journal, MAX_HISTORY_BYTES, MemoryJournal, Record, Saved,
};
use crate::store::journal::{
    Batch, CodecError, FRAME_BYTES, MAX_FRAME_CHANGES, Mirror, PAD_BYTES, PART_BYTES, Replay,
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
            self.texts.push(plain);
        }
    }

    /// The snapshot covers what the open batch holds.
    fn compact(&mut self) {
        self.batch = Batch::default();
        self.texts = snapshot(&self.mirror);
    }

    fn replay(&mut self) -> Mirror {
        self.flush();
        replay(&self.texts).unwrap()
    }
}

fn snapshot(mirror: &Mirror) -> Vec<Vec<u8>> {
    let mut texts = Vec::new();
    mirror
        .snapshot(|plain| {
            assert!(plain.len() <= PART_BYTES && plain.len().is_multiple_of(PAD_BYTES));
            texts.push(plain);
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
    match rng.below(16) {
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
    }
}

fn address(number: u64, store: &str) -> AddressSnapshot {
    AddressSnapshot {
        id: AddressId::new(number),
        label: name("Address"),
        key: key(u16::try_from(number).unwrap()),
        key_label: label(store),
        wanted: RunState::Running,
    }
}

fn model(addresses: Vec<AddressSnapshot>, contacts: Vec<ContactSnapshot>) -> Snapshot {
    Snapshot {
        version: SNAPSHOT_VERSION,
        key_limit: 16,
        addresses,
        contacts,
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
    assert!(log.replay().saved().model == Some(full.clone()));
    log.compact();
    assert!(log.texts.len() > 4);
    assert!(log.replay().saved().model == Some(full));

    let left = model(addresses[1..].to_vec(), contacts[256..].to_vec());
    log.append(vec![Record::Model(left.clone())]);
    let replayed = log.replay();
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

#[test]
fn the_writer_refuses_what_its_reader_would() {
    let append = |snapshot| {
        Mirror::default()
            .append(vec![Record::Model(snapshot)])
            .err()
    };
    let unsorted = vec![address(2, "b"), address(1, "a")];
    assert_eq!(
        append(model(unsorted, Vec::new())),
        Some(CodecError::Refused)
    );
    let many = (0..33).map(|n| address(n, &format!("s{n}"))).collect();
    assert_eq!(append(model(many, Vec::new())), Some(CodecError::TooLarge));
    let keys = vec![key(1); 17];
    assert_eq!(
        append(model(Vec::new(), vec![contact(1, keys)])),
        Some(CodecError::TooLarge)
    );

    let entry = |body| Entry {
        id: id(1),
        direction: MessageDirection::Outgoing,
        text: text(body),
        time: 1,
        state: DeliveryState::Queued,
    };
    let conversation = ConversationId::new(1);
    let mut mirror = Mirror::default();
    let first = vec![Record::Appended(conversation, entry("one"))];
    assert!(mirror.append(first).is_ok());
    let other = vec![Record::Appended(conversation, entry("two"))];
    assert_eq!(mirror.append(other).err(), Some(CodecError::Refused));

    assert!(Mirror::default().append(Vec::new()).unwrap().is_empty());
}

#[test]
fn a_batch_takes_whole_appends_up_to_its_bound() {
    let mut mirror = Mirror::default();
    let mut batch = Batch::default();
    let conversation = ConversationId::new(1);
    let body = text(&"a".repeat(TEXT_MAX_BYTES));
    let mut history = History::default();
    let mut taken = 0;
    loop {
        let record = history.insert_incoming(conversation, id(taken), 0, body.clone());
        let changes = mirror.append(record.into_iter().collect()).unwrap();
        if !batch.push(&changes) {
            break;
        }
        taken += 1;
    }
    let plain = batch.finish();
    assert!(plain.len() <= FRAME_BYTES);
    assert!(taken > 100, "a batch holds about a mebibyte of texts");
}

fn padded(json: &str) -> Vec<u8> {
    let mut plain = json.as_bytes().to_vec();
    plain.resize(plain.len().next_multiple_of(PAD_BYTES), b' ');
    plain
}

const EMPTY_END: &str =
    r#"{"end":{"parts":0,"model":false,"addresses":0,"contacts":0,"removed_keys":0,"messages":0}}"#;
const MODEL: &str = r#"{"key_limit":{"version":1,"limit":8}}"#;

/// Reads `plain` as the first batch after an empty snapshot.
fn after_end(plain: &[u8]) -> Result<(), CodecError> {
    let mut replay = Replay::default();
    replay.read(&padded(EMPTY_END)).unwrap();
    replay.read(plain)
}

fn batch(ops: &str) -> Result<(), CodecError> {
    after_end(&padded(&format!(r#"{{"batch":{{"ops":[{ops}]}}}}"#)))
}

/// A valid change of each kind that carries values, to be spoiled one value at a time.
fn samples() -> [String; 3] {
    let key = key(1);
    [
        format!(
            r#"{{"address_put":{{"id":1,"label":"L","key":"{key}","key_label":"S","wanted":"stopped"}}}}"#
        ),
        format!(
            r#"{{"contact_put":{{"id":1,"conversation":1,"address":1,"name":"N","keys":["{key}"],"current":"{key}","trust":"accepted","phase":"active"}}}}"#
        ),
        r#"{"appended":{"conversation":1,"id":1,"direction":"incoming","text":"T","time":1,"state":"read"}}"#
            .to_owned(),
    ]
}

#[test]
fn unknown_fields_kinds_and_values_are_refused() {
    for sample in samples() {
        assert_eq!(batch(&format!("{MODEL},{sample}")), Ok(()), "{sample}");
        let more = sample.replacen(":{", r#":{"x":1,"#, 1);
        assert_eq!(batch(&more), Err(CodecError::Malformed), "{more}");
    }
    for op in [
        r#"{"merge":1}"#,
        r#"{"key_limit":{"version":1,"limit":8,"x":1}}"#,
        r#"{"state":{"conversation":1,"id":1,"state":"seen"}}"#,
        r#"{"state":{"conversation":1,"id":1,"state":"read","x":1}}"#,
        r#"{"dropped":1,"x":1}"#,
        r#"{"dropped":-1}"#,
    ] {
        assert_eq!(batch(op), Err(CodecError::Malformed), "{op}");
    }
    for plain in [
        r#"{"other":{}}"#,
        r#"{"batch":{"ops":[],"x":1}}"#,
        r#"{"batch":{"ops":[]},"x":1}"#,
        r#"{"part":{"n":0,"ops":[],"x":1}}"#,
        r#"{"end":{"parts":0,"model":false,"addresses":0,"contacts":0,"removed_keys":0,"messages":0,"x":1}}"#,
    ] {
        let read = after_end(&padded(plain));
        assert_eq!(read, Err(CodecError::Malformed), "{plain}");
    }
}

#[test]
fn every_length_and_count_is_bounded() {
    let [address, contact, message] = samples();
    let key = key(1).to_string();
    let quoted = format!(r#""{key}""#);
    let keys = |count| vec![quoted.clone(); count].join(",");
    let held = |field: &str, count: usize, letter: &str| {
        let value = letter.repeat(count);
        match field {
            "text" => message.replace(r#""T""#, &format!(r#""{value}""#)),
            "name" => contact.replace(r#""N""#, &format!(r#""{value}""#)),
            _ => address.replace(r#""S""#, &format!(r#""{value}""#)),
        }
    };
    for (field, bound, letter) in [
        ("text", TEXT_MAX_BYTES, "a"),
        ("name", 64, "🚀"),
        ("label", 64, "s"),
    ] {
        let at = held(field, bound, letter);
        assert_eq!(batch(&format!("{MODEL},{at}")), Ok(()), "{field}");
        let above = held(field, bound + 1, letter);
        assert_eq!(batch(&above), Err(CodecError::Malformed), "{field}");
        let none = held(field, 0, letter);
        assert_eq!(batch(&none), Err(CodecError::Malformed), "{field}");
    }
    let with_keys = |count| contact.replace(&format!("[{quoted}]"), &format!("[{}]", keys(count)));
    assert_eq!(batch(&format!("{MODEL},{}", with_keys(16))), Ok(()));
    assert_eq!(batch(&with_keys(17)), Err(CodecError::Malformed));
    let off_curve = format!("02{}", "0".repeat(62));
    for bad in [&key[1..], &off_curve] {
        let op = address.replace(&key, bad);
        assert_eq!(batch(&op), Err(CodecError::Malformed), "{bad}");
    }
    let control = message.replace(r#""T""#, r#""\u0001""#);
    assert_eq!(batch(&control), Err(CodecError::Malformed));
    let limit = MODEL.replace(":8", ":17");
    assert_eq!(batch(&limit), Err(CodecError::Malformed));
    let drops = |count| vec![r#"{"dropped":1}"#; count].join(",");
    assert_eq!(batch(&drops(MAX_FRAME_CHANGES)), Ok(()));
    let above = drops(MAX_FRAME_CHANGES + 1);
    assert_eq!(batch(&above), Err(CodecError::Malformed));
}

#[test]
fn a_truncated_or_oversized_text_is_refused() {
    let [_, _, message] = samples();
    let plain = padded(&format!(r#"{{"batch":{{"ops":[{message},{message}]}}}}"#));
    assert_eq!(after_end(&plain), Ok(()));
    for length in 0..plain.len() {
        let read = after_end(&plain[..length]);
        assert_eq!(read, Err(CodecError::Malformed), "{length}");
    }
    let long = message.replace(r#""T""#, &format!(r#""{}""#, "a".repeat(8000)));
    let many = |count| vec![long.clone(); count].join(",");
    let part = padded(&format!(r#"{{"part":{{"n":0,"ops":[{}]}}}}"#, many(40)));
    assert!(part.len() > PART_BYTES);
    assert_eq!(Replay::default().read(&part), Err(CodecError::TooLarge));
    let huge = padded(&format!(r#"{{"batch":{{"ops":[{}]}}}}"#, many(140)));
    assert!(huge.len() > FRAME_BYTES);
    assert_eq!(after_end(&huge), Err(CodecError::TooLarge));
}

#[test]
fn only_the_padding_may_follow_the_value() {
    let value = r#"{"batch":{"ops":[]}}"#;
    let plain = padded(value);
    assert_eq!(after_end(&plain), Ok(()));
    for byte in [b'\n', b'\t', b'\r', 0, b'}', b'x'] {
        for at in [value.len(), PAD_BYTES - 1] {
            let mut spoiled = plain.clone();
            spoiled[at] = byte;
            assert_eq!(after_end(&spoiled), Err(CodecError::Malformed), "{byte}");
        }
    }
    let twice = padded(&value.repeat(2));
    let leading = padded(&format!(" {value}"));
    let block = [plain.clone(), vec![b' '; PAD_BYTES]].concat();
    let longer = [plain.clone(), vec![b' ']].concat();
    let blank = vec![b' '; PAD_BYTES];
    for spoiled in [twice, leading, block, longer, blank, Vec::new()] {
        assert_eq!(after_end(&spoiled), Err(CodecError::Malformed));
    }
}

#[test]
fn texts_out_of_order_or_short_of_their_counts_are_refused() {
    let mut log = Log::new();
    let conversation = ConversationId::new(1);
    let body = text(&"a".repeat(TEXT_MAX_BYTES));
    let mut history = History::default();
    for number in 0..100 {
        let record = history.insert_incoming(conversation, id(number), 0, body.clone());
        log.append(record.into_iter().collect());
    }
    log.compact();
    let [first, second, .., last, end] = log.texts.as_slice() else {
        panic!("at least three parts");
    };
    let read = |texts: &[&Vec<u8>]| {
        let mut replay = Replay::default();
        texts.iter().try_for_each(|plain| replay.read(plain))
    };
    assert_eq!(read(&[second]), Err(CodecError::Order));
    assert_eq!(read(&[first, first]), Err(CodecError::Order));
    assert_eq!(read(&[first, last]), Err(CodecError::Order));
    assert_eq!(read(&[first, end]), Err(CodecError::Counts));
    let empty = padded(EMPTY_END);
    assert_eq!(read(&[&empty, &empty]), Err(CodecError::Order));
    assert_eq!(read(&[&empty, first]), Err(CodecError::Order));
    let batch = padded(r#"{"batch":{"ops":[]}}"#);
    assert_eq!(read(&[&batch]), Err(CodecError::Order));
    assert_eq!(read(&[first, &batch]), Err(CodecError::Order));

    let mut open = Replay::default();
    open.read(first).unwrap();
    assert!(!open.is_complete());
    assert!(open.finish().is_none());

    for op in [
        r#"{"dropped":1}"#,
        r#"{"address_remove":1}"#,
        r#"{"contact_remove":1}"#,
        r#"{"state":{"conversation":1,"id":1,"state":"read"}}"#,
    ] {
        let part = padded(&format!(r#"{{"part":{{"n":0,"ops":[{op}]}}}}"#));
        assert_eq!(Replay::default().read(&part), Err(CodecError::Order));
    }
}

#[test]
fn a_change_that_does_not_fit_the_saved_state_is_refused() {
    let [address, _, message] = samples();
    let ours = message.replace("incoming", "outgoing");
    let other = ours.replace(r#""T""#, r#""U""#);
    let live = format!(r#"{MODEL},{address},{{"removed_key":"S"}}"#);
    for ops in [
        address,
        format!(r#"{MODEL},{{"address_remove":1}}"#),
        format!(r#"{MODEL},{{"contact_remove":1}}"#),
        live,
        format!("{ours},{other}"),
    ] {
        assert_eq!(batch(&ops), Err(CodecError::Refused), "{ops}");
    }
}
