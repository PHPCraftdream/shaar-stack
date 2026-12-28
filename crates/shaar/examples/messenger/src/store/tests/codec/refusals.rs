//! What the writer and the decoder refuse: every bound, unknown fields and kinds, cut and
//! oversized texts, padding, order, counts and changes that do not fit.

use super::*;
use crate::core::Language;
use crate::core::state::MAX_CUT_MARKS;
use crate::store::journal::{MAX_FRAME_CHANGES, MAX_PARTS, MAX_REMOVED_KEYS};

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

const EMPTY_END: &str = r#"{"end":{"parts":0,"model":false,"addresses":0,"contacts":0,"cuts":0,"rotations_expected":false,"removed_keys":0,"messages":0}}"#;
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
        r#"{"end":{"parts":0,"model":false,"addresses":0,"contacts":0,"cuts":0,"rotations_expected":false,"removed_keys":0,"messages":0,"x":1}}"#,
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

#[test]
fn a_forgotten_label_counts_until_the_next_snapshot() {
    let key = key(1);
    // One address whose label changes: each change leaves the old label behind.
    let one = |number: usize| {
        let address = AddressSnapshot {
            id: AddressId::new(1),
            label: name("Address"),
            key,
            key_label: label(&format!("s{number}")),
            wanted: RunState::Stopped,
            requests_on: true,
        };
        vec![Record::Model(model(vec![address], Vec::new()))]
    };
    let mut log = Log::new();
    for number in 0..=MAX_REMOVED_KEYS {
        log.append(one(number));
    }
    let next = MAX_REMOVED_KEYS + 1;

    let mut full = log.replay();
    assert_eq!(full.removed_keys().len(), MAX_REMOVED_KEYS);
    full.retain_removed_keys(|_| false);
    assert!(full.removed_keys().is_empty());
    // They are still in the slot a reader has: one more would be one too many there.
    assert_eq!(full.append(one(next)).err(), Some(CodecError::TooLarge));

    // A label named again frees its place in both.
    let mut revived = log.replay();
    revived.retain_removed_keys(|_| false);
    assert!(revived.append(one(0)).is_ok());

    let mut written = log.replay();
    written.retain_removed_keys(|_| false);
    snapshot(&mut written);
    assert!(written.append(one(next)).is_ok());
}

#[test]
fn the_reader_bounds_addresses_contacts_removed_keys_and_parts() {
    let key = key(1);
    let address = |id: usize| {
        format!(
            r#"{{"address_put":{{"id":{id},"label":"L","key":"{key}","key_label":"s{id}","wanted":"stopped"}}}}"#
        )
    };
    let contact = |id: usize| {
        format!(
            r#"{{"contact_put":{{"id":{id},"conversation":{id},"address":1,"name":"N","keys":["{key}"],"current":"{key}","trust":"accepted","phase":"active"}}}}"#
        )
    };
    let gone = |number: usize| format!(r#"{{"removed_key":"g{number}"}}"#);
    let joined =
        |ops: Vec<String>| padded(&format!(r#"{{"batch":{{"ops":[{}]}}}}"#, ops.join(",")));
    let opened = || {
        let mut replay = Replay::default();
        replay.read(&padded(EMPTY_END)).unwrap();
        replay.read(&joined(vec![MODEL.to_owned()])).unwrap();
        replay
    };

    let mut replay = opened();
    let all = joined((0..32).map(address).collect());
    assert_eq!(replay.read(&all), Ok(()));
    // One held already may be put again.
    assert_eq!(replay.read(&joined(vec![address(0)])), Ok(()));
    let above = joined(vec![address(32)]);
    assert_eq!(replay.read(&above), Err(CodecError::TooLarge));

    let mut replay = opened();
    for chunk in 0..4 {
        let ids = chunk * 2048..(chunk + 1) * 2048;
        assert_eq!(replay.read(&joined(ids.map(contact).collect())), Ok(()));
    }
    assert_eq!(replay.read(&joined(vec![contact(0)])), Ok(()));
    let above = joined(vec![contact(8192)]);
    assert_eq!(replay.read(&above), Err(CodecError::TooLarge));

    let mut replay = opened();
    let all = joined((0..MAX_REMOVED_KEYS).map(gone).collect());
    assert_eq!(replay.read(&all), Ok(()));
    assert_eq!(replay.read(&joined(vec![gone(0)])), Ok(()));
    let above = joined(vec![gone(MAX_REMOVED_KEYS)]);
    assert_eq!(replay.read(&above), Err(CodecError::TooLarge));

    let mut replay = Replay::default();
    let part = |n: usize| padded(&format!(r#"{{"part":{{"n":{n},"ops":[]}}}}"#));
    for n in 0..MAX_PARTS {
        assert_eq!(replay.read(&part(n)), Ok(()));
    }
    assert_eq!(replay.read(&part(MAX_PARTS)), Err(CodecError::TooLarge));
}

#[test]
fn a_damaged_router_mapping_value_reads_as_off() {
    for (value, on) in [
        ("true", true),
        ("false", false),
        ("1", false),
        (r#""on""#, false),
    ] {
        let op = format!(r#"{{"router_mapping":{value}}}"#);
        let mut replay = Replay::default();
        replay.read(&padded(EMPTY_END)).unwrap();
        let plain = format!(r#"{{"batch":{{"ops":[{MODEL},{op}]}}}}"#);
        assert_eq!(replay.read(&padded(&plain)), Ok(()), "{value}");
        let model = replay.finish().and_then(|mirror| mirror.saved().model);
        assert_eq!(model.map(|model| model.router_mapping), Some(on), "{value}");
    }
}

#[test]
fn the_language_replays_from_batches_and_parts() {
    let mut log = Log::new();
    for language in [None, Some(Language::He), Some(Language::Ru)] {
        let snapshot = Snapshot {
            language,
            ..model(Vec::new(), Vec::new())
        };
        log.append(vec![Record::Model(snapshot.clone())]);
        assert!(log.replay().saved().model == Some(snapshot.clone()));
        log.compact();
        assert!(log.replay().saved().model == Some(snapshot));
    }
}

#[test]
fn a_damaged_language_value_reads_as_no_choice() {
    for (value, language) in [
        (r#""en""#, Some(Language::En)),
        (r#""ru""#, Some(Language::Ru)),
        (r#""he""#, Some(Language::He)),
        (r#""de""#, None),
        (r#""""#, None),
        ("1", None),
        ("null", None),
        (r#"{"en":null}"#, None),
    ] {
        let op = format!(r#"{{"language":{value}}}"#);
        let mut replay = Replay::default();
        replay.read(&padded(EMPTY_END)).unwrap();
        let plain = format!(r#"{{"batch":{{"ops":[{MODEL},{op}]}}}}"#);
        assert_eq!(replay.read(&padded(&plain)), Ok(()), "{value}");
        let model = replay.finish().and_then(|mirror| mirror.saved().model);
        assert_eq!(model.map(|model| model.language), Some(language), "{value}");
    }
    // Before a model it is refused like every setting.
    assert_eq!(batch(r#"{"language":"en"}"#), Err(CodecError::Refused));
}

#[test]
fn cut_marks_are_bounded_and_checked() {
    let key = key(1);
    let put = |address: usize, state: &str| {
        format!(r#"{{"cut_put":{{"address":{address},"key":"{key}","state":"{state}"}}}}"#)
    };
    let remove = format!(r#"{{"cut_remove":{{"address":1,"key":"{key}"}}}}"#);
    let flag = r#"{"rotations_expected":true}"#;
    let all = [MODEL, &put(1, "cut"), &put(1, "let_back"), &remove, flag].join(",");
    assert_eq!(batch(&all), Ok(()));
    for bad in [
        put(1, "other"),
        put(1, "cut").replace(":{", r#":{"x":1,"#),
        r#"{"cut_remove":{"address":1,"key":"00"}}"#.to_owned(),
        r#"{"rotations_expected":1}"#.to_owned(),
    ] {
        let ops = format!("{MODEL},{bad}");
        assert_eq!(batch(&ops), Err(CodecError::Malformed), "{bad}");
    }
    // Before a model, or a mark that is not held.
    for ops in [put(1, "cut"), flag.to_owned(), format!("{MODEL},{remove}")] {
        assert_eq!(batch(&ops), Err(CodecError::Refused), "{ops}");
    }

    let mut marks: Vec<CutMark> = (0..=MAX_CUT_MARKS as u64)
        .map(|address| CutMark {
            address: AddressId::new(address),
            key,
            state: CutState::Cut,
        })
        .collect();
    let append = |cuts: &[CutMark]| {
        let snapshot = Snapshot {
            cuts: cuts.to_vec(),
            ..model(Vec::new(), Vec::new())
        };
        Mirror::default()
            .append(vec![Record::Model(snapshot)])
            .err()
    };
    assert_eq!(append(&marks), Some(CodecError::TooLarge));
    marks.pop();
    assert_eq!(append(&marks), None);
    marks.swap(0, 1);
    assert_eq!(append(&marks), Some(CodecError::Refused));

    let mut replay = Replay::default();
    replay.read(&padded(EMPTY_END)).unwrap();
    let joined =
        |ops: Vec<String>| padded(&format!(r#"{{"batch":{{"ops":[{}]}}}}"#, ops.join(",")));
    replay.read(&joined(vec![MODEL.to_owned()])).unwrap();
    let full = joined((0..MAX_CUT_MARKS).map(|n| put(n, "cut")).collect());
    assert_eq!(replay.read(&full), Ok(()));
    // One held already may be put again.
    assert_eq!(replay.read(&joined(vec![put(0, "let_back")])), Ok(()));
    let above = joined(vec![put(MAX_CUT_MARKS, "cut")]);
    assert_eq!(replay.read(&above), Err(CodecError::TooLarge));
}
