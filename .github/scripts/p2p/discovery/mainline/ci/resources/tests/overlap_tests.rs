// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

#[path = "overlap_walk_tests.rs"]
mod walk;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Value {
    U64(u64),
    Bool(bool),
    Text(String),
    Other,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Captured {
    message: String,
    fields: Vec<(String, Value)>,
}
#[derive(Default)]
struct Fields(Captured);
impl Visit for Fields {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.fields.push((field.name().into(), Value::U64(value)));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0
            .fields
            .push((field.name().into(), Value::Bool(value)));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.message = value.into();
        } else {
            self.0
                .fields
                .push((field.name().into(), Value::Text(value.into())));
        }
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let text = format!("{value:?}").trim_matches('"').to_owned();
        if field.name() == "message" {
            self.0.message = text;
        } else if matches!(
            text.as_str(),
            "invalid-key"
                | "answered"
                | "expired"
                | "dropped"
                | "open"
                | "no-value"
                | "sequence-only"
                | "read-only"
                | "protocol-error"
                | "mutable-accepted"
                | "mutable-rejected"
                | "other"
                | "none"
                | "done"
                | "failed"
                | "cancelled"
        ) {
            self.0.fields.push((field.name().into(), Value::Text(text)));
        } else {
            self.0.fields.push((field.name().into(), Value::Other));
        }
    }
}
struct Capture(Arc<Mutex<Vec<Captured>>>);
impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        self.0.lock().unwrap().push(fields.0);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
fn capture(run: impl FnOnce()) -> Vec<Captured> {
    let events = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Capture(Arc::clone(&events)), run);
    let result = events.lock().unwrap().clone();
    result
}
fn field<'a>(event: &'a Captured, name: &str) -> &'a Value {
    &event.fields.iter().find(|(key, _)| key == name).unwrap().1
}
fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn key(text: &str) -> Key {
    parse_key(text).unwrap_or_else(|| panic!("valid key"))
}
fn on() -> State {
    State::On(key(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    ))
}

#[test]
fn hmac_sha1_rfc2202_case_1() {
    assert_eq!(
        hex_bytes(&hmac_sha1(&[0x0b; 20], &[b"Hi There"])),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
}
#[test]
fn hmac_sha1_rfc2202_case_2() {
    assert_eq!(
        hex_bytes(&hmac_sha1(b"Jefe", &[b"what do ya want for nothing?"])),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
}
#[test]
fn tags_match_independent_vectors() {
    let parsed = key("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let target = [0xab; 20];
    let address = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 6881);
    assert_eq!(peer_tag(&parsed, &target, address), 0x9d1a5177087d785e);
    assert_eq!(target_tag(&parsed, &target), 0x83800d573e796067);
    let key2 = key("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    assert_eq!(peer_tag(&key2, &target, address), 0x7952e4326fb66e3e);
    assert_eq!(target_tag(&parsed, &[0xac; 20]), 0x6e6414cb6136a6ec);
    assert_eq!(
        peer_tag(
            &parsed,
            &target,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 8), 6881)
        ),
        0x9501eb0a7961b2ea
    );
    assert_eq!(
        peer_tag(
            &parsed,
            &target,
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 6882)
        ),
        0xc8c22b75c0c98583
    );
}
#[test]
fn key_parser_accepts_only_lowercase_hex_with_exact_length() {
    assert!(parse_key(&"ab".repeat(32)).is_some());
    let values = [
        String::new(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        format!(" {}", "a".repeat(63)),
        format!("{} ", "a".repeat(63)),
        format!("0x{}", "a".repeat(62)),
        "g".repeat(64),
    ];
    for input in &values {
        assert!(parse_key(input).is_none());
    }
}
#[test]
fn states_and_invalid_warning_guard() {
    assert!(matches!(
        state_from(Err(std::env::VarError::NotPresent)),
        State::Off
    ));
    assert!(matches!(state_from(Ok("00".repeat(32))), State::On(_)));
    assert!(matches!(state_from(Ok("bad".into())), State::Invalid));
    assert!(matches!(
        state_from(Err(std::env::VarError::NotUnicode("private-secret".into()))),
        State::Invalid
    ));
    let guard = AtomicBool::new(false);
    let lines = capture(|| {
        warn_invalid(&guard);
        warn_invalid(&guard);
    });
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].message, "Overlap disabled");
    assert_eq!(
        lines[0].fields,
        vec![("reason".into(), Value::Text("invalid-key".into()))]
    );
}
#[test]
fn exact_enum_tokens() {
    assert_eq!(
        [
            Outcome::Answered.as_str(),
            Outcome::Expired.as_str(),
            Outcome::Dropped.as_str(),
            Outcome::Open.as_str()
        ],
        ["answered", "expired", "dropped", "open"]
    );
    assert_eq!(
        [
            Class::NoValue.as_str(),
            Class::SequenceOnly.as_str(),
            Class::ReadOnly.as_str(),
            Class::ProtocolError.as_str(),
            Class::MutableAccepted.as_str(),
            Class::MutableRejected.as_str(),
            Class::Other.as_str(),
            Class::None.as_str()
        ],
        [
            "no-value",
            "sequence-only",
            "read-only",
            "protocol-error",
            "mutable-accepted",
            "mutable-rejected",
            "other",
            "none"
        ]
    );
    assert_eq!(
        [
            Status::Done.as_str(),
            Status::Failed.as_str(),
            Status::Cancelled.as_str()
        ],
        ["done", "failed", "cancelled"]
    );
}
#[test]
fn walk_receipt_and_detail_order_at_bound() {
    let counters = ProcessCounters::default();
    let lines = capture(|| {
        let mut walk = WalkLog::new(8, 9, 10);
        for sent in 0..1 {
            walk.sent(sent, 1000 + u64::from(sent), 2000 + u64::from(sent), 0);
        }
        walk.reply(0, Outcome::Answered, Class::NoValue, 3000);
        for sent in 1..96 {
            walk.sent(sent, 1000 + u64::from(sent), 2000 + u64::from(sent), 0);
        }
        walk.reply(2, Outcome::Expired, Class::Other, 3002);
        walk.reply(2, Outcome::Dropped, Class::None, 3003);
        walk.reply(500, Outcome::Dropped, Class::None, 3004);
        walk.sent(0, 99, 99, 0);
        walk.sent(96, 99, 99, 0);
        walk.finish_using(7, Status::Done, 4, true, &on(), &counters);
    });
    assert_eq!(lines.len(), 193);
    assert_eq!(lines[0].message, "Overlap get-sent");
    assert_eq!(lines[1].message, "Overlap get-reply");
    assert_eq!(field(&lines[1], "sent"), &Value::U64(0));
    assert_eq!(field(&lines[1], "outcome"), &Value::Text("answered".into()));
    assert_eq!(field(&lines[1], "class"), &Value::Text("no-value".into()));
    assert_eq!(lines[2].message, "Overlap get-sent");
    assert_eq!(lines[96].message, "Overlap get-sent");
    assert_eq!(field(&lines[96], "sent"), &Value::U64(95));
    assert_eq!(lines[97].message, "Overlap get-reply");
    assert_eq!(field(&lines[97], "sent"), &Value::U64(2));
    assert_eq!(field(&lines[97], "outcome"), &Value::Text("expired".into()));
    assert_eq!(field(&lines[97], "class"), &Value::Text("other".into()));
    assert_eq!(lines[192].message, "Overlap walk-end");
    assert_eq!(field(&lines[192], "sends"), &Value::U64(96));
    assert_eq!(field(&lines[192], "replies"), &Value::U64(2));
    assert_eq!(field(&lines[192], "suppressed"), &Value::U64(4));
    assert_eq!(field(&lines[192], "items"), &Value::U64(4));
    let detail = &lines[..192];
    let mut reply_counts = [0usize; 96];
    for event in detail {
        if event.message == "Overlap get-reply" {
            let sent = match field(event, "sent") {
                Value::U64(value) => usize::try_from(*value).unwrap_or(usize::MAX),
                _ => panic!("sent type"),
            };
            assert!(sent < reply_counts.len());
            reply_counts[sent] += 1;
            if sent != 0 && sent != 2 {
                assert_eq!(field(event, "outcome"), &Value::Text("open".into()));
                assert_eq!(field(event, "class"), &Value::Text("none".into()));
            }
        }
    }
    assert!(reply_counts.iter().all(|count| *count == 1));
    assert_eq!(field(&lines[192], "completed"), &Value::Bool(true));
    assert_eq!(field(&lines[192], "status"), &Value::Text("done".into()));
    assert_eq!(counters.walks.load(Ordering::Relaxed), 1);
    assert_eq!(counters.suppressed.load(Ordering::Relaxed), 4);
}
#[test]
fn pub_receipt_has_sixteen_acks_and_one_suppressed() {
    let counters = ProcessCounters::default();
    let lines = capture(|| {
        let mut log = PubLog::new(1, 2, 3);
        for tag in 0..17 {
            log.ack(tag, 20 + tag);
        }
        log.finish_using(Status::Failed, &on(), &counters);
    });
    assert_eq!(lines.len(), 17);
    for (index, event) in lines[..16].iter().enumerate() {
        assert_eq!(event.message, "Overlap put-ack");
        assert_eq!(field(event, "peer_tag"), &Value::U64(index as u64));
    }
    assert_eq!(field(&lines[16], "acks"), &Value::U64(16));
    assert_eq!(lines[16].message, "Overlap pub-end");
    assert_eq!(field(&lines[16], "status"), &Value::Text("failed".into()));
    assert_eq!(field(&lines[16], "op"), &Value::U64(1));
    assert_eq!(field(&lines[16], "publication"), &Value::U64(2));
    assert_eq!(field(&lines[16], "target_tag"), &Value::U64(3));
    assert_eq!(field(&lines[16], "suppressed"), &Value::U64(1));
}
#[test]
fn process_cap_refusal_updates_footer_counters() {
    let counters = ProcessCounters::default();
    let lines = capture(|| {
        for index in 0..16 {
            WalkLog::new(index, index, 1).finish_using(0, Status::Done, 0, false, &on(), &counters);
        }
        let mut refused_walk = WalkLog::new(17, 17, 1);
        for sent in 0..97 {
            refused_walk.sent(sent, u64::from(sent), u64::from(sent), 0);
        }
        refused_walk.finish_using(0, Status::Done, 0, false, &on(), &counters);
        for index in 0..16 {
            PubLog::new(index, index, 1).finish_using(Status::Done, &on(), &counters);
        }
        let mut refused_pub = PubLog::new(17, 17, 1);
        for tag in 0..17 {
            refused_pub.ack(tag, u64::from(tag));
        }
        refused_pub.finish_using(Status::Done, &on(), &counters);
        emit_footer_using(&on(), &counters);
    });
    let footer = lines.last().unwrap();
    assert_eq!(footer.message, "Overlap end");
    assert_eq!(field(footer, "walks"), &Value::U64(16));
    assert_eq!(field(footer, "pubs"), &Value::U64(16));
    assert_eq!(field(footer, "suppressed"), &Value::U64(4));
    assert!(!lines.iter().any(|event| {
        event.fields.iter().any(|(name, value)| {
            (name == "op" || name == "publication") && value == &Value::U64(17)
        })
    }));
}
#[test]
fn dropped_off_and_footer_paths_emit_no_events() {
    let counters = ProcessCounters::default();
    let lines = capture(|| {
        let _walk = WalkLog::new(1, 2, 3);
        let _pub = PubLog::new(1, 2, 3);
    });
    assert!(lines.is_empty());
    let lines = capture(|| {
        WalkLog::new(1, 2, 3).finish_using(0, Status::Done, 0, false, &State::Off, &counters);
        PubLog::new(1, 2, 3).finish_using(Status::Done, &State::Off, &counters);
        emit_footer_using(&State::Off, &counters);
    });
    assert!(lines.is_empty());
    assert_eq!(counters.walks.load(Ordering::Relaxed), 0);
    assert_eq!(counters.pubs.load(Ordering::Relaxed), 0);
}
#[test]
fn overlap_events_redact_endpoints_and_type_fields() {
    let secret = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let target = [0xab; 20];
    let ip = "203.0.113.29";
    let port = 62123u16;
    let secret_key = key(secret);
    let mut walk = WalkLog::new(1, 2, target_tag(&secret_key, &target));
    let addr = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 29), port);
    walk.sent(7, peer_tag(&secret_key, &target, addr), 10, 0);
    walk.reply(7, Outcome::Answered, Class::ReadOnly, 11);
    let counters = ProcessCounters::default();
    let lines = capture(|| {
        walk.finish_using(9, Status::Done, 1, true, &on(), &counters);
        let mut publication = PubLog::new(1, 3, target_tag(&secret_key, &target));
        publication.ack(peer_tag(&secret_key, &target, addr), 12);
        publication.finish_using(Status::Done, &on(), &counters);
        emit_footer_using(&on(), &counters);
    });
    let target_hex = hex_bytes(&target);
    let secret_decimal = secret_key
        .0
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let target_decimal = target
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let ip_number = u32::from_be_bytes([203, 0, 113, 29]);
    let ip_hex = format!("{ip_number:x}");
    let port_hex = format!("{port:x}");
    assert_eq!(
        lines
            .iter()
            .map(|event| event.message.as_str())
            .collect::<Vec<_>>(),
        [
            "Overlap get-sent",
            "Overlap get-reply",
            "Overlap walk-end",
            "Overlap put-ack",
            "Overlap pub-end",
            "Overlap end"
        ]
    );
    for event in &lines {
        assert!(matches!(
            event.message.as_str(),
            "Overlap get-sent"
                | "Overlap get-reply"
                | "Overlap walk-end"
                | "Overlap put-ack"
                | "Overlap pub-end"
                | "Overlap end"
        ));
        for (name, value) in &event.fields {
            if name == "target_tag" || name == "peer_tag" {
                assert!(matches!(value, Value::U64(_)));
                continue;
            }
            match value {
                Value::U64(number) => {
                    for form in [format!("{number}"), format!("{number:x}")] {
                        assert!(!form.is_empty());
                        assert!(!form.contains(secret));
                        assert!(!form.contains(&secret_decimal));
                        assert!(!form.contains(&target_hex));
                        assert!(!form.contains(&target_decimal));
                        assert!(!form.contains(ip));
                        assert!(!form.contains(&ip_number.to_string()));
                        assert!(!form.contains(&ip_hex));
                    }
                    // A clock value may contain the digits of a port: compare exactly.
                    assert_ne!(*number, u64::from(port));
                    assert_ne!(*number, u64::from(ip_number));
                }
                Value::Bool(_) => {}
                Value::Text(text) => {
                    assert!(matches!(
                        text.as_str(),
                        "answered"
                            | "expired"
                            | "dropped"
                            | "open"
                            | "no-value"
                            | "sequence-only"
                            | "read-only"
                            | "protocol-error"
                            | "mutable-accepted"
                            | "mutable-rejected"
                            | "other"
                            | "none"
                            | "done"
                            | "failed"
                            | "cancelled"
                    ));
                    assert!(!text.contains(secret));
                    assert!(!text.contains(&secret_decimal));
                    assert!(!text.contains(&target_hex));
                    assert!(!text.contains(&target_decimal));
                    assert!(!text.contains(ip));
                    assert!(!text.contains(&ip_number.to_string()));
                    assert!(!text.contains(&ip_hex));
                    assert!(!text.contains(&port.to_string()));
                    assert!(!text.contains(&port_hex));
                }
                Value::Other => panic!("unexpected field type for {name}"),
            }
        }
    }
}
