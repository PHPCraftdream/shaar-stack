// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
//! Hand-derived expectations of the bounded recorder; the string is returned,
//! never printed.

use super::{EventRecord, EventRing, render_record};

fn record(at_ms: u64) -> EventRecord {
    EventRecord {
        at_ms,
        event: "opened",
        path: Some(at_ms.to_string()),
        remote: None,
        detail: String::new(),
    }
}

#[test]
fn short_history_is_kept_whole() {
    let mut ring = EventRing::default();
    for at_ms in 1..=3 {
        ring.push(record(at_ms));
    }
    let expected = concat!(
        "{\"first\":[",
        "{\"at_ms\":1,\"event\":\"opened\",\"path\":\"1\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":2,\"event\":\"opened\",\"path\":\"2\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":3,\"event\":\"opened\",\"path\":\"3\",\"remote\":null,\"detail\":\"\"}",
        "],\"last\":[],\"total\":3,\"omitted\":0}",
    );
    assert_eq!(ring.render(), expected);
}

#[test]
fn overflow_keeps_the_first_and_the_last_records() {
    let mut ring = EventRing::default();
    for at_ms in 1..=10 {
        ring.push(record(at_ms));
    }
    let expected = concat!(
        "{\"first\":[",
        "{\"at_ms\":1,\"event\":\"opened\",\"path\":\"1\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":2,\"event\":\"opened\",\"path\":\"2\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":3,\"event\":\"opened\",\"path\":\"3\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":4,\"event\":\"opened\",\"path\":\"4\",\"remote\":null,\"detail\":\"\"}",
        "],\"last\":[",
        "{\"at_ms\":7,\"event\":\"opened\",\"path\":\"7\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":8,\"event\":\"opened\",\"path\":\"8\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":9,\"event\":\"opened\",\"path\":\"9\",\"remote\":null,\"detail\":\"\"},",
        "{\"at_ms\":10,\"event\":\"opened\",\"path\":\"10\",\"remote\":null,\"detail\":\"\"}",
        "],\"total\":10,\"omitted\":2}",
    );
    assert_eq!(ring.render(), expected);
}

#[test]
fn record_renders_named_path_remote_and_detail() {
    let record = EventRecord {
        at_ms: 7,
        event: "closed",
        path: Some("PathId(3)".to_owned()),
        remote: Some("Ip(127.0.0.1:9)".to_owned()),
        detail: "missed=2".to_owned(),
    };
    let expected = concat!(
        "{\"at_ms\":7,\"event\":\"closed\",\"path\":\"PathId(3)\",",
        "\"remote\":\"Ip(127.0.0.1:9)\",\"detail\":\"missed=2\"}",
    );
    assert_eq!(render_record(&record), expected);
}
