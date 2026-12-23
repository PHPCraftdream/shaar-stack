// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]
//! Hand-derived expectations of the bounded recorder; the string is returned,
//! never printed.

use super::render::render_checkpoint;
use super::totals::Totals;
use super::{Checkpoint, EventRecord, EventRing, PathRow, Phase, render_record};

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

fn sample_row(id: &str, selected: bool) -> PathRow {
    PathRow {
        id: id.to_owned(),
        remote: "Ip(127.0.0.1:53308)".to_owned(),
        selected,
        status_event: "closed",
        rtt_ms: 1.5,
        ping_tx: 3,
        ping_rx: 2,
        stream_tx: 1,
        stream_rx: 4,
        ack_tx: 5,
        ack_rx: 6,
        path_abandon_tx: 7,
        path_abandon_rx: 8,
        path_status_available_tx: 9,
        path_status_available_rx: 10,
        path_status_backup_tx: 11,
        path_status_backup_rx: 12,
    }
}

fn row_json(id: &str, selected: bool) -> String {
    format!(
        concat!(
            "{{\"id\":\"{}\",\"remote\":\"Ip(127.0.0.1:53308)\",\"selected\":{},",
            "\"path_status\":null,\"validated\":null,\"status_event\":\"closed\",",
            "\"rtt_ms\":1.500,\"ping_tx\":3,\"ping_rx\":2,",
            "\"stream_tx\":1,\"stream_rx\":4,\"ack_tx\":5,\"ack_rx\":6,",
            "\"path_abandon_tx\":7,\"path_abandon_rx\":8,",
            "\"path_status_available_tx\":9,\"path_status_available_rx\":10,",
            "\"path_status_backup_tx\":11,\"path_status_backup_rx\":12}}",
        ),
        id, selected,
    )
}

#[test]
fn path_row_renders_path_frame_counters_and_unexposed_flags() {
    let mut out = String::new();
    sample_row("PathId(0)", true).render(&mut out);
    let expected = concat!(
        "{\"id\":\"PathId(0)\",\"remote\":\"Ip(127.0.0.1:53308)\",\"selected\":true,",
        "\"path_status\":null,\"validated\":null,\"status_event\":\"closed\",",
        "\"rtt_ms\":1.500,\"ping_tx\":3,\"ping_rx\":2,",
        "\"stream_tx\":1,\"stream_rx\":4,\"ack_tx\":5,\"ack_rx\":6,",
        "\"path_abandon_tx\":7,\"path_abandon_rx\":8,",
        "\"path_status_available_tx\":9,\"path_status_available_rx\":10,",
        "\"path_status_backup_tx\":11,\"path_status_backup_rx\":12}",
    );
    assert_eq!(out, expected);
    assert_eq!(out, row_json("PathId(0)", true));
}

#[test]
fn checkpoint_renders_initial_paths_and_close_reasons() {
    let checkpoint = Checkpoint {
        phase: Phase::Failure,
        at_ms: 10106.25,
        gate: None,
        client: vec![sample_row("PathId(1)", false)],
        server: vec![sample_row("PathId(0)", true)],
        initial: Some(vec![sample_row("PathId(0)", true)]),
        client_close: None,
        server_close: Some("TimedOut".to_owned()),
        initial_close: Some("LocallyClosed".to_owned()),
        client_totals: Some(Totals {
            lost_packets: 1,
            stream_tx: 2,
            path_abandon_tx: 3,
            path_abandon_rx: 4,
        }),
        server_totals: None,
    };
    let mut out = String::new();
    render_checkpoint(&checkpoint, &mut out);
    let expected = format!(
        concat!(
            "{{\"phase\":\"failure\",\"at_ms\":10106.250,\"gate\":null,",
            "\"client_paths\":[{}],\"server_paths\":[{}],\"initial_paths\":[{}],",
            "\"client_close_reason\":null,\"server_close_reason\":\"TimedOut\",",
            "\"initial_close_reason\":\"LocallyClosed\",",
            "\"client_totals\":{{\"lost_packets\":1,\"stream_tx\":2,",
            "\"path_abandon_tx\":3,\"path_abandon_rx\":4}},",
            "\"server_totals\":null}}",
        ),
        row_json("PathId(1)", false),
        row_json("PathId(0)", true),
        row_json("PathId(0)", true),
    );
    assert_eq!(out, expected);
}

#[test]
fn checkpoint_renders_absent_and_empty_initial_paths_distinctly() {
    let absent = Checkpoint {
        phase: Phase::Failure,
        at_ms: 0.0,
        gate: None,
        client: Vec::new(),
        server: Vec::new(),
        initial: None,
        client_close: Some("TimedOut".to_owned()),
        server_close: None,
        initial_close: None,
        client_totals: None,
        server_totals: None,
    };
    let mut out = String::new();
    render_checkpoint(&absent, &mut out);
    let expected = concat!(
        "{\"phase\":\"failure\",\"at_ms\":0.000,\"gate\":null,",
        "\"client_paths\":[],\"server_paths\":[],\"initial_paths\":null,",
        "\"client_close_reason\":\"TimedOut\",\"server_close_reason\":null,",
        "\"initial_close_reason\":null,\"client_totals\":null,\"server_totals\":null}",
    );
    assert_eq!(out, expected);
    let empty = Checkpoint {
        initial: Some(Vec::new()),
        client_close: None,
        initial_close: Some("LocallyClosed".to_owned()),
        ..absent
    };
    let mut out = String::new();
    render_checkpoint(&empty, &mut out);
    let expected = concat!(
        "{\"phase\":\"failure\",\"at_ms\":0.000,\"gate\":null,",
        "\"client_paths\":[],\"server_paths\":[],\"initial_paths\":[],",
        "\"client_close_reason\":null,\"server_close_reason\":null,",
        "\"initial_close_reason\":\"LocallyClosed\",",
        "\"client_totals\":null,\"server_totals\":null}",
    );
    assert_eq!(out, expected);
}
