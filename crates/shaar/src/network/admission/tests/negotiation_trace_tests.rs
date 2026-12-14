// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

fn entry(event: &str) -> Entry {
    Entry {
        seq: 0,
        observed_at_ms: 0,
        since_gate_observed_ms: None,
        side: "client".to_owned(),
        local_id: "7".to_owned(),
        event: event.to_owned(),
        client_paths: Vec::new(),
        server_paths: Vec::new(),
        gate_counts: "[1, 2, 3, 4]".to_owned(),
        client_close: "None".to_owned(),
        server_close: "None".to_owned(),
        event_stats: None,
    }
}

#[test]
fn capacity_keeps_the_first_and_terminal_entries() {
    let started = Instant::now();
    let mut record = Record::new("trace_test", 3, started);
    record.gate_on = Some(started + Duration::from_millis(10));
    for (offset, event) in [
        (20, "first"),
        (21, "middle"),
        (22, "overwritten"),
        (23, "terminal"),
    ] {
        record.push(entry(event), started + Duration::from_millis(offset));
    }
    for (scheduled, actual, late) in [(50, 61, 11), (100, 132, 32), (150, 999, 849)] {
        record.heartbeat.observe(
            started,
            started + Duration::from_millis(scheduled),
            started + Duration::from_millis(actual),
            Duration::from_millis(late),
        );
    }
    let expected = concat!(
        "{\"test\":\"trace_test\",\"capacity\":3,\"dropped\":1,",
        "\"gate_on_observed\":true,\"entries\":[",
        "{\"seq\":0,\"observed_at_ms\":20,\"since_gate_observed_ms\":10,",
        "\"side\":\"client\",\"local_connection_id\":\"7\",\"event\":\"first\",",
        "\"client_paths\":[],\"server_paths\":[],",
        "\"gate_counts\":\"[1, 2, 3, 4]\",\"client_close\":\"None\",",
        "\"server_close\":\"None\",\"event_stats\":null},",
        "{\"seq\":1,\"observed_at_ms\":21,\"since_gate_observed_ms\":11,",
        "\"side\":\"client\",\"local_connection_id\":\"7\",\"event\":\"middle\",",
        "\"client_paths\":[],\"server_paths\":[],",
        "\"gate_counts\":\"[1, 2, 3, 4]\",\"client_close\":\"None\",",
        "\"server_close\":\"None\",\"event_stats\":null},",
        "{\"seq\":3,\"observed_at_ms\":23,\"since_gate_observed_ms\":13,",
        "\"side\":\"client\",\"local_connection_id\":\"7\",\"event\":\"terminal\",",
        "\"client_paths\":[],\"server_paths\":[],",
        "\"gate_counts\":\"[1, 2, 3, 4]\",\"client_close\":\"None\",",
        "\"server_close\":\"None\",\"event_stats\":null}],",
        "\"heartbeat\":{\"period_ms\":50,\"wakes\":3,",
        "\"last_scheduled_observed_ms\":150,\"last_actual_observed_ms\":999,",
        "\"max_late_ms\":849,\"unfinished_observed_gap_ms\":null,",
        "\"rx_ping_advance\":{\"client\":null,\"server\":null},",
        "\"samples\":[{\"scheduled_ms\":50,\"actual_ms\":61},",
        "{\"scheduled_ms\":100,\"actual_ms\":132},",
        "{\"scheduled_ms\":150,\"actual_ms\":999}]}}"
    );
    assert_eq!(record.render(None), expected);
    let mut filled = Record::new("trace_test", 3, started);
    for step in 0..u64::try_from(HEARTBEAT_SAMPLES).expect("small capacity") + 2 {
        let stamp = Duration::from_millis(step);
        filled
            .heartbeat
            .observe(started, started + stamp, started + stamp, Duration::ZERO);
    }
    let expected = concat!(
        "{\"test\":\"trace_test\",\"capacity\":3,\"dropped\":0,",
        "\"gate_on_observed\":false,\"entries\":[],",
        "\"heartbeat\":{\"period_ms\":50,\"wakes\":34,",
        "\"last_scheduled_observed_ms\":33,\"last_actual_observed_ms\":33,",
        "\"max_late_ms\":0,\"unfinished_observed_gap_ms\":null,",
        "\"rx_ping_advance\":{\"client\":null,\"server\":null},\"samples\":[",
        "{\"scheduled_ms\":0,\"actual_ms\":0},{\"scheduled_ms\":1,\"actual_ms\":1},",
        "{\"scheduled_ms\":2,\"actual_ms\":2},{\"scheduled_ms\":3,\"actual_ms\":3},",
        "{\"scheduled_ms\":4,\"actual_ms\":4},{\"scheduled_ms\":5,\"actual_ms\":5},",
        "{\"scheduled_ms\":6,\"actual_ms\":6},{\"scheduled_ms\":7,\"actual_ms\":7},",
        "{\"scheduled_ms\":8,\"actual_ms\":8},{\"scheduled_ms\":9,\"actual_ms\":9},",
        "{\"scheduled_ms\":10,\"actual_ms\":10},",
        "{\"scheduled_ms\":11,\"actual_ms\":11},",
        "{\"scheduled_ms\":12,\"actual_ms\":12},",
        "{\"scheduled_ms\":13,\"actual_ms\":13},",
        "{\"scheduled_ms\":14,\"actual_ms\":14},",
        "{\"scheduled_ms\":15,\"actual_ms\":15},",
        "{\"scheduled_ms\":16,\"actual_ms\":16},",
        "{\"scheduled_ms\":17,\"actual_ms\":17},",
        "{\"scheduled_ms\":18,\"actual_ms\":18},",
        "{\"scheduled_ms\":19,\"actual_ms\":19},",
        "{\"scheduled_ms\":20,\"actual_ms\":20},",
        "{\"scheduled_ms\":21,\"actual_ms\":21},",
        "{\"scheduled_ms\":22,\"actual_ms\":22},",
        "{\"scheduled_ms\":23,\"actual_ms\":23},",
        "{\"scheduled_ms\":24,\"actual_ms\":24},",
        "{\"scheduled_ms\":25,\"actual_ms\":25},",
        "{\"scheduled_ms\":26,\"actual_ms\":26},",
        "{\"scheduled_ms\":27,\"actual_ms\":27},",
        "{\"scheduled_ms\":28,\"actual_ms\":28},",
        "{\"scheduled_ms\":29,\"actual_ms\":29},",
        "{\"scheduled_ms\":30,\"actual_ms\":30},",
        "{\"scheduled_ms\":33,\"actual_ms\":33}",
        "]}}"
    );
    assert_eq!(filled.render(None), expected);
    let mut moving = Record::new("trace_test", 3, started);
    let client_path = "Custom(1)".to_owned();
    let server_path = "Custom(2)".to_owned();
    let client_open = |count: u64| [(client_path.clone(), count)];
    let server_open = |count: u64| [(server_path.clone(), count)];
    moving
        .heartbeat
        .observe_rx(&client_open(1), &server_open(2), 40);
    moving
        .heartbeat
        .observe_rx(&client_open(3), &server_open(2), 90);
    moving
        .heartbeat
        .observe_rx(&client_open(3), &server_open(5), 140);
    moving
        .heartbeat
        .observe_rx(&[("Custom(9)".to_owned(), 7)], &server_open(5), 190);
    let expected = concat!(
        "{\"test\":\"trace_test\",\"capacity\":3,\"dropped\":0,",
        "\"gate_on_observed\":false,\"entries\":[],",
        "\"heartbeat\":{\"period_ms\":50,\"wakes\":0,",
        "\"last_scheduled_observed_ms\":null,\"last_actual_observed_ms\":null,",
        "\"max_late_ms\":0,\"unfinished_observed_gap_ms\":null,",
        "\"rx_ping_advance\":{\"client\":{\"side\":\"client\",",
        "\"path_id\":\"Custom(1)\",\"rx_ping\":3,\"observed_ms\":90},",
        "\"server\":{\"side\":\"server\",\"path_id\":\"Custom(2)\",",
        "\"rx_ping\":5,\"observed_ms\":140}},\"samples\":[]}}"
    );
    assert_eq!(moving.render(None), expected);
}
