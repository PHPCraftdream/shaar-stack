//! JSON-like rendering of the partial-proxy failure trace pieces.

use std::fmt::Write as _;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;

use tokio::time::Instant;

use super::super::standby_tests::block::GateSnapshot;
use super::totals::render_totals;
use super::{AcceptLog, Checkpoint, LegTrace, PathRow, Side, elapsed_ms};

pub(super) fn render_rows(rows: &[PathRow], out: &mut String) {
    for (index, row) in rows.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        row.render(out);
    }
}

/// Renders the initial connection's paths, or `null` when it was not observed.
pub(super) fn render_initial(rows: Option<&[PathRow]>, out: &mut String) {
    match rows {
        Some(rows) => {
            out.push('[');
            render_rows(rows, out);
            out.push(']');
        }
        None => out.push_str("null"),
    }
}

/// Renders a connection's close reason as a string, or `null` while it is open.
pub(super) fn render_reason(reason: Option<&str>, out: &mut String) {
    match reason {
        Some(reason) => out.push_str(&format!("{reason:?}")),
        None => out.push_str("null"),
    }
}

/// One checkpoint object: it closes exactly the brace it opened.
pub(super) fn render_checkpoint(checkpoint: &Checkpoint, out: &mut String) {
    let _ = write!(
        out,
        "{{\"phase\":{:?},\"at_ms\":{:.3},\"gate\":",
        checkpoint.phase.label(),
        checkpoint.at_ms
    );
    render_gate(&checkpoint.gate, out);
    out.push_str(",\"client_paths\":[");
    render_rows(&checkpoint.client, out);
    out.push_str("],\"server_paths\":[");
    render_rows(&checkpoint.server, out);
    out.push_str("],\"initial_paths\":");
    render_initial(checkpoint.initial.as_deref(), out);
    out.push_str(",\"client_close_reason\":");
    render_reason(checkpoint.client_close.as_deref(), out);
    out.push_str(",\"server_close_reason\":");
    render_reason(checkpoint.server_close.as_deref(), out);
    out.push_str(",\"initial_close_reason\":");
    render_reason(checkpoint.initial_close.as_deref(), out);
    out.push_str(",\"client_totals\":");
    render_totals(checkpoint.client_totals, out);
    out.push_str(",\"server_totals\":");
    render_totals(checkpoint.server_totals, out);
    out.push('}');
}

pub(super) fn render_gate(gate: &Option<GateSnapshot>, out: &mut String) {
    let Some(gate) = gate else {
        out.push_str("null");
        return;
    };
    let _ = write!(
        out,
        "{{\"c2s\":{{\"passed\":{},\"dropped\":{}}},\"s2c\":{{\"passed\":{},\"dropped\":{}}},",
        gate.client_passed, gate.client_dropped, gate.server_passed, gate.server_dropped
    );
    let _ = write!(
        out,
        "\"relay_finished\":{},\"errors\":{},\"first_error\":",
        gate.finished, gate.errors
    );
    match &gate.error {
        Some(error) => {
            let _ = write!(
                out,
                "{{\"direction\":{:?},\"os_code\":{:?},\"local\":{:?}}}",
                error.direction, error.os_code, error.local
            );
        }
        None => out.push_str("null"),
    }
    out.push('}');
}

pub(super) fn render_legs(legs: &Option<LegTrace>, start: Instant, out: &mut String) {
    let Some(legs) = legs else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"forward\":");
    legs.forward.render(start, out);
    out.push_str(",\"write\":");
    legs.write.render(start, out);
    out.push_str(",\"shutdown\":");
    legs.shutdown.render(start, out);
    out.push_str(",\"read\":");
    legs.read.render(start, out);
    out.push('}');
}

pub(super) fn render_ms(value: Option<f64>, out: &mut String) {
    match value {
        Some(ms) => out.push_str(&format!("{ms:.3}")),
        None => out.push_str("null"),
    }
}

pub(super) fn render_events(end: Option<&Side>, out: &mut String) {
    match end {
        Some(end) => out.push_str(&end.sink.render()),
        None => out.push_str("null"),
    }
}

pub(super) fn render_strings(values: &[String], out: &mut String) {
    let quoted: Vec<String> = values.iter().map(|value| format!("{value:?}")).collect();
    out.push_str(&quoted.join(","));
}

/// Renders the bounded accept receipts, then the monotonic total at failure time,
/// which stays truthful when receipts are capped; every path closes the array.
pub(super) fn render_accepts(log: &Option<AcceptLog>, start: Instant, out: &mut String) {
    let Some(log) = log else {
        out.push_str("],\"target_accept_total\":null");
        return;
    };
    let total = log.total.load(Ordering::Relaxed);
    let receipts = log.receipts.lock().unwrap_or_else(PoisonError::into_inner);
    let rendered: Vec<String> = receipts
        .iter()
        .map(|(ordinal, at)| {
            let at = elapsed_ms(start, *at);
            format!("{{\"ordinal\":{ordinal},\"at_ms\":{at:.3}}}")
        })
        .collect();
    out.push_str(&rendered.join(","));
    let _ = write!(out, "],\"target_accept_total\":{total}");
}
