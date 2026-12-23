//! Connection totals of one end of the partial-proxy failure trace.

use std::fmt::Write as _;

use super::Side;

/// Sums over live and discarded paths. iroh does not surface noq's per-path
/// discard, so it is not recorded; `lost_packets` includes what a discard
/// declares lost.
#[derive(Clone, Copy)]
pub(super) struct Totals {
    pub(super) lost_packets: u64,
    pub(super) stream_tx: u64,
    pub(super) path_abandon_tx: u64,
    pub(super) path_abandon_rx: u64,
}

impl Side {
    pub(super) fn totals(&self) -> Totals {
        let stats = self.connection.stats();
        Totals {
            lost_packets: stats.lost_packets,
            stream_tx: stats.frame_tx.stream,
            path_abandon_tx: stats.frame_tx.path_abandon,
            path_abandon_rx: stats.frame_rx.path_abandon,
        }
    }
}

/// Renders one end's totals, or `null` when the end was not observed.
pub(super) fn render_totals(totals: Option<Totals>, out: &mut String) {
    let Some(totals) = totals else {
        out.push_str("null");
        return;
    };
    let _ = write!(
        out,
        "{{\"lost_packets\":{},\"stream_tx\":{},",
        totals.lost_packets, totals.stream_tx
    );
    let _ = write!(
        out,
        "\"path_abandon_tx\":{},\"path_abandon_rx\":{}}}",
        totals.path_abandon_tx, totals.path_abandon_rx
    );
}
