//! Handing an address over: its share code, and reading the code of another one.

use std::sync::Arc;

use super::output::Ticket;
use super::{Env, Owner};
use crate::bridge::{self, ErrorCode, ShareCodeText};
use crate::runtime::data::PicturePicker;

/// What the owner keeps about the sharing of addresses.
pub(super) struct ShareState<P: PicturePicker> {
    #[expect(dead_code, reason = "the share leaf lets the user pick a picture")]
    picker: Arc<P>,
}

impl<P: PicturePicker> ShareState<P> {
    pub(super) fn new(picker: P) -> Self {
        Self {
            picker: Arc::new(picker),
        }
    }

    /// Ends the wait for the user, at shutdown. No dialog is opened yet.
    pub(super) fn stop(&mut self) {}
}

impl<E: Env> Owner<E> {
    pub(super) fn export_share(&mut self, ticket: Ticket, _address: &bridge::AddressId) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn import_share(&mut self, ticket: Ticket, _code: ShareCodeText) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn pick_share_picture(&mut self, ticket: Ticket) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }
}
