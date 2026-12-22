//! The contacts of the addresses and the rotation preview.

use super::output::Ticket;
use super::{Env, Owner};
use crate::bridge::{self, ErrorCode, Grouping, ShareCodeText};
use crate::core::DisplayName;
use crate::core::state::Model;

/// What the owner keeps about contacts beside the model.
pub(super) struct ContactsState;

impl ContactsState {
    /// Takes what a loaded model fixes, such as the ids already used.
    pub(super) fn load(&mut self, _model: &Model) {}
}

impl<E: Env> Owner<E> {
    pub(super) fn add_contact(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _code: ShareCodeText,
        _name: DisplayName,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn rename_contact(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _contact: &bridge::ContactId,
        _name: DisplayName,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn accept_contact(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _contact: &bridge::ContactId,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn block_contact(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _contact: &bridge::ContactId,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn remove_contact(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _contact: &bridge::ContactId,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn preview_rotation(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _chosen: Vec<bridge::ContactId>,
        _grouping: Grouping,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }
}
