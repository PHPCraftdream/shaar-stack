//! The conversations as the page reads and writes them.

use super::output::Ticket;
use super::{Env, Owner};
use crate::bridge::{self, ErrorCode, MessageText};
use crate::core::state::Model;
use crate::runtime::data::Clock;

/// What the owner keeps about messages beside the history.
pub(super) struct MessagesState<C: Clock> {
    #[expect(dead_code, reason = "the messages leaf stamps them")]
    clock: C,
}

impl<C: Clock> MessagesState<C> {
    pub(super) fn new(clock: C) -> Self {
        Self { clock }
    }

    /// Takes what a loaded model fixes.
    pub(super) fn load(&mut self, _model: &Model) {}
}

impl<E: Env> Owner<E> {
    pub(super) fn conversation_page(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _contact: &bridge::ContactId,
        _before: Option<bridge::MessageId>,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn conversation_read(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _contact: &bridge::ContactId,
        _message: &bridge::MessageId,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }

    pub(super) fn send_text(
        &mut self,
        ticket: Ticket,
        _address: &bridge::AddressId,
        _contact: &bridge::ContactId,
        _message: &bridge::MessageId,
        _text: MessageText,
    ) {
        self.output.fail(ticket, ErrorCode::Unsupported);
    }
}
