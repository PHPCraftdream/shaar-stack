//! The live sessions of the contacts: admitted streams, the notes of session tasks and the
//! retry times. No session is run yet, so every admitted stream is dropped.

use std::marker::PhantomData;

use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{Env, Owner};
use crate::core::contacts::ContactId;
use crate::core::state::AddressId;
use crate::runtime::link::Note;
use crate::runtime::net::{Inbound, Net, Wire};

/// What the owner keeps about sessions.
pub(super) struct SessionsState<S: Wire> {
    #[expect(dead_code, reason = "the sessions leaf hands it to every session task")]
    notes: mpsc::Sender<Note>,
    stream: PhantomData<fn() -> S>,
}

impl<S: Wire> SessionsState<S> {
    pub(super) fn new(notes: mpsc::Sender<Note>) -> Self {
        Self {
            notes,
            stream: PhantomData,
        }
    }

    /// When the earliest retry is due.
    pub(super) fn next_due(&self) -> Option<Instant> {
        None
    }

    /// Ends every session, at shutdown.
    pub(super) fn stop(&mut self) {}
}

impl<E: Env> Owner<E> {
    /// A stream a host admitted.
    pub(super) fn admit(&mut self, _inbound: Inbound<<E::Net as Net>::Stream>) {}

    pub(super) fn on_note(&mut self, _note: Note) {}

    /// The time of [`SessionsState::next_due`] has come.
    pub(super) fn on_due(&mut self) {}

    /// A contact may have to be dialed: accepted, opened or with a new text.
    pub(super) fn wake_talk(&mut self, _contact: ContactId) {}

    /// An address came up or resumed: its contacts may have to be dialed.
    pub(super) fn wake_address(&mut self, _address: AddressId) {}

    /// The host of an address is about to be asked to stop: its walks and sessions end.
    pub(super) fn leave_address(&mut self, _address: AddressId) {}

    /// A contact was blocked: its walk, session and dialed lane end; its conversation and
    /// outbox stay.
    pub(super) fn hush_talk(&mut self, _contact: ContactId) {}

    /// A contact was removed: what is kept for its conversation goes.
    pub(super) fn forget_talk(&mut self, contact: ContactId) {
        self.messages.forget(contact);
    }
}
