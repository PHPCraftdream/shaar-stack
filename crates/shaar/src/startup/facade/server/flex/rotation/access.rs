//! The public rotation calls of a running Server. Each is synchronous and works
//! while the Server is `Paused`; the state commits before the call returns
//! (`cancel-safe: N/A`). Offering never cuts a contact off.

use crate::identity::PeerKey;
use crate::network::{RotationOffer, RotationOfferError, RotationPhase};

use super::super::control::ServerControl;
use super::desk::unix_now;

impl ServerControl {
    /// Offers `offer` to the Active allowed key `contact`. From then on the contact's
    /// control request gets a fresh proof bound to it until `offer.window_end`, while its
    /// data sessions on this key go on and new ones are admitted. Once it moved, it gets
    /// that proof at any time.
    ///
    /// The same id and target again is `Ok` and takes the new window end. Another id or
    /// target replaces an offer that is not accepted; while an acceptance is being
    /// confirmed it is `Confirming`, and after the contact moved it is `Accepted`. The
    /// window must end after now and at most 30 days ahead (`Window`), except for an
    /// exact repeat. `Closed` after `Stopping` or `Stopped`; `NoConfirmation` without
    /// [`ServerBuilder::rotation_confirm`](crate::ServerBuilder::rotation_confirm).
    ///
    /// The state lives in memory: record it first, and give it back to the builder after
    /// a restart. Removing the contact key drops it; a `Rotator` puts its record back
    /// with [`Rotator::reapply`](crate::Rotator::reapply).
    /// cancel-safe: N/A.
    pub fn offer_rotation(
        &self,
        contact: PeerKey,
        offer: RotationOffer,
    ) -> Result<(), RotationOfferError> {
        if self.is_stopping() {
            return Err(RotationOfferError::Closed);
        }
        if !self.cell.confirms() {
            return Err(RotationOfferError::NoConfirmation);
        }
        self.cell
            .allowlist()
            .offer_rotation(contact, offer, unix_now())
    }

    /// Withdraws the offer `rotation_id` of `contact`, idempotently: `Ok` when it is not
    /// outstanding. An accepted offer stays (`Accepted`), and one being confirmed is
    /// `Confirming`. `Closed` after `Stopping` or `Stopped`. cancel-safe: N/A.
    pub fn withdraw_rotation(
        &self,
        contact: PeerKey,
        rotation_id: [u8; 16],
    ) -> Result<(), RotationOfferError> {
        if self.is_stopping() {
            return Err(RotationOfferError::Closed);
        }
        self.cell
            .allowlist()
            .withdraw_rotation(&contact, rotation_id)
    }

    /// Puts back what the application's record holds for `contact`; see
    /// `Allowlist::reapply_rotation`.
    pub(in crate::startup::facade) fn reapply_rotation(
        &self,
        contact: PeerKey,
        offer: RotationOffer,
        phase: RotationPhase,
    ) -> Result<(), RotationOfferError> {
        if self.is_stopping() {
            return Err(RotationOfferError::Closed);
        }
        if !self.cell.confirms() {
            return Err(RotationOfferError::NoConfirmation);
        }
        self.cell
            .allowlist()
            .reapply_rotation(contact, offer, phase, unix_now())
    }

    /// Marks `contact` moved after the application's record said so; see
    /// `Allowlist::mark_moved`.
    pub(in crate::startup::facade) fn mark_moved(&self, contact: PeerKey, offer: &RotationOffer) {
        self.cell.allowlist().mark_moved(&contact, offer);
    }

    /// The rotation of `contact`, also after the Server stopped. cancel-safe: N/A.
    pub fn rotation(&self, contact: &PeerKey) -> Option<(RotationOffer, RotationPhase)> {
        self.cell.allowlist().rotation_of(contact)
    }
}
