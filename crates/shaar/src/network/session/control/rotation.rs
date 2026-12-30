//! The rotation state of the contact keys of one live allowlist table (FLEX-L4b).
//! An offered contact keeps working on the old key; a moved one gets no new data
//! session and keeps the control channel. The state lives in the table, under its
//! lock, so a removal of the key and a session registration are ordered with it.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLockWriteGuard};

use tokio::sync::watch;

use super::Answer;
use crate::identity::PeerKey;
use crate::network::admission::policy::Table;
use crate::network::{Allowlist, KeyAccess};

/// The furthest a redirect window may end after the moment it is given.
const MAX_WINDOW_SECONDS: u64 = 30 * 24 * 60 * 60;

/// One rotation offered to one contact key. `Debug` prints no key and no id.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RotationOffer {
    /// The identifier of the rotation; not all zeros. Several contacts may get the same one.
    pub rotation_id: [u8; 16],
    /// The key the contact is to move to.
    pub target: PeerKey,
    /// The Unix second at which the window closes: an offer is proven and a first
    /// acceptance is taken only before it. A moved contact is proven also later.
    pub window_end: u64,
}

impl RotationOffer {
    /// Creates an offer for one contact.
    pub const fn new(rotation_id: [u8; 16], target: PeerKey, window_end: u64) -> Self {
        Self {
            rotation_id,
            target,
            window_end,
        }
    }

    fn same_rotation(&self, other: &Self) -> bool {
        self.rotation_id == other.rotation_id && self.target == other.target
    }
}

impl fmt::Debug for RotationOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotationOffer")
            .field("window_end", &self.window_end)
            .finish_non_exhaustive()
    }
}

/// Where a contact stands in its rotation.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationPhase {
    /// The offer is not accepted: the contact keeps working on the old key.
    Offered,
    /// The acceptance is confirmed: new data sessions of the contact are refused.
    Moved,
}

/// Why a rotation could not be offered, restored or withdrawn; names no key material.
///
/// More variants may be added in later versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationOfferError {
    /// The Server is stopping or has stopped.
    Closed,
    /// The Server was built without a confirmation hook.
    NoConfirmation,
    /// The contact is not an Active key of the allowed-key table.
    NotActive,
    /// The target is the Server's own key or the contact's key.
    Target,
    /// The rotation id is all zeros.
    RotationId,
    /// The window is already closed or ends more than 30 days ahead.
    Window,
    /// An acceptance of the current offer is being confirmed; retry afterwards.
    Confirming,
    /// The contact already accepted a rotation, which stays.
    Accepted,
}

impl fmt::Display for RotationOfferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Closed => "the Server is stopping or has stopped",
            Self::NoConfirmation => "the Server has no rotation confirmation hook",
            Self::NotActive => "the contact is not an active allowed key",
            Self::Target => "the rotation target is the Server's or the contact's key",
            Self::RotationId => "the rotation id is all zeros",
            Self::Window => "the rotation window is closed or longer than 30 days",
            Self::Confirming => "an acceptance of the rotation is being confirmed",
            Self::Accepted => "the contact already accepted a rotation",
        })
    }
}

impl std::error::Error for RotationOfferError {}

/// The one confirmation in progress of a rotation: its answer, once known.
pub(crate) type Flight = Arc<watch::Sender<Option<Answer>>>;

enum State {
    Offered,
    Confirming(Flight),
    /// Holds the confirmation that the durable record overtook, so that its end
    /// still answers for a moved contact.
    Moved(Option<Flight>),
}

struct Slot {
    offer: RotationOffer,
    state: State,
}

/// The rotations of one table: only keys the table holds, so at most its capacity.
#[derive(Default)]
pub(in crate::network) struct Rotations(BTreeMap<PeerKey, Slot>);

impl Rotations {
    pub(in crate::network) fn remove(&mut self, contact: &PeerKey) {
        self.0.remove(contact);
    }

    pub(in crate::network) fn is_moved(&self, contact: &PeerKey) -> bool {
        matches!(
            self.0.get(contact),
            Some(Slot {
                state: State::Moved(_),
                ..
            })
        )
    }
}

/// What a verified acceptance of the current rotation leads to.
pub(crate) enum Confirmation {
    /// Nothing to run: this is the answer.
    Settled(Answer),
    /// Another exchange runs the hook: wait for its answer.
    Follow(watch::Receiver<Option<Answer>>),
    /// This exchange runs the hook for this offer and ends with `finish_confirmation`.
    Lead(Flight, RotationOffer),
}

/// The checks an offer and a restore share.
fn admissible(
    table: &Table,
    contact: &PeerKey,
    offer: &RotationOffer,
) -> Result<(), RotationOfferError> {
    if table.access_of(contact) != Some(KeyAccess::Active) {
        return Err(RotationOfferError::NotActive);
    }
    if offer.target == *contact || table.own == Some(offer.target) {
        return Err(RotationOfferError::Target);
    }
    if offer.rotation_id == [0; 16] {
        return Err(RotationOfferError::RotationId);
    }
    Ok(())
}

/// Writes a recorded rotation into the slot of `contact`, whatever it held.
fn put_back(
    table: &mut Table,
    contact: PeerKey,
    mut offer: RotationOffer,
    phase: RotationPhase,
    now: u64,
) {
    let state = match phase {
        RotationPhase::Offered => {
            offer.window_end = offer.window_end.min(now.saturating_add(MAX_WINDOW_SECONDS));
            State::Offered
        }
        RotationPhase::Moved => State::Moved(None),
    };
    let moves = table.rotations.is_moved(&contact) != matches!(state, State::Moved(_));
    table.rotations.0.insert(contact, Slot { offer, state });
    if moves {
        table.changed();
    }
}

/// The rule of [`Allowlist::mark_moved`], under the caller's lock.
fn record_move(table: &mut Table, contact: &PeerKey, offer: &RotationOffer) {
    let Some(slot) = table.rotations.0.get_mut(contact) else {
        return;
    };
    if !slot.offer.same_rotation(offer) {
        return;
    }
    let overtaken = match &slot.state {
        State::Offered => None,
        State::Confirming(flight) => Some(Arc::clone(flight)),
        State::Moved(_) => return,
    };
    slot.state = State::Moved(overtaken);
    table.changed();
}

impl Allowlist {
    fn rotation_table(&self) -> RwLockWriteGuard<'_, Table> {
        self.table.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Offers `offer` to `contact` at the Unix second `now`. The same id and target again
    /// keeps the phase and takes the new window end; another id or target replaces an offer
    /// that is neither accepted nor being confirmed.
    pub(crate) fn offer_rotation(
        &self,
        contact: PeerKey,
        offer: RotationOffer,
        now: u64,
    ) -> Result<(), RotationOfferError> {
        let mut table = self.rotation_table();
        admissible(&table, &contact, &offer)?;
        let open = offer.window_end > now && offer.window_end - now <= MAX_WINDOW_SECONDS;
        if let Some(slot) = table.rotations.0.get_mut(&contact) {
            // An exact repeat succeeds after its window too: a journal replay is harmless.
            if slot.offer == offer {
                return Ok(());
            }
            if slot.offer.same_rotation(&offer) {
                if !open {
                    return Err(RotationOfferError::Window);
                }
                slot.offer.window_end = offer.window_end;
                return Ok(());
            }
            match slot.state {
                State::Offered => {}
                State::Confirming(_) => return Err(RotationOfferError::Confirming),
                State::Moved(_) => return Err(RotationOfferError::Accepted),
            }
        }
        if !open {
            return Err(RotationOfferError::Window);
        }
        let slot = Slot {
            offer,
            state: State::Offered,
        };
        table.rotations.0.insert(contact, slot);
        Ok(())
    }

    /// Puts back a rotation the application recorded before a restart; its window may
    /// have closed. A clock set back must not fail a start, so an offer that ends more
    /// than 30 days ahead is shortened, and the window of a moved contact is not looked
    /// at. It replaces nothing the caller has not checked with `rotation_of`.
    pub(crate) fn restore_rotation(
        &self,
        contact: PeerKey,
        offer: RotationOffer,
        phase: RotationPhase,
        now: u64,
    ) -> Result<(), RotationOfferError> {
        let mut table = self.rotation_table();
        admissible(&table, &contact, &offer)?;
        put_back(&mut table, contact, offer, phase, now);
        Ok(())
    }

    /// Puts back what the application's record holds for `contact` on a running
    /// Server, under one lock. A key without a rotation gets it as by
    /// [`Self::restore_rotation`]. A held rotation changes only by a recorded move, as
    /// by [`Self::mark_moved`], so a running confirmation is kept.
    pub(crate) fn reapply_rotation(
        &self,
        contact: PeerKey,
        offer: RotationOffer,
        phase: RotationPhase,
        now: u64,
    ) -> Result<(), RotationOfferError> {
        let mut table = self.rotation_table();
        admissible(&table, &contact, &offer)?;
        if !table.rotations.0.contains_key(&contact) {
            put_back(&mut table, contact, offer, phase, now);
        } else if phase == RotationPhase::Moved {
            record_move(&mut table, &contact, &offer);
        }
        Ok(())
    }

    /// Withdraws the offer `rotation_id` of `contact`; `Ok` when it is not outstanding.
    pub(crate) fn withdraw_rotation(
        &self,
        contact: &PeerKey,
        rotation_id: [u8; 16],
    ) -> Result<(), RotationOfferError> {
        let mut table = self.rotation_table();
        let Some(slot) = table.rotations.0.get(contact) else {
            return Ok(());
        };
        if slot.offer.rotation_id != rotation_id {
            return Ok(());
        }
        match slot.state {
            State::Offered => {
                table.rotations.remove(contact);
                Ok(())
            }
            State::Confirming(_) => Err(RotationOfferError::Confirming),
            State::Moved(_) => Err(RotationOfferError::Accepted),
        }
    }

    /// The rotation of `contact`; one being confirmed still reads as offered.
    pub(crate) fn rotation_of(&self, contact: &PeerKey) -> Option<(RotationOffer, RotationPhase)> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        let slot = table.rotations.0.get(contact)?;
        let phase = match slot.state {
            State::Offered | State::Confirming(_) => RotationPhase::Offered,
            State::Moved(_) => RotationPhase::Moved,
        };
        Some((slot.offer, phase))
    }

    /// Decides a verified acceptance of `offer` by `contact` at the Unix second `now`.
    pub(crate) fn begin_confirmation(
        &self,
        contact: &PeerKey,
        offer: &RotationOffer,
        now: u64,
    ) -> Confirmation {
        let mut table = self.rotation_table();
        if table.access_of(contact) != Some(KeyAccess::Active) {
            return Confirmation::Settled(Answer::Refused);
        }
        let Some(slot) = table.rotations.0.get_mut(contact) else {
            return Confirmation::Settled(Answer::Stale);
        };
        if !slot.offer.same_rotation(offer) {
            return Confirmation::Settled(Answer::Stale);
        }
        match slot.state {
            State::Moved(_) => Confirmation::Settled(Answer::Accepted),
            State::Confirming(ref flight) => Confirmation::Follow(flight.subscribe()),
            State::Offered if now >= slot.offer.window_end => {
                Confirmation::Settled(Answer::WindowClosed)
            }
            State::Offered => {
                let flight: Flight = Arc::new(watch::Sender::new(None));
                slot.state = State::Confirming(Arc::clone(&flight));
                Confirmation::Lead(flight, slot.offer)
            }
        }
    }

    /// Moves `contact` because the application's durable record says it moved to
    /// `offer`, whatever the window: only an offer of the same id and target, not yet
    /// moved, changes; a repeat does nothing.
    pub(crate) fn mark_moved(&self, contact: &PeerKey, offer: &RotationOffer) {
        record_move(&mut self.rotation_table(), contact, offer);
    }

    /// Ends the confirmation `flight`: the contact is moved when `confirmed` or when the
    /// record moved it meanwhile, else it stays offered. Answers whether it is moved;
    /// `None` when that rotation is gone (its key was removed).
    pub(crate) fn finish_confirmation(
        &self,
        contact: &PeerKey,
        flight: &Flight,
        confirmed: bool,
    ) -> Option<bool> {
        let mut table = self.rotation_table();
        let slot = table.rotations.0.get_mut(contact)?;
        let by_record = match &slot.state {
            State::Confirming(held) if Arc::ptr_eq(held, flight) => false,
            State::Moved(Some(held)) if Arc::ptr_eq(held, flight) => true,
            _ => return None,
        };
        let moved = confirmed || by_record;
        // Releases the flight, so that a dropped confirmation closes its channel.
        slot.state = if moved {
            State::Moved(None)
        } else {
            State::Offered
        };
        // A move that the record made was counted there.
        if moved && !by_record {
            table.changed();
        }
        Some(moved)
    }

    /// The Server's own key, when the table was built with one.
    pub(crate) fn own_key(&self) -> Option<PeerKey> {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .own
    }
}
