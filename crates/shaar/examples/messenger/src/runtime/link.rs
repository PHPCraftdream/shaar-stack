//! The task of one live session. The sessions leaf runs the conversation of a contact here;
//! it reports to the owner on a bounded channel and may await that send, since the owner
//! never awaits one.

/// What a session tells the owner.
pub(super) struct Note;
