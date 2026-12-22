//! The messenger conversation protocol: a versioned binary frame format, a pure
//! [`Conversation`] state machine and a thin async driver over one stream.
//!
//! Frames are bounded and parsed totally before allocation; errors echo no input.
//! The identity card in a `Hello` is a self-signed claim to show, never trust.
//! `Conversation` contains no clock and no I/O; callers supply timestamps and
//! message ids, and [`drive`] connects it to one stream each way. [`connect_contact`]
//! finds that stream by walking the keys of one contact.

mod conversation;
mod dial;
mod driver;
mod wire;

pub use conversation::{
    Conversation, ConversationError, ConversationEvent, ConversationState, DEDUP_WINDOW,
    MAX_OUTBOX_BYTES, MAX_OUTBOX_MESSAGES, MAX_PENDING_CONTROL,
};
pub use dial::{
    Connected, Dialer, FailedDial, Halt, RETRY_FIRST, RETRY_MAX, WALK_BOUND, WalkError,
    connect_contact, retry_delay,
};
pub use driver::{DriverCommand, DriverError, LEAVE_BOUND, SessionEnd, drive};
pub(crate) use wire::check_text;
pub use wire::{
    CARD_BYTES, Frame, Hello, IdentityCard, MAX_DISPLAY_NAME_BYTES, MAX_FRAME_BYTES,
    MESSAGE_ID_BYTES, MessageId, MessageText, PROTOCOL_VERSION, ProtocolError, TEXT_MAX_BYTES,
    TextMessage, TimestampHint,
};

#[cfg(test)]
mod tests;
