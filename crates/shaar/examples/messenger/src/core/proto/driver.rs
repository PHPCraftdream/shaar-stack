//! A thin async driver connecting one [`Conversation`] to one stream each way.

use std::fmt;
use std::future;

use shaar::{FrameError as FramedError, Framed};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use super::conversation::{Conversation, ConversationError, ConversationEvent, ConversationState};
use super::wire::{Frame, MAX_FRAME_BYTES, MessageId, MessageText, ProtocolError, TimestampHint};

/// A command sent to a running driver on a bounded channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DriverCommand {
    /// Queue a text message in the conversation's outbox.
    Text {
        /// Sender-chosen message id.
        id: MessageId,
        /// Sender's untrusted time hint.
        time: TimestampHint,
        /// Validated text.
        text: MessageText,
    },
    /// Mark an incoming text as read and queue its Read acknowledgement.
    MarkRead(MessageId),
    /// Send Bye and finish the session with [`SessionEnd::Closed`].
    Bye,
    /// Leave the stream without Bye, modelling a lost connection.
    Disconnect,
}

/// Why a driver session ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionEnd {
    /// The peer's stream ended at a frame boundary.
    Eof,
    /// The caller sent [`DriverCommand::Disconnect`].
    Disconnected,
    /// This side sent Bye and finished.
    Closed,
    /// The peer sent Bye and finished.
    PeerBye,
}

/// Why the driver could not continue.
#[derive(Debug)]
pub enum DriverError {
    /// The conversation state machine refused an operation.
    Conversation(ConversationError),
    /// A frame could not be encoded.
    Protocol(ProtocolError),
    /// The framed stream failed or a frame exceeded the framing bound.
    Framed(FramedError),
    /// The event receiver was dropped.
    EventsClosed,
}

impl From<ConversationError> for DriverError {
    fn from(error: ConversationError) -> Self {
        Self::Conversation(error)
    }
}

impl From<ProtocolError> for DriverError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<FramedError> for DriverError {
    fn from(error: FramedError) -> Self {
        Self::Framed(error)
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conversation(error) => write!(formatter, "conversation failed: {error}"),
            Self::Protocol(error) => write!(formatter, "protocol failed: {error}"),
            Self::Framed(error) => write!(formatter, "framing failed: {error}"),
            Self::EventsClosed => formatter.write_str("the event receiver was dropped"),
        }
    }
}

impl std::error::Error for DriverError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Conversation(error) => Some(error),
            Self::Protocol(error) => Some(error),
            Self::Framed(error) => Some(error),
            Self::EventsClosed => None,
        }
    }
}

/// Drives one [`Conversation`] over one stream until EOF, Bye, Disconnect or an error.
///
/// `commands` and `events` are bounded `tokio::sync::mpsc` channels; the driver
/// awaits room for an event and never buffers unbounded. The conversation is
/// disconnected on every non-Bye exit so the caller may reconnect it with a
/// fresh stream. cancel-safe: NO — dropping the future may leave a partial
/// frame on the stream; close the stream afterward.
pub async fn drive<S>(
    conversation: &mut Conversation,
    stream: S,
    commands: &mut mpsc::Receiver<DriverCommand>,
    events: &mpsc::Sender<ConversationEvent>,
) -> Result<SessionEnd, DriverError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut framed = Framed::with_max(stream, MAX_FRAME_BYTES);
    let mut inbound = Vec::new();
    let mut outbound = Vec::new();
    let mut commands_open = true;
    conversation.connect()?;
    let end = loop {
        tokio::select! {
            result = framed.recv_into(&mut inbound) => {
                match result {
                    Ok(false) => {
                        conversation.disconnect();
                        break SessionEnd::Eof;
                    }
                    Ok(true) => {}
                    Err(error) => {
                        conversation.disconnect();
                        return Err(DriverError::Framed(error));
                    }
                }
                match Frame::decode(&inbound) {
                    Ok(Some(frame)) => match conversation.receive(frame) {
                        Ok(Some(event)) => {
                            let peer_bye = matches!(&event, ConversationEvent::PeerBye);
                            if events.send(event).await.is_err() {
                                conversation.disconnect();
                                return Err(DriverError::EventsClosed);
                            }
                            if peer_bye {
                                break SessionEnd::PeerBye;
                            }
                        }
                        Ok(None) => {}
                        Err(error) => {
                            conversation.disconnect();
                            return Err(DriverError::Conversation(error));
                        }
                    },
                    Ok(None) => {}
                    Err(error) => {
                        conversation.abort();
                        return Err(DriverError::Protocol(error));
                    }
                }
            }
            command = commands.recv(), if commands_open => match command {
                Some(DriverCommand::Text { id, time, text }) => {
                    if let Err(error) = conversation.enqueue_text(id, time, text) {
                        conversation.disconnect();
                        return Err(DriverError::Conversation(error));
                    }
                }
                Some(DriverCommand::MarkRead(id)) => {
                    if let Err(error) = conversation.mark_read(id) {
                        conversation.disconnect();
                        return Err(DriverError::Conversation(error));
                    }
                }
                Some(DriverCommand::Bye) => {
                    if let Err(error) = conversation.say_bye() {
                        conversation.disconnect();
                        return Err(DriverError::Conversation(error));
                    }
                }
                Some(DriverCommand::Disconnect) => {
                    conversation.disconnect();
                    break SessionEnd::Disconnected;
                }
                None => {
                    commands_open = false;
                }
            },
            () = future::ready(()), if conversation.has_outbound() => {
                if let Some(frame) = conversation.next_outbound() {
                    if let Err(error) = frame.encode_into(&mut outbound) {
                        conversation.disconnect();
                        return Err(DriverError::Protocol(error));
                    }
                    if let Err(error) = framed.send(&outbound).await {
                        conversation.disconnect();
                        return Err(DriverError::Framed(error));
                    }
                    if conversation.state() == ConversationState::Closed
                        && !conversation.has_outbound()
                    {
                        break SessionEnd::Closed;
                    }
                }
            }
        }
    };
    if end == SessionEnd::Closed {
        let mut inner = framed.into_inner();
        let _ = inner.shutdown().await;
    }
    Ok(end)
}
