//! A thin full-duplex async driver connecting one [`Conversation`] to one stream each way.

use std::fmt;
use std::io;

use shaar::FrameError as FramedError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::mpsc;

use super::conversation::{Conversation, ConversationError, ConversationEvent, ConversationState};
use super::wire::{
    FRAMED_PREFIX_BYTES, Frame, MAX_FRAME_BYTES, MessageId, MessageText, ProtocolError,
    TimestampHint,
};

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
    /// A frame could not be encoded or decoded.
    Protocol(ProtocolError),
    /// The stream failed or a framed message exceeded the bound.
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

async fn write_step<W>(writer: &mut W, flush: bool, bytes: &[u8]) -> io::Result<usize>
where
    W: AsyncWrite + Unpin,
{
    if flush {
        writer.flush().await.map(|()| 0)
    } else {
        writer.write(bytes).await
    }
}

/// Drives one [`Conversation`] over one stream in both directions concurrently.
///
/// The stream is split so reading and writing progress in the same `select!`.
/// Memory is bounded to one outgoing frame (a 4-byte length prefix plus the
/// encoded frame) and one inbound framing buffer of at most [`MAX_FRAME_BYTES`];
/// each read and each write step is cancel-safe, and partial write progress is
/// kept in `outbound_offset` across `select!` iterations.
///
/// Events are delivered on the bounded `events` channel; `events.send(..).await`
/// awaits room, so when the application stops taking events the driver pauses
/// its reads and writes (backpressure) until the channel has room. Refused
/// commands are reported as [`ConversationEvent::NotQueued`] and the session
/// continues. The conversation is disconnected on every non-Bye exit so the
/// caller may reconnect it with a fresh stream. cancel-safe: NO — dropping the
/// future may leave a partial frame on the stream; close the stream afterward.
pub async fn drive<S>(
    conversation: &mut Conversation,
    stream: S,
    commands: &mut mpsc::Receiver<DriverCommand>,
    events: &mpsc::Sender<ConversationEvent>,
) -> Result<SessionEnd, DriverError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = split(stream);
    let mut inbound = vec![0u8; FRAMED_PREFIX_BYTES];
    let mut inbound_filled = 0usize;
    let mut reading_prefix = true;
    let mut outbound = Vec::new();
    let mut outbound_offset = 0usize;
    let mut needs_flush = false;
    let mut commands_open = true;
    conversation.connect()?;
    let end = loop {
        if !needs_flush
            && outbound.is_empty()
            && let Some(frame) = conversation.next_outbound()
        {
            if let Err(error) = frame.encode_framed_into(&mut outbound) {
                conversation.disconnect();
                return Err(DriverError::Protocol(error));
            }
            outbound_offset = 0;
        }
        tokio::select! {
            read = reader.read(&mut inbound[inbound_filled..]) => {
                match read {
                    Ok(0) => {
                        let clean = reading_prefix && inbound_filled == 0;
                        conversation.disconnect();
                        if clean {
                            break SessionEnd::Eof;
                        }
                        return Err(DriverError::Framed(FramedError::Truncated));
                    }
                    Ok(read) => {
                        inbound_filled += read;
                        if inbound_filled == inbound.len() && reading_prefix {
                            let length_u32 = u32::from_be_bytes([
                                inbound[0],
                                inbound[1],
                                inbound[2],
                                inbound[3],
                            ]);
                            inbound.clear();
                            let Ok(length) = usize::try_from(length_u32) else {
                                conversation.abort();
                                return Err(DriverError::Framed(FramedError::TooLarge {
                                    length: usize::MAX,
                                    max: MAX_FRAME_BYTES,
                                }));
                            };
                            if length > MAX_FRAME_BYTES {
                                conversation.abort();
                                return Err(DriverError::Framed(FramedError::TooLarge {
                                    length,
                                    max: MAX_FRAME_BYTES,
                                }));
                            }
                            if length == 0 {
                                conversation.abort();
                                return Err(DriverError::Protocol(ProtocolError::TooShort));
                            }
                            inbound.resize(length, 0);
                            inbound_filled = 0;
                            reading_prefix = false;
                        } else if inbound_filled == inbound.len() {
                            let decoded = Frame::decode(&inbound);
                            inbound.clear();
                            inbound.resize(FRAMED_PREFIX_BYTES, 0);
                            inbound_filled = 0;
                            reading_prefix = true;
                            match decoded {
                                Ok(Some(frame)) => match conversation.receive(frame) {
                                    Ok(Some(event)) => {
                                        let peer_bye = matches!(
                                            &event,
                                            ConversationEvent::PeerBye
                                        );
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
                    }
                    Err(error) => {
                        conversation.disconnect();
                        return Err(DriverError::Framed(FramedError::Io(error)));
                    }
                }
            }
            command = commands.recv(), if commands_open => match command {
                Some(DriverCommand::Text { id, time, text }) => {
                    let result = conversation.enqueue_text(id, time, text);
                    if let Err(error) = result {
                        let refused = ConversationEvent::NotQueued { id, error };
                        if events.send(refused).await.is_err() {
                            conversation.disconnect();
                            return Err(DriverError::EventsClosed);
                        }
                    }
                }
                Some(DriverCommand::MarkRead(id)) => {
                    let result = conversation.mark_read(id);
                    if let Err(error) = result {
                        let refused = ConversationEvent::NotQueued { id, error };
                        if events.send(refused).await.is_err() {
                            conversation.disconnect();
                            return Err(DriverError::EventsClosed);
                        }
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
            action = write_step(&mut writer, needs_flush, &outbound[outbound_offset..]),
                if needs_flush || outbound_offset < outbound.len() =>
            {
                match action {
                    Ok(written) => {
                        if needs_flush {
                            needs_flush = false;
                            if conversation.state() == ConversationState::Closed
                                && !conversation.has_outbound()
                            {
                                break SessionEnd::Closed;
                            }
                        } else if written == 0 {
                            conversation.disconnect();
                            return Err(DriverError::Framed(FramedError::Io(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "write returned zero bytes",
                            ))));
                        } else {
                            outbound_offset += written;
                            if outbound_offset >= outbound.len() {
                                outbound_offset = 0;
                                outbound.clear();
                                needs_flush = true;
                            }
                        }
                    }
                    Err(error) => {
                        conversation.disconnect();
                        return Err(DriverError::Framed(FramedError::Io(error)));
                    }
                }
            }
        }
    };
    if end == SessionEnd::Closed {
        let _ = writer.shutdown().await;
    }
    Ok(end)
}
