//! A thin full-duplex async driver connecting one [`Conversation`] to one stream each way.

use std::fmt;

use shaar::{FrameError as FramedError, FrameReader, FrameWriter};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::mpsc;

use super::conversation::{Conversation, ConversationError, ConversationEvent};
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

/// Drives one [`Conversation`] over one stream in both directions concurrently.
///
/// The SDK's [`FrameReader`] and [`FrameWriter`] share one `select!`, so reading goes on
/// while a write waits. Memory is bounded to one outgoing and one incoming frame.
///
/// Events are delivered on the bounded `events` channel; when the application stops
/// taking events the driver pauses its reads and writes (backpressure) until the channel
/// has room. Refused commands are reported as [`ConversationEvent::NotQueued`] and the
/// session continues. After [`DriverCommand::Bye`] frames of the peer still in flight are
/// dropped unread and the session ends with [`SessionEnd::Closed`] once Bye is written,
/// or earlier when the peer is gone. The conversation is disconnected on every other exit
/// so the caller may reconnect it with a fresh stream.
///
/// cancel-safe: NO: dropping the future may leave a partial frame on the stream; close
/// the stream afterward.
pub async fn drive<S>(
    conversation: &mut Conversation,
    stream: S,
    commands: &mut mpsc::Receiver<DriverCommand>,
    events: &mpsc::Sender<ConversationEvent>,
) -> Result<SessionEnd, DriverError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    conversation.connect()?;
    let (read, write) = split(stream);
    let mut reader = FrameReader::with_max(read, MAX_FRAME_BYTES);
    let mut writer = FrameWriter::with_max(write, MAX_FRAME_BYTES);
    let end = exchange(conversation, &mut reader, &mut writer, commands, events).await;
    // Keeps the state Closed after a Bye or a protocol violation.
    conversation.disconnect();
    if matches!(end, Ok(SessionEnd::Closed)) {
        let _ = writer.into_inner().shutdown().await;
    }
    end
}

async fn exchange<R, W>(
    conversation: &mut Conversation,
    reader: &mut FrameReader<R>,
    writer: &mut FrameWriter<W>,
    commands: &mut mpsc::Receiver<DriverCommand>,
    events: &mpsc::Sender<ConversationEvent>,
) -> Result<SessionEnd, DriverError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut inbound = Vec::new();
    let mut outbound = Vec::new();
    let mut commands_open = true;
    let mut leaving = false;
    loop {
        if !writer.is_sending() {
            if let Some(frame) = conversation.next_outbound() {
                frame.encode_into(&mut outbound)?;
                writer.start_send(&outbound)?;
            } else if leaving {
                return Ok(SessionEnd::Closed);
            }
        }
        tokio::select! {
            received = reader.recv_into(&mut inbound) => {
                if leaving {
                    if matches!(received, Ok(true)) {
                        continue;
                    }
                    return Ok(SessionEnd::Closed);
                }
                match received {
                    Ok(true) => {}
                    Ok(false) => return Ok(SessionEnd::Eof),
                    Err(error) => {
                        if matches!(error, FramedError::TooLarge { .. }) {
                            conversation.abort();
                        }
                        return Err(error.into());
                    }
                }
                let frame = match Frame::decode(&inbound) {
                    Ok(Some(frame)) => frame,
                    Ok(None) => continue,
                    Err(error) => {
                        conversation.abort();
                        return Err(error.into());
                    }
                };
                if let Some(event) = conversation.receive(frame)? {
                    let peer_bye = matches!(event, ConversationEvent::PeerBye);
                    deliver(events, event).await?;
                    if peer_bye {
                        return Ok(SessionEnd::PeerBye);
                    }
                }
            }
            command = commands.recv(), if commands_open => {
                let (id, result) = match command {
                    Some(DriverCommand::Text { id, time, text }) => {
                        (id, conversation.enqueue_text(id, time, text))
                    }
                    Some(DriverCommand::MarkRead(id)) => (id, conversation.mark_read(id)),
                    Some(DriverCommand::Bye) => {
                        if !leaving {
                            conversation.say_bye()?;
                            leaving = true;
                        }
                        continue;
                    }
                    Some(DriverCommand::Disconnect) => return Ok(SessionEnd::Disconnected),
                    None => {
                        commands_open = false;
                        continue;
                    }
                };
                if let Err(error) = result {
                    deliver(events, ConversationEvent::NotQueued { id, error }).await?;
                }
            }
            sent = writer.finish_send(), if writer.is_sending() => sent?,
        }
    }
}

async fn deliver(
    events: &mpsc::Sender<ConversationEvent>,
    event: ConversationEvent,
) -> Result<(), DriverError> {
    events.send(event).await.map_err(|_| DriverError::EventsClosed)
}
