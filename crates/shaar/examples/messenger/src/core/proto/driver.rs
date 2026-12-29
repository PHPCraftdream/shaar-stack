//! A thin full-duplex async driver connecting one [`Conversation`] to one stream each way.

use std::fmt;
use std::time::Duration;

use shaar::{FrameError as FramedError, FrameReader, FrameWriter};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout_at};

use super::conversation::{Conversation, ConversationError, ConversationEvent};
use super::wire::{Frame, MAX_FRAME_BYTES, MessageId, MessageText, ProtocolError, TimestampHint};

/// Longest wait for a peer that no longer reads after [`DriverCommand::Bye`].
pub const LEAVE_BOUND: Duration = Duration::from_secs(3);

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
    /// Tell the peer that this side offers it a move to another key.
    KeyChange,
    /// Mark an incoming text as read and queue its Read acknowledgement.
    /// Send it again later when it is refused with `Backpressure`.
    MarkRead(MessageId),
    /// Mark a message read after the owner validated it against incoming history.
    HistoryRead(MessageId),
    /// The application has stored an incoming text: acknowledge it.
    Stored(MessageId),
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
    /// The stream failed, ended inside a frame or carried one above the bound. Except for
    /// the last case the conversation may connect again.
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
/// A frame is read only when the bounded `events` channel has a place for its event. A text
/// is acknowledged only after [`DriverCommand::Stored`] names it. While the application takes
/// no events reading pauses; writes and commands go on. A refused command is reported as
/// [`ConversationEvent::NotQueued`]; the next command waits until that report is taken.
///
/// After [`DriverCommand::Bye`] the peer's frames in flight are dropped, unacknowledged and
/// so sent again in the next session, and the session ends with [`SessionEnd::Closed`] once
/// the peer has ended its side after the Bye, or is gone, or [`LEAVE_BOUND`] has passed: so
/// a caller may close the connection then without losing the Bye. Every end leaves the
/// conversation ready for [`Conversation::connect`], except a protocol violation.
///
/// cancel-safe: NO: dropping the future may leave a partial frame on the stream; close
/// the stream and call [`Conversation::disconnect`] afterward.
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
    let mut leave_by = None;
    let end = exchange(
        conversation,
        &mut reader,
        &mut writer,
        commands,
        events,
        &mut leave_by,
    )
    .await;
    conversation.disconnect();
    if let Some(deadline) = leave_by {
        let mut writer = writer.into_inner();
        // A written Bye may still be on its way, and closing the connection then loses it:
        // the peer ends its side once it has read it.
        let _ = timeout_at(deadline, async {
            if writer.shutdown().await.is_ok() {
                let mut dropped = Vec::new();
                while matches!(reader.recv_into(&mut dropped).await, Ok(true)) {
                    // A peer that never stops sending must not keep the deadline from firing.
                    tokio::task::yield_now().await;
                }
            }
        })
        .await;
    }
    end
}

async fn exchange<R, W>(
    conversation: &mut Conversation,
    reader: &mut FrameReader<R>,
    writer: &mut FrameWriter<W>,
    commands: &mut mpsc::Receiver<DriverCommand>,
    events: &mpsc::Sender<ConversationEvent>,
    leave_by: &mut Option<Instant>,
) -> Result<SessionEnd, DriverError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut inbound = Vec::new();
    let mut outbound = Vec::new();
    let mut commands_open = true;
    let mut place: Option<mpsc::Permit<'_, ConversationEvent>> = None;
    let mut refusal: Option<ConversationEvent> = None;
    loop {
        if !writer.is_sending() {
            if let Some(frame) = conversation.next_outbound() {
                frame.encode_into(&mut outbound)?;
                writer.start_send(&outbound)?;
            } else if leave_by.is_some() {
                return Ok(SessionEnd::Closed);
            }
        }
        if refusal.is_some()
            && let Some(permit) = place.take()
            && let Some(event) = refusal.take()
        {
            permit.send(event);
        }
        let leaving = leave_by.is_some();
        tokio::select! {
            received = reader.recv_into(&mut inbound), if leaving || place.is_some() => {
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
                    if let Some(permit) = place.take() {
                        permit.send(event);
                    }
                    if peer_bye {
                        return Ok(SessionEnd::PeerBye);
                    }
                }
            }
            command = commands.recv(), if commands_open && refusal.is_none() => {
                let (id, result) = match command {
                    Some(DriverCommand::Text { id, time, text }) => {
                        (id, conversation.enqueue_text(id, time, text))
                    }
                    Some(DriverCommand::MarkRead(id)) => (id, conversation.mark_read(id)),
                    Some(DriverCommand::HistoryRead(id)) => (id, conversation.mark_history_read(id)),
                    Some(DriverCommand::Stored(id)) => (id, conversation.confirm_stored(id)),
                    Some(DriverCommand::Bye) => {
                        if !leaving {
                            conversation.say_bye()?;
                            *leave_by = Some(Instant::now() + LEAVE_BOUND);
                        }
                        continue;
                    }
                    Some(DriverCommand::KeyChange) => {
                        conversation.key_change();
                        continue;
                    }
                    Some(DriverCommand::Disconnect) => return Ok(SessionEnd::Disconnected),
                    None => {
                        commands_open = false;
                        continue;
                    }
                };
                if let Err(error) = result {
                    refusal = Some(ConversationEvent::NotQueued { id, error });
                }
            }
            sent = writer.finish_send(), if writer.is_sending() => match sent {
                // The peer is gone: the ordinary end of a leaving session.
                Err(_) if leaving => return Ok(SessionEnd::Closed),
                sent => sent?,
            },
            permit = events.reserve(), if place.is_none() => match permit {
                Ok(permit) => place = Some(permit),
                Err(_) => return Err(DriverError::EventsClosed),
            },
            () = events.closed() => return Err(DriverError::EventsClosed),
            () = sleep_until(leave_by.unwrap_or_else(Instant::now)), if leaving => {
                return Ok(SessionEnd::Closed);
            }
        }
    }
}
