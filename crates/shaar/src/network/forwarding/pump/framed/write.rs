//! Writing half of the framed message exchange.

use std::io;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{DEFAULT_MAX_FRAME, FrameError};

/// What [`FrameWriter::start_send`] did with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendStart {
    /// The message was copied into the writer and is owned by it now; call
    /// [`FrameWriter::finish_send`] until it returns `Ok(())`.
    Accepted,
    /// A previously accepted message is still pending: `message` was not
    /// accepted and its bytes remain owned by the caller.
    Busy,
}

pub(super) struct WriteState {
    max: usize,
    broken: bool,
    pending: Vec<u8>,
    written: usize,
    sending: bool,
}

impl WriteState {
    pub(super) fn new(max: usize) -> Self {
        Self {
            max,
            broken: false,
            pending: Vec::new(),
            written: 0,
            sending: false,
        }
    }

    pub(super) fn max(&self) -> usize {
        self.max
    }

    fn is_sending(&self) -> bool {
        self.sending
    }

    fn broken_pipe() -> FrameError {
        FrameError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "a previous send left a partial frame",
        ))
    }

    fn busy() -> FrameError {
        FrameError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            "a resumable send is still pending",
        ))
    }

    fn fail(&mut self) {
        self.broken = true;
        self.sending = false;
        self.pending.clear();
        self.written = 0;
    }

    pub(super) async fn send<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
        message: &[u8],
    ) -> Result<(), FrameError> {
        if self.broken {
            return Err(Self::broken_pipe());
        }
        if message.len() > self.max {
            return Err(FrameError::TooLarge {
                length: message.len(),
                max: self.max,
            });
        }
        if self.sending {
            return Err(Self::busy());
        }
        self.broken = true;
        let header = (message.len() as u32).to_be_bytes();
        stream.write_all(&header).await.map_err(FrameError::Io)?;
        if !message.is_empty() {
            stream.write_all(message).await.map_err(FrameError::Io)?;
        }
        stream.flush().await.map_err(FrameError::Io)?;
        self.broken = false;
        Ok(())
    }

    pub(super) fn start_send(&mut self, message: &[u8]) -> Result<SendStart, FrameError> {
        if self.broken {
            return Err(Self::broken_pipe());
        }
        if message.len() > self.max {
            return Err(FrameError::TooLarge {
                length: message.len(),
                max: self.max,
            });
        }
        if self.sending {
            return Ok(SendStart::Busy);
        }
        self.pending.clear();
        self.pending
            .extend_from_slice(&(message.len() as u32).to_be_bytes());
        self.pending.extend_from_slice(message);
        self.written = 0;
        self.sending = true;
        Ok(SendStart::Accepted)
    }

    pub(super) async fn finish_send<W: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut W,
    ) -> Result<(), FrameError> {
        if self.broken {
            return Err(Self::broken_pipe());
        }
        if !self.sending {
            return Ok(());
        }
        while self.written < self.pending.len() {
            let result = stream.write(&self.pending[self.written..]).await;
            match result {
                Ok(0) => {
                    self.fail();
                    return Err(FrameError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole frame",
                    )));
                }
                Ok(count) => self.written += count,
                Err(error) => {
                    self.fail();
                    return Err(FrameError::Io(error));
                }
            }
        }
        if let Err(error) = stream.flush().await {
            self.fail();
            return Err(FrameError::Io(error));
        }
        self.sending = false;
        self.pending.clear();
        self.written = 0;
        Ok(())
    }
}

/// The writing half of a framed byte stream; needs only `AsyncWrite + Unpin`.
pub struct FrameWriter<W> {
    stream: W,
    state: WriteState,
}

impl<W> FrameWriter<W> {
    /// Wraps `stream` with [`DEFAULT_MAX_FRAME`] as the maximum length.
    pub fn new(stream: W) -> Self {
        Self::with_max(stream, DEFAULT_MAX_FRAME)
    }

    /// Wraps `stream` with the maximum message length `max`, clamped to
    /// `u32::MAX`, the largest length the header can express.
    pub fn with_max(stream: W, max: usize) -> Self {
        Self {
            stream,
            state: WriteState::new(max.min(u32::MAX as usize)),
        }
    }

    /// The effective maximum message length.
    pub fn max(&self) -> usize {
        self.state.max()
    }

    /// Returns the underlying stream, dropping any accepted message that was
    /// not finished.
    pub fn into_inner(self) -> W {
        self.stream
    }

    /// Whether an accepted message is still waiting to be written and flushed.
    pub fn is_sending(&self) -> bool {
        self.state.is_sending()
    }

    pub(super) fn from_parts(stream: W, state: WriteState) -> Self {
        Self { stream, state }
    }
}

impl<W: AsyncWrite + Unpin> FrameWriter<W> {
    /// Writes one whole message and flushes the stream.
    ///
    /// A message longer than the maximum is refused with
    /// [`FrameError::TooLarge`] before any byte is written and leaves the
    /// stream usable. A failed or cancelled send may leave a partial frame;
    /// because frames have no resynchronisation, further sends are then
    /// refused with `FrameError::Io` (`BrokenPipe`) without writing, so a
    /// partial frame is never followed by another one; discard the stream.
    /// A pending resumable message is refused with `FrameError::Io` of kind
    /// `WouldBlock` without writing; finish it with [`FrameWriter::finish_send`]
    /// first.
    ///
    /// cancel-safe: NO — cancellation may leave a partial frame on the stream.
    pub async fn send(&mut self, message: &[u8]) -> Result<(), FrameError> {
        self.state.send(&mut self.stream, message).await
    }

    /// Accepts one message into the writer without waiting.
    ///
    /// Returns [`SendStart::Accepted`] after copying `message` into the
    /// writer's reusable buffer; the writer now owns it and
    /// [`FrameWriter::finish_send`] writes it. Returns [`SendStart::Busy`]
    /// when a previous message is still pending: nothing was copied and
    /// `message` is still the caller's. Refusals leave the state unchanged:
    /// [`FrameError::TooLarge`] before any allocation, and `FrameError::Io`
    /// (`BrokenPipe`) once a previous send broke the direction.
    ///
    /// cancel-safe: N/A — this call never awaits.
    pub fn start_send(&mut self, message: &[u8]) -> Result<SendStart, FrameError> {
        self.state.start_send(message)
    }

    /// Writes and flushes the message accepted by [`FrameWriter::start_send`].
    ///
    /// Returns `Ok(())` without I/O when no message is pending. After an I/O
    /// error this and every other send call fail with `FrameError::Io`
    /// (`BrokenPipe`) without writing.
    ///
    /// cancel-safe: YES — dropping the future keeps the accepted message and
    /// the exact byte reached; a later call continues at that byte.
    pub async fn finish_send(&mut self) -> Result<(), FrameError> {
        self.state.finish_send(&mut self.stream).await
    }
}
