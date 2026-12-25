//! Optional application-level message framing for any byte stream.
//!
//! Not used by the product and not part of the `shaar/tcp/2` wire protocol:
//! both endpoints opt in. Each frame is a 4-byte big-endian length followed by
//! that many payload bytes; an empty payload is legal.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};

mod read;
mod write;

use read::ReadState;
use write::WriteState;

pub use read::FrameReader;
pub use write::{FrameWriter, SendStart};

const HEADER_LEN: usize = 4;

/// Default maximum message length: 1 MiB.
pub const DEFAULT_MAX_FRAME: usize = 1024 * 1024;

/// Turns any `AsyncRead + AsyncWrite + Unpin` byte stream into whole messages.
///
/// The wire form is a 4-byte big-endian unsigned length followed by that many
/// payload bytes; an empty payload is legal. This helper is application-level
/// and not used by the product protocol. [`Framed::split`] hands the reading
/// and writing directions to two independent halves so a session can read
/// while it writes.
pub struct Framed<S> {
    stream: S,
    read: ReadState,
    write: WriteState,
}

impl<S> Framed<S> {
    /// Wraps `stream` with [`DEFAULT_MAX_FRAME`] as the maximum length.
    pub fn new(stream: S) -> Self {
        Self::with_max(stream, DEFAULT_MAX_FRAME)
    }

    /// Wraps `stream` with the maximum message length `max`, clamped to
    /// `u32::MAX`, the largest length the header can express.
    pub fn with_max(stream: S, max: usize) -> Self {
        let max = max.min(u32::MAX as usize);
        Self {
            stream,
            read: ReadState::new(max),
            write: WriteState::new(max),
        }
    }

    /// The effective maximum message length.
    pub fn max(&self) -> usize {
        self.read.max()
    }

    /// Returns the underlying stream, dropping any partial frame state.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Framed<S> {
    /// Writes one whole message and flushes the stream.
    ///
    /// A message longer than the maximum is refused with
    /// [`FrameError::TooLarge`] before any byte is written and leaves the
    /// stream usable. A failed or cancelled send may leave a partial frame;
    /// because frames have no resynchronisation, further sends are then
    /// refused with `FrameError::Io` (`BrokenPipe`) without writing, so a
    /// partial frame is never followed by another one; discard the stream.
    ///
    /// cancel-safe: NO — cancellation may leave a partial frame on the stream.
    pub async fn send(&mut self, message: &[u8]) -> Result<(), FrameError> {
        self.write.send(&mut self.stream, message).await
    }

    /// Reads one whole message into `buffer`, returning `false` at a clean
    /// end of stream on a frame boundary.
    ///
    /// On `Ok(true)` `buffer` holds exactly the message bytes (empty for an
    /// empty message); on `Ok(false)` or an error `buffer` is unchanged.
    /// A length above the maximum yields [`FrameError::TooLarge`] before any
    /// body byte is read or allocated; the body remains unread, so the stream
    /// is unusable for further reads and later calls return the same error.
    /// End of stream inside a header or body is [`FrameError::Truncated`];
    /// stream errors are [`FrameError::Io`].
    ///
    /// cancel-safe: YES — partially read header and body bytes are kept in
    /// the `Framed` across cancellation.
    pub async fn recv_into(&mut self, buffer: &mut Vec<u8>) -> Result<bool, FrameError> {
        self.read.recv_into(&mut self.stream, buffer).await
    }

    /// Splits the stream into a [`FrameReader`] and a [`FrameWriter`] that
    /// share the underlying stream and can be owned by separate tasks.
    ///
    /// Nothing is lost: partially read header and body bytes, a remembered
    /// oversize refusal and a broken send direction all move with their half.
    pub fn split(self) -> (FrameReader<ReadHalf<S>>, FrameWriter<WriteHalf<S>>) {
        let Framed {
            stream,
            read,
            write,
        } = self;
        let (read_stream, write_stream) = tokio::io::split(stream);
        (
            FrameReader::from_parts(read_stream, read),
            FrameWriter::from_parts(write_stream, write),
        )
    }
}

#[cfg(test)]
mod duplex_tests;
#[cfg(test)]
mod half_tests;
#[cfg(test)]
mod tests;

/// Failure of a framed message exchange.
#[derive(Debug)]
#[non_exhaustive]
pub enum FrameError {
    /// The message length is longer than the configured maximum.
    TooLarge { length: usize, max: usize },
    /// The stream ended inside a header or a body.
    Truncated,
    /// The underlying stream returned an I/O error.
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { length, max } => {
                write!(f, "frame length {length} exceeds maximum {max}")
            }
            Self::Truncated => f.write_str("stream ended inside a frame"),
            Self::Io(error) => write!(f, "frame I/O failed: {error}"),
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::TooLarge { .. } | Self::Truncated => None,
        }
    }
}
