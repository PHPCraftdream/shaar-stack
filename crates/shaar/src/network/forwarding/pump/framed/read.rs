//! Reading half of the framed message exchange.

use tokio::io::{AsyncRead, AsyncReadExt};

use super::{DEFAULT_MAX_FRAME, FrameError, HEADER_LEN};

pub(super) struct ReadState {
    max: usize,
    header: [u8; HEADER_LEN],
    header_len: usize,
    body_len: Option<usize>,
    filled: usize,
    body: Vec<u8>,
    oversize: Option<usize>,
}

impl ReadState {
    pub(super) fn new(max: usize) -> Self {
        Self {
            max,
            header: [0; HEADER_LEN],
            header_len: 0,
            body_len: None,
            filled: 0,
            body: Vec::new(),
            oversize: None,
        }
    }

    pub(super) fn max(&self) -> usize {
        self.max
    }

    pub(super) async fn recv_into<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        buffer: &mut Vec<u8>,
    ) -> Result<bool, FrameError> {
        if let Some(length) = self.oversize {
            return Err(FrameError::TooLarge {
                length,
                max: self.max,
            });
        }
        let length = match self.body_len {
            Some(length) => length,
            None => {
                while self.header_len < HEADER_LEN {
                    let read = stream
                        .read(&mut self.header[self.header_len..])
                        .await
                        .map_err(FrameError::Io)?;
                    if read == 0 {
                        return if self.header_len == 0 {
                            Ok(false)
                        } else {
                            Err(FrameError::Truncated)
                        };
                    }
                    self.header_len += read;
                }
                let length = u32::from_be_bytes(self.header) as usize;
                if length > self.max {
                    self.oversize = Some(length);
                    return Err(FrameError::TooLarge {
                        length,
                        max: self.max,
                    });
                }
                self.body_len = Some(length);
                self.body.clear();
                self.body.resize(length, 0);
                self.filled = 0;
                length
            }
        };
        while self.filled < length {
            let read = stream
                .read(&mut self.body[self.filled..])
                .await
                .map_err(FrameError::Io)?;
            if read == 0 {
                return Err(FrameError::Truncated);
            }
            self.filled += read;
        }
        std::mem::swap(buffer, &mut self.body);
        self.body.clear();
        self.header_len = 0;
        self.body_len = None;
        self.filled = 0;
        Ok(true)
    }
}

/// The reading half of a framed byte stream; needs only `AsyncRead + Unpin`.
pub struct FrameReader<R> {
    stream: R,
    state: ReadState,
}

impl<R> FrameReader<R> {
    /// Wraps `stream` with [`DEFAULT_MAX_FRAME`] as the maximum length.
    pub fn new(stream: R) -> Self {
        Self::with_max(stream, DEFAULT_MAX_FRAME)
    }

    /// Wraps `stream` with the maximum message length `max`, clamped to
    /// `u32::MAX`, the largest length the header can express.
    pub fn with_max(stream: R, max: usize) -> Self {
        Self {
            stream,
            state: ReadState::new(max.min(u32::MAX as usize)),
        }
    }

    /// The effective maximum message length.
    pub fn max(&self) -> usize {
        self.state.max()
    }

    /// Returns the underlying stream, dropping any partial frame state.
    pub fn into_inner(self) -> R {
        self.stream
    }

    pub(super) fn from_parts(stream: R, state: ReadState) -> Self {
        Self { stream, state }
    }
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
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
    /// the `FrameReader` across cancellation.
    pub async fn recv_into(&mut self, buffer: &mut Vec<u8>) -> Result<bool, FrameError> {
        self.state.recv_into(&mut self.stream, buffer).await
    }
}
