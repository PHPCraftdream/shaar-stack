//! Optional application-level message framing for any byte stream.
//!
//! Not used by the product and not part of the `shaar/tcp/2` wire protocol:
//! both endpoints opt in. Each frame is a 4-byte big-endian length followed by
//! that many payload bytes; an empty payload is legal.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const HEADER_LEN: usize = 4;

/// Default maximum message length: 1 MiB.
pub const DEFAULT_MAX_FRAME: usize = 1024 * 1024;

/// Turns any `AsyncRead + AsyncWrite + Unpin` byte stream into whole messages.
///
/// The wire form is a 4-byte big-endian unsigned length followed by that many
/// payload bytes; an empty payload is legal. This helper is application-level
/// and not used by the product protocol.
pub struct Framed<S> {
    stream: S,
    max: usize,
    header: [u8; HEADER_LEN],
    header_len: usize,
    body_len: Option<usize>,
    filled: usize,
    body: Vec<u8>,
    oversize: Option<usize>,
    send_broken: bool,
}

impl<S> Framed<S> {
    /// Wraps `stream` with [`DEFAULT_MAX_FRAME`] as the maximum length.
    pub fn new(stream: S) -> Self {
        Self::with_max(stream, DEFAULT_MAX_FRAME)
    }

    /// Wraps `stream` with the maximum message length `max`, clamped to
    /// `u32::MAX`, the largest length the header can express.
    pub fn with_max(stream: S, max: usize) -> Self {
        Self {
            stream,
            max: max.min(u32::MAX as usize),
            header: [0; HEADER_LEN],
            header_len: 0,
            body_len: None,
            filled: 0,
            body: Vec::new(),
            oversize: None,
            send_broken: false,
        }
    }

    /// The effective maximum message length.
    pub fn max(&self) -> usize {
        self.max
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
        if self.send_broken {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "a previous send left a partial frame",
            )));
        }
        if message.len() > self.max {
            return Err(FrameError::TooLarge {
                length: message.len(),
                max: self.max,
            });
        }
        self.send_broken = true;
        let header = (message.len() as u32).to_be_bytes();
        self.stream
            .write_all(&header)
            .await
            .map_err(FrameError::Io)?;
        if !message.is_empty() {
            self.stream
                .write_all(message)
                .await
                .map_err(FrameError::Io)?;
        }
        self.stream.flush().await.map_err(FrameError::Io)?;
        self.send_broken = false;
        Ok(())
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
                    let read = self
                        .stream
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
            let read = self
                .stream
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

/// Failure of a framed message exchange.
#[derive(Debug)]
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

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{
        AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
    };

    use super::{DEFAULT_MAX_FRAME, FrameError, Framed};

    fn wire(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 4);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    async fn poll_read_once(stream: &mut DuplexStream, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        std::future::poll_fn(|cx| {
            let mut read = ReadBuf::new(&mut *buf);
            let ready = Pin::new(&mut *stream).poll_read(cx, &mut read);
            Poll::Ready(ready.map(|result| result.map(|()| read.filled().len())))
        })
        .await
    }

    async fn first_frame(bytes: &[u8]) -> Result<(bool, Vec<u8>), FrameError> {
        let (mut writer, reader) = duplex(1024);
        writer.write_all(bytes).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut framed = Framed::new(reader);
        let mut out = Vec::new();
        let got = framed.recv_into(&mut out).await?;
        Ok((got, out))
    }

    struct Trickle<S> {
        inner: S,
    }

    impl<S> Trickle<S> {
        fn new(inner: S) -> Self {
            Self { inner }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Trickle<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let cap = buf.remaining().min(1);
            if cap == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut one = buf.take(cap);
            match Pin::new(&mut self.inner).poll_read(cx, &mut one) {
                Poll::Ready(Ok(())) => {
                    let filled = one.filled().len();
                    buf.advance(filled);
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Trickle<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct ResetRead {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for ResetRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let remaining = &self.data[self.pos..];
            if remaining.is_empty() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "reset",
                )));
            }
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ResetRead {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct ResetWrite;

    impl AsyncRead for ResetWrite {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ResetWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "reset",
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn round_trip_messages_in_order() {
        assert_eq!(DEFAULT_MAX_FRAME, 1_048_576);
        let (sender, receiver) = duplex(DEFAULT_MAX_FRAME + 64);
        let mut framed_send = Framed::new(sender);
        assert_eq!(framed_send.max(), DEFAULT_MAX_FRAME);
        let messages: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"hello".to_vec(),
            vec![0xA5; DEFAULT_MAX_FRAME],
            b"tail".to_vec(),
        ];
        for message in &messages {
            framed_send.send(message.as_slice()).await.unwrap();
        }
        framed_send.into_inner().shutdown().await.unwrap();

        let mut framed_recv = Framed::new(receiver);
        let mut out = Vec::new();
        for expected in &messages {
            assert!(framed_recv.recv_into(&mut out).await.unwrap());
            assert_eq!(out.as_slice(), expected.as_slice());
        }
        assert!(!framed_recv.recv_into(&mut out).await.unwrap());
    }

    #[tokio::test]
    async fn oversize_refused_before_any_byte_or_allocation() {
        let (sender, mut peer) = duplex(64);
        let mut framed_send = Framed::new(sender);
        let oversized = vec![0u8; DEFAULT_MAX_FRAME + 1];
        match framed_send.send(&oversized).await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, DEFAULT_MAX_FRAME + 1);
                assert_eq!(max, DEFAULT_MAX_FRAME);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        let mut probe = [0u8; 1];
        assert!(matches!(
            poll_read_once(&mut peer, &mut probe).await,
            Poll::Pending
        ));

        framed_send.send(b"ok").await.unwrap();
        let mut peer_framed = Framed::new(peer);
        let mut out = Vec::new();
        assert!(peer_framed.recv_into(&mut out).await.unwrap());
        assert_eq!(out, b"ok".to_vec());

        let (mut source, receiver) = duplex(64);
        let claimed = (DEFAULT_MAX_FRAME as u32 + 1).to_be_bytes();
        source.write_all(&claimed).await.unwrap();
        let mut framed_recv = Framed::new(receiver);
        let mut out = Vec::new();
        match framed_recv.recv_into(&mut out).await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, DEFAULT_MAX_FRAME + 1);
                assert_eq!(max, DEFAULT_MAX_FRAME);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        match framed_recv.recv_into(&mut out).await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, DEFAULT_MAX_FRAME + 1);
                assert_eq!(max, DEFAULT_MAX_FRAME);
            }
            other => panic!("expected the same TooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn truncated_inside_header_or_body_and_clean_end_at_boundary() {
        let frame = wire(b"hello");
        for cut in [1, 2, 3, 4, 5, 8] {
            match first_frame(&frame[..cut]).await {
                Err(FrameError::Truncated) => {}
                other => panic!("cut {cut}: expected Truncated, got {other:?}"),
            }
        }
        match first_frame(b"").await {
            Ok((false, out)) => assert!(out.is_empty()),
            other => panic!("expected a clean boundary end, got {other:?}"),
        }

        let (mut writer, reader) = duplex(64);
        writer.write_all(&wire(b"a")).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut framed = Framed::new(reader);
        let mut out = Vec::new();
        assert!(framed.recv_into(&mut out).await.unwrap());
        assert_eq!(out, b"a".to_vec());
        assert!(!framed.recv_into(&mut out).await.unwrap());
    }

    #[tokio::test]
    async fn one_byte_at_a_time_and_burst_yield_same_messages() {
        let messages: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"one".to_vec(),
            b"two".to_vec(),
            b"three".to_vec(),
        ];
        let mut burst = Vec::new();
        for message in &messages {
            burst.extend_from_slice(&wire(message.as_slice()));
        }

        let (mut writer, reader) = duplex(1024);
        writer.write_all(&burst).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut framed = Framed::new(reader);
        let mut out = Vec::new();
        let mut got = Vec::new();
        while framed.recv_into(&mut out).await.unwrap() {
            got.push(out.clone());
        }
        assert_eq!(got, messages);

        let (mut writer, reader) = duplex(1024);
        writer.write_all(&burst).await.unwrap();
        writer.shutdown().await.unwrap();
        let mut framed = Framed::new(Trickle::new(reader));
        let mut out = Vec::new();
        let mut got = Vec::new();
        while framed.recv_into(&mut out).await.unwrap() {
            got.push(out.clone());
        }
        assert_eq!(got, messages);
    }

    #[tokio::test]
    async fn cancelled_recv_keeps_partial_header_and_body() {
        let (mut writer, reader) = duplex(1024);
        let frame = wire(b"message");
        writer.write_all(&frame[..2]).await.unwrap();
        let mut framed = Framed::new(reader);
        let mut out = Vec::new();
        {
            let mut recv = std::pin::pin!(framed.recv_into(&mut out));
            tokio::select! {
                biased;
                result = recv.as_mut() => {
                    panic!("recv completed on a partial header: {result:?}")
                }
                () = std::future::ready(()) => {}
            }
        }
        writer.write_all(&frame[2..]).await.unwrap();
        assert!(framed.recv_into(&mut out).await.unwrap());
        assert_eq!(out, b"message".to_vec());

        let (mut writer, reader) = duplex(1024);
        let frame = wire(b"payload");
        writer.write_all(&frame[..8]).await.unwrap();
        let mut framed = Framed::new(reader);
        let mut out = Vec::new();
        {
            let mut recv = std::pin::pin!(framed.recv_into(&mut out));
            tokio::select! {
                biased;
                result = recv.as_mut() => {
                    panic!("recv completed on a partial body: {result:?}")
                }
                () = std::future::ready(()) => {}
            }
        }
        writer.write_all(&frame[8..]).await.unwrap();
        assert!(framed.recv_into(&mut out).await.unwrap());
        assert_eq!(out, b"payload".to_vec());
    }

    #[tokio::test]
    async fn zero_max_only_accepts_empty_and_large_max_clamps() {
        let (sender, receiver) = duplex(64);
        let mut framed_send = Framed::with_max(sender, 0);
        assert_eq!(framed_send.max(), 0);
        match framed_send.send(b"x").await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, 1);
                assert_eq!(max, 0);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        framed_send.send(b"").await.unwrap();
        framed_send.into_inner().shutdown().await.unwrap();
        let mut framed_recv = Framed::with_max(receiver, 0);
        let mut out = Vec::new();
        assert!(framed_recv.recv_into(&mut out).await.unwrap());
        assert!(out.is_empty());
        assert!(!framed_recv.recv_into(&mut out).await.unwrap());

        let (mut source, receiver) = duplex(64);
        source.write_all(&wire(b"x")).await.unwrap();
        let mut framed_recv = Framed::with_max(receiver, 0);
        let mut out = Vec::new();
        match framed_recv.recv_into(&mut out).await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, 1);
                assert_eq!(max, 0);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }

        let (sender, _receiver) = duplex(64);
        let clamped = Framed::with_max(sender, usize::MAX);
        assert_eq!(clamped.max(), u32::MAX as usize);
    }

    #[tokio::test]
    async fn io_errors_stay_io() {
        for data in [wire(b"body")[..2].to_vec(), wire(b"body")[..6].to_vec()] {
            let mut framed = Framed::new(ResetRead { data, pos: 0 });
            let mut out = Vec::new();
            match framed.recv_into(&mut out).await {
                Err(FrameError::Io(error)) => {
                    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                }
                other => panic!("expected an I/O error, got {other:?}"),
            }
        }
        let mut framed = Framed::new(ResetWrite);
        match framed.send(b"x").await {
            Err(FrameError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            }
            other => panic!("expected an I/O error, got {other:?}"),
        }
        match framed.send(b"x").await {
            Err(FrameError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            }
            other => panic!("expected a broken pipe, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cancelled_send_leaves_send_direction_broken() {
        let (sender, mut probe) = duplex(1);
        let mut framed = Framed::new(sender);
        {
            let mut send = std::pin::pin!(framed.send(b"payload"));
            tokio::select! {
                biased;
                result = send.as_mut() => {
                    panic!("send completed into a one-byte buffer: {result:?}")
                }
                () = std::future::ready(()) => {}
            }
        }
        match framed.send(b"next").await {
            Err(FrameError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            }
            other => panic!("expected a broken pipe, got {other:?}"),
        }
        let mut head = [0u8; 8];
        let n = probe.read(&mut head).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(head[0], 0);
    }
}
