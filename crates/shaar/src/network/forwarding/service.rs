//! In-process service streams: the application, not a TCP target, is the
//! other end of an admitted QUIC stream.
//!
//! Server side: [`Session::serve_streams`] hands every admitted stream and the
//! authenticated peer key to a handler. Client side: [`Session::open_stream`]
//! opens one stream after the same one-byte request/status exchange that
//! `forward` uses, on the wire protocol `shaar/tcp/2`.

use std::{
    future::Future,
    io,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures::FutureExt;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::{Instant, Sleep},
};

use super::{ForwardError, ForwardStats, ServeReport, protocol, pump::Stream};
use crate::identity::PeerKey;
use crate::network::Session;

/// One bidirectional byte stream to the service.
///
/// Reads end with end-of-file when the other side finishes its direction;
/// `shutdown` (or `AsyncWriteExt::shutdown`) finishes ours and keeps the
/// already written bytes deliverable. Dropping a stream that was not shut
/// down resets it: unsent bytes are discarded and the peer sees a reset.
pub struct ServiceStream {
    inner: Inner,
    read_timer: Option<Pin<Box<Sleep>>>,
    read_timer_armed: bool,
    write_timer: Option<Pin<Box<Sleep>>>,
    write_timer_armed: bool,
}

enum Inner {
    Quic(Stream),
    /// Loopback hop of the client facade (`shaar::Client::connect`).
    Tcp(TcpStream),
    /// Bounded local half of a tracked SDK open: the worker pumps the other
    /// half into the QUIC stream (`Session::forward_input`).
    Duplex(tokio::io::DuplexStream),
}

impl ServiceStream {
    pub(super) fn from_quic(stream: Stream) -> Self {
        let has_limiter = stream.limiter.is_some();
        Self {
            inner: Inner::Quic(stream),
            read_timer: has_limiter.then(|| Box::pin(tokio::time::sleep(Duration::ZERO))),
            read_timer_armed: false,
            write_timer: has_limiter.then(|| Box::pin(tokio::time::sleep(Duration::ZERO))),
            write_timer_armed: false,
        }
    }

    pub(crate) fn from_tcp(stream: TcpStream) -> Self {
        Self {
            inner: Inner::Tcp(stream),
            read_timer: None,
            read_timer_armed: false,
            write_timer: None,
            write_timer_armed: false,
        }
    }

    pub(super) fn from_duplex(stream: tokio::io::DuplexStream) -> Self {
        Self {
            inner: Inner::Duplex(stream),
            read_timer: None,
            read_timer_armed: false,
            write_timer: None,
            write_timer_armed: false,
        }
    }
}

impl std::fmt::Debug for ServiceStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceStream").finish_non_exhaustive()
    }
}

fn arm_limiter_timer(
    timer: &mut Option<Pin<Box<Sleep>>>,
    armed: &mut bool,
    delay: Duration,
    cx: &mut Context<'_>,
) -> Poll<()> {
    if !*armed {
        timer
            .as_mut()
            .expect("limiter timer allocated")
            .as_mut()
            .reset(Instant::now() + delay.max(Duration::from_nanos(1)));
        *armed = true;
    }
    match timer
        .as_mut()
        .expect("limiter timer allocated")
        .as_mut()
        .poll(cx)
    {
        Poll::Pending => Poll::Pending,
        Poll::Ready(()) => {
            *armed = false;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

impl AsyncRead for ServiceStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self {
            inner,
            read_timer,
            read_timer_armed,
            ..
        } = &mut *self;
        match inner {
            Inner::Quic(stream) => {
                if buf.remaining() == 0 {
                    *read_timer_armed = false;
                    return AsyncRead::poll_read(Pin::new(&mut stream.recv), cx, buf);
                }
                if let Some(limiter) = stream.limiter.clone() {
                    limiter.register_read(cx.waker());
                    let now = limiter.now();
                    let cap = limiter.lock().reserve(now, buf.remaining());
                    if cap == 0 {
                        let delay = limiter.lock().delay(now);
                        return arm_limiter_timer(read_timer, read_timer_armed, delay, cx)
                            .map(|()| Ok(()));
                    }
                    *read_timer_armed = false;
                    buf.initialize_unfilled_to(cap);
                    let mut part = buf.take(cap);
                    let before = part.filled().len();
                    match AsyncRead::poll_read(Pin::new(&mut stream.recv), cx, &mut part) {
                        Poll::Ready(Ok(())) => {
                            let count = part.filled().len() - before;
                            drop(part);
                            buf.advance(count);
                            limiter.refund_read(cap - count);
                            Poll::Ready(Ok(()))
                        }
                        Poll::Pending => {
                            limiter.refund_read(cap);
                            Poll::Pending
                        }
                        Poll::Ready(Err(error)) => {
                            limiter.refund_read(cap);
                            Poll::Ready(Err(error))
                        }
                    }
                } else {
                    *read_timer_armed = false;
                    AsyncRead::poll_read(Pin::new(&mut stream.recv), cx, buf)
                }
            }
            Inner::Tcp(stream) => AsyncRead::poll_read(Pin::new(stream), cx, buf),
            Inner::Duplex(stream) => AsyncRead::poll_read(Pin::new(stream), cx, buf),
        }
    }
}

impl AsyncWrite for ServiceStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self {
            inner,
            write_timer,
            write_timer_armed,
            ..
        } = &mut *self;
        match inner {
            Inner::Quic(stream) => {
                if buf.is_empty() {
                    *write_timer_armed = false;
                    return AsyncWrite::poll_write(Pin::new(&mut stream.send), cx, buf);
                }
                if let Some(limiter) = stream.limiter.clone() {
                    limiter.register_write(cx.waker());
                    let now = limiter.now();
                    let cap = limiter.lock().reserve(now, buf.len());
                    if cap == 0 {
                        let delay = limiter.lock().delay(now);
                        return arm_limiter_timer(write_timer, write_timer_armed, delay, cx)
                            .map(|()| Ok(0));
                    }
                    *write_timer_armed = false;
                    match AsyncWrite::poll_write(Pin::new(&mut stream.send), cx, &buf[..cap]) {
                        Poll::Ready(Ok(count)) => {
                            limiter.refund_write(cap - count);
                            Poll::Ready(Ok(count))
                        }
                        Poll::Pending => {
                            limiter.refund_write(cap);
                            Poll::Pending
                        }
                        Poll::Ready(Err(error)) => {
                            limiter.refund_write(cap);
                            Poll::Ready(Err(error))
                        }
                    }
                } else {
                    *write_timer_armed = false;
                    AsyncWrite::poll_write(Pin::new(&mut stream.send), cx, buf)
                }
            }
            Inner::Tcp(stream) => AsyncWrite::poll_write(Pin::new(stream), cx, buf),
            Inner::Duplex(stream) => AsyncWrite::poll_write(Pin::new(stream), cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::Quic(stream) => AsyncWrite::poll_flush(Pin::new(&mut stream.send), cx),
            Inner::Tcp(stream) => AsyncWrite::poll_flush(Pin::new(stream), cx),
            Inner::Duplex(stream) => AsyncWrite::poll_flush(Pin::new(stream), cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Inner::Quic(stream) => {
                let result = AsyncWrite::poll_shutdown(Pin::new(&mut stream.send), cx);
                // A finished send side must not be reset when the handle is dropped.
                if matches!(result, Poll::Ready(Ok(()))) {
                    stream.finished = true;
                }
                result
            }
            Inner::Tcp(stream) => AsyncWrite::poll_shutdown(Pin::new(stream), cx),
            Inner::Duplex(stream) => AsyncWrite::poll_shutdown(Pin::new(stream), cx),
        }
    }
}

impl Session {
    /// Opens one service stream after the request/status exchange; the Server
    /// must serve this session with [`Session::serve_streams`] or `serve`.
    /// At most 16 streams may be in setup at once (`ForwardError::Capacity`
    /// otherwise, no queue); the transport caps open streams at 16 as well.
    /// A peer stream budget that refuses a valid OPEN is the typed
    /// `ForwardError::LimitReached` (wire status 3), never a path failure.
    /// cancel-safe: NO — cancellation resets the QUIC stream being set up.
    pub async fn open_stream(&self) -> Result<ServiceStream, ForwardError> {
        let permit = self
            .streams
            .try_acquire()
            .map_err(|_| ForwardError::Capacity)?;
        // The permit bounds concurrent streams; a returned stream outlives
        // this call, so the bound covers the setup only, like `forward`.
        let result = protocol::open(&self.connection).await;
        drop(permit);
        match result {
            Ok(stream) => Ok(ServiceStream::from_quic(stream)),
            Err(error) => Err(match error {
                // A decoded budget refusal keeps its type even when the peer
                // closes the session right after refusing.
                ForwardError::LimitReached => error,
                error => match self.connection.close_reason() {
                    Some(reason) => ForwardError::from_connection_error(reason),
                    None => error,
                },
            }),
        }
    }

    /// Serves every admitted stream of this session to `handler`, with the
    /// authenticated peer key. At most 16 handlers run at once; a panicking
    /// handler is counted in `failed` and never ends the session. `stop`
    /// closes the QUIC session, aborts the running handlers and joins them.
    /// The report's byte counters stay zero: the handler owns the bytes.
    /// cancel-safe: NO — see [`Session::serve`].
    pub async fn serve_streams<H, F>(
        &mut self,
        handler: H,
        stop: impl Future<Output = ()>,
    ) -> Result<ServeReport, ForwardError>
    where
        H: Fn(PeerKey, ServiceStream) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        self.serve_streams_with_gate(None, handler, stop).await
    }

    /// [`Session::serve_streams`] under a stream gate: the authenticated peer
    /// key is charged per admitted stream, and the charge lives as long as the
    /// handler's `ServiceStream` handle — including while it is held outside
    /// this callback or after its write half was shut down. Leaf C wires this
    /// into the startup facades; until then only tests construct it.
    /// Leaf C wires the uncalled items below.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn serve_streams_gated<H, F>(
        &mut self,
        gate: super::StreamGate,
        handler: H,
        stop: impl Future<Output = ()>,
    ) -> Result<ServeReport, ForwardError>
    where
        H: Fn(PeerKey, ServiceStream) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        self.serve_streams_with_gate(Some(&gate), handler, stop)
            .await
    }

    /// Shared handler-serving body over the optional gate.
    async fn serve_streams_with_gate<H, F>(
        &mut self,
        gate: Option<&super::StreamGate>,
        handler: H,
        stop: impl Future<Output = ()>,
    ) -> Result<ServeReport, ForwardError>
    where
        H: Fn(PeerKey, ServiceStream) -> F + Send + Sync + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let peer = self.peer_id();
        let handler = Arc::new(handler);
        self.serve_loop(
            stop,
            gate,
            Arc::new(|mut stream: Stream, read: bool| {
                Box::pin(async move {
                    if read {
                        protocol::send_ready(&mut stream).await?;
                    } else {
                        protocol::admit(&mut stream).await?;
                    }
                    Ok((stream, ()))
                })
            }),
            Arc::new(move |stream: Stream, (): ()| {
                let handler = Arc::clone(&handler);
                Box::pin(async move {
                    let service = ServiceStream::from_quic(stream);
                    AssertUnwindSafe(async move { handler(peer, service).await })
                        .catch_unwind()
                        .await
                        .map_err(|_| ForwardError::TaskFailure)?;
                    Ok(ForwardStats {
                        to_peer: 0,
                        from_peer: 0,
                    })
                })
            }),
        )
        .await
    }
}
