//! One encrypted upstream attempt: one connection, at most one IN A question,
//! one absolute deadline, and hard socket byte counters.
//!
//! The resolver is a numeric IPv4 address plus the catalog TLS name; there is
//! no system lookup, no proxy, no redirect, and no hidden retry anywhere on
//! this path. Cancellation is by dropping the attempt future, which closes the
//! socket; no task is spawned per attempt.

use std::io;
use std::net::SocketAddrV4;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::wire::{AnswerSet, build_question};

mod doh;
mod dot;
mod tls;

/// The fixed transaction id of this leaf's single-question attempts. The
/// parser verifies the echo, so any constant value satisfies the protocol.
pub(super) const QUESTION_ID: u16 = 0x4a_61;

/// Hard bounds of one attempt; the default `attempt` duration covers the
/// whole exchange. Message-size ceilings are frozen constants of the wire
/// codec (`512`/`4096`/`64`): no caller can raise them through this struct.
/// The socket and header-list bounds below are hard-clamped to the frozen
/// constants before use, so an internally raised value has no effect.
#[derive(Clone)]
pub(in crate::startup::preflight) struct Limits {
    /// Absolute attempt duration covering connect, TLS, write, and read.
    pub(super) attempt: Duration,
    /// Requested maximum decoded h2 header-list bytes, clamped to
    /// [`FROZEN_MAX_HEADER_BYTES`].
    pub(super) max_header_bytes: usize,
    /// Requested maximum socket bytes sent per attempt, clamped to
    /// [`FROZEN_MAX_SENT_BYTES`].
    pub(super) max_sent_bytes: usize,
    /// Requested maximum socket bytes received per attempt, clamped to
    /// [`FROZEN_MAX_RECEIVED_BYTES`].
    pub(super) max_received_bytes: usize,
    /// Test-only extra root store; `None` in non-test builds.
    #[cfg(test)]
    pub(super) extra_roots: Option<rustls::RootCertStore>,
}

/// Frozen ceiling of the decoded h2 header list of one attempt.
const FROZEN_MAX_HEADER_BYTES: usize = 8 * 1024;
/// Frozen ceiling of the socket bytes sent in one attempt.
const FROZEN_MAX_SENT_BYTES: usize = 16 * 1024;
/// Frozen ceiling of the socket bytes received in one attempt.
const FROZEN_MAX_RECEIVED_BYTES: usize = 48 * 1024;

impl Limits {
    /// The effective header-list bound: frozen ceiling, never above it, and
    /// always a `u32` without loss (the h2 API takes `u32`).
    pub(super) fn header_bytes(&self) -> u32 {
        let clamped = self.max_header_bytes.min(FROZEN_MAX_HEADER_BYTES);
        u32::try_from(clamped).unwrap_or(u32::MAX)
    }

    /// The effective send bound: frozen ceiling, never above it.
    pub(super) fn sent_bytes(&self) -> usize {
        self.max_sent_bytes.min(FROZEN_MAX_SENT_BYTES)
    }

    /// The effective receive bound: frozen ceiling, never above it.
    pub(super) fn received_bytes(&self) -> usize {
        self.max_received_bytes.min(FROZEN_MAX_RECEIVED_BYTES)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            attempt: Duration::from_millis(1500),
            max_header_bytes: 8 * 1024,
            max_sent_bytes: 16 * 1024,
            max_received_bytes: 48 * 1024,
            #[cfg(test)]
            extra_roots: None,
        }
    }
}

/// One configured encrypted resolver of the catalog. The struct is visible
/// across the whole preflight subtree so `EndpointDesc::resolver`'s return
/// type is nameable wherever the method is callable (e.g. the relocated
/// transport test in `secure/tests/catalog_transport.rs`); its fields stay
/// `pub(super)`.
pub(in crate::startup::preflight) struct Resolver {
    /// The numeric dial address; never a name, never looked up.
    pub(super) addr: SocketAddrV4,
    /// The catalog name used for SNI, certificate SAN, and DoH authority.
    pub(super) tls_name: String,
    /// The encrypted transport kind of this resolver.
    pub(super) kind: Kind,
}

/// The encrypted transport kind.
pub(super) enum Kind {
    /// DNS over HTTP/2 `POST` to the configured fixed path.
    Doh { path: String },
    /// DNS over HTTP/2 `GET` to the configured fixed path.
    DohGet { path: String },
    /// DNS over TLS with RFC 7858 length frames.
    Dot,
}

/// Bounded failure codes of one attempt; `Display` and `Debug` never carry a
/// name, address, key, or upstream text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::startup::preflight) enum WireError {
    /// The numeric TCP dial or socket I/O failed before TLS.
    Connect,
    /// The TLS handshake failed for non-identity reasons.
    Tls,
    /// The certificate chain, validity time, or SAN did not match the catalog
    /// name.
    Identity,
    /// The HTTP/2 exchange failed (status, headers, body framing).
    Http,
    /// The upstream violated the DNS protocol contract.
    Protocol,
    /// The absolute attempt deadline elapsed.
    Deadline,
    /// A message or byte counter exceeded its hard bound.
    Oversize,
    /// The upstream reported REFUSED; other non-`NOERROR` codes are
    /// `Protocol`.
    Refused,
    /// The DoH exchange answered HTTP 429; the caller rate-limits by operator.
    RateLimited,
    /// The response carried the truncation flag.
    Truncated,
    /// The response did not parse as a DNS message.
    Malformed,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            WireError::Connect => "upstream connect failed",
            WireError::Tls => "tls handshake failed",
            WireError::Identity => "certificate identity rejected",
            WireError::Http => "http exchange failed",
            WireError::Protocol => "dns protocol violation",
            WireError::Deadline => "attempt deadline elapsed",
            WireError::Oversize => "wire bound exceeded",
            WireError::Refused => "upstream refused query",
            WireError::RateLimited => "upstream rate limited",
            WireError::Truncated => "response truncated",
            WireError::Malformed => "response malformed",
        };
        f.write_str(text)
    }
}

/// Shared byte counters of one attempt's socket, with hard caps. Each
/// direction is tracked independently: exhausting one direction never blocks
/// the other, and an over-limit attempt is remembered as a violation.
pub(super) struct ByteCap {
    sent: AtomicUsize,
    received: AtomicUsize,
    /// A send was attempted past its cap (the transfer never moved bytes).
    send_violated: AtomicBool,
    /// A receive was attempted past its cap (no byte ever moved).
    recv_violated: AtomicBool,
    max_sent: usize,
    max_received: usize,
}

impl ByteCap {
    fn new(max_sent: usize, max_received: usize) -> Arc<Self> {
        Arc::new(Self {
            sent: AtomicUsize::new(0),
            received: AtomicUsize::new(0),
            send_violated: AtomicBool::new(false),
            recv_violated: AtomicBool::new(false),
            max_sent,
            max_received,
        })
    }

    /// Whether a receive past its cap was attempted. A transfer that ends
    /// exactly at the cap is not a violation; only the next receive is.
    fn recv_violated(&self) -> bool {
        self.recv_violated.load(Ordering::Relaxed)
    }

    /// Whether a send past its cap was attempted.
    fn send_violated(&self) -> bool {
        self.send_violated.load(Ordering::Relaxed)
    }

    /// Whether `io_error` must report `Oversize`: only after a real over-limit
    /// attempt in either direction, never merely because a counter sits at its
    /// exact cap (that transfer was legitimate).
    fn violated(&self) -> bool {
        self.recv_violated() || self.send_violated()
    }

    /// Socket bytes that may still be received without passing the cap.
    fn remaining_received(&self) -> usize {
        self.max_received
            .saturating_sub(self.received.load(Ordering::Relaxed))
    }

    /// Socket bytes that may still be sent without passing the cap.
    fn remaining_sent(&self) -> usize {
        self.max_sent
            .saturating_sub(self.sent.load(Ordering::Relaxed))
    }
}

/// A socket wrapper that counts every sent and received byte against `cap`.
pub(super) struct CountingIo<T> {
    inner: T,
    cap: Arc<ByteCap>,
}

impl<T> CountingIo<T> {
    pub(super) fn new(inner: T, cap: Arc<ByteCap>) -> Self {
        Self { inner, cap }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for CountingIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cap.recv_violated() {
            return Poll::Ready(Err(io::Error::other("receive cap")));
        }
        // Clamp the read to the remaining budget before any byte moves, so the
        // receive counter ends at exactly the cap, never past it.
        let remaining = self.cap.remaining_received();
        if remaining == 0 {
            // A transfer already ended at the cap; this attempted receive is
            // the violation. Record it before refusing to move any byte.
            self.cap.recv_violated.store(true, Ordering::Relaxed);
            return Poll::Ready(Err(io::Error::other("receive cap")));
        }
        let limit = remaining.min(buf.remaining());
        // The window is advanced into `buf` below, so its bytes must be initialized first.
        buf.initialize_unfilled_to(limit);
        let mut limited = buf.take(limit);
        let poll = Pin::new(&mut self.inner).poll_read(cx, &mut limited);
        if let Poll::Ready(Ok(())) = &poll {
            let filled = limited.filled().len();
            buf.advance(filled);
            self.cap.received.fetch_add(filled, Ordering::Relaxed);
        }
        // A read that ends exactly at the cap is a successful transfer; the
        // cap is enforced against the next attempted read only.
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountingIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.cap.send_violated() {
            return Poll::Ready(Err(io::Error::other("send cap")));
        }
        // Clamp the write to the remaining budget so the send counter ends at
        // exactly the cap, never past it.
        let remaining = self.cap.remaining_sent();
        if remaining == 0 {
            // A transfer already ended at the cap; this attempted send is the
            // violation. Record it before refusing to move any byte.
            self.cap.send_violated.store(true, Ordering::Relaxed);
            return Poll::Ready(Err(io::Error::other("send cap")));
        }
        let poll = Pin::new(&mut self.inner).poll_write(cx, &buf[..remaining.min(buf.len())]);
        if let Poll::Ready(Ok(written)) = &poll {
            self.cap.sent.fetch_add(*written, Ordering::Relaxed);
        }
        // A write that ends exactly at the cap is a successful transfer; the
        // cap is enforced against the next attempted write only.
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Run `fut` under the attempt's absolute deadline.
async fn bounded<T>(
    deadline: Instant,
    fut: impl std::future::Future<Output = Result<T, WireError>>,
) -> Result<T, WireError> {
    tokio::select! {
        biased;
        result = fut => result,
        _ = tokio::time::sleep_until(deadline) => Err(WireError::Deadline),
    }
}

/// One whole attempt: build the question, dial once, ask, and parse.
pub(super) async fn ask_a(
    resolver: &Resolver,
    name: &str,
    limits: &Limits,
) -> Result<AnswerSet, WireError> {
    let question = build_question(QUESTION_ID, name)?;
    let deadline = Instant::now() + limits.attempt;
    match &resolver.kind {
        Kind::Doh { path } => doh::fetch(resolver, path, &question, limits, deadline).await,
        Kind::DohGet { path } => doh::fetch_get(resolver, path, &question, limits, deadline).await,
        Kind::Dot => dot::fetch(resolver, &question, limits, deadline).await,
    }
}

/// Dial the numeric IPv4 address; there is no name resolution on this path.
async fn connect_numeric(
    addr: SocketAddrV4,
    cap: &ByteCap,
    deadline: Instant,
) -> Result<TcpStream, WireError> {
    bounded(deadline, async {
        TcpStream::connect(addr)
            .await
            .map_err(|_| io_error(cap, WireError::Connect))
    })
    .await
}

/// Map an I/O failure on the counted socket to a bounded code.
pub(super) fn io_error(cap: &ByteCap, kind: WireError) -> WireError {
    if cap.violated() {
        WireError::Oversize
    } else {
        kind
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// A read/write ending exactly at the cap succeeds; the next read/write
    /// in that same direction fails without moving another byte, and
    /// `io_error` maps that attempted violation to `Oversize`. Exhausting one
    /// direction leaves the other fully usable, and a cap that was never
    /// attempted-past does not make `io_error` report `Oversize`.
    #[tokio::test]
    async fn exact_cap_transfer_succeeds_and_next_transfer_fails() {
        let payload: [u8; 16] = core::array::from_fn(|index| index as u8);

        // Receive side: exact read succeeds, next read fails, sends unaffected.
        // The send limit is wider so both sends below stay under their cap.
        let cap = ByteCap::new(32, 16);
        let mut io = CountingIo::new(std::io::Cursor::new(payload.to_vec()), cap.clone());
        let mut received = [0u8; 16];
        io.read_exact(&mut received)
            .await
            .expect("read ending exactly at the cap must succeed");
        assert_eq!(received, payload);
        let mut beyond = [0u8; 1];
        let error = io.read(&mut beyond).await.expect_err("next read must fail");
        assert_eq!(error.to_string(), "receive cap");
        assert_eq!(io_error(&cap, WireError::Connect), WireError::Oversize);
        // The exhausted receive cap does not block sends: the exact write and
        // one more byte still land under the wider send limit.
        io.write_all(&payload)
            .await
            .expect("send must work while receive cap is exhausted");
        io.write_all(&[0u8])
            .await
            .expect("send below its own cap still works");

        // Send side: exact write succeeds, next write fails, receives unaffected.
        // The writer and reader are separate `Cursor`s sharing the one cap, so
        // the receive is proven independent of the writer's exhausted direction.
        // This remains 16/16 so the send cap alone is exercised.
        let cap = ByteCap::new(16, 16);
        let mut writer = CountingIo::new(std::io::Cursor::new(payload.to_vec()), cap.clone());
        writer
            .write_all(&payload)
            .await
            .expect("write ending exactly at the cap must succeed");
        let error = writer
            .write_all(&[0u8])
            .await
            .expect_err("next write must fail");
        assert_eq!(error.to_string(), "send cap");
        assert_eq!(io_error(&cap, WireError::Protocol), WireError::Oversize);
        // The exhausted send cap does not block receives: a separate reader
        // over its own cursor reads exactly the payload under the same cap.
        let mut reader = CountingIo::new(std::io::Cursor::new(payload.to_vec()), cap.clone());
        let mut received = [0u8; 16];
        reader
            .read_exact(&mut received)
            .await
            .expect("read must work while send cap is exhausted");
        assert_eq!(received, payload);

        // Counters at their caps without an attempted over-limit transfer are
        // not violations: `io_error` keeps the caller's error kind.
        let untouched = ByteCap::new(16, 16);
        assert_eq!(io_error(&untouched, WireError::Connect), WireError::Connect);
    }
}
