//! Rate-limited polling of one QUIC stream half, shared by the fixed-target pump and the
//! handler adapter: reserve credit before the inner poll, refund what the poll did not use.

use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Sleep,
};

use super::rate::Limiter;

/// Which direction of the shared bucket one [`Throttle`] serves; decides which
/// credit-wait marker its `Drop` must clear.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::network::forwarding) enum WaitDirection {
    Read,
    Write,
}

/// The wait state of one direction over the bucket that both directions of a stream share.
pub(in crate::network::forwarding) struct Throttle {
    limiter: Limiter,
    timer: Pin<Box<Sleep>>,
    armed: bool,
    /// Which stream half this throttle serves; its `Drop` clears the marker.
    direction: WaitDirection,
}

impl Throttle {
    /// Direction-aware construction: the read half passes
    /// [`WaitDirection::Read`], the write half [`WaitDirection::Write`], so
    /// `Drop` can clear the credit-wait marker this direction set when the
    /// future is cancelled while starved.
    pub(in crate::network::forwarding) fn new(limiter: Limiter, direction: WaitDirection) -> Self {
        Self {
            limiter,
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            armed: false,
            direction,
        }
    }

    /// Waits for the next credit; the timer is armed once per wait and `Ready` means retry.
    /// The deadline derives from the same `now` sample that computed `delay`.
    fn poll_wait(&mut self, now: Duration, cx: &mut Context<'_>) -> Poll<()> {
        if !self.armed {
            let delay = self.limiter.lock().delay(now).max(Duration::from_nanos(1));
            self.timer.as_mut().reset(self.limiter.deadline(now, delay));
            self.armed = true;
        }
        ready!(self.timer.as_mut().poll(cx));
        self.armed = false;
        Poll::Ready(())
    }

    /// Reserve credit, poll the inner reader and refund the unused part; EOF
    /// after the final paid byte is seen at the next credit; no read without credit.
    pub(in crate::network::forwarding) fn poll_read<R: AsyncRead + Unpin>(
        &mut self,
        inner: &mut R,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Pin::new(inner).poll_read(cx, buf);
        }
        loop {
            let now = self.limiter.now();
            let cap = self.limiter.lock().reserve(now, buf.remaining());
            if cap == 0 {
                // First starved check: mark this direction as a credit waiter,
                // register the waker, then recheck the bucket once before the
                // timer suspends us. The timer is an independent wake path.
                if self.limiter.register_read_wait(cx.waker()) {
                    self.limiter.clear_read_wait();
                    continue;
                }
                ready!(self.poll_wait(now, cx));
                self.limiter.clear_read_wait();
                continue;
            }
            self.limiter.clear_read_wait();
            self.armed = false;
            // The part is a window over the unfilled bytes; they must be initialized
            // before `advance` may count them as filled.
            buf.initialize_unfilled_to(cap);
            let mut part = buf.take(cap);
            let polled = Pin::new(&mut *inner).poll_read(cx, &mut part);
            let count = part.filled().len();
            return match polled {
                Poll::Ready(Ok(())) => {
                    buf.advance(count);
                    self.limiter.refund_read(cap - count);
                    Poll::Ready(Ok(()))
                }
                other => {
                    self.limiter.refund_read(cap);
                    other
                }
            };
        }
    }

    pub(in crate::network::forwarding) fn poll_write<W: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut W,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Pin::new(inner).poll_write(cx, buf);
        }
        loop {
            let now = self.limiter.now();
            let cap = self.limiter.lock().reserve(now, buf.len());
            if cap == 0 {
                // First starved check: mark this direction as a credit waiter,
                // register the waker, then recheck the bucket once before the
                // timer suspends us. The timer is an independent wake path.
                if self.limiter.register_write_wait(cx.waker()) {
                    self.limiter.clear_write_wait();
                    continue;
                }
                ready!(self.poll_wait(now, cx));
                self.limiter.clear_write_wait();
                continue;
            }
            self.limiter.clear_write_wait();
            self.armed = false;
            let polled = Pin::new(&mut *inner).poll_write(cx, &buf[..cap]);
            return match polled {
                Poll::Ready(Ok(count)) => {
                    self.limiter.refund_write(cap - count);
                    Poll::Ready(Ok(count))
                }
                other => {
                    self.limiter.refund_write(cap);
                    other
                }
            };
        }
    }
}

impl Drop for Throttle {
    fn drop(&mut self) {
        // A cancellation while the direction is parked on the credit-wait path
        // must not leave its marker set: a later refund would wake a stale
        // waker registered in the (now dropped) `AtomicWaker` slot.
        match self.direction {
            WaitDirection::Read => self.limiter.clear_read_wait(),
            WaitDirection::Write => self.limiter.clear_write_wait(),
        }
    }
}

/// A reader whose reads draw on the stream's bucket.
pub(super) struct LimitedRead<R> {
    inner: R,
    throttle: Throttle,
}

impl<R> LimitedRead<R> {
    pub(super) fn new(inner: R, limiter: Limiter) -> Self {
        Self {
            inner,
            throttle: Throttle::new(limiter, WaitDirection::Read),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for LimitedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Self { inner, throttle } = &mut *self;
        throttle.poll_read(inner, cx, buf)
    }
}

/// A writer whose writes draw on the stream's bucket.
pub(super) struct LimitedWrite<W> {
    inner: W,
    throttle: Throttle,
}

impl<W> LimitedWrite<W> {
    pub(super) fn new(inner: W, limiter: Limiter) -> Self {
        Self {
            inner,
            throttle: Throttle::new(limiter, WaitDirection::Write),
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for LimitedWrite<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self { inner, throttle } = &mut *self;
        throttle.poll_write(inner, cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
