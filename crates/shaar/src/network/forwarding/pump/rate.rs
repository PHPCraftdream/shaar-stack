//! Token bucket for a slowed stream: integer arithmetic over a supplied clock, one bucket for
//! both directions of the stream, no allocation per packet and no task of its own.

use futures::task::AtomicWaker;
use std::{
    num::NonZeroU64,
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

/// The most credit a bucket holds, in bytes: the initial burst and the idle clamp.
pub(super) const BURST: u64 = 8192;

/// Credit in bytes at `rate` per second; the clock is the `now` of each call, since creation.
#[derive(Debug)]
pub(super) struct Bucket {
    rate: NonZeroU64,
    burst: u64,
    tokens: u64,
    remainder: u128,
    last: Duration,
}
impl Bucket {
    pub(super) fn new(rate: NonZeroU64, now: Duration) -> Self {
        let burst = rate.get().min(BURST);
        Self {
            rate,
            burst,
            tokens: burst,
            remainder: 0,
            last: now,
        }
    }
    pub(super) fn refill(&mut self, now: Duration) {
        // A backwards clock sample grants nothing and leaves no trace.
        if now < self.last {
            return;
        }
        let elapsed = now - self.last;
        self.last = now;
        let numerator = u128::from(self.rate.get())
            .saturating_mul(elapsed.as_nanos())
            .saturating_add(self.remainder);
        let add = numerator / 1_000_000_000;
        self.remainder = numerator % 1_000_000_000;
        if add >= u128::from(self.burst.saturating_sub(self.tokens)) {
            self.tokens = self.burst;
            self.remainder = 0;
        } else {
            self.tokens += add as u64;
        }
    }
    #[cfg(test)]
    pub(super) fn available(&mut self, now: Duration) -> usize {
        self.refill(now);
        self.tokens as usize
    }
    /// Atomically refills and reserves up to `limit` tokens. Both traffic
    /// directions share this bucket, so their reservations serialize here.
    pub(super) fn reserve(&mut self, now: Duration, limit: usize) -> usize {
        self.refill(now);
        let reserved = self.tokens.min(limit as u64) as usize;
        self.tokens -= reserved as u64;
        reserved
    }
    pub(super) fn give(&mut self, n: usize) {
        self.tokens = self.tokens.saturating_add(n as u64).min(self.burst);
    }
    pub(super) fn delay(&mut self, now: Duration) -> Duration {
        self.refill(now);
        if self.tokens > 0 {
            return Duration::ZERO;
        }
        let numerator = 1_000_000_000u128.saturating_sub(self.remainder);
        let nanos = numerator.div_ceil(u128::from(self.rate.get()));
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }
    #[cfg(test)]
    pub fn tokens(&self) -> u64 {
        self.tokens
    }
}

#[derive(Default)]
struct Waiters {
    read: AtomicWaker,
    write: AtomicWaker,
    /// Set only while the direction is suspended for credit, never while it
    /// polls its transport, so refunds for transport waits wake nobody.
    read_waiting: AtomicBool,
    write_waiting: AtomicBool,
}

/// The bucket of one slowed stream with the wakers of its two directions.
#[derive(Clone)]
pub(in crate::network::forwarding) struct Limiter {
    bucket: Arc<Mutex<Bucket>>,
    waiters: Arc<Waiters>,
    start: tokio::time::Instant,
}
impl Limiter {
    pub(in crate::network::forwarding) fn new(rate: NonZeroU64) -> Self {
        Self {
            bucket: Arc::new(Mutex::new(Bucket::new(rate, Duration::ZERO))),
            waiters: Arc::new(Waiters::default()),
            start: tokio::time::Instant::now(),
        }
    }
    /// Starved-path registration: mark the direction as waiting for credit,
    /// register `waker`, then recheck the bucket once. `true` means credit is
    /// already available; the caller must clear the marker and retry.
    pub(super) fn register_read_wait(&self, waker: &std::task::Waker) -> bool {
        self.waiters.read_waiting.store(true, Ordering::Release);
        self.waiters.read.register(waker);
        self.lock().tokens > 0 || {
            // Recheck saw zero: restore the credit-waiter marker. A refund
            // racing past the recheck already observed the prior marker and
            // woke; a later refund observes this marker.
            self.waiters.read_waiting.store(true, Ordering::Release);
            false
        }
    }
    /// Same protocol as [`Limiter::register_read_wait`] for the write side.
    pub(super) fn register_write_wait(&self, waker: &std::task::Waker) -> bool {
        self.waiters.write_waiting.store(true, Ordering::Release);
        self.waiters.write.register(waker);
        self.lock().tokens > 0 || {
            // See the read-side comment: leave the marker set on a zero
            // recheck so no refund credit can be missed.
            self.waiters.write_waiting.store(true, Ordering::Release);
            false
        }
    }
    /// Drop the credit-waiter marker; the caller left the starved path.
    pub(super) fn clear_read_wait(&self) {
        self.waiters.read_waiting.store(false, Ordering::Release);
    }
    /// Drop the credit-waiter marker; the caller left the starved path.
    pub(super) fn clear_write_wait(&self) {
        self.waiters.write_waiting.store(false, Ordering::Release);
    }
    /// Return positive unused read-side reservation credit and wake only a
    /// marked writer credit waiter. Wake stays outside the bucket lock:
    /// waking may synchronously poll.
    pub(super) fn refund_read(&self, n: usize) {
        if n == 0 {
            return;
        }
        self.lock().give(n);
        if self.waiters.write_waiting.swap(false, Ordering::AcqRel) {
            self.waiters.write.wake();
        }
    }
    /// Return positive unused write-side reservation credit and wake only a
    /// marked reader credit waiter. Wake stays outside the bucket lock:
    /// waking may synchronously poll.
    pub(super) fn refund_write(&self, n: usize) {
        if n == 0 {
            return;
        }
        self.lock().give(n);
        if self.waiters.read_waiting.swap(false, Ordering::AcqRel) {
            self.waiters.read.wake();
        }
    }
    pub(super) fn lock(&self) -> MutexGuard<'_, Bucket> {
        self.bucket.lock().unwrap_or_else(|p| p.into_inner())
    }
    pub(super) fn now(&self) -> Duration {
        tokio::time::Instant::now().duration_since(self.start)
    }
    /// Deadline for a credit wait: `start + now + delay` from the same clock
    /// sample that produced `delay`; the fallback resamples `now` only if that
    /// sum overflows, and drops `delay` only if even `Instant::now() + delay`
    /// overflows (both unreachable on any realistic clock).
    pub(super) fn deadline(&self, now: Duration, delay: Duration) -> tokio::time::Instant {
        self.start
            .checked_add(now)
            .and_then(|at| at.checked_add(delay))
            .unwrap_or_else(|| {
                tokio::time::Instant::now()
                    .checked_add(delay)
                    .unwrap_or_else(tokio::time::Instant::now)
            })
    }
}
