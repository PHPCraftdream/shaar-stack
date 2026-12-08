//! Token bucket for a slowed stream: integer arithmetic over a supplied clock, one bucket for
//! both directions of the stream, no allocation per packet and no task of its own.

use futures::task::AtomicWaker;
use std::{
    num::NonZeroU64,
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
        let elapsed = now.saturating_sub(self.last);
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
    pub(super) fn register_read(&self, waker: &std::task::Waker) {
        self.waiters.read.register(waker);
    }
    pub(super) fn register_write(&self, waker: &std::task::Waker) {
        self.waiters.write.register(waker);
    }
    /// Return unused read-side reservation credit and notify only writers.
    /// Keep notification outside the bucket lock: waking may synchronously poll.
    pub(super) fn refund_read(&self, n: usize) {
        self.lock().give(n);
        self.waiters.write.wake();
    }
    /// Return unused write-side reservation credit and notify only readers.
    /// Keep notification outside the bucket lock: waking may synchronously poll.
    pub(super) fn refund_write(&self, n: usize) {
        self.lock().give(n);
        self.waiters.read.wake();
    }
    pub(super) fn lock(&self) -> MutexGuard<'_, Bucket> {
        self.bucket.lock().unwrap_or_else(|p| p.into_inner())
    }
    pub(super) fn now(&self) -> Duration {
        tokio::time::Instant::now().duration_since(self.start)
    }
}
