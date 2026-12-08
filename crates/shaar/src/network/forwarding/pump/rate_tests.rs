use super::rate::{Bucket, Limiter};
use std::{
    future::poll_fn,
    io,
    mem::MaybeUninit,
    num::NonZeroU64,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

struct PartialWriter;

impl AsyncWrite for PartialWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len().min(2)))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct PendingWriter;

impl AsyncWrite for PendingWriter {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A reader whose transport never completes: the inner poll stays Pending.
struct PendingReader;

impl AsyncRead for PendingReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// A writer whose transport registers the caller's waker for its own readiness
/// and then stays `Pending`, so the outer write polls `Pending` with `cap > 0`
/// reserved without ever entering the credit-wait path.
struct TransportPendingWriter {
    slot: Arc<Mutex<Option<Waker>>>,
}

impl AsyncWrite for TransportPendingWriter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        *self.slot.lock().unwrap() = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A reader with a fixed payload served synchronously.
struct ReadyReader(&'static [u8]);

impl AsyncRead for ReadyReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = buf.remaining().min(self.0.len());
        buf.put_slice(&self.0[..n]);
        Poll::Ready(Ok(()))
    }
}

/// Waker that counts how often it was woken, for wake assertions.
#[derive(Debug)]
struct CountingWaker(AtomicUsize);

impl CountingWaker {
    fn load(&self, order: Ordering) -> usize {
        self.0.load(order)
    }
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
    let waker = Waker::from(counter.clone());
    (counter, waker)
}

#[tokio::test(start_paused = true)]
async fn limited_write_refunds_unwritten_partial_bytes() {
    let limiter = Limiter::new(NonZeroU64::new(10).unwrap());
    let mut writer = super::LimitedWrite::new(PartialWriter, limiter.clone());
    let mut cx = Context::from_waker(Waker::noop());
    let result = Pin::new(&mut writer).poll_write(&mut cx, b"123456");
    assert!(matches!(result, Poll::Ready(Ok(2))));
    assert_eq!(limiter.lock().tokens(), 8);
}

#[tokio::test(start_paused = true)]
async fn limited_write_refunds_pending_reservation_before_drop() {
    let limiter = Limiter::new(NonZeroU64::new(10).unwrap());
    let mut writer = super::LimitedWrite::new(PendingWriter, limiter.clone());
    let mut cx = Context::from_waker(Waker::noop());
    let result = Pin::new(&mut writer).poll_write(&mut cx, b"123456");
    assert!(result.is_pending());
    drop(writer);
    assert_eq!(limiter.lock().tokens(), 10);
}

#[test]
fn burst_pending_exact_fractional_credit_and_idle_clamp() {
    let mut bucket = Bucket::new(NonZeroU64::new(4).unwrap(), Duration::ZERO);
    assert_eq!(bucket.available(Duration::ZERO), 4);
    assert_eq!(bucket.reserve(Duration::ZERO, 4), 4);
    assert_eq!(bucket.available(Duration::ZERO), 0);
    assert_eq!(bucket.delay(Duration::ZERO), Duration::from_millis(250));
    assert_eq!(bucket.available(Duration::from_millis(249)), 0);
    assert_eq!(bucket.available(Duration::from_millis(250)), 1);
    assert_eq!(bucket.available(Duration::from_secs(100)), 4);
}

#[test]
fn bucket_arithmetic_reserves_refunds_and_clamps_to_burst() {
    let mut bucket = Bucket::new(NonZeroU64::new(8192).unwrap(), Duration::ZERO);
    assert_eq!(bucket.reserve(Duration::ZERO, 7000), 7000);
    assert_eq!(bucket.reserve(Duration::ZERO, 500), 500);
    bucket.give(300);
    assert_eq!(bucket.tokens(), 992);
    bucket.give(10);
    assert_eq!(bucket.tokens(), 1002);
}

#[test]
fn reservations_are_atomic_and_refund_only_unused_credit() {
    let mut bucket = Bucket::new(NonZeroU64::new(10).unwrap(), Duration::ZERO);
    assert_eq!(bucket.reserve(Duration::ZERO, 7), 7);
    assert_eq!(bucket.reserve(Duration::ZERO, 7), 3);
    assert_eq!(bucket.reserve(Duration::ZERO, 1), 0);
    bucket.give(2);
    assert_eq!(bucket.reserve(Duration::ZERO, 4), 2);
    assert_eq!(bucket.available(Duration::ZERO), 0);
}

/// A backwards clock sample must neither grant credit nor move state forward
/// into the past: after the rewind, the next forward second yields one byte,
/// and only one.
#[test]
fn backwards_clock_refill_grants_no_credit_and_leaves_no_trace() {
    let mut bucket = Bucket::new(NonZeroU64::new(1).unwrap(), Duration::ZERO);
    bucket.refill(Duration::from_secs(1));
    assert_eq!(bucket.reserve(Duration::from_secs(1), 1), 1);
    bucket.refill(Duration::ZERO);
    assert_eq!(bucket.available(Duration::ZERO), 0, "backwards: no credit");
    bucket.refill(Duration::from_secs(1));
    assert_eq!(
        bucket.available(Duration::from_secs(1)),
        0,
        "equal 1 s sample after rewind grants no second byte"
    );
}

#[test]
fn one_byte_credit_is_absent_before_and_present_at_boundary() {
    let mut bucket = Bucket::new(NonZeroU64::new(1).unwrap(), Duration::ZERO);
    assert_eq!(bucket.reserve(Duration::ZERO, 1), 1);
    assert_eq!(
        bucket.available(Duration::ZERO),
        0,
        "pending at static time"
    );
    assert_eq!(bucket.available(Duration::from_nanos(999_999_999)), 0);
    assert_eq!(bucket.available(Duration::from_secs(1)), 1);
}

/// Both adapters are built from ONE limiter and must drain its shared bucket
/// together: the read leaves one byte, the write spends it, the next write waits.
/// Every step is a direct manual poll: an adapter left `Pending` must be
/// observed typed here, never through `poll_fn(..).await`, because paused time
/// auto-advances through a pending timer and the await would drive the adapter
/// an uncontrolled number of times.
#[tokio::test(start_paused = true)]
async fn adapters_from_one_limiter_exhaust_the_shared_bucket() {
    let limiter = Limiter::new(NonZeroU64::new(4).unwrap());
    let mut reader = super::LimitedRead::new(ReadyReader(b"abc"), limiter.clone());
    let mut writer = super::LimitedWrite::new(PartialWriter, limiter.clone());
    let mut cx = Context::from_waker(Waker::noop());

    let mut read_storage = [0u8; 4];
    let mut buf = ReadBuf::new(&mut read_storage);
    let read = Pin::new(&mut reader).poll_read(&mut cx, &mut buf);
    assert!(
        matches!(read, Poll::Ready(Ok(()))),
        "reader serves its payload"
    );
    assert_eq!(buf.filled(), b"abc");
    assert_eq!(limiter.lock().tokens(), 1, "4 reserved, 1 refunded");

    // The cap this poll can buy is 1, so the partial writer writes exactly 1.
    let written = Pin::new(&mut writer).poll_write(&mut cx, b"xy");
    assert!(matches!(written, Poll::Ready(Ok(1))), "only the last byte");
    assert_eq!(limiter.lock().tokens(), 0);

    let blocked = Pin::new(&mut writer).poll_write(&mut cx, b"xy");
    assert!(blocked.is_pending(), "shared bucket is empty");
}

/// A refund caused by a transport `Pending` in one direction must not wake the
/// opposite direction: it only ever wakes a direction marked as credit waiter.
#[tokio::test(start_paused = true)]
async fn transport_pending_refund_does_not_wake_the_opposite_direction() {
    let limiter = Limiter::new(NonZeroU64::new(4).unwrap());
    let (counter, waker) = counting_waker();
    let slot = Arc::new(Mutex::new(None));

    // The writer polls its own transport to `Pending` with `cap > 0` held: the
    // transport captured the writer's own waker and the credit-wait marker was
    // never set, because the starved path was never entered.
    let mut writer = super::LimitedWrite::new(
        TransportPendingWriter {
            slot: Arc::clone(&slot),
        },
        limiter.clone(),
    );
    let mut writer_cx = Context::from_waker(&waker);
    assert!(
        Pin::new(&mut writer)
            .poll_write(&mut writer_cx, b"abcd")
            .is_pending(),
        "write parked on its transport"
    );

    // The reader's transport is `Pending` too, so it refunds its full cap and
    // must not wake the writer, whose marker is unset.
    let mut reader = super::LimitedRead::new(PendingReader, limiter.clone());
    let mut read_storage = [0u8; 4];
    let mut buf = ReadBuf::new(&mut read_storage);
    let mut reader_cx = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut reader)
            .poll_read(&mut reader_cx, &mut buf)
            .is_pending()
    );

    assert_eq!(counter.load(Ordering::SeqCst), 0, "no spurious wake");
    assert!(
        slot.lock().unwrap().is_some(),
        "writer transport holds its waker"
    );
    assert_eq!(limiter.lock().tokens(), 4, "reader cap refunded");
}

/// A positive refund wakes exactly the marked credit waiter, once; a zero
/// refund wakes nobody and the marker is cleared by the first wake.
#[tokio::test(start_paused = true)]
async fn positive_refund_wakes_exactly_the_marked_credit_waiter() {
    let limiter = Limiter::new(NonZeroU64::new(4).unwrap());
    assert_eq!(limiter.lock().reserve(Duration::ZERO, 4), 4);
    let (counter, waker) = counting_waker();

    // Starved path: mark the writer as credit waiter and register its waker.
    assert!(!limiter.register_write_wait(&waker));

    // A second, opposite-side waker registered WITHOUT its marker must stay
    // asleep: only the marked writer credit waiter may be woken.
    let (idle_counter, idle_waker) = counting_waker();
    assert!(!limiter.register_read_wait(&idle_waker));
    limiter.clear_read_wait();

    limiter.refund_read(0);
    assert_eq!(counter.load(Ordering::SeqCst), 0, "zero refund never wakes");

    limiter.refund_read(2);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "marked waiter woken once"
    );
    assert_eq!(
        idle_counter.load(Ordering::SeqCst),
        0,
        "unmarked opposite waiter never woken"
    );
    limiter.refund_read(2);
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "marker cleared after wake"
    );
    assert_eq!(limiter.lock().tokens(), 4);
}

/// With four tokens reserved beforehand, the pending write reserves the remaining six and
/// refunds all six before returning `Pending`; the later drop leaves the balance at six.
#[tokio::test(start_paused = true)]
async fn dropping_a_pending_write_future_leaves_credit_refunded() {
    let limiter = Limiter::new(NonZeroU64::new(10).unwrap());
    assert_eq!(limiter.lock().reserve(Duration::ZERO, 4), 4);
    assert_eq!(limiter.lock().tokens(), 6);
    let mut writer = super::LimitedWrite::new(PendingWriter, limiter.clone());
    let mut future = std::future::poll_fn(|cx| Pin::new(&mut writer).poll_write(cx, b"123456"));
    let polled = std::future::Future::poll(
        Pin::new(&mut future),
        &mut Context::from_waker(Waker::noop()),
    );
    assert!(polled.is_pending(), "write is pending");
    assert_eq!(limiter.lock().tokens(), 6, "poll refunds its reservation");
    drop(future);
    assert_eq!(
        limiter.lock().tokens(),
        6,
        "drop leaves the bucket untouched"
    );
}

/// A reader whose limited poll is driven exactly once per step: `Pending` just
/// before one second, the byte exactly at the boundary. No `await` may drive
/// the adapter, because paused time auto-advances through pending timers.
#[tokio::test(start_paused = true)]
async fn paused_timer_delivers_exactly_at_the_one_second_boundary() {
    let limiter = Limiter::new(NonZeroU64::new(1).unwrap());
    assert_eq!(limiter.lock().reserve(Duration::ZERO, 1), 1);
    let (mut tx, rx) = tokio::io::duplex(4);
    tx.write_all(b"z").await.unwrap();
    let mut reader = super::LimitedRead::new(rx, limiter);
    let mut byte = [0u8; 1];

    // First poll enters the starved path and arms the one-second timer.
    // Each single poll is an explicit `poll_fn` construction polled exactly
    // once with a noop waker; the future is dropped immediately after so no
    // `.await` (and no Tokio auto-advance) can drive the adapter.
    {
        let mut poll = std::future::poll_fn(|cx| {
            Pin::new(&mut reader).poll_read(cx, &mut ReadBuf::new(&mut byte))
        });
        let result =
            std::future::Future::poll(Pin::new(&mut poll), &mut Context::from_waker(Waker::noop()));
        assert!(result.is_pending(), "first poll arms the one-second timer");
    }
    tokio::time::advance(Duration::from_millis(999)).await;
    {
        let mut poll = std::future::poll_fn(|cx| {
            Pin::new(&mut reader).poll_read(cx, &mut ReadBuf::new(&mut byte))
        });
        let result =
            std::future::Future::poll(Pin::new(&mut poll), &mut Context::from_waker(Waker::noop()));
        assert!(result.is_pending(), "just before the boundary");
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    {
        let mut poll = std::future::poll_fn(|cx| {
            Pin::new(&mut reader).poll_read(cx, &mut ReadBuf::new(&mut byte))
        });
        let result =
            std::future::Future::poll(Pin::new(&mut poll), &mut Context::from_waker(Waker::noop()));
        assert!(
            matches!(result, Poll::Ready(Ok(()))),
            "byte delivered at boundary"
        );
    }
    assert_eq!(&byte, b"z");
}

#[tokio::test(start_paused = true)]
async fn limited_read_accepts_uninitialized_read_buf() {
    let limiter = Limiter::new(NonZeroU64::new(4).unwrap());
    let (mut tx, rx) = tokio::io::duplex(4);
    tx.write_all(b"data").await.unwrap();
    let mut reader = super::LimitedRead::new(rx, limiter);
    let mut storage = [MaybeUninit::uninit(); 4];
    let mut buf = ReadBuf::uninit(&mut storage);
    poll_fn(|cx| Pin::new(&mut reader).poll_read(cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), b"data");
}

#[tokio::test(start_paused = true)]
async fn read_waiter_wakes_immediately_on_refund() {
    let limiter = Limiter::new(NonZeroU64::new(10).unwrap());
    assert_eq!(limiter.lock().reserve(Duration::ZERO, 10), 10);

    let (mut tx, rx) = tokio::io::duplex(4);
    tx.write_all(b"re").await.unwrap();
    let reader = super::LimitedRead::new(rx, limiter.clone());
    let (registered_tx, registered_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut reader = reader;
        let mut bytes = [0; 4];
        let mut registered_tx = Some(registered_tx);
        poll_fn(|cx| {
            let poll = Pin::new(&mut reader).poll_read(cx, &mut ReadBuf::new(&mut bytes));
            if poll.is_pending()
                && let Some(tx) = registered_tx.take()
            {
                let _ = tx.send(());
            }
            poll
        })
        .await
        .unwrap();
        bytes
    });
    registered_rx.await.unwrap();

    // Deterministically return partial reservation credit after the reader has
    // confirmed registration; it must wake without waiting for the timer.
    limiter.refund_write(2);

    assert_eq!(task.await.unwrap(), [b'r', b'e', 0, 0]);
    assert_eq!(limiter.lock().tokens(), 0);
}
