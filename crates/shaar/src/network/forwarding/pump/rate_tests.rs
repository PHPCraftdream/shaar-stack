use super::rate::Bucket;
use std::{mem::MaybeUninit, num::NonZeroU64, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

struct PartialWriter;

impl tokio::io::AsyncWrite for PartialWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len().min(2)))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

struct PendingWriter;

impl tokio::io::AsyncWrite for PendingWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

struct NoopWake;

impl std::task::Wake for NoopWake {
    fn wake(self: std::sync::Arc<Self>) {}
}

#[tokio::test(start_paused = true)]
async fn limited_write_refunds_unwritten_partial_bytes() {
    let limiter = super::rate::Limiter::new(NonZeroU64::new(10).unwrap());
    let mut writer = super::LimitedWrite {
        inner: PartialWriter,
        limiter: limiter.clone(),
        timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        timer_armed: false,
    };
    let waker = std::task::Waker::from(std::sync::Arc::new(NoopWake));
    let mut cx = std::task::Context::from_waker(&waker);
    let result = std::pin::Pin::new(&mut writer).poll_write(&mut cx, b"123456");
    assert!(matches!(result, std::task::Poll::Ready(Ok(2))));
    assert_eq!(limiter.lock().tokens(), 8);
}

#[tokio::test(start_paused = true)]
async fn limited_write_refunds_pending_reservation_before_drop() {
    let limiter = super::rate::Limiter::new(NonZeroU64::new(10).unwrap());
    let mut writer = super::LimitedWrite {
        inner: PendingWriter,
        limiter: limiter.clone(),
        timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        timer_armed: false,
    };
    let waker = std::task::Waker::from(std::sync::Arc::new(NoopWake));
    let mut cx = std::task::Context::from_waker(&waker);
    let result = std::pin::Pin::new(&mut writer).poll_write(&mut cx, b"123456");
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
fn two_directions_share_bucket_and_unused_credit_is_refunded() {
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

#[test]
fn cancel_reservation_returns_credit() {
    let mut bucket = Bucket::new(NonZeroU64::new(100).unwrap(), Duration::ZERO);
    let reserved = bucket.reserve(Duration::ZERO, 50);
    bucket.give(reserved);
    assert_eq!(bucket.tokens(), 100);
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

#[tokio::test(start_paused = true)]
async fn limited_read_accepts_uninitialized_read_buf() {
    let limiter = super::rate::Limiter::new(NonZeroU64::new(4).unwrap());
    let (mut tx, rx) = tokio::io::duplex(4);
    tx.write_all(b"data").await.unwrap();
    let mut reader = super::LimitedRead {
        inner: rx,
        limiter,
        timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        timer_armed: false,
    };
    let mut storage = [MaybeUninit::uninit(); 4];
    let mut buf = ReadBuf::uninit(&mut storage);
    std::future::poll_fn(|cx| std::pin::Pin::new(&mut reader).poll_read(cx, &mut buf))
        .await
        .unwrap();
    assert_eq!(buf.filled(), b"data");
}

#[tokio::test(start_paused = true)]
async fn read_waiter_wakes_immediately_on_refund() {
    let limiter = super::rate::Limiter::new(NonZeroU64::new(10).unwrap());
    assert_eq!(limiter.lock().reserve(Duration::ZERO, 10), 10);

    let (mut tx, rx) = tokio::io::duplex(4);
    tx.write_all(b"re").await.unwrap();
    let reader = super::LimitedRead {
        inner: rx,
        limiter: limiter.clone(),
        timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        timer_armed: false,
    };
    let (registered_tx, registered_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut reader = reader;
        let mut bytes = [0; 4];
        let mut registered_tx = Some(registered_tx);
        std::future::poll_fn(|cx| {
            let poll = reader.poll_read(cx, &mut tokio::io::ReadBuf::new(&mut bytes));
            if poll.is_pending() {
                if let Some(tx) = registered_tx.take() {
                    let _ = tx.send(());
                }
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

#[tokio::test(start_paused = true)]
async fn real_adapter_waits_then_resumes_on_timer() {
    let limiter = super::rate::Limiter::new(NonZeroU64::new(1).unwrap());
    limiter.lock().reserve(Duration::ZERO, 1);
    let (mut tx, rx) = tokio::io::duplex(4);
    tx.write_all(b"z").await.unwrap();
    let reader = super::LimitedRead {
        inner: rx,
        limiter,
        timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
        timer_armed: false,
    };
    let (pending_tx, pending_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let mut reader = reader;
        let mut byte = [0];
        let mut first_poll = Some(pending_tx);
        std::future::poll_fn(|cx| {
            let poll = reader.poll_read(cx, &mut tokio::io::ReadBuf::new(&mut byte));
            if poll.is_pending() {
                if let Some(tx) = first_poll.take() {
                    let _ = tx.send(());
                }
            }
            poll
        })
        .await
        .unwrap();
        byte
    });
    pending_rx.await.unwrap();
    assert!(!task.is_finished());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(task.await.unwrap(), [b'z']);
}
