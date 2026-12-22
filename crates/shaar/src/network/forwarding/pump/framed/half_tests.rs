use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};

use super::{DEFAULT_MAX_FRAME, FrameError, FrameReader, FrameWriter, Framed, SendStart};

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

fn expect_broken<T: std::fmt::Debug>(result: Result<T, FrameError>) {
    match result {
        Err(FrameError::Io(error)) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
        other => panic!("expected BrokenPipe, got {other:?}"),
    }
}

#[tokio::test]
async fn split_mid_header_and_mid_body_keeps_the_partial_frame() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let message = b"split";
        let frame = wire(message);
        let (mut sender, receiver) = duplex(1024);
        sender.write_all(&frame[..2]).await.unwrap();
        let mut framed = Framed::new(receiver);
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
        let (mut reader, _writer) = framed.split();
        sender.write_all(&frame[2..]).await.unwrap();
        sender.shutdown().await.unwrap();
        assert!(reader.recv_into(&mut out).await.unwrap());
        assert_eq!(out, message.to_vec());
        assert!(!reader.recv_into(&mut out).await.unwrap());

        let message = b"payload";
        let frame = wire(message);
        let (mut sender, receiver) = duplex(1024);
        let body_cut = 4 + 3;
        sender.write_all(&frame[..body_cut]).await.unwrap();
        let mut framed = Framed::new(receiver);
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
        let (mut reader, _writer) = framed.split();
        sender.write_all(&frame[body_cut..]).await.unwrap();
        sender.shutdown().await.unwrap();
        assert!(reader.recv_into(&mut out).await.unwrap());
        assert_eq!(out, message.to_vec());
    })
    .await
    .expect("split keeps the partial frame");
}

#[tokio::test]
async fn split_keeps_remembered_oversize_refusal() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut sender, receiver) = duplex(64);
        let claimed = (DEFAULT_MAX_FRAME as u32 + 1).to_be_bytes();
        sender.write_all(&claimed).await.unwrap();
        let mut framed = Framed::new(receiver);
        let mut out = Vec::new();
        match framed.recv_into(&mut out).await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, DEFAULT_MAX_FRAME + 1);
                assert_eq!(max, DEFAULT_MAX_FRAME);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        let (mut reader, _writer) = framed.split();
        match reader.recv_into(&mut out).await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, DEFAULT_MAX_FRAME + 1);
                assert_eq!(max, DEFAULT_MAX_FRAME);
            }
            other => panic!("expected the remembered TooLarge, got {other:?}"),
        }
    })
    .await
    .expect("oversize refusal survives the split");
}

#[tokio::test]
async fn split_after_broken_send_keeps_the_refusal() {
    tokio::time::timeout(Duration::from_secs(5), async {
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
        let (_reader, mut writer) = framed.split();
        expect_broken(writer.send(b"next").await);
        expect_broken(writer.start_send(b"next"));
        expect_broken(writer.finish_send().await);
        assert!(!writer.is_sending());
        let mut head = [0u8; 8];
        let n = probe.read(&mut head).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(head[0], 0);
    })
    .await
    .expect("broken send refusal survives the split");
}

#[tokio::test]
async fn oversize_is_refused_through_both_halves() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (sender, mut probe) = duplex(64);
        let mut writer = FrameWriter::with_max(sender, 8);
        assert_eq!(writer.max(), 8);
        let oversized = vec![0u8; 9];
        match writer.start_send(&oversized) {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, 9);
                assert_eq!(max, 8);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        assert!(!writer.is_sending());
        match writer.send(&oversized).await {
            Err(FrameError::TooLarge { length, max }) => {
                assert_eq!(length, 9);
                assert_eq!(max, 8);
            }
            other => panic!("expected TooLarge, got {other:?}"),
        }
        let mut byte = [0u8; 1];
        assert!(matches!(
            poll_read_once(&mut probe, &mut byte).await,
            Poll::Pending
        ));
        writer.send(b"ok").await.unwrap();
        writer.into_inner().shutdown().await.unwrap();
        let mut reader = FrameReader::new(probe);
        let mut out = Vec::new();
        assert!(reader.recv_into(&mut out).await.unwrap());
        assert_eq!(out, b"ok".to_vec());
        assert!(!reader.recv_into(&mut out).await.unwrap());

        let (mut source, receiver) = duplex(64);
        source.write_all(&9u32.to_be_bytes()).await.unwrap();
        let mut reader = FrameReader::with_max(receiver, 8);
        assert_eq!(reader.max(), 8);
        let mut out = Vec::new();
        for _ in 0..2 {
            match reader.recv_into(&mut out).await {
                Err(FrameError::TooLarge { length, max }) => {
                    assert_eq!(length, 9);
                    assert_eq!(max, 8);
                }
                other => panic!("expected TooLarge, got {other:?}"),
            }
        }
        let clamped_reader = FrameReader::with_max(duplex(1).0, usize::MAX);
        assert_eq!(clamped_reader.max(), u32::MAX as usize);
        let clamped_writer = FrameWriter::with_max(duplex(1).0, usize::MAX);
        assert_eq!(clamped_writer.max(), u32::MAX as usize);
    })
    .await
    .expect("oversize refusals complete");
}

struct BudgetWriter {
    out: Vec<u8>,
    budget: Arc<AtomicUsize>,
}

impl BudgetWriter {
    fn new(budget: Arc<AtomicUsize>) -> Self {
        Self {
            out: Vec::new(),
            budget,
        }
    }
}

impl AsyncWrite for BudgetWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let left = self.budget.load(Ordering::SeqCst);
        if left == 0 {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset")));
        }
        let take = buf.len().min(left);
        self.out.extend_from_slice(&buf[..take]);
        self.budget.store(left - take, Ordering::SeqCst);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn io_error_in_resumable_send_breaks_later_calls() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let budget = Arc::new(AtomicUsize::new(3));
        let mut writer = FrameWriter::new(BudgetWriter::new(Arc::clone(&budget)));
        assert_eq!(writer.start_send(b"payload").unwrap(), SendStart::Accepted);
        match writer.finish_send().await {
            Err(FrameError::Io(error)) => {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            }
            other => panic!("expected an I/O error, got {other:?}"),
        }
        assert!(!writer.is_sending());
        budget.store(1000, Ordering::SeqCst);
        expect_broken(writer.start_send(b"second"));
        expect_broken(writer.finish_send().await);
        expect_broken(writer.send(b"second").await);
        let sink = writer.into_inner();
        assert_eq!(sink.out, wire(b"payload")[..3].to_vec());
    })
    .await
    .expect("broken resumable send completes");
}
