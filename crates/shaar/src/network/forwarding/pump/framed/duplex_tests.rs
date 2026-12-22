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

use tokio::io::{AsyncWrite, AsyncWriteExt, DuplexStream, duplex, split};

use super::{FrameError, FrameReader, FrameWriter, SendStart};

fn wire(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn messages(count: usize, tag: u8) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut message = vec![tag; 4096 + index % 64];
            message[..4].copy_from_slice(&(index as u32).to_be_bytes());
            message
        })
        .collect()
}

async fn exchange(
    stream: DuplexStream,
    outgoing: Vec<Vec<u8>>,
    incoming: Vec<Vec<u8>>,
) -> Result<(), FrameError> {
    let (read, write) = split(stream);
    let mut reader = FrameReader::new(read);
    let mut writer = FrameWriter::new(write);
    let send = async move {
        for message in &outgoing {
            writer.send(message).await?;
        }
        writer.into_inner().shutdown().await.map_err(FrameError::Io)
    };
    let receive = async move {
        let mut buffer = Vec::new();
        let mut got = Vec::new();
        while reader.recv_into(&mut buffer).await? {
            got.push(buffer.clone());
        }
        assert_eq!(got, incoming);
        Ok::<(), FrameError>(())
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

#[tokio::test]
async fn two_peers_exchange_both_ways_while_both_write() {
    let (left, right) = duplex(64);
    let left_out = messages(64, b'L');
    let right_out = messages(64, b'R');
    let total: usize = left_out.iter().map(Vec::len).sum();
    assert!(total > 256 * 1024);
    tokio::time::timeout(Duration::from_secs(10), async {
        let (left_result, right_result) = tokio::join!(
            exchange(left, left_out.clone(), right_out.clone()),
            exchange(right, right_out.clone(), left_out.clone()),
        );
        left_result.unwrap();
        right_result.unwrap();
    })
    .await
    .expect("both peers finish");
}

struct GatedWriter {
    out: Vec<u8>,
    quota: Arc<AtomicUsize>,
}

impl GatedWriter {
    fn new(quota: Arc<AtomicUsize>) -> Self {
        Self {
            out: Vec::new(),
            quota,
        }
    }
}

impl AsyncWrite for GatedWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let allowed = self.quota.load(Ordering::SeqCst);
        if allowed == 0 || buf.is_empty() {
            return Poll::Pending;
        }
        self.quota.store(allowed - 1, Ordering::SeqCst);
        self.out.push(buf[0]);
        Poll::Ready(Ok(1))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let allowed = self.quota.load(Ordering::SeqCst);
        if allowed == 0 {
            return Poll::Pending;
        }
        self.quota.store(allowed - 1, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn poll_finish_once(writer: &mut FrameWriter<GatedWriter>) -> bool {
    let mut finish = std::pin::pin!(writer.finish_send());
    tokio::select! {
        biased;
        result = finish.as_mut() => {
            result.unwrap();
            true
        }
        () = std::future::ready(()) => false,
    }
}

#[tokio::test]
async fn resumable_send_cancelled_at_every_position_resumes_exactly() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let message = b"abc";
        let expected = wire(message);
        let quota = Arc::new(AtomicUsize::new(0));
        let mut writer = FrameWriter::new(GatedWriter::new(Arc::clone(&quota)));
        assert_eq!(writer.start_send(message).unwrap(), SendStart::Accepted);
        assert!(writer.is_sending());

        assert!(!poll_finish_once(&mut writer).await);
        for position in 0..expected.len() {
            quota.store(1, Ordering::SeqCst);
            assert!(
                !poll_finish_once(&mut writer).await,
                "cancelled at byte {position}"
            );
        }
        quota.store(1, Ordering::SeqCst);
        assert!(poll_finish_once(&mut writer).await);
        assert!(!writer.is_sending());
        let sink = writer.into_inner();
        assert_eq!(sink.out, expected);
        assert_eq!(sink.out.len(), 4 + message.len());
    })
    .await
    .expect("resumable send completes");
}

#[tokio::test]
async fn resumable_send_refuses_second_message_until_first_completes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (sender, receiver) = duplex(1024);
        let mut writer = FrameWriter::new(sender);
        let mut reader = FrameReader::new(receiver);
        writer.finish_send().await.unwrap();
        assert!(!writer.is_sending());
        assert_eq!(writer.start_send(b"first").unwrap(), SendStart::Accepted);
        assert_eq!(writer.start_send(b"second").unwrap(), SendStart::Busy);
        assert!(writer.is_sending());
        writer.finish_send().await.unwrap();
        assert!(!writer.is_sending());
        assert_eq!(writer.start_send(b"second").unwrap(), SendStart::Accepted);
        writer.finish_send().await.unwrap();
        writer.into_inner().shutdown().await.unwrap();
        let mut out = Vec::new();
        assert!(reader.recv_into(&mut out).await.unwrap());
        assert_eq!(out, b"first".to_vec());
        assert!(reader.recv_into(&mut out).await.unwrap());
        assert_eq!(out, b"second".to_vec());
        assert!(!reader.recv_into(&mut out).await.unwrap());
    })
    .await
    .expect("resumable send completes");
}
