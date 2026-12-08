use iroh::endpoint::{RecvStream, SendStream, VarInt};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::OwnedSemaphorePermit,
};

use super::ForwardError;
use crate::network::admission::budget::ChargeGuard;

/// Bytes relative to the local TCP side, excluding the one-byte request/status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwardStats {
    pub to_peer: u64,
    pub from_peer: u64,
}

pub(super) struct Stream {
    pub send: SendStream,
    pub recv: RecvStream,
    pub finished: bool,
    /// Budget charge of one admitted stream; held from admission until the
    /// stream is gone, so an escaped handler handle or a pumping target keeps
    /// occupying its share and releases exactly once on every teardown path.
    pub service_charge: Option<ChargeGuard>,
    /// One local service-worker slot; dropped together with the charge.
    pub service_slot: Option<OwnedSemaphorePermit>,
}

impl Stream {
    pub fn new((send, recv): (SendStream, RecvStream)) -> Self {
        Self {
            send,
            recv,
            finished: false,
            service_charge: None,
            service_slot: None,
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if !self.finished {
            let code = VarInt::from_u32(3);
            let _ = self.send.reset(code);
            let _ = self.recv.stop(code);
        }
    }
}

/// Small request/response flows must not wait on Nagle's algorithm.
fn tuned(tcp: TcpStream) -> TcpStream {
    let _ = tcp.set_nodelay(true);
    tcp
}

/// cancel-safe: NO — terminal cancellation resets both QUIC directions and drops
/// the owned TCP stream. Partially copied data must never be replayed on this pair.
pub(super) async fn pump(stream: Stream, tcp: TcpStream) -> Result<ForwardStats, ForwardError> {
    let mut tcp = tuned(tcp);
    let (read, write) = tcp.split();
    copy_halves(stream, read, write).await
}

/// cancel-safe: NO — both owned QUIC directions are reset; neither copy is replayed.
pub(super) async fn copy_halves<R, W>(
    mut stream: Stream,
    mut read: R,
    mut write: W,
) -> Result<ForwardStats, ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (send, recv) = (&mut stream.send, &mut stream.recv);
    let up = async {
        let bytes = tokio::io::copy(&mut read, &mut *send)
            .await
            .map_err(ForwardError::from_io)?;
        send.finish().map_err(|_| ForwardError::StreamReset)?;
        match send.stopped().await {
            Ok(None) => Ok(bytes),
            Ok(Some(_)) => Err(ForwardError::StreamReset),
            Err(_) => Err(ForwardError::PathUnavailable),
        }
    };
    let down = async {
        let bytes = tokio::io::copy(&mut *recv, &mut write)
            .await
            .map_err(ForwardError::from_io)?;
        write.shutdown().await.map_err(ForwardError::from_io)?;
        Ok(bytes)
    };
    let (to_peer, from_peer) = tokio::try_join!(up, down)?;
    stream.finished = true;
    Ok(ForwardStats { to_peer, from_peer })
}

#[cfg(test)]
mod tuning_tests {
    use super::tuned;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn forwarded_tcp_sockets_disable_nagle_delay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (connected, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (connected, (accepted, _)) = (connected.unwrap(), accepted.unwrap());
        assert!(!connected.nodelay().unwrap(), "fresh sockets use Nagle");
        assert!(tuned(connected).nodelay().unwrap());
        assert!(tuned(accepted).nodelay().unwrap());
    }
}
