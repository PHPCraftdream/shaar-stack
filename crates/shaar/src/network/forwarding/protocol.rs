use std::{io, net::SocketAddr, time::Duration};

use iroh::endpoint::Connection;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::{ForwardError, pump::Stream};

pub(super) const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const OPEN: u8 = 1;
const READY: u8 = 0;
const TARGET_FAILED: u8 = 1;
const BAD_REQUEST: u8 = 2;
/// Refusal of a valid OPEN by the peer's stream budget; never sent for a
/// malformed request (that stays BAD_REQUEST) or a failed target connect.
pub(super) const LIMIT_REACHED: u8 = 3;

fn frame_error(error: io::Error) -> ForwardError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        ForwardError::Protocol
    } else {
        ForwardError::from_io(error)
    }
}

/// cancel-safe: NO — any allocated stream is reset by its ownership guard.
pub(super) async fn open(connection: &Connection) -> Result<Stream, ForwardError> {
    tokio::time::timeout(SETUP_TIMEOUT, async {
        let pair = connection
            .open_bi()
            .await
            .map_err(|_| ForwardError::PathUnavailable)?;
        let mut stream = Stream::new(pair);
        AsyncWriteExt::write_all(&mut stream.send, &[OPEN])
            .await
            .map_err(ForwardError::from_io)?;
        let mut status = [0];
        AsyncReadExt::read_exact(&mut stream.recv, &mut status)
            .await
            .map_err(frame_error)?;
        match status[0] {
            READY => Ok(stream),
            TARGET_FAILED => Err(ForwardError::TargetUnavailable),
            LIMIT_REACHED => Err(ForwardError::LimitReached),
            _ => Err(ForwardError::Protocol),
        }
    })
    .await
    .map_err(|_| ForwardError::Deadline)?
}

/// Reads the one request byte; anything but OPEN is answered with BAD_REQUEST.
/// Shared by the ungated setup stages and the gated worker, which must decide
/// the budget charge only after a valid OPEN so a malformed request keeps
/// answering `2` at any quota.
/// cancel-safe: NO — consumed request bytes are not replayed.
pub(super) async fn read_request(stream: &mut Stream) -> Result<(), ForwardError> {
    let mut request = [0];
    AsyncReadExt::read_exact(&mut stream.recv, &mut request)
        .await
        .map_err(frame_error)?;
    if request != [OPEN] {
        reject(stream, BAD_REQUEST).await?;
        return Err(ForwardError::Protocol);
    }
    Ok(())
}

/// cancel-safe: NO — consumed request bytes are not replayed; the caller owns
/// and resets this stream on timeout/cancellation. The target is never peer supplied.
pub(super) async fn target(
    stream: &mut Stream,
    target: SocketAddr,
) -> Result<TcpStream, ForwardError> {
    tokio::time::timeout(SETUP_TIMEOUT, async {
        read_request(stream).await?;
        connect_admitted(stream, target).await
    })
    .await
    .map_err(|_| ForwardError::Deadline)?
}

/// The connect-and-acknowledge half of [`target`] without the request read:
/// the gated worker has already read and charged the request under its own
/// single setup deadline. A refused open never dials; a failed connect after
/// admission still answers `TARGET_FAILED`.
pub(super) async fn connect_admitted(
    stream: &mut Stream,
    target: SocketAddr,
) -> Result<TcpStream, ForwardError> {
    let tcp = match TcpStream::connect(target).await {
        Ok(tcp) => tcp,
        Err(_) => {
            reject(stream, TARGET_FAILED).await?;
            return Err(ForwardError::TargetUnavailable);
        }
    };
    AsyncWriteExt::write_all(&mut stream.send, &[READY])
        .await
        .map_err(ForwardError::from_io)?;
    Ok(tcp)
}

/// In-process serving: answers a valid request with READY and opens no TCP
/// connection; the stream then belongs to the application handler.
/// cancel-safe: NO — same as [`target`].
pub(super) async fn admit(stream: &mut Stream) -> Result<(), ForwardError> {
    tokio::time::timeout(SETUP_TIMEOUT, async {
        read_request(stream).await?;
        send_ready(stream).await
    })
    .await
    .map_err(|_| ForwardError::Deadline)?
}

/// The acknowledge half of [`admit`] without the request read: the gated
/// worker has already read and charged the request.
pub(super) async fn send_ready(stream: &mut Stream) -> Result<(), ForwardError> {
    AsyncWriteExt::write_all(&mut stream.send, &[READY])
        .await
        .map_err(ForwardError::from_io)
}

/// cancel-safe: NO — a partial status write is terminal, never replayed.
pub(super) async fn reject(stream: &mut Stream, status: u8) -> Result<(), ForwardError> {
    AsyncWriteExt::write_all(&mut stream.send, &[status])
        .await
        .map_err(ForwardError::from_io)?;
    stream
        .send
        .finish()
        .map_err(|_| ForwardError::StreamReset)?;
    // Preserve queued status/FIN; the ordinary receive-stream drop stops extra input.
    stream.finished = true;
    Ok(())
}
