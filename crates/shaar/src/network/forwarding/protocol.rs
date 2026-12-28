use std::{io, net::SocketAddr, time::Duration};

use iroh::endpoint::{Connection, VarInt};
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

pub(super) fn decode_status(status: u8) -> Result<(), ForwardError> {
    match status {
        READY => Ok(()),
        TARGET_FAILED => Err(ForwardError::TargetUnavailable),
        LIMIT_REACHED => Err(ForwardError::LimitReached),
        _ => Err(ForwardError::Protocol),
    }
}

/// cancel-safe: NO — any allocated stream is reset by its ownership guard.
pub(super) async fn open(connection: &Connection) -> Result<Stream, ForwardError> {
    tokio::time::timeout(SETUP_TIMEOUT, async {
        let pair = connection
            .open_bi()
            .await
            .map_err(ForwardError::from_connection_error)?;
        let mut stream = Stream::new(pair);
        AsyncWriteExt::write_all(&mut stream.send, &[OPEN])
            .await
            .map_err(ForwardError::from_io)?;
        let mut status = [0];
        AsyncReadExt::read_exact(&mut stream.recv, &mut status)
            .await
            .map_err(frame_error)?;
        decode_status(status[0])?;
        Ok(stream)
    })
    .await
    .map_err(|_| ForwardError::Deadline)?
}

/// Reads the one request byte; anything but OPEN is answered with BAD_REQUEST.
/// Every worker shape calls this before budget admission, so a malformed
/// request keeps answering `2` at any quota.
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

/// The setup half of the fixed-target worker after its OPEN read: dials the
/// configured (never peer-supplied) target and sends READY. A failed connect
/// after admission still answers `TARGET_FAILED`.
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

/// The handler setup half after the worker's OPEN read: answers with READY
/// and opens no TCP connection; the stream then belongs to the application
/// handler.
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

/// Closes the connection at the end of serving, unless it is closed already.
pub(super) struct CloseOnExit<'a>(pub(super) &'a Connection);

impl Drop for CloseOnExit<'_> {
    fn drop(&mut self) {
        // A second close would replace the reason that the peer gave.
        if self.0.close_reason().is_none() {
            self.0.close(VarInt::from_u32(0), b"");
        }
    }
}
