//! DoT transport: RFC 7858 length-prefixed frames over one TLS connection.
//!
//! One connection carries the single question frame and reads exactly one
//! response frame; there is no retry and no secondary query. The socket byte
//! counters bound every TLS byte in both directions.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::super::wire::AnswerSet;
use super::super::wire::{MAX_QUESTION_BYTES, MAX_RESPONSE_BYTES, parse_answer};
use super::tls;
use super::{ByteCap, Limits, Resolver, WireError, io_error};

/// Perform the whole DoT exchange of one attempt.
pub(super) async fn fetch(
    resolver: &Resolver,
    question: &[u8],
    limits: &Limits,
    deadline: Instant,
) -> Result<AnswerSet, WireError> {
    let cap = ByteCap::new(limits.sent_bytes(), limits.received_bytes());
    let alpn_h2 = false;
    #[cfg(test)]
    let config = match &limits.extra_roots {
        Some(roots) => tls::config_with_roots(roots.clone(), alpn_h2)?,
        None => tls::config(alpn_h2)?,
    };
    #[cfg(not(test))]
    let config = tls::config(alpn_h2)?;
    let tcp = super::connect_numeric(resolver.addr, &cap, deadline).await?;
    let counted = super::CountingIo::new(tcp, cap.clone());
    let mut tls_stream = super::bounded(
        deadline,
        tls::handshake(counted, &resolver.tls_name, config, &cap),
    )
    .await?;
    debug_assert!(question.len() <= MAX_QUESTION_BYTES);
    let mut frame = Vec::with_capacity(question.len() + 2);
    frame.extend_from_slice(&(question.len() as u16).to_be_bytes());
    frame.extend_from_slice(question);
    super::bounded(deadline, write_frame(&mut tls_stream, &frame))
        .await
        .map_err(|error| io_error(&cap, error))?;
    let response = super::bounded(deadline, read_frame(&mut tls_stream))
        .await
        .map_err(|error| io_error(&cap, error))?;
    parse_answer(question, &response)
}

/// Write one RFC 7858 length-prefixed frame and flush.
async fn write_frame(stream: &mut tls::TlsStream, frame: &[u8]) -> Result<(), WireError> {
    stream
        .write_all(frame)
        .await
        .map_err(|_| WireError::Protocol)?;
    stream.flush().await.map_err(|_| WireError::Protocol)?;
    Ok(())
}

/// Read exactly one RFC 7858 frame, bounded by the frozen response ceiling.
async fn read_frame(stream: &mut tls::TlsStream) -> Result<Vec<u8>, WireError> {
    let mut length = [0u8; 2];
    stream
        .read_exact(&mut length)
        .await
        .map_err(|_| WireError::Protocol)?;
    let length = usize::from(u16::from_be_bytes(length));
    // The message ceiling is the frozen wire constant; caller limits cannot
    // raise it.
    if length > MAX_RESPONSE_BYTES {
        return Err(WireError::Oversize);
    }
    let mut response = vec![0u8; length];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|_| WireError::Protocol)?;
    Ok(response)
}
