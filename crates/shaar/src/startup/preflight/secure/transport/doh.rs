//! DoH transport: HTTP/2 `POST` to the configured fixed path with exact
//! `application/dns-message` content-type and accept headers.
//!
//! There is no proxy, no redirect following, and no retry: one connection, one
//! request, one typed result. The h2 decoded header list is bounded to the
//! frozen 8 KiB ceiling, the DNS body to 4096 bytes, and the whole exchange to
//! the attempt's absolute deadline.

use std::collections::VecDeque;
use tokio::time::Instant;

use super::super::wire::AnswerSet;
use super::super::wire::{MAX_RESPONSE_BYTES, parse_answer};
use super::tls;
use super::{ByteCap, Limits, Resolver, WireError, io_error};

/// The only acceptable content-type of a DoH exchange.
const DNS_MESSAGE_TYPE: &str = "application/dns-message";

/// The body buffer type of the h2 send stream; `VecDeque<u8>` implements
/// `bytes::Buf`, avoiding a direct `bytes` dependency edge in this leaf.
type RequestBody = VecDeque<u8>;

/// Perform the whole DoH exchange of one attempt.
pub(super) async fn fetch(
    resolver: &Resolver,
    path: &str,
    question: &[u8],
    limits: &Limits,
    deadline: Instant,
) -> Result<AnswerSet, WireError> {
    let cap = ByteCap::new(limits.sent_bytes(), limits.received_bytes());
    let alpn_h2 = true;
    #[cfg(test)]
    let config = match &limits.extra_roots {
        Some(roots) => tls::config_with_roots(roots.clone(), alpn_h2)?,
        None => tls::config(alpn_h2)?,
    };
    #[cfg(not(test))]
    let config = tls::config(alpn_h2)?;
    let tcp = super::connect_numeric(resolver.addr, &cap, deadline).await?;
    let counted = super::CountingIo::new(tcp, cap.clone());
    let tls_stream = super::bounded(
        deadline,
        tls::handshake(counted, &resolver.tls_name, config, &cap),
    )
    .await?;
    let mut builder = h2::client::Builder::new();
    builder.max_header_list_size(limits.header_bytes());
    let handshake = async {
        builder
            .handshake::<_, RequestBody>(tls_stream)
            .await
            .map_err(|_| io_error(&cap, WireError::Http))
    };
    let (mut send_request, connection) = super::bounded(deadline, handshake).await?;
    let request = build_request(&resolver.tls_name, path)?;
    let (response_fut, mut send_stream) = send_request
        .send_request(request, false)
        .map_err(|_| io_error(&cap, WireError::Http))?;
    send_stream
        .send_data(RequestBody::from(question.to_vec()), true)
        .map_err(|_| io_error(&cap, WireError::Http))?;
    let message = bounded_exchange(connection, response_fut, &cap, deadline).await?;
    parse_answer(question, &message)
}

/// Build the single fixed DoH request; the catalog name is the `:authority`.
fn build_request(authority: &str, path: &str) -> Result<http::Request<()>, WireError> {
    http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{authority}{path}"))
        .header("content-type", DNS_MESSAGE_TYPE)
        .header("accept", DNS_MESSAGE_TYPE)
        .body(())
        .map_err(|_| WireError::Http)
}

/// Own the h2 connection from headers through the whole body.
///
/// The connection driver stays polled under the same absolute deadline while
/// the response future resolves and the body streams in; everything is owned
/// by this future, so dropping the attempt future drops and closes it all.
async fn bounded_exchange(
    connection: h2::client::Connection<super::tls::TlsStream, RequestBody>,
    mut response_fut: h2::client::ResponseFuture,
    cap: &ByteCap,
    deadline: Instant,
) -> Result<Vec<u8>, WireError> {
    tokio::pin!(connection);
    let mut connection_open = true;
    let sleep = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep);
    // Phase one: drive the connection until the response headers arrive.
    let response = loop {
        tokio::select! {
            biased;
            result = &mut connection, if connection_open => {
                connection_open = false;
                result.map_err(|_| io_error(cap, WireError::Http))?;
            }
            result = &mut response_fut => {
                let response = result.map_err(|_| io_error(cap, WireError::Http))?;
                break response;
            }
            _ = &mut sleep => return Err(WireError::Deadline),
        }
    };
    let (parts, mut body) = response.into_parts();
    if parts.status == http::StatusCode::TOO_MANY_REQUESTS {
        return Err(WireError::RateLimited);
    }
    if parts.status != http::StatusCode::OK {
        return Err(WireError::Http);
    }
    if parts
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        != Some(DNS_MESSAGE_TYPE)
    {
        return Err(WireError::Http);
    }
    // Phase two: keep driving the connection while the body streams in,
    // releasing h2 flow control, still bounded at 4096 bytes and the deadline.
    let mut message = Vec::new();
    loop {
        let read = async {
            match body.data().await {
                Some(Ok(chunk)) => Ok(Some(chunk)),
                Some(Err(_)) => Err(io_error(cap, WireError::Http)),
                None => Ok(None),
            }
        };
        let chunk = tokio::select! {
            biased;
            result = &mut connection, if connection_open => {
                connection_open = false;
                result.map_err(|_| io_error(cap, WireError::Http))?;
                continue;
            }
            _ = &mut sleep => return Err(WireError::Deadline),
            chunk = read => chunk?,
        };
        let Some(chunk) = chunk else {
            return Ok(message);
        };
        body.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| io_error(cap, WireError::Http))?;
        // The message ceiling is the frozen wire constant; caller limits
        // cannot raise it.
        if message.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(WireError::Oversize);
        }
        message.extend_from_slice(&chunk);
    }
}
