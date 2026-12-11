//! DoH transport: HTTP/2 `POST` or `GET` to the configured fixed path. `POST`
//! carries exact `application/dns-message` content-type and accept headers;
//! `GET` carries the base64url question in the query string.
//!
//! There is no proxy, no redirect following, and no retry: one connection, one
//! request, one typed result. The h2 decoded header list is bounded to the
//! frozen 8 KiB ceiling, the DNS body to 4096 bytes, and the whole exchange to
//! the attempt's absolute deadline.

use std::collections::VecDeque;
use tokio::time::Instant;

use super::super::wire::AnswerSet;
use super::super::wire::{MAX_QUESTION_BYTES, MAX_RESPONSE_BYTES, parse_answer};
use super::tls;
use super::{ByteCap, Limits, Resolver, WireError, io_error};

/// The only acceptable content-type of a DoH exchange.
const DNS_MESSAGE_TYPE: &str = "application/dns-message";

/// The body buffer type of the h2 send stream; `VecDeque<u8>` implements
/// `bytes::Buf`, avoiding a direct `bytes` dependency edge in this leaf.
type RequestBody = VecDeque<u8>;

/// Maximum unpadded base64url length of a bounded DNS question.
const MAX_DNS_QUERY_BYTES: usize = (MAX_QUESTION_BYTES * 8).div_ceil(6);

#[derive(Clone, Copy)]
enum RequestMode {
    Post,
    Get,
}

/// Perform the whole DoH exchange of one attempt.
pub(super) async fn fetch(
    resolver: &Resolver,
    path: &str,
    question: &[u8],
    limits: &Limits,
    deadline: Instant,
) -> Result<AnswerSet, WireError> {
    fetch_mode(
        resolver,
        path,
        question,
        limits,
        deadline,
        RequestMode::Post,
    )
    .await
}

/// Perform the DoH exchange using HTTP/2 GET and a base64url DNS query.
pub(super) async fn fetch_get(
    resolver: &Resolver,
    path: &str,
    question: &[u8],
    limits: &Limits,
    deadline: Instant,
) -> Result<AnswerSet, WireError> {
    fetch_mode(resolver, path, question, limits, deadline, RequestMode::Get).await
}

async fn fetch_mode(
    resolver: &Resolver,
    path: &str,
    question: &[u8],
    limits: &Limits,
    deadline: Instant,
    mode: RequestMode,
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
    let (request, end_stream) = match mode {
        RequestMode::Post => (build_request(&resolver.tls_name, path)?, false),
        RequestMode::Get => (build_get_request(&resolver.tls_name, path, question)?, true),
    };
    let (response_fut, mut send_stream) = send_request
        .send_request(request, end_stream)
        .map_err(|_| io_error(&cap, WireError::Http))?;
    if matches!(mode, RequestMode::Post) {
        send_stream
            .send_data(RequestBody::from(question.to_vec()), true)
            .map_err(|_| io_error(&cap, WireError::Http))?;
    }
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

/// Build the single fixed DoH GET request with its DNS question in the query.
fn build_get_request(
    authority: &str,
    path: &str,
    question: &[u8],
) -> Result<http::Request<()>, WireError> {
    let encoded = encode_base64url_no_pad(question)?;
    http::Request::builder()
        .method(http::Method::GET)
        .uri(format!("https://{authority}{path}?dns={encoded}"))
        .header("accept", DNS_MESSAGE_TYPE)
        .body(())
        .map_err(|_| WireError::Http)
}

/// Encode a DNS question with RFC 4648's URL-safe alphabet and no padding.
fn encode_base64url_no_pad(input: &[u8]) -> Result<String, WireError> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if input.len() > MAX_QUESTION_BYTES {
        return Err(WireError::Oversize);
    }
    let encoded_len = (input.len() * 8).div_ceil(6);
    if encoded_len > MAX_DNS_QUERY_BYTES {
        return Err(WireError::Oversize);
    }
    let mut encoded = Vec::with_capacity(encoded_len);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        encoded.push(ALPHABET[usize::from(chunk[0] >> 2)]);
        encoded.push(ALPHABET[usize::from(((chunk[0] & 0x03) << 4) | (chunk[1] >> 4))]);
        encoded.push(ALPHABET[usize::from(((chunk[1] & 0x0f) << 2) | (chunk[2] >> 6))]);
        encoded.push(ALPHABET[usize::from(chunk[2] & 0x3f)]);
    }
    if let Some(&first) = remainder.first() {
        encoded.push(ALPHABET[usize::from(first >> 2)]);
        let second = (first & 0x03) << 4;
        if let Some(&next) = remainder.get(1) {
            encoded.push(ALPHABET[usize::from(second | (next >> 4))]);
            encoded.push(ALPHABET[usize::from((next & 0x0f) << 2)]);
        } else {
            encoded.push(ALPHABET[usize::from(second)]);
        }
    }
    if encoded.len() > MAX_DNS_QUERY_BYTES {
        return Err(WireError::Oversize);
    }
    String::from_utf8(encoded).map_err(|_| WireError::Http)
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

#[cfg(test)]
mod tests {
    use super::{MAX_DNS_QUERY_BYTES, MAX_QUESTION_BYTES, encode_base64url_no_pad};
    use crate::startup::preflight::secure::transport::WireError;

    #[test]
    fn rfc_4648_section_10_vectors_use_unpadded_url_form() {
        let vectors: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (input, expected) in vectors {
            assert_eq!(encode_base64url_no_pad(input).unwrap(), *expected);
        }
    }

    #[test]
    fn url_safe_symbols_are_used() {
        assert_eq!(encode_base64url_no_pad(&[0xfb, 0xff]).unwrap(), "-_8");
    }

    #[test]
    fn each_input_length_modulo_three_has_no_padding() {
        for length in 0..6 {
            let encoded = encode_base64url_no_pad(&vec![0; length]).unwrap();
            assert_eq!(encoded.len(), (length * 8).div_ceil(6));
            assert!(!encoded.contains('='));
        }
    }

    #[test]
    fn get_request_carries_the_exact_encoded_question_and_bounds_it() {
        let question = vec![0xfb; MAX_QUESTION_BYTES];
        let request =
            super::build_get_request("resolver.example", "/dns-query", &question).unwrap();
        let encoded = encode_base64url_no_pad(&question).unwrap();
        assert_eq!(request.method(), http::Method::GET);
        assert_eq!(
            request.uri().to_string(),
            format!("https://resolver.example/dns-query?dns={encoded}")
        );
        assert!(request.headers().get("content-type").is_none());
        let oversize = vec![0; MAX_QUESTION_BYTES + 1];
        let error = super::build_get_request("resolver.example", "/dns-query", &oversize);
        assert_eq!(error.unwrap_err(), WireError::Oversize);
    }

    #[test]
    fn maximum_question_has_bounded_encoded_length() {
        let encoded = encode_base64url_no_pad(&vec![0; MAX_QUESTION_BYTES]).unwrap();
        assert_eq!(encoded.len(), MAX_DNS_QUERY_BYTES);
        assert_eq!(MAX_DNS_QUERY_BYTES, 683);
        assert!(encode_base64url_no_pad(&vec![0; MAX_QUESTION_BYTES + 1]).is_err());
        assert_eq!(
            encode_base64url_no_pad(&vec![0; MAX_QUESTION_BYTES + 1]).unwrap_err(),
            WireError::Oversize
        );
    }
}
