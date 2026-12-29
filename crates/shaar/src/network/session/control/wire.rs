//! The FLEX-L4a control-channel wire protocol: framed requests and answers on
//! the separate `shaar/control/1` ALPN. A frame is a 2-byte big-endian length
//! prefix plus a body; every body starts with `{ version, kind-or-status,
//! flags, reserved }` and `flags`/`reserved` are always zero. Nothing here
//! validates key material or rotation state: the application layer does that.

use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Largest request body in bytes, prefix excluded.
pub(crate) const MAX_REQUEST_BODY: usize = 128;
/// Largest answer body in bytes, prefix excluded.
pub(crate) const MAX_ANSWER_BODY: usize = 4096;

const VERSION: u8 = 1;
const KIND_ASK_PROOF: u8 = 1;
const KIND_ACCEPT: u8 = 2;
const KIND_ASK_ADDRESS: u8 = 3;
/// Rotation id, new key and signature, after the four bytes every body starts with.
const ACCEPT_PAYLOAD_LEN: usize = 16 + 32 + 64;
const ACCEPT_BODY_LEN: usize = MIN_BODY + ACCEPT_PAYLOAD_LEN;
const PROOF_BODY_LEN: usize = MIN_BODY + PROOF_PAYLOAD_LEN;
const PROOF_PAYLOAD_LEN: usize = 192;
const MIN_BODY: usize = 4;

/// Why one control frame could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    /// The declared body exceeds the protocol bound; no body byte was read.
    Oversize,
    /// The body is truncated or violates the framing rules.
    Malformed,
}

/// The signed acceptance of a rotation, carried verbatim by `Accept`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Acceptance {
    pub(crate) rotation_id: [u8; 16],
    pub(crate) new: [u8; 32],
    pub(crate) signature: [u8; 64],
}

impl fmt::Debug for Acceptance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No key or signature bytes in Debug output.
        f.write_str("Acceptance(..)")
    }
}

/// One control request.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Request {
    AskProof,
    Accept(Acceptance),
    AskAddress,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AskProof => f.write_str("AskProof"),
            Self::Accept(_) => f.write_str("Accept(..)"),
            Self::AskAddress => f.write_str("AskAddress"),
        }
    }
}

/// One control answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    NoRotation,
    Proof([u8; PROOF_PAYLOAD_LEN]),
    Accepted,
    Stale,
    Refused,
    WindowClosed,
    Address(std::net::SocketAddr),
}

impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The proof payload is never printed.
        let name = match self {
            Self::NoRotation => "NoRotation",
            Self::Proof(_) => "Proof(..)",
            Self::Accepted => "Accepted",
            Self::Stale => "Stale",
            Self::Refused => "Refused",
            Self::WindowClosed => "WindowClosed",
            Self::Address(_) => "Address(..)",
        };
        f.write_str(name)
    }
}

// Completeness witness: constructs every `Answer` variant in the lib build.
const _: [Answer; 7] = [
    Answer::NoRotation,
    Answer::Proof([0; PROOF_PAYLOAD_LEN]),
    Answer::Accepted,
    Answer::Stale,
    Answer::Refused,
    Answer::WindowClosed,
    Answer::Address(std::net::SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        0,
    )),
];

/// Reads one request frame; an oversize prefix is refused before the body.
pub(crate) async fn read_request_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Request, ReadError> {
    let body = read_bounded(reader, MAX_REQUEST_BODY).await?;
    parse_request(&body)
}

/// Reads one answer frame with the same prefix-bound discipline.
pub(crate) async fn read_answer_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Answer, ReadError> {
    let body = read_bounded(reader, MAX_ANSWER_BODY).await?;
    parse_answer(&body)
}

/// Reads one length-prefixed body of at most `bound` bytes.
async fn read_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    bound: usize,
) -> Result<Vec<u8>, ReadError> {
    let mut prefix = [0_u8; 2];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(|_| ReadError::Malformed)?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if length > bound {
        return Err(ReadError::Oversize);
    }
    let mut body = vec![0_u8; length];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|_| ReadError::Malformed)?;
    Ok(body)
}

fn parse_request(body: &[u8]) -> Result<Request, ReadError> {
    let [version, kind, flags, reserved, rest @ ..] = body else {
        return Err(ReadError::Malformed);
    };
    if *version != VERSION || *flags != 0 || *reserved != 0 {
        return Err(ReadError::Malformed);
    }
    match *kind {
        KIND_ASK_PROOF if rest.is_empty() => Ok(Request::AskProof),
        KIND_ACCEPT if rest.len() == ACCEPT_PAYLOAD_LEN => {
            // Curve-point and nonzero-rotation checks live in the application
            // layer, not the framing.
            let mut acceptance = Acceptance {
                rotation_id: [0; 16],
                new: [0; 32],
                signature: [0; 64],
            };
            acceptance.rotation_id.copy_from_slice(&rest[..16]);
            acceptance.new.copy_from_slice(&rest[16..48]);
            acceptance.signature.copy_from_slice(&rest[48..]);
            Ok(Request::Accept(acceptance))
        }
        KIND_ASK_ADDRESS if rest.is_empty() => Ok(Request::AskAddress),
        _ => Err(ReadError::Malformed),
    }
}

fn parse_answer(body: &[u8]) -> Result<Answer, ReadError> {
    let [version, status, flags, reserved, rest @ ..] = body else {
        return Err(ReadError::Malformed);
    };
    if *version != VERSION || *flags != 0 || *reserved != 0 {
        return Err(ReadError::Malformed);
    }
    match *status {
        0 if rest.is_empty() => Ok(Answer::NoRotation),
        1 if rest.len() == PROOF_PAYLOAD_LEN => {
            let mut proof = [0_u8; PROOF_PAYLOAD_LEN];
            proof.copy_from_slice(rest);
            Ok(Answer::Proof(proof))
        }
        2 if rest.is_empty() => Ok(Answer::Accepted),
        3 if rest.is_empty() => Ok(Answer::Stale),
        4 if rest.is_empty() => Ok(Answer::Refused),
        5 if rest.is_empty() => Ok(Answer::WindowClosed),
        6 if rest.len() == 7 && rest[0] == 4 => Ok(Answer::Address(std::net::SocketAddr::from((
            std::net::Ipv4Addr::new(rest[1], rest[2], rest[3], rest[4]),
            u16::from_be_bytes([rest[5], rest[6]]),
        )))),
        6 if rest.len() == 19 && rest[0] == 6 => {
            let mut ip = [0; 16];
            ip.copy_from_slice(&rest[1..17]);
            Ok(Answer::Address(std::net::SocketAddr::V6(
                std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::from(ip),
                    u16::from_be_bytes([rest[17], rest[18]]),
                    0,
                    0,
                ),
            )))
        }
        _ => Err(ReadError::Malformed),
    }
}

/// Encodes one request into a fixed stack buffer; no heap allocation.
pub(crate) fn encode_request(request: &Request) -> ([u8; 2 + 128], usize) {
    let mut frame = [0_u8; 2 + MAX_REQUEST_BODY];
    match request {
        Request::AskProof => {
            frame[..2].copy_from_slice(&4_u16.to_be_bytes());
            frame[2..6].copy_from_slice(&[VERSION, KIND_ASK_PROOF, 0, 0]);
            (frame, 6)
        }
        Request::Accept(acceptance) => {
            frame[..2].copy_from_slice(&(ACCEPT_BODY_LEN as u16).to_be_bytes());
            frame[2..6].copy_from_slice(&[VERSION, KIND_ACCEPT, 0, 0]);
            frame[6..22].copy_from_slice(&acceptance.rotation_id);
            frame[22..54].copy_from_slice(&acceptance.new);
            frame[54..118].copy_from_slice(&acceptance.signature);
            (frame, 2 + ACCEPT_BODY_LEN)
        }
        Request::AskAddress => {
            frame[..2].copy_from_slice(&4_u16.to_be_bytes());
            frame[2..6].copy_from_slice(&[VERSION, KIND_ASK_ADDRESS, 0, 0]);
            (frame, 6)
        }
    }
}

/// Encodes one answer into a fixed stack buffer; no heap allocation.
pub(crate) fn encode_answer(answer: &Answer) -> ([u8; 2 + 4 + 192], usize) {
    let (status, payload) = match answer {
        Answer::NoRotation => (0_u8, None),
        Answer::Proof(proof) => (1_u8, Some(*proof)),
        Answer::Accepted => (2_u8, None),
        Answer::Stale => (3_u8, None),
        Answer::Refused => (4_u8, None),
        Answer::WindowClosed => (5_u8, None),
        Answer::Address(_) => (6_u8, None),
    };
    let payload_len = match answer {
        Answer::Address(std::net::SocketAddr::V4(_)) => 7,
        Answer::Address(std::net::SocketAddr::V6(_)) => 19,
        _ => 0,
    };
    let mut frame = [0_u8; 2 + 4 + PROOF_PAYLOAD_LEN];
    let length = match payload {
        Some(proof) => {
            frame[6..2 + PROOF_BODY_LEN].copy_from_slice(&proof);
            PROOF_BODY_LEN
        }
        None => {
            if let Answer::Address(address) = answer {
                match address {
                    std::net::SocketAddr::V4(address) => {
                        frame[6] = 4;
                        frame[7..11].copy_from_slice(&address.ip().octets());
                        frame[11..13].copy_from_slice(&address.port().to_be_bytes());
                    }
                    std::net::SocketAddr::V6(address) => {
                        frame[6] = 6;
                        frame[7..23].copy_from_slice(&address.ip().octets());
                        frame[23..25].copy_from_slice(&address.port().to_be_bytes());
                    }
                }
            }
            MIN_BODY + payload_len
        }
    };
    debug_assert!(length <= MAX_ANSWER_BODY);
    frame[..2].copy_from_slice(&(length as u16).to_be_bytes());
    frame[2..6].copy_from_slice(&[VERSION, status, 0, 0]);
    (frame, 2 + length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    struct Bytes {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for Bytes {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let rest = &self.data[self.pos..];
            let taken = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..taken]);
            self.pos += taken;
            Poll::Ready(Ok(()))
        }
    }

    fn bytes_reader(data: Vec<u8>) -> Bytes {
        Bytes { data, pos: 0 }
    }

    fn array<const N: usize>(seed: u8) -> [u8; N] {
        let mut out = [0_u8; N];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = seed.wrapping_add(index as u8);
        }
        out
    }

    fn pattern(count: usize, seed: u8) -> Vec<u8> {
        (0..count)
            .map(|step| seed.wrapping_add(step as u8))
            .collect()
    }

    fn ask_frame() -> Vec<u8> {
        vec![0, 4, 1, 1, 0, 0]
    }

    fn accept_frame() -> Vec<u8> {
        let mut frame = vec![0, 116, 1, 2, 0, 0];
        frame.extend(pattern(16, 0x10));
        frame.extend(pattern(32, 0x20));
        frame.extend(pattern(64, 0x30));
        frame
    }

    fn acceptance() -> Acceptance {
        Acceptance {
            rotation_id: array(0x10),
            new: array(0x20),
            signature: array(0x30),
        }
    }

    fn set_prefix(frame: &mut [u8], length: u16) {
        frame[..2].copy_from_slice(&length.to_be_bytes());
    }

    fn answer_frame(status: u8) -> Vec<u8> {
        let mut frame = vec![0, 0, 1, status, 0, 0];
        if status == 1 {
            frame.extend(pattern(192, 0x40));
        }
        let length = frame.len() as u16 - 2;
        set_prefix(&mut frame, length);
        frame
    }

    async fn malformed_request(frame: Vec<u8>) {
        let mut reader = bytes_reader(frame);
        assert_eq!(
            read_request_frame(&mut reader).await,
            Err(ReadError::Malformed)
        );
    }

    async fn malformed_answer(frame: Vec<u8>) {
        let mut reader = bytes_reader(frame);
        assert_eq!(
            read_answer_frame(&mut reader).await,
            Err(ReadError::Malformed)
        );
    }

    #[tokio::test]
    async fn requests_decode_and_encode_exactly() {
        let mut reader = bytes_reader(ask_frame());
        assert_eq!(read_request_frame(&mut reader).await, Ok(Request::AskProof));
        let (encoded, length) = encode_request(&Request::AskProof);
        assert_eq!(&encoded[..length], &ask_frame()[..]);

        let mut reader = bytes_reader(accept_frame());
        let expected = Request::Accept(acceptance());
        assert_eq!(read_request_frame(&mut reader).await, Ok(expected.clone()));
        let (encoded, length) = encode_request(&expected);
        assert_eq!(&encoded[..length], &accept_frame()[..]);

        let mut reader = bytes_reader(vec![0, 4, 1, KIND_ASK_ADDRESS, 0, 0]);
        assert_eq!(
            read_request_frame(&mut reader).await,
            Ok(Request::AskAddress)
        );
        let (encoded, length) = encode_request(&Request::AskAddress);
        assert_eq!(&encoded[..length], &[0, 4, 1, KIND_ASK_ADDRESS, 0, 0]);
    }

    #[tokio::test]
    async fn every_answer_status_decodes_and_roundtrips() {
        let expected = [
            (0_u8, Answer::NoRotation),
            (1, Answer::Proof(array(0x40))),
            (2, Answer::Accepted),
            (3, Answer::Stale),
            (4, Answer::Refused),
            (5, Answer::WindowClosed),
            (
                6,
                Answer::Address(std::net::SocketAddr::from(([192, 0, 2, 7], 4321))),
            ),
            (
                6,
                Answer::Address(std::net::SocketAddr::from((
                    std::net::Ipv6Addr::LOCALHOST,
                    4321,
                ))),
            ),
        ];
        for (status, answer) in expected {
            let frame = match answer {
                Answer::Address(_) => {
                    let (encoded, length) = encode_answer(&answer);
                    encoded[..length].to_vec()
                }
                _ => answer_frame(status),
            };
            let mut reader = bytes_reader(frame.clone());
            assert_eq!(read_answer_frame(&mut reader).await, Ok(answer));
            let (encoded, length) = encode_answer(&answer);
            assert_eq!(&encoded[..length], &frame[..]);
            let mut again = bytes_reader(encoded[..length].to_vec());
            assert_eq!(read_answer_frame(&mut again).await, Ok(answer));
        }
    }

    #[tokio::test]
    async fn truncated_frames_are_malformed() {
        for frame in [
            Vec::new(),
            vec![0],
            vec![0, 4, 1, 1],
            vec![0, 0, 1, 1, 0, 0],
            vec![0, 1, 1, 1, 0],
            vec![0, 2, 1, 1, 0, 0],
            vec![0, 3, 1, 1, 0],
            vec![0, 10, 1, 1, 0, 0],
        ] {
            malformed_request(frame).await;
        }
        for frame in [
            Vec::new(),
            vec![0],
            vec![0, 4, 1, 1, 0],
            vec![0, 1, 1, 0, 0],
            vec![0, 2, 1, 0, 0],
            vec![0, 3, 1, 0, 0],
        ] {
            malformed_answer(frame).await;
        }
    }

    #[tokio::test]
    async fn oversize_prefixes_stop_before_the_body() {
        for frame in [vec![0, 129, 1, 1, 0, 0], vec![255, 255, 1, 1, 0, 0]] {
            let mut reader = bytes_reader(frame);
            assert_eq!(
                read_request_frame(&mut reader).await,
                Err(ReadError::Oversize)
            );
            assert_eq!(reader.pos, 2, "no body byte was read");
        }
        for frame in [vec![16, 1, 1, 0, 0, 0], vec![255, 255, 1, 0, 0, 0]] {
            let mut reader = bytes_reader(frame);
            assert_eq!(
                read_answer_frame(&mut reader).await,
                Err(ReadError::Oversize)
            );
            assert_eq!(reader.pos, 2, "no body byte was read");
        }
    }

    #[tokio::test]
    async fn address_answers_match_scripted_wire_and_malformed_forms_reject() {
        let address = std::net::SocketAddr::from(([192, 0, 2, 7], 4321));
        let scripted = [0, 11, 1, 6, 0, 0, 4, 192, 0, 2, 7, 0x10, 0xe1];
        let mut reader = bytes_reader(scripted.to_vec());
        assert_eq!(
            read_answer_frame(&mut reader).await,
            Ok(Answer::Address(address))
        );
        let (encoded, length) = encode_answer(&Answer::Address(address));
        assert_eq!(&encoded[..length], &scripted);

        let v6 = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::LOCALHOST,
            4321,
            0,
            0,
        ));
        let scripted_v6 = [
            0, 23, 1, 6, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x10, 0xe1,
        ];
        let mut reader = bytes_reader(scripted_v6.to_vec());
        assert_eq!(
            read_answer_frame(&mut reader).await,
            Ok(Answer::Address(v6))
        );
        let (encoded, length) = encode_answer(&Answer::Address(v6));
        assert_eq!(&encoded[..length], &scripted_v6);

        for body in [
            vec![1, 6, 0, 0, 4, 1, 2, 3],
            vec![1, 6, 0, 0, 5, 1, 2, 3, 4, 0, 1],
            vec![1, 6, 0, 0, 6, 0],
            vec![1, 6, 0, 0, 7, 192, 0, 2, 7, 0x10, 0xe1],
            vec![
                1, 6, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        ] {
            let mut frame = Vec::with_capacity(2 + body.len());
            frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
            frame.extend(body);
            malformed_answer(frame).await;
        }
    }

    #[tokio::test]
    async fn malformed_requests_are_refused() {
        malformed_request(vec![0, 4, 2, 1, 0, 0]).await;
        malformed_request(vec![0, 4, 1, 1, 1, 0]).await;
        malformed_request(vec![0, 4, 1, 1, 0, 1]).await;
        malformed_request(vec![0, 4, 1, 9, 0, 0]).await;
        malformed_request(vec![0, 5, 1, 1, 0, 0, 7]).await;
        malformed_request(vec![0, 5, 1, KIND_ASK_ADDRESS, 0, 0, 7]).await;
        malformed_request(vec![0, 3, 1, 1, 0]).await;
        for length in [4_u16, 115, 117, 128] {
            let mut frame = accept_frame();
            set_prefix(&mut frame, length);
            malformed_request(frame).await;
        }
        // Complete bodies of a wrong length: nothing is missing, only the length is wrong.
        for body in (0..=MAX_REQUEST_BODY).filter(|body| *body != 116) {
            let mut frame = accept_frame();
            frame.resize(2 + body, 0);
            set_prefix(&mut frame, body as u16);
            malformed_request(frame).await;
        }
    }

    #[tokio::test]
    async fn malformed_answers_are_refused() {
        malformed_answer(vec![0, 4, 2, 0, 0, 0]).await;
        malformed_answer(vec![0, 4, 1, 0, 1, 0]).await;
        malformed_answer(vec![0, 4, 1, 0, 0, 1]).await;
        malformed_answer(vec![0, 4, 1, 6, 0, 0]).await;
        malformed_answer(vec![0, 4, 1, 255, 0, 0]).await;
        malformed_answer(vec![0, 5, 1, 0, 0, 0, 9]).await;
        for length in [4_u16, 195, 197] {
            let mut frame = answer_frame(1);
            set_prefix(&mut frame, length);
            malformed_answer(frame).await;
        }
        for body in [0, 4, 192, 195, 197, 200, MAX_ANSWER_BODY] {
            let mut frame = answer_frame(1);
            frame.resize(2 + body, 0);
            set_prefix(&mut frame, body as u16);
            malformed_answer(frame).await;
        }
        for status in [0_u8, 2, 3, 4, 5] {
            malformed_answer(vec![0, 5, 1, status, 0, 0, 9]).await;
            let mut frame = answer_frame(status);
            set_prefix(&mut frame, 196);
            malformed_answer(frame).await;
        }
    }
}
