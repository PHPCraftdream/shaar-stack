//! A link belongs to a key only after the peer has proven, on this link, that it holds the key.
//! The metadata that opens a link proves nothing: it is the same bytes every time.

use std::io;
use std::net::Ipv4Addr;

use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as Listener, TcpStream};
use tokio::time::{Instant, sleep, timeout};
use yggdrasil::version::Metadata;

use super::*;

const KEEP_ALIVE: [u8; 2] = [1, 1];
const REQUEST: u8 = 2;
const ANSWER: u8 = 3;
/// The proof is due after six seconds; the rest is room for a slow machine.
const PROOF_DUE: Duration = Duration::from_secs(10);

fn put_uvarint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn take_uvarint(data: &mut &[u8]) -> u64 {
    let mut value = 0;
    for shift in (0..).step_by(7) {
        let (&byte, rest) = data.split_first().expect("a whole number");
        *data = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            break;
        }
    }
    value
}

fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_uvarint(&mut out, payload.len() as u64 + 1);
    out.push(kind);
    out.extend_from_slice(payload);
    out
}

/// The sequence number and the nonce of the next frame of `kind`.
async fn next_numbers(stream: &mut TcpStream, kind: u8) -> io::Result<(u64, u64)> {
    loop {
        let mut prefix = Vec::new();
        while prefix.last().is_none_or(|byte| *byte >= 0x80) {
            prefix.push(stream.read_u8().await?);
        }
        let length = take_uvarint(&mut prefix.as_slice());
        let mut body = vec![0; length as usize];
        stream.read_exact(&mut body).await?;
        if body.first() == Some(&kind) {
            let mut rest = &body[1..];
            return Ok((take_uvarint(&mut rest), take_uvarint(&mut rest)));
        }
    }
}

/// Waits for the request of the core with key `node` and answers it.
pub(super) async fn prove(
    stream: &mut TcpStream,
    signer: &SigningKey,
    node: [u8; 32],
) -> io::Result<()> {
    let asked = next_numbers(stream, REQUEST).await?;
    stream.write_all(&proof(signer, node, asked)).await
}

/// The answer to a request of the core with key `node`, signed by `signer`.
fn proof(signer: &SigningKey, node: [u8; 32], (seq, nonce): (u64, u64)) -> Vec<u8> {
    let mut numbers = Vec::new();
    for number in [seq, nonce, 1] {
        put_uvarint(&mut numbers, number);
    }
    let mut signed = node.to_vec();
    signed.extend_from_slice(signer.verifying_key().as_bytes());
    signed.extend_from_slice(&numbers);
    numbers.extend_from_slice(&signer.sign(&signed).to_bytes());
    frame(ANSWER, &numbers)
}

/// The metadata bytes that the next caller of `at` sends.
async fn recorded(at: &Listener) -> Vec<u8> {
    let (mut stream, _) = timeout(BUDGET, at.accept())
        .await
        .expect("the device dials")
        .expect("accept");
    let mut bytes = vec![0; 6];
    stream.read_exact(&mut bytes).await.expect("the header");
    let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    bytes.resize(6 + length, 0);
    stream
        .read_exact(&mut bytes[6..])
        .await
        .expect("the metadata");
    bytes
}

/// Shows `metadata`, says nothing but keep-alives and returns when the core closes the link.
async fn pretend(stream: TcpStream, metadata: Vec<u8>) {
    let (mut reader, mut writer) = stream.into_split();
    if writer.write_all(&metadata).await.is_err() {
        return;
    }
    let speak = async {
        while writer.write_all(&KEEP_ALIVE).await.is_ok() {
            sleep(Duration::from_millis(500)).await;
        }
    };
    let listen = async {
        let mut buffer = [0; 4096];
        while matches!(reader.read(&mut buffer).await, Ok(1..)) {}
    };
    tokio::select! {
        () = speak => {}
        () = listen => {}
    }
}

async fn local_socket() -> (Listener, String) {
    let listener = Listener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a local socket");
    let port = listener.local_addr().expect("its address").port();
    (listener, loopback_uri("tcp", port))
}

async fn restricted_listener(seed: [u8; 32], allowed: [u8; 32]) -> (YggTransport, u16) {
    for _ in 0..50 {
        let port = reserve_port();
        let mut wanted = config(seed, vec![loopback_uri("tcp", port)], vec![]);
        wanted.allowed_public_keys = vec![allowed];
        match YggTransport::start(wanted).await {
            Ok(transport) => return (transport, port),
            Err(YggError::Start { .. }) => sleep(STEP).await,
            Err(other) => panic!("listener start failed: {other}"),
        }
    }
    panic!("no reserved loopback port could be bound");
}

pub(super) async fn inbound_count(transport: &YggTransport, key: [u8; 32]) -> usize {
    let peers = transport.core.get_peers().await;
    peers
        .iter()
        .filter(|peer| peer.inbound && peer.key == key)
        .count()
}

#[tokio::test]
async fn repeated_metadata_of_an_allowed_device_is_no_link_and_keeps_nobody_out() {
    const DEVICE: [u8; 32] = [0xD1; 32];
    let (recorder, uri) = local_socket().await;
    let device = YggTransport::start(config(DEVICE, vec![], vec![uri]))
        .await
        .expect("the device starts");
    let key = device.public_key();
    let copy = recorded(&recorder).await;
    drop(recorder);
    device.close().await.expect("the device closes");
    drop(device);

    let (listener, port) = restricted_listener([0xD2; 32], key).await;
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .expect("the copy connects");
    let began = Instant::now();
    let copied = tokio::spawn(pretend(stream, copy));
    sleep(Duration::from_secs(1)).await;
    assert_eq!(
        inbound_count(&listener, key).await,
        0,
        "a copy is not a link"
    );
    assert!(!copied.is_finished(), "the copy still waits for its proof");

    let uri = loopback_uri("tcp", port);
    let device = YggTransport::start(config(DEVICE, vec![], vec![uri]))
        .await
        .expect("the device starts again");
    wait_for_path(&device, &listener).await;
    wait_for_path(&listener, &device).await;
    wait_for_inbound(&listener, key, 1).await;
    let left = PROOF_DUE.saturating_sub(began.elapsed());
    timeout(left, copied)
        .await
        .expect("the copy is closed when its proof is due")
        .expect("the copy task");
    wait_for_path(&device, &listener).await;
    device.close().await.expect("the device closes");
    listener.close().await.expect("listener closes");
}

#[tokio::test]
async fn a_peer_that_shows_the_metadata_of_the_server_does_not_get_its_traffic() {
    let (hub, port) = start_listener([0xD3; 32]).await;
    let hub_uri = loopback_uri("tcp", port);
    let (recorder, uri) = local_socket().await;
    let server = YggTransport::start(config([0xD4; 32], vec![], vec![uri, hub_uri.clone()]))
        .await
        .expect("the server starts");
    let copy = recorded(&recorder).await;
    drop(recorder);

    let (false_peer, false_uri) = local_socket().await;
    let (seen, mut shown) = tokio::sync::watch::channel(false);
    let pretender = tokio::spawn(async move {
        while let Ok((stream, _)) = false_peer.accept().await {
            let _ = seen.send(true);
            pretend(stream, copy.clone()).await;
        }
    });
    let client = YggTransport::start(config([0xD5; 32], vec![], vec![false_uri, hub_uri]))
        .await
        .expect("the client starts");
    timeout(BUDGET, shown.wait_for(|shown| *shown))
        .await
        .expect("the client dials the false peer")
        .expect("the false peer lives");
    sleep(Duration::from_millis(500)).await;
    let linked = client.core.get_peers().await;
    assert!(
        linked
            .iter()
            .all(|peer| !peer.up || peer.key != server.public_key()),
        "the false peer counts as the server"
    );
    wait_for_path(&client, &server).await;

    pretender.abort();
    client.close().await.expect("the client closes");
    server.close().await.expect("the server closes");
    hub.close().await.expect("the hub closes");
}

#[tokio::test]
async fn a_late_proof_makes_the_link_and_a_wrong_one_ends_it() {
    let device = SigningKey::from_bytes(&[0xD6; 32]);
    let key = device.verifying_key().to_bytes();
    let stranger = SigningKey::from_bytes(&[0xD7; 32]);
    let (listener, port) = restricted_listener([0xD8; 32], key).await;
    for (signer, holds) in [(&stranger, false), (&device, true)] {
        let mut raw = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .expect("the raw peer connects");
        read_metadata_bounded(&mut raw).await.expect("metadata");
        raw.write_all(&Metadata::new(key, 0).encode(&device, b""))
            .await
            .expect("metadata leaves");
        // Its own request is answered before its proof: two ends may wait for each other.
        let mut numbers = Vec::new();
        put_uvarint(&mut numbers, 7);
        put_uvarint(&mut numbers, 900);
        raw.write_all(&frame(REQUEST, &numbers))
            .await
            .expect("the request leaves");
        let asked = next_numbers(&mut raw, REQUEST).await.expect("a request");
        assert_eq!(
            next_numbers(&mut raw, ANSWER).await.expect("an answer"),
            (7, 900)
        );
        sleep(Duration::from_secs(2)).await;
        assert_eq!(
            inbound_count(&listener, key).await,
            0,
            "no link before the proof"
        );
        raw.write_all(&proof(signer, listener.public_key(), asked))
            .await
            .expect("the proof leaves");
        if holds {
            wait_for_inbound(&listener, key, 1).await;
        } else {
            let mut rest = Vec::new();
            // A reset ends it as well as an end of the stream.
            let _ = timeout(Duration::from_secs(3), raw.read_to_end(&mut rest))
                .await
                .expect("a wrong proof ends the link");
            assert_eq!(inbound_count(&listener, key).await, 0);
        }
    }
    listener.close().await.expect("listener closes");
}
