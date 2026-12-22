//! The direct shape end to end over loopback QUIC: a handler and a fixed TCP target
//! serve exact bytes, and a key outside the allowlist reaches neither.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::identity;
use crate::config::{ConfigError, ValidationKind};
use crate::identity::Identity;
use crate::network::ServiceStream;
use crate::startup::facade::{
    AllowList, Client, PeerKey, RunningClient, RunningServer, SdkError, Server, ServerBuilder,
    Service, StreamPath,
};

pub(crate) const WAIT: Duration = Duration::from_secs(20);

pub(crate) fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

pub(crate) fn key(seed: u8) -> PeerKey {
    PeerKey::of(&identity(seed))
}

/// A fresh Server identity per call, so parallel direct tests never share a key.
pub(crate) fn fresh_identity() -> Identity {
    static INDEX: AtomicU32 = AtomicU32::new(0);
    let index = INDEX.fetch_add(1, Ordering::SeqCst);
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(b"l5Dr");
    seed[4..8].copy_from_slice(&index.to_be_bytes());
    Identity::from_seed(seed)
}

pub(crate) fn server_builder_for(identity: Identity) -> ServerBuilder {
    Server::builder(identity)
        .allow(AllowList::new([key(2)]).unwrap())
        .bind(loopback())
}

pub(crate) fn server_builder() -> ServerBuilder {
    server_builder_for(fresh_identity())
}

pub(crate) async fn client_of(seed: u8, server: &RunningServer) -> Result<RunningClient, SdkError> {
    let address = server
        .local_addr()
        .expect("a started Server has an address");
    Client::builder(identity(seed), server.address())
        .server_address(address)
        .build()
        .expect("client builds")
        .start()
        .await
}

/// One request/response on a fresh stream: write and finish while reading to the end,
/// so a reply larger than the flow-control window cannot deadlock the exchange.
pub(crate) async fn exchange(client: &RunningClient, request: &[u8]) -> Vec<u8> {
    let stream = timeout(WAIT, client.connect())
        .await
        .expect("stream opens in time")
        .expect("stream opens");
    let (mut read, mut write) = tokio::io::split(stream);
    let writing = async {
        write.write_all(request).await.unwrap();
        write.shutdown().await.unwrap();
    };
    let reading = async {
        let mut reply = Vec::new();
        read.read_to_end(&mut reply).await.unwrap();
        reply
    };
    let ((), reply) = timeout(WAIT, async { tokio::join!(writing, reading) })
        .await
        .expect("exchange in time");
    reply
}

/// A TCP echo service; the counter records accepted connections.
pub(super) async fn echo_target() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(loopback()).await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut read, &mut write).await;
                let _ = write.shutdown().await;
            });
        }
    });
    (address, accepted)
}

/// A TCP service that answers every request with one fixed reply and counts
/// accepted connections; distinct replies distinguish two targets.
pub(super) async fn reply_target(reply: &'static [u8]) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = timeout(WAIT, TcpListener::bind(loopback()))
        .await
        .expect("listener binds in time")
        .unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok(Ok((stream, _))) = timeout(WAIT, listener.accept()).await {
            count.fetch_add(1, Ordering::SeqCst);
            let (mut read, mut write) = stream.into_split();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let _ = timeout(WAIT, read.read_to_end(&mut request)).await;
                let _ = timeout(WAIT, write.write_all(reply)).await;
                let _ = timeout(WAIT, write.shutdown()).await;
            });
        }
    });
    (address, accepted)
}

/// A handler that answers `pong:<request>:<peer key>` and counts its calls.
pub(crate) fn pong_handler(
    calls: Arc<AtomicUsize>,
) -> impl Fn(PeerKey, ServiceStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
+ Send
+ Sync
+ 'static {
    move |peer, mut stream| {
        let calls = Arc::clone(&calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            let mut reply = b"pong:".to_vec();
            reply.extend(request);
            reply.extend(format!(":{peer}").bytes());
            stream.write_all(&reply).await.unwrap();
            stream.shutdown().await.unwrap();
        })
    }
}

mod exchange;
mod install;
mod lifecycle;
mod reaping;
mod slow;
mod targets;
