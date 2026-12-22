//! FLEX-L4c: the checks of a proof, and asking and accepting a rotation against
//! Servers on loopback.
//!
//! Seed discipline: every identity of these files starts with the bytes `l4cC`, and
//! each test uses tags of its own, so parallel tests never share a Server key.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::identity::{Identity, PeerKey};
use crate::network::ServiceStream;
use crate::startup::facade::server::flex::rotation::desk::unix_now;
use crate::startup::facade::tests::direct::{WAIT, loopback};
use crate::startup::facade::{Peer, PeerTarget};
use crate::{
    AllowList, RotationNotice, RotationOffer, RunningServer, SdkError, Server, ServerBuilder,
    VerifiedRotation,
};

mod hostile;
mod peer;
mod seams;
mod verify;

fn cl_identity(tag: u8) -> Identity {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l4cC");
    seed[4] = tag;
    Identity::from_seed(seed)
}

fn cl_key(tag: u8) -> PeerKey {
    PeerKey::of(&cl_identity(tag))
}

/// A Direct Server that answers a finished request with the same bytes.
fn echo_server(tag: u8, allowed: &[u8]) -> ServerBuilder {
    let allow = AllowList::new(allowed.iter().map(|tag| cl_key(*tag)))
        .expect("the test allowlist is valid");
    Server::builder(cl_identity(tag))
        .allow(allow)
        .bind(loopback())
        .handler(|_: PeerKey, mut stream: ServiceStream| async move {
            let mut request = Vec::new();
            if stream.read_to_end(&mut request).await.is_ok() {
                let _ = stream.write_all(&request).await;
                let _ = stream.shutdown().await;
            }
        })
}

async fn started(builder: ServerBuilder) -> RunningServer {
    let server = builder.build().expect("the test Server builds");
    timeout(WAIT, server.start())
        .await
        .expect("the Server starts in time")
        .expect("the Server starts")
}

/// The contact of a test: a Direct Peer under the key of `tag`.
async fn peer_of(tag: u8, allowed: u8) -> Peer {
    let server = echo_server(tag, &[allowed])
        .build()
        .expect("the test Server builds");
    timeout(WAIT, Peer::start(server))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts")
}

async fn stop_peer(mut peer: Peer) {
    peer.request_stop();
    timeout(WAIT, peer.wait())
        .await
        .expect("the joined stop resolves in time")
        .expect("the joined stop is clean");
}

async fn stop_server(server: RunningServer) {
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server stops in time")
        .expect("the Server stops cleanly");
}

fn at(server: &RunningServer) -> PeerTarget {
    PeerTarget::direct(
        server.address(),
        server.local_addr().expect("a started Server is bound"),
    )
}

/// The hook of a Server: counts its runs and answers `verdict`.
fn counted(
    calls: Arc<AtomicUsize>,
    verdict: bool,
) -> impl Fn(PeerKey, RotationOffer) -> std::future::Ready<bool> + Send + Sync + 'static {
    move |_: PeerKey, _: RotationOffer| {
        calls.fetch_add(1, Ordering::SeqCst);
        std::future::ready(verdict)
    }
}

fn offer(id: u8, target: u8) -> RotationOffer {
    RotationOffer {
        rotation_id: [id; 16],
        target: cl_key(target),
        window_end: unix_now() + 600,
    }
}

async fn ask(peer: &Peer, old: PeerTarget) -> Result<RotationNotice, SdkError> {
    timeout(WAIT * 4, peer.ask_rotation(old))
        .await
        .expect("asking resolves in time")
}

async fn offered(peer: &Peer, old: PeerTarget) -> VerifiedRotation {
    match ask(peer, old).await {
        Ok(RotationNotice::Offered(rotation)) => rotation,
        other => panic!("expected an offer: {other:?}"),
    }
}

async fn accept(
    peer: &Peer,
    rotation: &VerifiedRotation,
    old: PeerTarget,
    target: PeerTarget,
) -> Result<(), SdkError> {
    timeout(WAIT * 4, peer.accept_rotation(rotation, old, target))
        .await
        .expect("accepting resolves in time")
}
