//! Shared fixtures for the pause, resume and start-paused Server tests.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, watch};
use tokio::time::timeout;

use crate::config::{Fallback, PublishAddress};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::network::ServiceStream;
use crate::startup::facade::tests::direct::{
    WAIT, client_of, key as direct_key, loopback, pong_handler,
};
use crate::startup::facade::{RunningClient, RunningServer, ServerBuilder};
use crate::startup::resources::SharedResources;
use crate::{AllowList, Client, Network, NetworkSpec, SdkError, Server, ServerEvent, ServingState};

pub(super) const QUIET: Duration = Duration::from_millis(500);

pub(super) fn pause_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l2bP");
    seed[4] = tag;
    seed
}

pub(super) fn pause_transit_seed(tag: u8) -> [u8; 32] {
    let mut seed = pause_seed(tag);
    seed[..4].copy_from_slice(b"l2bT");
    seed
}

pub(super) fn pause_direct_seed(tag: u8) -> [u8; 32] {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"l5Pd");
    seed[4] = tag;
    seed
}

pub(super) fn pause_direct_identity(tag: u8) -> Identity {
    Identity::from_seed(pause_direct_seed(tag))
}

pub(super) fn composed_identity(tag: u8) -> Identity {
    Identity::from_seed(pause_seed(tag))
}

pub(super) fn composed_key(tag: u8) -> PeerKey {
    PeerKey::of(&composed_identity(tag))
}

pub(super) async fn start_direct_with(
    tag: u8,
    calls: Arc<AtomicUsize>,
    allowed: &[u8],
    start_paused: bool,
) -> RunningServer {
    let allow = AllowList::new(allowed.iter().map(|seed| direct_key(*seed)))
        .expect("the test allowlist is valid");
    let builder = Server::builder(pause_direct_identity(tag))
        .allow(allow)
        .bind(loopback())
        .handler(pong_handler(calls));
    let builder = if start_paused {
        builder.start_paused()
    } else {
        builder
    };
    timeout(
        WAIT,
        builder.build().expect("the test Server builds").start(),
    )
    .await
    .expect("the direct Server starts in time")
    .expect("the direct Server starts")
}

pub(super) async fn assert_direct_refused(
    seed: u8,
    server: &RunningServer,
    calls: &AtomicUsize,
    expected: usize,
) {
    let refused = match timeout(WAIT, client_of(seed, server))
        .await
        .expect("the refused client start resolves in time")
    {
        Err(error) => error,
        Ok(mut late) => timeout(WAIT, late.wait())
            .await
            .expect("the refused client role ends in time")
            .expect_err("the paused Server refuses the new client"),
    };
    assert!(
        matches!(&refused, SdkError::AccessDenied),
        "the paused refusal is the typed AccessDenied: {refused}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        expected,
        "the handler count did not grow"
    );
}

pub(super) async fn wait_state(status: &mut watch::Receiver<ServingState>, expected: ServingState) {
    timeout(WAIT, async {
        loop {
            let current = *status.borrow_and_update();
            if current == expected {
                return;
            }
            status
                .changed()
                .await
                .expect("the control cell stays alive");
        }
    })
    .await
    .expect("the state arrives in time");
}

pub(super) async fn next_event(events: &mut broadcast::Receiver<ServerEvent>) -> ServerEvent {
    timeout(WAIT, events.recv())
        .await
        .expect("the event arrives in time")
        .expect("the event stream stays open")
}

pub(super) fn at_or_after_stopping(state: ServingState) -> bool {
    matches!(state, ServingState::Stopping | ServingState::Stopped)
}

pub(super) async fn clean_shutdown(server: RunningServer) {
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server shuts down in time")
        .expect("the Server shuts down cleanly");
}

pub(super) fn counting_handler(
    calls: Arc<AtomicUsize>,
) -> impl Fn(PeerKey, ServiceStream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync + 'static
{
    move |_peer, mut stream| {
        let calls = Arc::clone(&calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            if stream.read_to_end(&mut request).await.is_err() {
                return;
            }
            let mut reply = b"ok:".to_vec();
            reply.extend_from_slice(&request);
            let _ = stream.write_all(&reply).await;
            let _ = stream.shutdown().await;
        })
    }
}

pub(super) fn composed_server(
    server_identity: Identity,
    allow: &[PeerKey],
    bootstrap: SocketAddrV4,
    transit_port: u16,
    calls: Arc<AtomicUsize>,
) -> ServerBuilder {
    Server::builder(server_identity)
        .allow(AllowList::new(allow.iter().copied()).expect("the test allowlist is valid"))
        .handler(counting_handler(calls))
        .network(Network::Custom(NetworkSpec {
            bootstrap: vec![bootstrap.to_string()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{transit_port}")],
            ygg_listen: None,
            ygg_listen_keys: None,
            ygg_advertise: None,
            bootstrap_dns: None,
            pkarr_relays: None,
            relay: None,
        }))
        .fallback(Fallback::Signal)
        .publish_address(PublishAddress::Off)
}

pub(super) fn decode_record(signed: &iroh_dns::pkarr::SignedPacket) -> (Vec<SocketAddr>, u64) {
    let record = iroh_dns::endpoint_info::EndpointInfo::from_pkarr_signed_packet(signed)
        .expect("the captured PUT is a signed endpoint record");
    (
        record.ip_addrs().copied().collect::<Vec<_>>(),
        signed.timestamp().as_micros(),
    )
}

pub(super) async fn start_composed_recording(
    builder: ServerBuilder,
    bootstrap: &mut LoopbackPeer,
) -> (RunningServer, Vec<SocketAddr>, u64) {
    let server = builder.build().expect("the composed Server builds");
    let mut starting = Box::pin(server.start());
    let mut capture = Box::pin(bootstrap.capture_put_record());
    let mut started = None;
    let mut held = None;
    timeout(WAIT * 4, async {
        while started.is_none() || held.is_none() {
            tokio::select! {
                result = &mut starting, if started.is_none() => started = Some(result),
                record = &mut capture, if held.is_none() => held = Some(record),
            }
        }
    })
    .await
    .expect("the composed Server start and its first PUT are both observed");
    drop(starting);
    drop(capture);
    let server = started
        .expect("the start result is retained")
        .expect("the composed Server starts");
    let (source, transaction, signed, _item) = held.expect("the first PUT is captured");
    let mut events = server.control().events();
    timeout(WAIT, bootstrap.acknowledge(source, &transaction))
        .await
        .expect("the first PUT is acknowledged");
    // Owner status can advance before maintenance consumes the result.
    assert_eq!(
        next_event(&mut events).await,
        ServerEvent::Publication(crate::PublicationOutcome::Published)
    );
    let (addresses, sequence) = decode_record(&signed);
    (server, addresses, sequence)
}

pub(super) async fn wait_publication(
    resources: &SharedResources,
    wanted: impl Fn(&PublicationStatus) -> bool,
) -> PublicationStatus {
    timeout(WAIT, async {
        loop {
            if let Some(status) = resources.readiness().await.publication
                && wanted(&status)
            {
                return status;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the publication status arrives within the bounded wait")
}

pub(super) async fn native_client_of(
    identity: Identity,
    server: &RunningServer,
) -> Result<RunningClient, SdkError> {
    let address = server
        .local_addr()
        .expect("a started Server has an address");
    let address = if address.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), address.port())
    } else {
        address
    };
    timeout(
        WAIT,
        Client::builder(identity, server.key())
            .server_address(address)
            .build()
            .expect("the Direct Client builds")
            .start(),
    )
    .await
    .expect("the Direct Client start resolves in time")
}

fn is_refusal(error: &SdkError) -> bool {
    matches!(error, SdkError::AccessDenied | SdkError::Closed)
}

pub(super) async fn assert_native_refused(
    identity: Identity,
    server: &RunningServer,
    calls: &AtomicUsize,
    expected: usize,
) {
    let client = match native_client_of(identity, server).await {
        Err(error) if is_refusal(&error) => {
            assert_eq!(
                calls.load(Ordering::SeqCst),
                expected,
                "handler count did not grow"
            );
            return;
        }
        Err(error) => panic!("the refused client failed unexpectedly: {error}"),
        Ok(client) => client,
    };
    match timeout(WAIT, client.connect())
        .await
        .expect("the connection attempt resolves in time")
    {
        Err(error) => assert!(is_refusal(&error), "the refused open: {error}"),
        Ok(mut stream) => {
            let attempt = async {
                stream.write_all(b"refused").await?;
                stream.shutdown().await?;
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await?;
                Ok::<_, std::io::Error>(reply)
            };
            if let Ok(Ok(reply)) = timeout(WAIT, attempt).await {
                assert!(reply.is_empty(), "a refused stream got a reply: {reply:?}");
            }
        }
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        expected,
        "handler count did not grow"
    );
    let _ = timeout(WAIT, client.shutdown()).await;
}
