#![forbid(unsafe_code)]
//! The SDK in two functions: a Server with an in-process handler, a Client that reaches it by
//! the Server's key, and one exact exchange (direct shape, loopback); and a messenger
//! Peer with one Server start, N destination connects, and one joined stop.
//!
//! Yggdrasil may write directly to stderr outside the SDK sink in composed mode.
//! The tests of `shaar` compile and run this file verbatim
//! (`startup::facade::tests::guide`). In an application the identities come from key files
//! (`Identity::load_or_create`) and the Server address is handed to the Client's operator.

use std::net::SocketAddr;

use shaar::{
    AllowList, Client, ClientBuilder, Identity, Peer, PeerKey, PeerTarget, SdkError, Server,
    ServerBuilder, ServiceStream,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Builds the echo Server: admits exactly the supplied Client key, binds loopback, and
/// answers every stream itself. Public example entry points call this exact builder chain.
pub(crate) fn echo_server(
    identity: Identity,
    client_key: PeerKey,
) -> Result<ServerBuilder, SdkError> {
    Ok(Server::builder(identity)
        .log_sink(|line: &str| eprintln!("{line}"))
        .allow(AllowList::new([client_key])?)
        .bind("127.0.0.1:0".parse().expect("a socket address"))
        .handler(|peer: PeerKey, mut stream: ServiceStream| async move {
            let mut request = Vec::new();
            if stream.read_to_end(&mut request).await.is_ok() {
                let reply = format!("hello {peer}: {}", String::from_utf8_lossy(&request));
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        }))
}

/// Builds the echo Client: knows the Server's key and, in the direct shape, where to dial.
pub(crate) fn echo_client(
    identity: Identity,
    server_key: PeerKey,
    address: SocketAddr,
) -> Result<ClientBuilder, SdkError> {
    Ok(Client::builder(identity, server_key)
        .log_sink(|line: &str| eprintln!("{line}"))
        .server_address(address))
}

/// Starts a Server and a Client, sends `ping`, and returns the Server's reply.
pub async fn echo() -> Result<String, SdkError> {
    let server_identity = Identity::generate();
    let client_identity = Identity::generate();
    let client_key = PeerKey::of(&client_identity);

    let server = echo_server(server_identity, client_key)?
        .build()?
        .start()
        .await?;

    let client = echo_client(
        client_identity,
        server.key(),
        server
            .local_addr()
            .expect("a started Server has an address"),
    )?
    .build()?
    .start()
    .await?;

    let mut stream = client.connect().await?;
    stream.write_all(b"ping").await?;
    stream.shutdown().await?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await?;

    client.shutdown().await?;
    server.shutdown().await?;
    Ok(reply)
}

/// Builds the messenger Server: the inbound allowlist is the caller's — exactly the
/// supplied target keys, which is what makes this identity reachable — and binds loopback.
pub(crate) fn messenger_server(
    identity: Identity,
    targets: &[PeerTarget],
) -> Result<ServerBuilder, SdkError> {
    Ok(Server::builder(identity)
        .log_sink(|line: &str| eprintln!("{line}"))
        .allow(AllowList::new(targets.iter().map(|target| target.key()))?)
        .bind("127.0.0.1:0".parse().expect("a socket address"))
        .handler(|_peer: PeerKey, _stream: ServiceStream| async move {}))
}

/// Runs one messenger Peer: one `Server::builder(..).build()` and start,
/// N `connect` opens (one lazily started Client per distinct target), and one
/// joined stop. This example uses the Direct shape; a composed Peer accepts the
/// same Direct targets and its `resolve` looks a key's record up through its
/// own composed Server.
pub async fn messenger(targets: Vec<PeerTarget>) -> Result<(), SdkError> {
    let server = messenger_server(Identity::generate(), &targets)?.build()?;
    let peer = Peer::start(server).await?;

    // One open per supplied Direct destination; the same key reuses its Client.
    for target in targets {
        let _stream = peer.connect(target).await?;
    }

    peer.shutdown().await
}
