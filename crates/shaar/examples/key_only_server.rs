#![forbid(unsafe_code)]
//! Public network example. Yggdrasil may write directly to stderr outside the SDK sink.

use std::error::Error;
use std::io::Read;

use shaar::config::PublishAddress;
use shaar::{AllowList, Identity, Network, PeerKey, Server, ServiceStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Echo one four-byte request, then close the reply side of the stream.
pub(crate) async fn echo<S: AsyncRead + AsyncWrite + Unpin>(_: PeerKey, mut stream: S) {
    let mut request = [0; 4];
    if stream.read_exact(&mut request).await.is_err() {
        return;
    }
    if stream.write_all(&request).await.is_ok() {
        let _ = stream.shutdown().await;
    }
}

/// Publish the address in plain text and admit only the supplied Client.
pub(crate) fn builder(
    identity: Identity,
    client: PeerKey,
) -> Result<shaar::ServerBuilder, Box<dyn Error>> {
    Ok(Server::builder(identity)
        .log_sink(|line: &str| eprintln!("{line}"))
        .allow(AllowList::new([client])?)
        .network(Network::Public)
        .publish_address(PublishAddress::Plain)
        .handler(echo::<ServiceStream>))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let client: PeerKey = std::env::args()
        .nth(1)
        .ok_or("pass the Client's key")?
        .parse()?;
    let identity = Identity::load_or_create("server.key").await?;
    let server = builder(identity, client)?.build()?;
    println!("server key: {}", server.key());
    let server = server.start().await?;
    serve(server, async {
        tokio::task::spawn_blocking(|| std::io::stdin().read_exact(&mut [0])).await??;
        Ok(())
    })
    .await
}

/// Poll `stop` only after resuming and await shutdown even if either step fails.
pub(crate) async fn serve(
    server: shaar::RunningServer,
    stop: impl std::future::Future<Output = Result<(), Box<dyn Error>>>,
) -> Result<(), Box<dyn Error>> {
    let serving = async {
        server.control().resume().await?;
        println!("published; press Enter to stop");
        stop.await
    }
    .await;
    server.shutdown().await?;
    serving
}
