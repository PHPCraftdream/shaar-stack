#![forbid(unsafe_code)]
//! Public network example. Yggdrasil may write directly to stderr outside the SDK sink.

use std::error::Error;
use std::time::Duration;

use shaar::{Client, Network, PeerKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Configure public discovery using only the Server key supplied on the command line.
pub(crate) fn builder(
    identity: shaar::Identity,
    server: &str,
) -> Result<shaar::ClientBuilder, Box<dyn Error>> {
    Ok(Client::builder(identity, server.parse()?)
        .log_sink(|line: &str| eprintln!("{line}"))
        .network(Network::Public))
}

/// Close the request side before reading and validating the four-byte echo.
pub(crate) async fn ping<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
) -> Result<(), Box<dyn Error>> {
    stream.write_all(b"ping").await?;
    stream.shutdown().await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    if &reply != b"ping" {
        return Err("the reply differs".into());
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let identity = shaar::Identity::load_or_create("client.key").await?;
    println!("client key: {}", PeerKey::of(&identity));
    let Some(server) = std::env::args().nth(1) else {
        return Ok(());
    };
    let client = builder(identity, &server)?.build()?.start().await?;
    exchange(client).await
}

/// Limit the exchange to 60 seconds and await shutdown even on error or timeout.
pub(crate) async fn exchange(client: shaar::RunningClient) -> Result<(), Box<dyn Error>> {
    let exchange = tokio::time::timeout(Duration::from_secs(60), async {
        let opened = client.connect_with_path().await?;
        println!("path: {}", opened.path().as_str());
        ping(opened).await
    })
    .await;
    client.shutdown().await?;
    exchange?
}
