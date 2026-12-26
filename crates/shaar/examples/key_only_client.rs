#![forbid(unsafe_code)]
//! Public network example. Yggdrasil may write directly to stderr outside the SDK sink.

use std::error::Error;
use std::time::Duration;

use shaar::{Client, Network, PeerKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let identity = shaar::Identity::load_or_create("client.key").await?;
    println!("client key: {}", PeerKey::of(&identity));
    let Some(server) = std::env::args().nth(1) else {
        return Ok(());
    };
    let client = Client::builder(identity, server.parse()?)
        .log_sink(|line: &str| eprintln!("{line}"))
        .network(Network::Public)
        .build()?
        .start()
        .await?;

    let exchange = tokio::time::timeout(Duration::from_secs(60), async {
        let mut opened = client.connect_with_path().await?;
        println!("path: {}", opened.path().as_str());
        opened.write_all(b"ping").await?;
        opened.shutdown().await?;
        let mut reply = [0; 4];
        opened.read_exact(&mut reply).await?;
        if &reply != b"ping" {
            return Err("the reply differs".into());
        }
        Ok::<(), Box<dyn Error>>(())
    })
    .await;
    client.shutdown().await?;
    exchange?
}
