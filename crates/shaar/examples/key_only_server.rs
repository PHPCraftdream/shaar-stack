#![forbid(unsafe_code)]
//! Public network example. Yggdrasil may write directly to stderr outside the SDK sink.

use std::error::Error;
use std::io::Read;

use shaar::config::PublishAddress;
use shaar::{AllowList, Identity, Network, PeerKey, Server, ServiceStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let client: PeerKey = std::env::args()
        .nth(1)
        .ok_or("pass the Client's key")?
        .parse()?;
    let identity = Identity::load_or_create("server.key").await?;
    let server = Server::builder(identity)
        .log_sink(|line: &str| eprintln!("{line}"))
        .allow(AllowList::new([client])?)
        .network(Network::Public)
        .publish_address(PublishAddress::Plain)
        .handler(|_: PeerKey, mut stream: ServiceStream| async move {
            let mut request = [0; 4];
            if stream.read_exact(&mut request).await.is_err() {
                return;
            }
            if stream.write_all(&request).await.is_ok() {
                let _ = stream.shutdown().await;
            }
        })
        .build()?;
    println!("server key: {}", server.key());
    let server = server.start().await?;
    let serving = async {
        server.control().resume().await?;
        println!("published; press Enter to stop");
        tokio::task::spawn_blocking(|| std::io::stdin().read_exact(&mut [0])).await??;
        Ok::<(), Box<dyn Error>>(())
    }
    .await;
    server.shutdown().await?;
    serving
}
