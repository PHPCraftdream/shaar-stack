#![forbid(unsafe_code)]

use std::error::Error;
use std::io;
use std::sync::{Arc, Mutex};

use shaar::identity::Identity;
use shaar::{AllowList, Client, Network, PeerKey, Server, ServiceStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let server_identity = Identity::generate();
    let client_identity = Identity::generate();
    let server_key = PeerKey::of(&server_identity);
    let client_key = PeerKey::of(&client_identity);

    let server_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let server_capture = server_lines.clone();
    let server = Server::builder(server_identity)
        .allow(AllowList::new([client_key])?)
        .bind("127.0.0.1:0".parse()?)
        .network(Network::Direct)
        .log_sink(move |line: &str| server_capture.lock().unwrap().push(line.to_owned()))
        .handler(move |peer: PeerKey, mut stream: ServiceStream| async move {
            if peer != client_key {
                eprintln!("SDK_CONSUMER_PEER_MISMATCH: handler saw unexpected peer; refusing echo");
                let _ = stream.shutdown().await;
                return;
            }
            let mut request = Vec::new();
            if stream.read_to_end(&mut request).await.is_ok()
                && stream.write_all(&request).await.is_ok()
            {
                let _ = stream.shutdown().await;
            }
        })
        .build()?
        .start()
        .await?;

    let client_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let client_capture = client_lines.clone();
    let client = match async {
        Client::builder(client_identity, server_key)
            .server_address(server.local_addr().ok_or_else(|| {
                io::Error::other("started direct Server did not expose its loopback address")
            })?)
            .network(Network::Direct)
            .log_sink(move |line: &str| client_capture.lock().unwrap().push(line.to_owned()))
            .build()?
            .start()
            .await
    }
    .await
    {
        Ok(client) => client,
        Err(error) => {
            server.shutdown().await?;
            return Err(error.into());
        }
    };

    let exchange = async {
        let expected: Vec<u8> = (0..=255u8).cycle().take(300_000).collect();
        let mut stream = client.connect().await?;
        stream.write_all(&expected).await?;
        stream.shutdown().await?;
        let mut actual = Vec::new();
        stream.read_to_end(&mut actual).await?;

        if actual != expected {
            let mismatch = expected
                .iter()
                .zip(&actual)
                .position(|(left, right)| left != right)
                .unwrap_or(expected.len().min(actual.len()));
            return Err(io::Error::other(format!(
                "exact binary response mismatch at byte {mismatch}: expected {} bytes, received {}",
                expected.len(),
                actual.len()
            ))
            .into());
        }
        println!(
            "SDK_CONSUMER_DIRECT_OK: exchanged {} exact binary bytes",
            actual.len()
        );
        Ok::<(), Box<dyn Error>>(())
    }
    .await;

    let client_shutdown = client.shutdown().await;
    let server_shutdown = server.shutdown().await;
    exchange?;
    client_shutdown?;
    server_shutdown?;
    assert!(
        server_lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("shaar: serve ended"))
    );
    assert!(
        !client_lines
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("shaar: serve ended"))
    );
    Ok(())
}
