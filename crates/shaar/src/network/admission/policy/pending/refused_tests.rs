//! A handshake that was completed and then refused is counted until its connection is gone.

use std::collections::VecDeque;

use tokio::time::Instant;

use super::*;
use crate::network::KeyAccess;

/// One way of a slow path. The round trip keeps a closing connection for seconds, so what a
/// case reads after a refusal does not race with its end.
const DELAY: Duration = Duration::from_millis(250);
/// Above the longest time that the engine keeps a closing connection.
const GONE: Duration = Duration::from_secs(10);

/// An address in front of `server` that forwards both ways after [`DELAY`], in order.
async fn slow_path(server: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let near = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = near.local_addr().unwrap();
    let forward = tokio::spawn(async move {
        let mut packet = [0u8; 2048];
        let mut client = None;
        let mut under_way = VecDeque::<(Instant, SocketAddr, Vec<u8>)>::new();
        loop {
            let next = under_way.front().map_or_else(Instant::now, |sent| sent.0);
            tokio::select! {
                () = tokio::time::sleep_until(next), if !under_way.is_empty() => {
                    if let Some((_, target, datagram)) = under_way.pop_front() {
                        let _ = near.send_to(&datagram, target).await;
                    }
                }
                received = near.recv_from(&mut packet) => {
                    // A closed peer socket is reported here on Windows; the path stays.
                    let Ok((size, from)) = received else { continue };
                    let target = if from == server {
                        client
                    } else {
                        client = Some(from);
                        Some(server)
                    };
                    let Some(target) = target else { continue };
                    under_way.push_back((Instant::now() + DELAY, target, packet[..size].to_vec()));
                }
            }
        }
    });
    (address, forward)
}

async fn all_places_free(server: &mut Endpoint) {
    tokio::time::timeout(GONE, async {
        while server.pending.len() > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("a refused connection ends and frees its place");
    assert!(server.pending.held.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn every_refused_key_keeps_its_place_until_its_connection_is_gone() {
    const UNKNOWN: u16 = 120;
    const REFUSED: u16 = 121;
    const PAUSED: u16 = 122;
    tokio::time::timeout(Duration::from_secs(60), async {
        let listed = [key(REFUSED), key(PAUSED)];
        let mut server = bind(SERVER, &listed, CAP).await;
        server
            .allowlist
            .set_access(key(REFUSED), KeyAccess::Refused)
            .unwrap();
        server.allowlist.pause(key(PAUSED)).unwrap();
        for seed in [UNKNOWN, REFUSED, PAUSED] {
            let client = bind(seed, &[], 1).await;
            let (through, path) = slow_path(server.local_addr()).await;
            let (accepted, _dialed) =
                tokio::join!(server.accept_any(), client.connect(key(SERVER), through));
            assert!(
                matches!(accepted, Err(NetworkError::AccessDenied)),
                "{seed}: a refused key"
            );
            assert_eq!(server.pending.len(), 1, "{seed}: the place is counted");
            assert_eq!(server.pending.held.len(), 1, "{seed}: so is its source");
            all_places_free(&mut server).await;
            client.close().await;
            path.abort();
        }
        server.close().await;
    })
    .await
    .expect("refused keys deadline");
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_peers_of_one_source_leave_places_to_the_others() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut server = bind(SERVER, &[key(ALLOWED)], CAP).await;
        let address = server.local_addr();
        let mut paths = Vec::new();
        let mut dials = tokio::task::JoinSet::new();
        for seed in 130..134 {
            let client = bind(seed, &[], 1).await;
            let (through, path) = slow_path(address).await;
            paths.push(path);
            dials.spawn(async move {
                // Kept: a session dropped at once would close beside the end of its handshake, and
                // the Server would see a broken handshake instead of a key to refuse.
                let dialed = client.connect(key(SERVER), through).await;
                (client, dialed)
            });
        }
        for _ in 0..CAP / 2 {
            let refused = server.accept_any().await.err();
            assert_eq!(refused, Some(NetworkError::AccessDenied));
        }
        assert_eq!(server.pending.len(), CAP / 2);
        assert_eq!(server.pending.held.len(), CAP / 2);

        // The source has more than its share: it proves itself and is refused.
        let more = bind(135, &[], 1).await;
        let refused = tokio::select! {
            dialed = more.connect(key(SERVER), address) => dialed.is_err(),
            accepted = server.accept_any() => {
                panic!("one more handshake was served: {:?}", accepted.err())
            }
        };
        assert!(refused, "no further place for this source");

        // An allowed key from another source comes in meanwhile.
        let other = Endpoint::bind(
            &identity(ALLOWED),
            "127.0.0.2:0".parse().unwrap(),
            Allowlist::default(),
            Limits::new(1).unwrap(),
        )
        .await
        .expect("bind the other source");
        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(server.accept(), other.connect(key(SERVER), address))
        })
        .await
        .expect("the allowed key is not kept waiting");
        accepted.expect("admitted").close();
        connected.expect("connected").close();
        other.close().await;

        // And from the first source as soon as its refused connections are gone.
        all_places_free(&mut server).await;
        let client = bind(ALLOWED, &[], 1).await;
        let (accepted, connected) =
            tokio::join!(server.accept(), client.connect(key(SERVER), address));
        accepted.expect("admitted again").close();
        connected.expect("connected again").close();
        paths.into_iter().for_each(|path| path.abort());
        server.close().await;
    })
    .await
    .expect("refused source deadline");
}
