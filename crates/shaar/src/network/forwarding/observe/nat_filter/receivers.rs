//! Receivers of the sweep cases: loopback sockets that hold a run of ports, and a read that takes
//! only what the listening socket sent.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::parse;

/// `count` loopback sockets on consecutive ports. Holding the whole run means no other socket of
/// the test process can sit inside a sweep over it, so the sweep cannot disturb another test.
pub(super) async fn consecutive_receivers(count: u16) -> Vec<(UdpSocket, u16)> {
    for _ in 0..200 {
        let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("socket");
        let port = first.local_addr().expect("address").port();
        let mut run = vec![(first, port)];
        for offset in 1..count {
            let Some(next) = port.checked_add(offset) else {
                break;
            };
            match UdpSocket::bind((Ipv4Addr::LOCALHOST, next)).await {
                Ok(socket) => run.push((socket, next)),
                Err(_) => break,
            }
        }
        if run.len() == usize::from(count) {
            return run;
        }
    }
    panic!("no run of {count} consecutive free ports");
}

/// The next datagram that the socket on port `local` sent to `receiver`, or `None` after `wait`.
/// The loopback ports of the tests that run in parallel are shared, so a socket of another test
/// may reach a port that this test holds (CI run 46569055155: a datagram from a port that was not
/// the listener's); such datagrams are skipped and named in `strays`, which a failure prints.
pub(super) async fn next_from(
    receiver: &UdpSocket,
    local: u16,
    wait: Duration,
    strays: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let end = Instant::now() + wait;
    let mut buffer = [0_u8; 64];
    loop {
        let (length, from) = tokio::time::timeout_at(end, receiver.recv_from(&mut buffer))
            .await
            .ok()?
            .expect("received");
        if from.port() == local {
            return Some(buffer[..length].to_vec());
        }
        strays.push(format!("{from} {:?}", parse(&buffer[..length])));
    }
}
