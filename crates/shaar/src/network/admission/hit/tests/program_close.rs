//! The close that the program asks for on a punched session reaches the peer with its reason,
//! and never keeps a second endpoint on a socket that a resume took over.

use super::handover::HitSink;
use super::*;
use crate::network::HitDirection;

/// The two sessions of one real hit over loopback, `(client, server)`.
pub(crate) async fn hit_pair(client: &Identity, server: &Identity) -> (Session, Session) {
    let key = |identity: &Identity| identity.transport_key().public();
    let sink = |own: &Identity, peer: &Identity| {
        HitSink::channel(handover::Handover::new(
            own,
            &[key(peer)],
            Limits::new(2).expect("limits build"),
            AdmissionSlots::of(2),
        ))
    };
    let socket = || async {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a socket");
        let Ok(std::net::SocketAddr::V4(address)) = socket.local_addr() else {
            unreachable!("bound to an IPv4 address");
        };
        (socket, address)
    };
    let (client_sink, mut dialed) = sink(client, server);
    let (server_sink, mut accepted) = sink(server, client);
    let (client_socket, client_address) = socket().await;
    let (server_socket, server_address) = socket().await;
    let (client_done, server_done) = tokio::join!(
        client_sink.deliver(
            client_socket,
            server_address,
            HitDirection::Dial(key(server))
        ),
        server_sink.deliver(
            server_socket,
            client_address,
            HitDirection::AcceptExpected(key(client)),
        ),
    );
    assert!(client_done && server_done, "the hit handshake completes");
    (
        dialed.recv().await.expect("the dialed session"),
        accepted.recv().await.expect("the accepted session"),
    )
}

/// The reason that the peer of a closed session got, well before the idle timeout of 5 s.
pub(crate) async fn told(peer: &Session) -> Vec<u8> {
    let closed = tokio::time::timeout(Duration::from_secs(3), peer.connection.closed())
        .await
        .expect("the peer hears the close and does not wait for its idle timeout");
    match closed {
        iroh::endpoint::ConnectionError::ApplicationClosed(close) => close.reason.to_vec(),
        other => panic!("no application close: {other:?}"),
    }
}

fn identities(tag: u8) -> (Identity, Identity) {
    (
        Identity::from_seed([tag; 32]),
        Identity::from_seed([tag + 1; 32]),
    )
}

/// Turns red if the end of a session that the program closed takes the socket away first.
#[tokio::test]
async fn a_punched_session_that_the_program_closed_tells_its_reason() {
    let (client, server) = identities(0xA0);
    let (dialed, accepted) = hit_pair(&client, &server).await;
    let socket = Arc::downgrade(&dialed.hit_resume().expect("a hit session").socket);
    dialed.close_handle().close(VarInt::from_u32(0), b"goodbye");
    drop(dialed);
    assert_eq!(told(&accepted).await, b"goodbye");
    tokio::time::timeout(Duration::from_secs(5), async {
        while socket.strong_count() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the socket is released after the close");
}

/// Turns red if a close that comes after a loss keeps the old endpoint on the socket that the
/// resume has taken over.
#[tokio::test]
async fn a_close_after_the_loss_leaves_the_socket_to_the_resume_at_once() {
    let (client, server) = identities(0xA2);
    let (dialed, _accepted) = hit_pair(&client, &server).await;
    let kept = dialed.hit_resume().expect("a hit session");
    dialed.leave_socket();
    dialed.close_handle().close(VarInt::from_u32(0), b"late");
    let handle = dialed.owner.as_ref().expect("a hit session").handle.clone();
    drop(dialed);
    assert!(!handle.is_attached(), "detached before anything yields");
    drop(kept);
}
