#![forbid(unsafe_code)]
#![cfg(any(windows, target_os = "linux", target_os = "android"))]
// Real-router TTL-exceeded responses remain the privileged TRACE-2 namespace fixture.

#[cfg(any(target_os = "linux", target_os = "android"))]
use shaar_platform::trace::MAX_WAIT;
use shaar_platform::trace::{HopReply, probe_hop};
use std::io::ErrorKind;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::net::UdpSocket;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::time::Instant;

fn loopback(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port)
}

/// Bind a throwaway UDP socket on loopback, read its port, then drop it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn closed_loopback_port() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind loopback UDP socket");
    let addr = socket.local_addr().expect("local address");
    drop(socket);
    addr.port()
}

#[test]
fn ttl_zero_returns_invalid_input() {
    let reply = probe_hop(loopback(9), 0, Duration::from_millis(500));
    assert_eq!(reply, HopReply::Failed(ErrorKind::InvalidInput));
}

#[test]
fn loopback_reached() {
    #[cfg(windows)]
    {
        let reply = probe_hop(loopback(0), 64, Duration::from_millis(500));
        assert_eq!(reply, HopReply::Reached(Ipv4Addr::new(127, 0, 0, 1)));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let port = closed_loopback_port();
        let reply = probe_hop(loopback(port), 64, Duration::from_millis(500));
        assert_eq!(reply, HopReply::Reached(Ipv4Addr::new(127, 0, 0, 1)));
    }
}

/// Clamp check, Linux/Android only: the bound socket stays alive and unread,
/// so no ICMP error or datagram can arrive before the deadline, and the
/// probe must go silent exactly at `MAX_WAIT` (60 s requested, clamped).
/// On Windows loopback echo answers immediately, so the clamp cannot be
/// observed this way; the test is omitted there.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn wait_is_clamped_to_max_wait() {
    let _socket = UdpSocket::bind("127.0.0.1:0").expect("bind loopback UDP socket");
    let port = _socket.local_addr().expect("local address").port();
    let start = Instant::now();
    let reply = probe_hop(loopback(port), 64, Duration::from_secs(60));
    let elapsed = start.elapsed();
    assert_eq!(reply, HopReply::Silent);
    assert!(MAX_WAIT <= elapsed);
    assert!(elapsed < MAX_WAIT + Duration::from_secs(2));
}

/// TTL 1 still reaches loopback: the loopback route does not decrement TTL
/// and the closed port makes the kernel emit the port-unreachable reply.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn ttl_one_reaches_loopback() {
    let port = closed_loopback_port();
    let reply = probe_hop(loopback(port), 1, Duration::from_millis(500));
    assert_eq!(reply, HopReply::Reached(Ipv4Addr::new(127, 0, 0, 1)));
}
