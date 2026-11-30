//! Release check of the UDP sockets of a closed endpoint (leaf FLAKE-ADDRINUSE).
//!
//! A case proves that `close()` released its sockets by binding the same addresses again. Another
//! case of the same test binary may take a freed ephemeral port in that gap, so a single bind can
//! fail with `AddrInUse` although the close did release. On Linux the sockets of the endpoint are
//! named by their inodes before the close: a failed bind while one of them is still open is a
//! failure of the close; a failed bind with all of them gone is an unrelated owner, waited for
//! within a bound. Elsewhere, and when the inodes cannot be read, the bind stays strict.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Longest wait for an unrelated owner of a freed port to let it go.
const FOREIGN_OWNER_WAIT: Duration = Duration::from_secs(5);

/// The inodes of the UDP sockets of this process that hold the ports of `addresses`; read before
/// the close. Empty where the table cannot be read.
pub(super) fn held_inodes(addresses: &[SocketAddr]) -> Vec<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut found = Vec::new();
        for (table, v4) in [("/proc/net/udp", true), ("/proc/net/udp6", false)] {
            let Ok(text) = std::fs::read_to_string(table) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let (Some(local), Some(inode)) = (fields.get(1), fields.get(9)) else {
                    continue;
                };
                let Some(port) = local
                    .rsplit(':')
                    .next()
                    .and_then(|hex| u16::from_str_radix(hex, 16).ok())
                else {
                    continue;
                };
                let wanted = addresses
                    .iter()
                    .any(|address| address.port() == port && address.is_ipv4() == v4);
                if let (true, Ok(inode)) = (wanted, inode.parse::<u64>()) {
                    if inode != 0 {
                        found.push(inode);
                    }
                }
            }
        }
        found
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = addresses;
        Vec::new()
    }
}

/// Those of `inodes` that are still open as sockets of this process.
fn still_open(inodes: &[u64]) -> Vec<u64> {
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
            return Vec::new();
        };
        let open: Vec<String> = entries
            .flatten()
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .map(|target| target.to_string_lossy().into_owned())
            .collect();
        inodes
            .iter()
            .copied()
            .filter(|inode| open.contains(&format!("socket:[{inode}]")))
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = inodes;
        Vec::new()
    }
}

/// Binds every address again. A bind that fails with `AddrInUse` is a failure unless `witness`
/// (from [`held_inodes`]) is known and none of its sockets is still open: then an unrelated owner
/// holds the port, and the bind is retried until it lets go or the wait ends.
pub(super) fn assert_released(addresses: &[SocketAddr], witness: &[u64]) {
    for &address in addresses {
        match UdpSocket::bind(address) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::AddrInUse && !witness.is_empty() => {
                let open = still_open(witness);
                assert!(
                    open.is_empty(),
                    "the closed endpoint still holds the sockets {open:?} (AddrInUse at {address})"
                );
                let deadline = Instant::now() + FOREIGN_OWNER_WAIT;
                loop {
                    match UdpSocket::bind(address) {
                        Ok(_) => break,
                        Err(error)
                            if error.kind() == ErrorKind::AddrInUse
                                && Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(error) => panic!(
                            "{address} stays in use after the close released its sockets: {error}"
                        ),
                    }
                }
            }
            Err(error) => panic!("rebind of {address} after the close failed: {error}"),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn bound() -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        (socket, address)
    }

    #[test]
    fn a_port_taken_by_an_unrelated_owner_after_the_close_is_waited_for() {
        let (own, address) = bound();
        let witness = held_inodes(&[address]);
        assert!(!witness.is_empty(), "the socket is listed in the udp table");
        drop(own);
        let foreign = UdpSocket::bind(address).unwrap();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(foreign);
        });
        assert_released(&[address], &witness);
        holder.join().unwrap();
    }

    #[test]
    #[should_panic(expected = "still holds the sockets")]
    fn a_socket_of_the_endpoint_that_is_still_open_fails_the_check() {
        let (_own, address) = bound();
        let witness = held_inodes(&[address]);
        assert_released(&[address], &witness);
    }

    #[test]
    fn a_released_port_binds_at_once() {
        let (own, address) = bound();
        let witness = held_inodes(&[address]);
        drop(own);
        assert_released(&[address], &witness);
    }
}
