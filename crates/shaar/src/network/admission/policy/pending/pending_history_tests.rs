//! The answer history of a live endpoint: bounded, ring-shaped and answering a lookup.

use super::*;

/// A Wide two-byte test seed: unique identities under one `F3` family tag.
fn wide(tag: u8) -> Identity {
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&[0xF3, tag]);
    Identity::from_seed(bytes)
}

fn wide_key(tag: u8) -> PeerKey {
    PeerKey::of(&wide(tag))
}

async fn bind_wide(tag: u8, allowed: &[PeerKey], sessions: usize) -> Endpoint {
    Endpoint::bind(
        &wide(tag),
        "127.0.0.1:0".parse().unwrap(),
        Allowlist::new(allowed).unwrap(),
        Limits::new(sessions).unwrap(),
    )
    .await
    .expect("bind SDK endpoint")
}

/// Observation only, on the real accept path: with the endpoint's single
/// session slot held by an actual `try_admit` of the same module, ordinary
/// capacity refusals of unique legitimate dials — each a real dial through
/// the production client over its own relay, cut to its one first datagram —
/// leave a bounded, ring-shaped answer history in the production pending
/// object that a lookup answers. No packets are crafted and no production
/// code is touched — the child test module reads the private state of its
/// own module.
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_history_of_a_real_endpoint_stays_bounded_and_lookupable() {
    tokio::time::timeout(Duration::from_secs(120), async {
        assert_eq!(Answered::KEPT, 64);
        // One real client identity per dial, all under the same Wide `F3`
        // family; a reused endpoint against the same synthetic remote could
        // trip the outstanding-connection cap, so each dial binds fresh.
        let client_keys: Vec<PeerKey> = (0..=Answered::KEPT)
            .map(|round| wide_key(0x02 + round as u8))
            .collect();
        let mut server = bind_wide(0x01, &client_keys, 1).await;
        let address = server.local_addr();

        // Hold the endpoint's single session slot by its real admission pool.
        let held_slot = server.slots.try_admit().expect("the only slot is free");

        let mut seen: Vec<[u8; 21]> = Vec::new();
        for round in 0..=Answered::KEPT {
            // One genuine dial through the production client, over its own
            // relay; wait for the first legitimate packet of the flight.
            let client = bind_wide(0x02 + round as u8, &[], 1).await;
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut attempt = Box::pin(client.connect(wide_key(0x01), relay.local_addr().unwrap()));
            let mut packet = [0u8; 2048];
            let (size, from) = tokio::select! {
                result = &mut attempt => {
                    panic!("a dial never completes against a silent server: {result:?}")
                }
                received = relay.recv_from(&mut packet) => received.unwrap(),
            };
            assert_ne!(from, address, "the server answered before any request");
            drop(attempt);
            // Send that one datagram once; never forward any response back.
            relay.send_to(&packet[..size], address).await.unwrap();
            let refused: Result<Session, NetworkError> = server.accept().await;
            assert!(
                matches!(refused, Err(NetworkError::Capacity)),
                "the held slot refuses the dial"
            );

            // The freshly recorded answer sits at the position `next` passed.
            let answered = &server.pending.answered;
            let slot = (answered.next + Answered::KEPT - 1) % Answered::KEPT;
            let (id, answer) = answered.last[slot].expect("the refusal was recorded");
            assert_eq!(answer, Answer::Refused);
            assert_eq!(
                slot,
                round % Answered::KEPT,
                "one answer per dial, in order"
            );
            assert!(!seen.contains(&id), "every dial carries its own attempt id");
            seen.push(id);
            if round + 1 == Answered::KEPT {
                // The ring is full and has not rolled over yet: the very
                // first answer is still retained.
                assert_eq!(answered.last[0].map(|(kept, _)| kept), Some(seen[0]));
            }
            drop(relay);
            client.close().await;
        }
        assert_eq!(seen.len(), Answered::KEPT + 1);

        // The last answer rolled over the oldest one: it is forgotten, ...
        let answered = &server.pending.answered;
        assert_eq!(
            answered.covers(seen[0], false),
            None,
            "the oldest rolled over"
        );
        // ... while its next-oldest neighbor and the newest stay lookupable.
        assert_eq!(answered.covers(seen[1], false), Some(Answer::Refused));
        assert_eq!(
            answered.covers(seen[Answered::KEPT], false),
            Some(Answer::Refused)
        );

        drop(held_slot);
        server.close().await;
    })
    .await
    .expect("answer-history deadline");
}
