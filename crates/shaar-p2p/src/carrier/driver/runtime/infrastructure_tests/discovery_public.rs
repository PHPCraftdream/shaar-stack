use super::*;

/// The exact public diagnostics path the example's public mode uses, against
/// an owned loopback seed and a canary listener: one `CarrierHandle::
/// collect_referrals` call through the spawned public run task, budget hooks
/// around the call, and zero connections or events at the canary.
///  - collection success is gated on the seed's Kademlia query completing,
///    so a collection that returns proves the owned seed answered FIND_NODE;
///    the single DNS lookup below is the seed-root translation for that one
///    connection, and anything beyond it means extra lookups slipped in.
///  - the canary oracle is partial by construction: the only referred peer
///    advertises a loopback address, which the production referral validator
///    rejects, so `canary_panic` would fire on any dial regression that
///    ignores the validator, while a validator-respecting regression is
///    caught by the empty-collection assertion below (not by the canary).
///    Proving the non-vacuous public-referral case needs a test-only
///    transport rewrite outside this module's file scope.
#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_collection_public_api_loopback_fixture_reports_zero_canary_traffic() {
    timeout(Duration::from_secs(40), async {
        use crate::carrier::driver::relay_measure_budget::Budget;
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let mut canary = MetadataServer::new().await;
        let seed_root = root(seed.peer, seed.address.port());
        seed.swarm.remove_external_address(&multiaddr(seed.address));
        let (carrier, handle, _incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        seed.swarm
            .behaviour_mut()
            .kad
            .add_address(&canary.peer, multiaddr(canary.address));
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let mut runner = tokio::spawn(carrier.run(async move {
            let _ = stop_rx.await;
        }));
        let mut budget = Budget::new(std::time::Instant::now());
        budget.charge_deadline().expect("stage window is open");
        timeout(DEADLINE, async {
            while handle.listening.borrow().is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        // Listener readiness precedes every charge and the single dial, and
        // the observed endpoint is loopback in this isolated test-only path.
        let ready = timeout(DEADLINE, handle.local_addr())
            .await
            .expect("listener ready")
            .expect("published listener");
        assert!(ready.ip().is_loopback());
        budget.charge_deadline().expect("pre-collection boundary");
        budget.charge_dial().expect("one-shot logical dial charge");
        budget
            .charge_find_node()
            .expect("one-shot logical FIND_NODE charge");
        let collected = {
            let collecting_handle = handle.clone();
            let collecting = collecting_handle.collect_referrals();
            tokio::pin!(collecting);
            tokio::time::timeout(budget.remaining().min(Duration::from_secs(20)), async {
                loop {
                    tokio::select! {
                        collected = &mut collecting => break collected,
                        event = canary.swarm.select_next_some() => {
                            canary_panic(&format!("{event:?}"))
                        },
                        _ = seed.swarm.select_next_some() => {},
                    }
                }
            })
            .await
            .expect("collection inside the budget window")
            .expect("collection succeeded")
        };
        // The canary advertises only its loopback address, the seed and the
        // carrier itself are excluded, and no other peers exist: collection
        // must come back empty, not merely "small and public".
        assert!(collected.is_empty(), "loopback referral filtered");
        assert!(
            collected.iter().all(|(peer, _)| *peer != seed.peer),
            "seed endpoint excluded"
        );
        assert!(
            collected.iter().all(|(peer, _)| *peer != handle.peer_id()),
            "self excluded"
        );
        let receipt = budget.receipt();
        assert!(receipt.dial_charged && receipt.find_node_charged);
        drop(handle);
        let _ = stop_tx.send(());
        timeout(DEADLINE, &mut runner)
            .await
            .expect("carrier close inside the deadline")
            .expect("carrier task joined")
            .expect("carrier stopped cleanly");
        seed.shutdown().await;
        canary.shutdown().await;
        assert_eq!(
            dns.shutdown().await,
            1,
            "exactly one seed DNS resolution and no further lookups"
        );
    })
    .await
    .unwrap();
}

/// The non-vacuous public-referral canary on the ordinary discovery path
/// (`Command::Discover`, the exact operation `CarrierHandle::discover_relays`
/// submits): the seed advertises the canary at a canonical public numeric pin
/// (`/ip4/8.8.8.8/tcp/<port>/p2p/<peer>`) while the canary actually listens on
/// loopback. The test-only numeric-transport rewrite in `Guard::dial` must
/// route the candidate's real TCP dial to the loopback canary listener, so at
/// least one accepted connection at the canary — observed before the
/// intentional Noise identity mismatch fails the upgrade — proves genuine
/// acceptance by the canary socket. The armed fixture closes the ordinary
/// `permitted` path, so the public endpoint can never be dialed directly, and
/// every `SwarmEvent::Behaviour(Dial)` is inspected before `source.core.event`:
/// only the seed or the canary may be targeted, and the canary identity must
/// never authenticate.
#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_public_referral_numeric_candidate_dials_loopback_canary() {
    timeout(Duration::from_secs(40), async {
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let mut canary = MetadataServer::new().await;
        let seed_root = root(seed.peer, seed.address.port());
        seed.swarm.remove_external_address(&multiaddr(seed.address));
        let (mut source, handle, _incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        source.core.discovery_witnesses = [
            Some((seed.peer, seed.address)),
            Some((canary.peer, canary.address)),
            None,
            None,
        ];
        let pin: libp2p::Multiaddr = format!(
            "/ip4/8.8.8.8/tcp/{}/p2p/{}",
            canary.address.port(),
            canary.peer
        )
        .parse()
        .unwrap();
        seed.swarm
            .behaviour_mut()
            .kad
            .add_address(&canary.peer, pin);
        let (reply, mut result) = oneshot::channel();
        source.core.command(Command::Discover(reply));
        let deadline = source.core.discovery_deadline().unwrap();
        let mut accepts = 0usize;
        let mut accepted_loopback = None;
        let _relays = loop {
            source.core.discovery_tick(Instant::now());
            tokio::select! {
                discovered = &mut result => break discovered.unwrap().unwrap(),
                event = source.core.swarm.select_next_some() => {
                    if let SwarmEvent::Behaviour(BehaviourEvent::Dial(options)) = &event {
                        let target = options.get_peer_id();
                        assert!(
                            target == Some(seed.peer) || target == Some(canary.peer),
                            "unexpected dial target {target:?} before source.core.event"
                        );
                    }
                    if let SwarmEvent::ConnectionEstablished { peer_id, .. } = &event
                        && *peer_id == canary.peer
                    {
                        panic!("canary Noise identity must never authenticate: {peer_id}")
                    }
                    source.core.event(event).unwrap();
                },
                _ = seed.swarm.select_next_some() => {},
                event = canary.swarm.select_next_some() => {
                    if let SwarmEvent::IncomingConnection { send_back_addr, .. } = event {
                        accepts += 1;
                        accepted_loopback = Some(send_back_addr);
                    }
                },
                _ = tokio::time::sleep_until(deadline) => {
                    panic!("public referral discovery deadline")
                },
            }
        };
        // The candidate's Noise identity intentionally differs from the canary
        // key, so the referral cannot authenticate; TCP acceptance itself is the
        // oracle. Drain briefly in case the reply raced the accept event.
        if accepts == 0 {
            timeout(Duration::from_secs(5), async {
                while accepts == 0 {
                    if let SwarmEvent::IncomingConnection { send_back_addr, .. } =
                        canary.swarm.select_next_some().await
                    {
                        accepts += 1;
                        accepted_loopback = Some(send_back_addr);
                    }
                }
            })
            .await
            .expect("no accepted candidate TCP connection at the loopback canary");
        }
        assert!(accepts >= 1, "routed candidate accepted at the canary");
        assert!(
            accepted_loopback.is_some_and(|address| matches!(
                address.iter().next(),
                Some(libp2p::multiaddr::Protocol::Ip4(ip)) if ip.is_loopback()
            )),
            "accepted candidate connection arrived over loopback"
        );
        assert!(source.core.discovery_operation.is_none());
        assert!(handle.links().borrow().is_empty());
        shutdown(source, &handle).await;
        seed.shutdown().await;
        canary.shutdown().await;
        assert_eq!(
            dns.shutdown().await,
            1,
            "one seed DNS resolution; the candidate dial is numeric, never DNS"
        );
    })
    .await
    .unwrap();
}
