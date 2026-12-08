use super::*;
use crate::discovery::Referral;

#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_queries_owned_seed_and_authenticates_referred_hop_without_app_authority()
{
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let mut relay = MetadataServer::new().await;
        seed.swarm.remove_external_address(&multiaddr(seed.address));
        let seed_root = root(seed.peer, seed.address.port());
        let relay_root = root(relay.peer, relay.address.port());
        seed.swarm
            .behaviour_mut()
            .kad
            .add_address(&relay.peer, relay_root);
        let (mut source, handle, mut incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        source.core.discovery_witnesses = [
            Some((seed.peer, seed.address)),
            Some((relay.peer, relay.address)),
            None,
            None,
        ];
        let (reply, mut result) = oneshot::channel();
        source.core.command(Command::Discover(reply));
        let deadline = source.core.discovery_deadline().unwrap();
        let (overlap, rejected) = oneshot::channel();
        source.core.command(Command::Discover(overlap));
        assert_eq!(
            rejected.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let mut referred_connection = None;
        let candidates = loop {
            source.core.discovery_tick(Instant::now());
            tokio::select! {
                result = &mut result => break result.unwrap().unwrap(),
                event = source.core.swarm.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { peer_id, connection_id, .. } = &event
                        && *peer_id == relay.peer
                    {
                        referred_connection = Some(*connection_id);
                    }
                    source.core.event(event).unwrap();
                },
                _ = seed.swarm.select_next_some() => {},
                _ = relay.swarm.select_next_some() => {},
                _ = tokio::time::sleep_until(deadline) => {
                    panic!("owned referral discovery deadline")
                },
            }
        };
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].peer_id(), relay.peer);
        let connection =
            referred_connection.expect("candidate was not authenticated over a real connection");
        let entry = source.core.infrastructure.entries.get(&connection).unwrap();
        assert_eq!(candidates[0].key, entry.key);
        assert_eq!(
            entry.deadline, deadline,
            "REFERRED_DIAL_RESET_OPERATION_DEADLINE"
        );
        assert!(entry.identified);
        assert_eq!(entry.protocols, protocols::DHT | protocols::HOP);
        assert!(handle.links().borrow().is_empty());
        assert!(handle.relay_leases().borrow().is_empty());
        assert!(source.core.relay.routes.is_empty());
        assert!(matches!(
            incoming.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let (reply, denied) = oneshot::channel();
        source
            .core
            .command(Command::Connect(relay.peer, relay.address, reply));
        assert_eq!(
            denied.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        shutdown(source, &handle).await;
        seed.shutdown().await;
        relay.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_waiter_cancellation_wakes_owner_and_closes_live_control() {
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let seed_root = root(seed.peer, seed.address.port());
        let (mut source, handle, _incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        source.core.discovery_witnesses[0] = Some((seed.peer, seed.address));
        let (reply, result) = oneshot::channel();
        source.core.command(Command::Discover(reply));
        let deadline = source.core.discovery_deadline().unwrap();
        let mut remote_established = false;
        let connection = loop {
            tokio::select! {
                event = source.core.swarm.select_next_some() => {
                    let established = match &event {
                        SwarmEvent::ConnectionEstablished { connection_id, .. } => {
                            Some(*connection_id)
                        }
                        _ => None,
                    };
                    source.core.event(event).unwrap();
                    if let Some(connection) = established { break connection; }
                },
                event = seed.swarm.select_next_some() => {
                    remote_established |= matches!(event, SwarmEvent::ConnectionEstablished { .. });
                },
                _ = tokio::time::sleep_until(deadline) => panic!("seed connection deadline"),
            }
        };
        // The close oracle requires the remote Swarm to have published its live connection.
        while !remote_established {
            tokio::select! {
                event = seed.swarm.select_next_some() => {
                    remote_established = matches!(event, SwarmEvent::ConnectionEstablished { .. });
                },
                _ = tokio::time::sleep_until(deadline) => panic!("remote seed connection deadline"),
            }
        }
        let key = source
            .core
            .infrastructure
            .entries
            .get(&connection)
            .unwrap()
            .key;
        let view = source
            .core
            .swarm
            .behaviour()
            .inner
            .admission
            .roles_view()
            .unwrap();
        drop(result);
        {
            let driving = source
                .core
                .drive(&mut source.executor, std::future::pending());
            tokio::pin!(driving);
            loop {
                tokio::select! {
                    result = &mut driving => {
                        panic!("carrier stopped during discovery cancellation: {result:?}")
                    },
                    event = seed.swarm.select_next_some() => {
                        if matches!(event, SwarmEvent::ConnectionClosed { .. }) { break; }
                    },
                    _ = tokio::time::sleep_until(deadline) => panic!(
                        "waiter cancellation close boundary: live_authority={:?}",
                        view.infrastructure_live(key)
                    ),
                }
            }
        }
        assert!(source.core.discovery_operation.is_none());
        assert!(
            source
                .core
                .infrastructure
                .entries
                .get(&connection)
                .is_none_or(|entry| entry.phase == Phase::Closing)
        );
        assert!(handle.links().borrow().is_empty());
        shutdown(source, &handle).await;
        seed.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

fn canary_panic(context: &str) -> ! {
    panic!("{context}: collection must never dial a referred peer");
}

/// Intercepts any unexpected `BehaviourEvent::Dial` BEFORE `source.core.event`
/// can perform a real socket attempt: the fixture stays strictly offline and a
/// dial of anything but the configured seed fails the test immediately.
fn guard_collection_dial(event: &SwarmEvent<BehaviourEvent>, seed: PeerId) {
    if let SwarmEvent::Behaviour(BehaviourEvent::Dial(options)) = event
        && options.get_peer_id().is_none_or(|peer| peer != seed)
    {
        canary_panic("unexpected dial target during collection");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_collection_requires_exactly_one_configured_seed() {
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let first = MetadataServer::new().await;
        let second = MetadataServer::new().await;
        let roots = vec![
            (first.peer, root(first.peer, first.address.port())),
            (second.peer, root(second.peer, second.address.port())),
        ];
        let (mut source, handle, _incoming) = carrier(&dns, roots);
        let (reply, result) = oneshot::channel();
        source.core.start_collection(reply);
        let error = result.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "collection requires exactly one configured seed"
        );
        assert!(source.core.discovery_operation.is_none());
        shutdown(source, &handle).await;
        first.shutdown().await;
        second.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_collection_requires_published_listener_before_starting() {
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let seed = MetadataServer::new().await;
        let seed_root = root(seed.peer, seed.address.port());
        let (mut source, handle, _incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        assert!(handle.listening.borrow().is_none(), "offline fixture");
        let (reply, result) = oneshot::channel();
        source.core.start_collection(reply);
        let error = result.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        assert_eq!(
            error.to_string(),
            "collection requires a published local listener endpoint"
        );
        assert!(source.core.discovery_operation.is_none(), "no operation");
        assert!(source.core.infrastructure.entries.is_empty());
        shutdown(source, &handle).await;
        seed.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_collection_records_bounded_typed_referrals_without_dialing_them() {
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let mut canary = MetadataServer::new().await;
        let mut extra = MetadataServer::new().await;
        let forbidden = Keypair::generate_ed25519().public().to_peer_id();
        let repeater = Keypair::generate_ed25519().public().to_peer_id();
        let impersonator = Keypair::generate_ed25519().public().to_peer_id();
        let seed_root = root(seed.peer, seed.address.port());
        seed.swarm.remove_external_address(&multiaddr(seed.address));
        let (mut source, handle, mut incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        source.core.discovery_witnesses[0] = Some((seed.peer, seed.address));
        let canary_pin = format!("/ip4/8.8.8.8/tcp/{}", canary.address.port());
        let extra_pin = format!("/ip4/1.1.1.1/tcp/{}", extra.address.port());
        while handle.listening.borrow().is_none() {
            let event = source.core.swarm.select_next_some().await;
            source.core.event(event).unwrap();
        }
        let listening = (*handle.listening.borrow()).unwrap();
        {
            let kad = &mut seed.swarm.behaviour_mut().kad;
            kad.add_address(&canary.peer, canary_pin.parse().unwrap());
            // Regression: the same referred identity also advertises a forbidden
            // loopback tuple; collection must still retain the valid public pin.
            kad.add_address(&canary.peer, "/ip4/127.0.0.1/tcp/9".parse().unwrap());
            kad.add_address(
                &extra.peer,
                format!("{extra_pin}/p2p/{}", extra.peer).parse().unwrap(),
            );
            // Two valid numeric endpoints for one peer: at most one is retained.
            kad.add_address(&extra.peer, "/ip4/203.0.114.0/tcp/9".parse().unwrap());
            kad.add_address(&forbidden, "/ip6/::1/tcp/9".parse().unwrap());
            kad.add_address(
                &forbidden,
                "/dns4/forbidden.example./tcp/9".parse().unwrap(),
            );
            kad.add_address(
                &forbidden,
                format!("/ip4/127.0.0.1/tcp/9/p2p/{forbidden}/p2p/{}", canary.peer)
                    .parse()
                    .unwrap(),
            );
            kad.add_address(
                &forbidden,
                format!("{extra_pin}/p2p/{}", canary.peer).parse().unwrap(),
            );
            kad.add_address(&repeater, multiaddr(seed.address));
            kad.add_address(&impersonator, multiaddr(listening));
            kad.add_address(&seed.peer, multiaddr(seed.address));
            kad.add_address(
                &handle.peer_id(),
                "/ip4/223.255.255.255/tcp/9".parse().unwrap(),
            );
        }
        let (reply, mut result) = oneshot::channel();
        source.core.start_collection(reply);
        let deadline = source.core.discovery_deadline().unwrap();
        let (overlap, rejected) = oneshot::channel();
        source.core.command(Command::Discover(overlap));
        assert_eq!(
            rejected.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let collected = loop {
            source.core.discovery_tick(Instant::now());
            tokio::select! {
                result = &mut result => break result.unwrap().unwrap(),
                event = source.core.swarm.select_next_some() => {
                    guard_collection_dial(&event, seed.peer);
                    source.core.event(event).unwrap();
                },
                _ = seed.swarm.select_next_some() => {},
                event = canary.swarm.select_next_some() => canary_panic(&format!("{event:?}")),
                event = extra.swarm.select_next_some() => canary_panic(&format!("{event:?}")),
                _ = tokio::time::sleep_until(deadline) => panic!("referral collection deadline"),
            }
        };
        // Kademlia result order is not guaranteed: canary.peer was offered at
        // the pinned 8.8.8.8 endpoint together with a forbidden loopback tuple,
        // so the valid public tuple must still be retained independently of
        // the invalid one.
        assert_eq!(collected.len(), 2, "exactly two retained tuples");
        let shared_endpoint = "8.8.8.8:0".parse::<SocketAddr>().unwrap();
        let extra_endpoint = "1.1.1.1:0".parse::<SocketAddr>().unwrap();
        let shared = collected
            .iter()
            .filter(|referral| referral.endpoint.ip() == shared_endpoint.ip())
            .collect::<Vec<_>>();
        assert_eq!(
            shared.len(),
            1,
            "the valid pin of a mixed valid/invalid referral must be retained"
        );
        assert_eq!(
            shared[0].peer, canary.peer,
            "canary's valid public tuple must survive its loopback tuple"
        );
        assert!(
            collected.iter().any(|referral| referral.peer == extra.peer
                && referral.endpoint.ip() == extra_endpoint.ip()),
            "extra.peer must be retained at 1.1.1.1"
        );
        assert_ne!(collected[0].peer, collected[1].peer, "distinct peers");
        assert_ne!(
            collected[0].endpoint, collected[1].endpoint,
            "distinct endpoints"
        );
        assert!(
            collected
                .iter()
                .all(|referral| !referral.endpoint.ip().is_loopback()),
            "public-only collection"
        );
        assert_eq!(
            collected
                .iter()
                .filter(|referral| referral.peer == extra.peer)
                .count(),
            1,
            "at most one retained endpoint per peer"
        );
        let seed_offer = Referral {
            peer: canary.peer,
            endpoint: seed.address,
        };
        assert!(!collected.contains(&seed_offer), "seed endpoint excluded");
        assert!(source.core.discovery_operation.is_none());
        let mut entries = source.core.infrastructure.entries.values();
        assert!(entries.all(|entry| entry.phase == Phase::Closing));
        assert!(handle.links().borrow().is_empty());
        assert!(matches!(
            incoming.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        shutdown(source, &handle).await;
        seed.shutdown().await;
        canary.shutdown().await;
        extra.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_collection_exact_budget_plus_one_retains_two_of_three_valid() {
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let mut canary_a = MetadataServer::new().await;
        let mut canary_b = MetadataServer::new().await;
        let mut canary_c = MetadataServer::new().await;
        let seed_root = root(seed.peer, seed.address.port());
        seed.swarm.remove_external_address(&multiaddr(seed.address));
        let (mut source, handle, _incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        source.core.discovery_witnesses[0] = Some((seed.peer, seed.address));
        {
            let kad = &mut seed.swarm.behaviour_mut().kad;
            kad.add_address(
                &canary_a.peer,
                format!("/ip4/8.8.8.8/tcp/{}", canary_a.address.port())
                    .parse()
                    .unwrap(),
            );
            kad.add_address(
                &canary_b.peer,
                format!("/ip4/1.1.1.1/tcp/{}", canary_b.address.port())
                    .parse()
                    .unwrap(),
            );
            kad.add_address(
                &canary_c.peer,
                format!("/ip4/203.0.114.0/tcp/{}", canary_c.address.port())
                    .parse()
                    .unwrap(),
            );
        }
        while handle.listening.borrow().is_none() {
            let event = source.core.swarm.select_next_some().await;
            source.core.event(event).unwrap();
        }
        let (reply, mut result) = oneshot::channel();
        source.core.start_collection(reply);
        let deadline = source.core.discovery_deadline().unwrap();
        let collected = loop {
            source.core.discovery_tick(Instant::now());
            tokio::select! {
                result = &mut result => break result.unwrap().unwrap(),
                event = source.core.swarm.select_next_some() => {
                    guard_collection_dial(&event, seed.peer);
                    source.core.event(event).unwrap();
                },
                _ = seed.swarm.select_next_some() => {},
                event = canary_a.swarm.select_next_some() => canary_panic(&format!("{event:?}")),
                event = canary_b.swarm.select_next_some() => canary_panic(&format!("{event:?}")),
                event = canary_c.swarm.select_next_some() => canary_panic(&format!("{event:?}")),
                _ = tokio::time::sleep_until(deadline) => {
                    panic!("budget referral collection deadline")
                },
            }
        };
        assert_eq!(collected.len(), 2, "exactly budget-many tuples retained");
        let offered = [
            Referral {
                peer: canary_a.peer,
                endpoint: "8.8.8.8:0".parse::<SocketAddr>().unwrap(),
            },
            Referral {
                peer: canary_b.peer,
                endpoint: "1.1.1.1:0".parse::<SocketAddr>().unwrap(),
            },
            Referral {
                peer: canary_c.peer,
                endpoint: "203.0.114.0:0".parse::<SocketAddr>().unwrap(),
            },
        ];
        for referral in &collected {
            assert!(
                offered.iter().any(|candidate| {
                    candidate.peer == referral.peer
                        && candidate.endpoint.ip() == referral.endpoint.ip()
                }),
                "foreign tuple {referral:?}"
            );
        }
        assert!(
            collected[0].peer != collected[1].peer,
            "no duplicate identity"
        );
        assert_ne!(
            collected[0].endpoint, collected[1].endpoint,
            "no duplicate endpoint"
        );
        assert!(source.core.discovery_operation.is_none());
        shutdown(source, &handle).await;
        seed.shutdown().await;
        canary_a.shutdown().await;
        canary_b.shutdown().await;
        canary_c.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_collection_cancellation_closes_seed_without_dialing_referrals() {
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let mut canary = MetadataServer::new().await;
        let seed_root = root(seed.peer, seed.address.port());
        seed.swarm.remove_external_address(&multiaddr(seed.address));
        let (mut source, handle, _incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        source.core.discovery_witnesses[0] = Some((seed.peer, seed.address));
        seed.swarm
            .behaviour_mut()
            .kad
            .add_address(&canary.peer, "/ip4/8.8.8.8/tcp/9".parse().unwrap());
        while handle.listening.borrow().is_none() {
            let event = source.core.swarm.select_next_some().await;
            source.core.event(event).unwrap();
        }
        let (reply, result) = oneshot::channel();
        source.core.start_collection(reply);
        let deadline = source.core.discovery_deadline().unwrap();
        let connection = loop {
            tokio::select! {
                event = source.core.swarm.select_next_some() => {
                    let established = match &event {
                        SwarmEvent::ConnectionEstablished { peer_id, connection_id, .. }
                            if *peer_id == seed.peer =>
                        {
                            Some(*connection_id)
                        }
                        _ => None,
                    };
                    guard_collection_dial(&event, seed.peer);
                    source.core.event(event).unwrap();
                    if let Some(connection) = established {
                        break connection;
                    }
                },
                _ = seed.swarm.select_next_some() => {},
                event = canary.swarm.select_next_some() => canary_panic(&format!("{event:?}")),
                _ = tokio::time::sleep_until(deadline) => {
                    panic!("collection seed connection deadline")
                },
            }
        };
        drop(result);
        {
            let driving = source
                .core
                .drive(&mut source.executor, std::future::pending());
            tokio::pin!(driving);
            loop {
                tokio::select! {
                    result = &mut driving => {
                        panic!("carrier stopped during collection cancellation: {result:?}")
                    },
                    event = seed.swarm.select_next_some() => {
                        if matches!(event, SwarmEvent::ConnectionClosed { .. }) {
                            break;
                        }
                    },
                    event = canary.swarm.select_next_some() => canary_panic(&format!("{event:?}")),
                    _ = tokio::time::sleep_until(deadline) => {
                        panic!("collection cancellation close boundary")
                    },
                }
            }
        }
        assert!(source.core.discovery_operation.is_none());
        let entry = source.core.infrastructure.entries.get(&connection);
        assert!(entry.is_none_or(|entry| entry.phase == Phase::Closing));
        shutdown(source, &handle).await;
        seed.shutdown().await;
        canary.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

/// Regression: a collection persists its throwaway FIND_NODE target exactly
/// once at `start_collection`; a repeated Identify callback for the same seed
/// connection never starts a second query.
#[tokio::test(flavor = "current_thread")]
async fn carrier_discovery_collection_repeat_identify_never_starts_a_second_query() {
    timeout(Duration::from_secs(35), async {
        let dns = Dns::new().await;
        let mut seed = MetadataServer::new().await;
        let seed_root = root(seed.peer, seed.address.port());
        seed.swarm.remove_external_address(&multiaddr(seed.address));
        let (mut source, handle, _incoming) = carrier(&dns, vec![(seed.peer, seed_root)]);
        source.core.discovery_witnesses[0] = Some((seed.peer, seed.address));
        let (reply, result) = oneshot::channel();
        source.core.start_collection(reply);
        let deadline = source.core.discovery_deadline().unwrap();
        let target = source
            .core
            .discovery_collection_target()
            .expect("collection persists its throwaway target before any callback");
        assert_ne!(
            target,
            *source.core.swarm.local_peer_id(),
            "the collection target is not the local endpoint identity"
        );
        let mut connection = None;
        while connection.is_none() {
            tokio::select! {
                event = source.core.swarm.select_next_some() => {
                    let established = match &event {
                        SwarmEvent::ConnectionEstablished { peer_id, connection_id, .. }
                            if *peer_id == seed.peer => Some(*connection_id),
                        _ => None,
                    };
                    guard_collection_dial(&event, seed.peer);
                    source.core.event(event).unwrap();
                    connection = established;
                },
                _ = seed.swarm.select_next_some() => {},
                _ = tokio::time::sleep_until(deadline) => panic!("seed connection deadline"),
            }
        }
        let connection = connection.unwrap();
        timeout(DEADLINE, async {
            while !source.core.discovery_query_started() {
                tokio::select! {
                    event = source.core.swarm.select_next_some() => {
                        guard_collection_dial(&event, seed.peer);
                        source.core.event(event).unwrap();
                    },
                    _ = seed.swarm.select_next_some() => {},
                }
            }
        })
        .await
        .unwrap();
        let query = source
            .core
            .discovery_query_id()
            .expect("the single FIND_NODE query is bound");
        // Re-enter the exact Identify path three more times for the same
        // live, identified, DHT-capable control.
        for _ in 0..3 {
            source
                .core
                .discovery_identified_control(seed.peer, connection);
        }
        assert_eq!(
            source.core.discovery_query_id(),
            Some(query),
            "repeat Identify must never start a second query"
        );
        assert_eq!(
            source.core.discovery_query_target(),
            Some(target),
            "the persisted target is reused unchanged"
        );
        drop(result);
        {
            let driving = source
                .core
                .drive(&mut source.executor, std::future::pending());
            tokio::pin!(driving);
            loop {
                tokio::select! {
                    result = &mut driving => {
                        panic!("carrier stopped during cancellation: {result:?}")
                    },
                    event = seed.swarm.select_next_some() => {
                        if matches!(event, SwarmEvent::ConnectionClosed { .. }) {
                            break;
                        }
                    },
                    _ = tokio::time::sleep_until(deadline) => {
                        panic!("repeat-identify close boundary")
                    },
                }
            }
        }
        assert!(source.core.discovery_operation.is_none());
        shutdown(source, &handle).await;
        seed.shutdown().await;
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}

/// The exact public diagnostics path the example's public mode uses, against
/// an owned loopback seed and a canary listener: one `CarrierHandle::
/// collect_referrals` call through the spawned public run task, budget hooks
/// around the call, and zero connections or events at the canary.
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
        assert!(collected.len() <= 2, "at most two public tuples");
        assert!(
            collected
                .iter()
                .all(|(_, address)| !address.ip().is_loopback()),
            "public-only collection"
        );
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
        assert!(dns.shutdown().await > 0);
    })
    .await
    .unwrap();
}
