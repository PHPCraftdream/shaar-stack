//! Real startup distributions; no route-ready or echo-RTT timing shortcut.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use iroh_base::PublicKey;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::config::{BootstrapDns, ClientConfig, ClientOverrides, ServerConfig};
use crate::identity::{Identity, PeerKey};
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::network::{Allowlist, Limits, RelayFixture};
use crate::path::PathKind;
use crate::startup::preflight::resolve::{a3, a3_seam};
use crate::startup::role::{RoleEvent, RoleOptions, serve_server_with_events};

use super::super::fixtures::{
    ROLE_BUDGET, admit_and_capture, arm_client_on_peer, bootstrap_v4, client_role_config,
    dead_relay_address, echo_target, forward_and_echo, identity, pin_role, pub_key_hex,
    reserve_tcp_port, reserve_udp_port, role_logs, server_role_config, start_listener,
};
use super::helpers::{assert_client_binds_released, assert_key_released_once};

// Owned only by this one sequential campaign; no sibling uses these live keys.
const SERVICE: u8 = 0x6C;
const CLIENT: u8 = 0x6D;
const TRANSIT: u8 = 0x6E;
const SAMPLES: usize = 20;

/// The fixed public answer address every well-behaved witness fixture hands
/// out; the test-only seam remaps exactly this one accepted address per cold
/// sample to that sample's own loopback DHT socket IP.
const WITNESS_ANSWER: [u8; 4] = [1, 2, 3, 4];

/// Per-cold-sample cold-start state: the two owned DoH GET witnesses (each
/// trusted only by its own throwaway CA), the sample's unique bootstrap
/// NAME and owned DHT port, and the seam remap counter snapshot.
struct ColdWitnessSetup {
    bootstrap_name: String,
    bootstrap_port: u16,
    first: a3::WitnessHandle,
    second: a3::WitnessHandle,
    applications_before: u32,
}

fn sample_artifact_directory() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("SDK manifest is nested under workspace crates")
        .join("target/ci-selected")
}

#[test]
fn sample_artifact_path_is_workspace_scoped_not_crate_local() {
    let directory = sample_artifact_directory();
    assert!(directory.is_absolute());
    assert!(!directory.starts_with(env!("CARGO_MANIFEST_DIR")));
    let workspace = directory
        .parent()
        .expect("target")
        .parent()
        .expect("workspace");
    let manifest = std::fs::read_to_string(workspace.join("Cargo.toml"))
        .expect("artifact is under the real workspace");
    assert!(manifest.lines().any(|line| line == "[workspace]"));
    assert!(directory.ends_with("target/ci-selected"));
}

/// Nearest rank ceil(0.95 * 20): the nineteenth ordered observation.
fn p95(samples: &[Duration; SAMPLES]) -> Duration {
    let mut ordered = *samples;
    ordered.sort_unstable();
    ordered[18]
}

#[test]
fn percentile_keeps_the_adverse_tail_and_exact_threshold() {
    let mut samples = [Duration::from_secs(3); SAMPLES];
    samples[0] = Duration::MAX;
    assert_eq!(p95(&samples), Duration::from_secs(3));
    samples[1] = Duration::from_secs(3) + Duration::from_nanos(1);
    assert!(p95(&samples) > Duration::from_secs(3));
    samples[1] = Duration::MAX;
    assert_eq!(p95(&samples), Duration::MAX);
}

/// Client role config for one cold sample: the mainline bootstrap entry is a
/// host NAME plus the sample's own DHT UDP port — no numeric alternate and
/// no direct hint. Parsed by the production `ClientConfig::from_text` like
/// every other fixture config.
fn client_role_config_with_bootstrap_name(
    server_key_hex: &str,
    bootstrap_name: &str,
    bootstrap_port: u16,
    relay_id: &str,
    relay_address: SocketAddr,
    transit_uri: &str,
    fallback: &str,
) -> ClientConfig {
    let mainline_bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, reserve_udp_port());
    let signaling_bind: SocketAddr = format!("127.0.0.1:{}", reserve_tcp_port())
        .parse()
        .expect("reserved signaling bind");
    let text = format!(
        "server: {server_key_hex}\nlisten: 127.0.0.1:0\nfallback: {fallback}\n\
         network: {{\n    bootstrap_dns: verified\n    mainline: {{\n        bind: \
         {mainline_bind}\n        bootstrap: [\n    \
         {bootstrap_name}:{bootstrap_port}\n        ]\n    }}\n    signaling: {{\n        \
         bind: {signaling_bind}\n    relay: {relay_id}\n        relay_address: \
         {relay_address}\n    }}\n    \
         ygg: {{\n        peers: [\n            {transit_uri}\n        ]\n    }}\n}}\n",
    );
    ClientConfig::from_text(&text, &ClientOverrides::default())
        .expect("cold fixture client role config parses")
}

/// Starts the cold sample's two owned DoH GET witnesses on distinct 127/8
/// hosts (distinct IPv4 /24 witness-independence networks) with distinct
/// registrable TLS names (the last two labels differ exactly: `witness-a`
/// versus `witness-b`), registers the sample's bootstrap NAME in the seam,
/// installs the seam resolver over the witnesses, and installs
/// the ONE remap entry: the accepted public answer address to this sample's
/// own loopback DHT socket IP. The bootstrap NAME is unique per sample and
/// carries no numeric alternate and no server hint.
async fn cold_witness_setup(peer: &LoopbackPeer, ordinal: usize) -> ColdWitnessSetup {
    let bootstrap = bootstrap_v4(peer);
    let bootstrap_name = format!("node-{ordinal}.cold-a3.test");
    a3_seam::register_bootstrap_name(bootstrap_name.clone());
    let first = a3::start_witness(
        Ipv4Addr::new(127, 0, 0, 1),
        format!("w{ordinal}-a.witness-a.test"),
        a3::doh_mode_get_answer(),
    )
    .await;
    let second = a3::start_witness(
        Ipv4Addr::new(127, 0, 1, 1),
        format!("w{ordinal}-b.witness-b.test"),
        a3::doh_mode_get_answer(),
    )
    .await;
    a3::install_witness_resolver(&[&first, &second]);
    a3_seam::install_remap(
        Ipv4Addr::from(WITNESS_ANSWER),
        SocketAddrV4::new(*bootstrap.ip(), bootstrap.port()),
    );
    ColdWitnessSetup {
        bootstrap_name,
        bootstrap_port: bootstrap.port(),
        first,
        second,
        applications_before: a3_seam::applications(),
    }
}

/// Mutation-sensitive oracle for one cold sample: both witnesses must have
/// served real GETs for the sample's unique bootstrap name over the DoH GET
/// path with their own TLS identity (SNI and, by the successful handshake,
/// the certificate SAN), the seam must have remapped exactly once — two
/// independent witnesses agreeing is the only way an address is accepted —
/// and that single remap target is this sample's own DHT socket IP.
fn assert_cold_witnesses(setup: &ColdWitnessSetup, ordinal: usize) {
    assert_eq!(
        a3_seam::applications() - setup.applications_before,
        1,
        "exactly one accepted answer was remapped this cold sample"
    );
    let qname = qname_wire_bytes(&setup.bootstrap_name);
    for witness in [&setup.first, &setup.second] {
        let requests = witness.requests();
        assert!(
            !requests.is_empty(),
            "witness {} served no GET for sample {ordinal}",
            witness.tls_name(),
        );
        let prefix = format!("https://{}{}", witness.tls_name(), a3::doh_get_path());
        for (method, uri) in &requests {
            assert_eq!(method, "GET", "cold sample {ordinal} transport");
            assert!(
                uri.starts_with(&prefix) && uri.contains("dns="),
                "GET {uri} misses the witness path or the dns question"
            );
        }
        assert!(
            witness.snis().iter().all(|name| name == witness.tls_name()),
            "witness {} saw a foreign SNI in sample {ordinal}",
            witness.tls_name(),
        );
        let questions = witness.questions();
        assert!(
            questions
                .iter()
                .any(|question| question.windows(qname.len()).any(|window| window == qname)),
            "witness {} never answered the sample's unique name",
            witness.tls_name(),
        );
    }
}

/// Wire QNAME bytes of `name`: length-prefixed labels plus the root label,
/// the exact form the recorded fixture question carries after its header.
fn qname_wire_bytes(name: &str) -> Vec<u8> {
    let mut qname = Vec::new();
    for label in name.split('.') {
        qname.push(label.len() as u8);
        qname.extend_from_slice(label.as_bytes());
    }
    qname.push(0);
    qname
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn known_and_cold_startup_measure_first_target_bytes_without_ready_route_bias() {
    tokio::time::timeout(Duration::from_secs(600), async {
        // The exclusive A3 seam scope: serializes this campaign against any
        // other seam consumer and resets the installed resolver, remaps,
        // remap counter, system-lookup spy, and registered names on drop, so
        // no seam state outlives the campaign.
        let _a3_seam_scope = a3_seam::ScopeGuard::acquire();
        let mut service_peer = LoopbackPeer::bind().await;
        let relay = RelayFixture::start().await;
        let relay_id = relay.address.peer_id().to_string();
        let (transit, transit_port) = start_listener(TRANSIT).await;
        let transit_uri = format!("tcp://127.0.0.1:{transit_port}");
        let (mut echo, echo_address) = echo_target().await;
        let service: &'static Identity = Box::leak(Box::new(identity(SERVICE)));
        let client_identity: &'static Identity = Box::leak(Box::new(identity(CLIENT)));
        let client_key = PublicKey::from_bytes(&client_identity.public_key_bytes())
            .expect("campaign client key");
        let server_config: &'static ServerConfig = Box::leak(Box::new(server_role_config(
            echo_address,
            bootstrap_v4(&service_peer),
            &relay_id,
            relay.address.socket_addr(),
            &transit_uri,
            "standby",
        )));
        let (server_log, _) = role_logs();
        let (server_stop, server_stop_rx) = oneshot::channel();
        let mut server = pin_role(serve_server_with_events(
            server_config,
            service,
            Allowlist::new(&[PeerKey::from_iroh(client_key)]).expect("campaign allowlist"),
            Limits::new(4).expect("campaign limits"),
            RoleOptions::default(),
            async move { let _ = server_stop_rx.await; },
            server_log.clone(),
        ));
        let item = admit_and_capture(
            &mut service_peer, &mut server, &server_log, ROLE_BUDGET,
        ).await;
        let mut native = match server_log.find(&|event| matches!(event, RoleEvent::NativeBound(_))) {
            Some(RoleEvent::NativeBound(address)) => address,
            other => panic!("independent bound native socket is required: {other:?}"),
        };
        // The server's socket remains owned and unblocked throughout BOTH cohorts.
        // Eligibility is fixed here, never derived from the client's chosen lease.
        if native.ip().is_unspecified() {
            native.set_ip(if native.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            });
        }
        let mut ordinal = 0;
        let mut direct = 0;
        let mut cohorts = [[Duration::MAX; SAMPLES]; 2];
        let mut samples_csv = String::with_capacity(16384);
        samples_csv.push_str(
            "cohort,sample,native_available,witness_a_gets,witness_b_gets,service_get,target_byte,\
             path,first_byte_ns,direct_latency_ns\n",
        );
        // The system-lookup spy of the test seam starts flat and must stay
        // flat: the cold cohort performs zero system lookups.
        let system_lookups_before = a3_seam::system_lookups();
        for (cohort, samples) in cohorts.iter_mut().enumerate() {
            for (index, sample) in samples.iter_mut().enumerate() {
                ordinal += 1;
                let mut peer = LoopbackPeer::bind().await;
                // The owned DoH GET witnesses and the single seam remap
                // entry exist ONLY in the cold cohort; the known cohort
                // keeps its numeric bootstrap and direct hint untouched.
                let cold = match cohort {
                    0 => None,
                    _ => Some(cold_witness_setup(&peer, ordinal).await),
                };
                // Known-address optimization is separate from the key-only cold cohort.
                let hint = (cohort == 0).then_some(native);
                let config: &'static ClientConfig = Box::leak(Box::new(match &cold {
                    None => client_role_config(
                        &pub_key_hex(service), bootstrap_v4(&peer), &relay_id,
                        dead_relay_address(), &transit_uri, "standby", hint,
                    ),
                    Some(setup) => {
                        assert!(hint.is_none(), "the cold cohort carries no direct hint");
                        client_role_config_with_bootstrap_name(
                            &pub_key_hex(service), &setup.bootstrap_name, setup.bootstrap_port,
                            &relay_id, dead_relay_address(), &transit_uri, "standby",
                        )
                    }
                }));
                assert_eq!(config.server_address().is_some(), cohort == 0);
                if let Some(setup) = &cold {
                    let network = config.network().expect("cold config network settings");
                    let mainline = network.mainline().expect("cold mainline settings");
                    assert_eq!(
                        network.bootstrap_dns(),
                        BootstrapDns::Verified,
                        "the cold cohort explicitly chooses strict encrypted resolution"
                    );
                    assert!(
                        mainline.bootstrap().is_empty(),
                        "the cold cohort carries no numeric alternate"
                    );
                    assert_eq!(mainline.hosts().len(), 1, "exactly one name entry");
                    assert_eq!(mainline.hosts()[0].name(), &setup.bootstrap_name);
                    assert_eq!(mainline.hosts()[0].port(), setup.bootstrap_port);
                }
                // Includes retained startup, initial PUT, listener, resolve and handshake.
                let started_at = Instant::now();
                let (stop, mut client, log, listener) = tokio::select! {
                    armed = arm_client_on_peer(
                        config, client_identity, &mut peer, RoleOptions::default(), ROLE_BUDGET,
                    ) => armed,
                    result = &mut server => panic!("campaign server ended during startup: {result:?}"),
                };
                let mut service_get_done = false;
                if cohort == 1 {
                    // Both witness GET responses are proven HERE — after the
                    // startup resolution (which armed the client) and BEFORE
                    // the service-key GET is captured or replied to — so the
                    // cold evidence ordering cannot depend on the target byte.
                    if let Some(setup) = &cold {
                        assert_cold_witnesses(setup, ordinal);
                    }
                    let target = n0_mainline::MutableItem::target_from_key(item.key(), None);
                    let (source, transaction) = tokio::time::timeout(ROLE_BUDGET, async {
                        tokio::select! {
                            get = peer.capture_get(target) => get,
                            result = &mut client => panic!("cold client ended before GET: {result:?}"),
                            result = &mut server => panic!("server ended before cold GET: {result:?}"),
                        }
                    }).await.expect("cold service-key GET reaches the wire");
                    tokio::select! {
                        _ = peer.reply_get(source, &transaction, &item) => {
                            // service_get=1 is recorded ONLY after an actual
                            // service-key GET was captured AND replied to.
                            service_get_done = true;
                        },
                        result = &mut client => panic!("cold client ended during reply: {result:?}"),
                        result = &mut server => panic!("server ended during cold reply: {result:?}"),
                    }
                    // Cold service evidence must be precise: a cold row that
                    // never captured and replied its service-key GET cannot
                    // be recorded with service_get=1, and vice versa.
                    assert_eq!(
                        service_get_done,
                        cold.is_some(),
                        "service-key GET evidence must match the cold cohort"
                    );
                }
                let mut record = Box::pin(peer.serve_record(&item));
                let first = tokio::time::timeout(ROLE_BUDGET, async {
                    tokio::select! {
                        ((), first) = async {
                            tokio::join!(
                                forward_and_echo(listener, b"metrics", &mut server, &mut client, "startup sample"),
                                echo.first_byte(),
                            )
                        } => first,
                        _ = &mut record => panic!("record responder ended during measured transfer"),
                    }
                }).await.expect("every scheduled startup sample must forward; failures are not omitted");
                assert_eq!(first.connection, ordinal);
                assert_eq!(first.byte, b'm');
                let paths: Vec<_> = log.snapshot().into_iter().filter_map(|event| match event {
                    RoleEvent::ForwardStarted(path) => Some(path),
                    _ => None,
                }).collect();
                assert_eq!(paths.len(), 1, "exactly one actual worker lease per sample");
                let elapsed = first.at.checked_duration_since(started_at)
                    .expect("first byte follows startup on the same monotonic clock");
                if paths[0] == PathKind::Native {
                    direct += 1;
                    *sample = elapsed;
                }
                // Per-witness GET evidence counts; the sample's unique name
                // and SNI checks were proven before the service-key GET.
                let (witness_a_gets, witness_b_gets) = match &cold {
                    None => (0u32, 0u32),
                    Some(setup) => (
                        setup.first.requests().len() as u32,
                        setup.second.requests().len() as u32,
                    ),
                };
                let service_get = u32::from(service_get_done);
                writeln!(
                    samples_csv,
                    "{cohort},{index},true,{witness_a_gets},{witness_b_gets},{service_get},\
                     {},{:?},{},{}",
                    first.byte as char, paths[0], elapsed.as_nanos(), sample.as_nanos(),
                )
                .expect("formatting bounded sample into a String cannot fail");
                // Non-native samples remain in the percentile as MAX, never disappear.
                eprintln!("P10 startup cohort={cohort} sample={index} native_available=true path={:?} first_byte_us={} direct_latency={sample:?}", paths[0], elapsed.as_micros());
                let _ = stop.send(());
                tokio::time::timeout(ROLE_BUDGET, async {
                    tokio::select! {
                        result = &mut client => result.expect("sample client joins cleanly"),
                        result = &mut server => panic!("server ended during client close: {result:?}"),
                        _ = &mut record => panic!("record responder ended during client close"),
                    }
                }).await.expect("sample client close is bounded");
                drop(record);
                assert_client_binds_released(config, "measured client");
            }
        }
        eprintln!("P10 startup summary samples_each={SAMPLES} known_p95={:?} cold_p95={:?} direct={direct} eligible={ordinal}", p95(&cohorts[0]), p95(&cohorts[1]));
        // Close all owners before applying the distribution thresholds.
        let _ = server_stop.send(());
        tokio::time::timeout(ROLE_BUDGET, &mut server).await
            .expect("campaign server close is bounded").expect("server joins cleanly");
        echo.close().await;
        tokio::time::timeout(ROLE_BUDGET, transit.close()).await
            .expect("transit close is bounded").expect("transit joins cleanly");
        relay.close().await;
        assert_key_released_once(SERVICE, "campaign server").await;
        assert_key_released_once(CLIENT, "campaign client").await;
        assert_key_released_once(TRANSIT, "campaign transit").await;
        assert_eq!(ordinal, 2 * SAMPLES);
        assert_eq!(
            a3_seam::system_lookups(),
            system_lookups_before,
            "the whole campaign, including the cold cohort, made zero system lookups"
        );
        assert!(samples_csv.len() <= 16384, "fixed campaign output stays bounded");
        // libtest hides successful stdout; the existing CI receipt artifact keeps rows.
        let directory = sample_artifact_directory();
        tokio::fs::create_dir_all(&directory).await.expect("receipt directory opens");
        tokio::fs::write(directory.join("p10-startup-samples.csv"), samples_csv).await
            .expect("all startup samples are preserved before threshold assertions");
        assert!(p95(&cohorts[0]) <= Duration::from_secs(3), "known-address p95 exceeds 3 s");
        assert!(p95(&cohorts[1]) <= Duration::from_secs(10), "cold-DHT p95 exceeds 10 s");
        assert!(direct * 100 >= ordinal * 95, "startup-only direct share below 95%; long-outage campaign remains additional");
    }).await.expect("fixed-size sequential startup campaign stays bounded");
}
