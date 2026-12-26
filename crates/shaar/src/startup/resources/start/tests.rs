//! A start with bootstrap host names, its resolution held by the case. No real network.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;

use shaar_ygg::YggTransport;
use tokio::sync::oneshot;

use crate::config::{NetworkSettings, ServerConfig};
use crate::identity::Identity;
use crate::native_discovery::runtime::owner::LoopbackPeer;
use crate::native_discovery::runtime::publisher::PublicationStatus;
use crate::network::Limits;
use crate::startup::StartupError;
use crate::startup::resources::{SharedState, StageControls, Status, slot_lock};
use crate::startup::tests::resources::{
    BUDGET, Wide, identity, parse_server_config, plan_for, probe_claim_free, published_on_watch,
    reserve_tcp_port, reserve_udp_port, server_config_text, start_listener, wait_admitted,
};

use super::SharedResourcesStart;

struct Case {
    start: SharedResourcesStart,
    controls: StageControls,
    config: ServerConfig,
    native: SocketAddr,
    transit: YggTransport,
}

/// A start whose only bootstrap entry is `bootstrap`; `pause` holds it after the bridge.
/// The key of a case and the key of its transit: wide seeds, because every one-byte seed
/// is taken by another case of this test binary.
fn seeds(case: u8) -> (Wide, Wide) {
    (Wide(0xE5, case), Wide(0xE6, case))
}

async fn case(number: u8, bootstrap: &str, pause: bool) -> Case {
    let (seed, transit_seed) = seeds(number);
    let (transit, transit_port) = start_listener(transit_seed).await;
    let placeholder = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
    let text = server_config_text(
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, reserve_udp_port()),
        &[placeholder],
        SocketAddr::from((Ipv4Addr::LOCALHOST, reserve_tcp_port())),
        &[format!("tcp://127.0.0.1:{transit_port}")],
        None,
    )
    .replace(&format!(" {placeholder}\n"), &format!(" {bootstrap}\n"));
    let config = parse_server_config(&text);
    let identity: Identity = identity(seed);
    let native = SocketAddr::from((Ipv4Addr::LOCALHOST, reserve_udp_port()));
    let (start, controls) = SharedResourcesStart::start_gated_for_tests(
        &identity,
        &plan_for(&config, &identity, &[]),
        Limits::default(),
        false,
        pause,
        false,
        Some(native),
    );
    Case {
        start,
        controls,
        config,
        native,
        transit,
    }
}

/// A resolution that ends when the case sends its outcome.
type Outcome = Result<Option<NetworkSettings>, StartupError>;

fn held() -> (oneshot::Sender<Outcome>, impl Future<Output = Outcome>) {
    let (answer, outcome) = oneshot::channel();
    (answer, async move {
        outcome.await.expect("the case answers the resolution")
    })
}

/// Native and Yggdrasil are up, Mainline is not, and nothing is admitted.
fn assert_up_without_mainline(shared: &Arc<SharedState>) {
    let slot = slot_lock(&shared.slot);
    let resources = slot.resources.as_ref().expect("resources installed");
    assert!(resources.endpoint.is_some(), "the native socket is bound");
    assert!(
        resources
            .ygg
            .as_ref()
            .is_some_and(|ygg| ygg.bridge.is_some()),
        "Yggdrasil is started"
    );
    assert!(resources.maintenance.is_none() && resources.owner.is_none());
    assert!(matches!(*shared.status_rx.borrow(), Status::Pending));
}

/// Runs the start to its bridge while `naming` stays pending, then lets it go on.
async fn up_to_the_bridge<T: std::fmt::Debug>(
    controls: &mut StageControls,
    shared: &Arc<SharedState>,
    naming: &mut (impl Future<Output = T> + Unpin),
) {
    let (entered, release) = controls
        .after_bridge
        .take()
        .expect("paused after the bridge");
    tokio::time::timeout(BUDGET, async {
        tokio::select! {
            biased;
            named = naming => panic!("the held resolution ended: {named:?}"),
            entered = entered => entered.expect("the bridge stage is reached"),
        }
    })
    .await
    .expect("native and Yggdrasil start while the names are pending");
    assert_up_without_mainline(shared);
    release.send(()).expect("the start waits at the gate");
}

/// Everything the start acquired is released.
async fn assert_released(shared: &Arc<SharedState>, native: SocketAddr, case: u8) {
    {
        let slot = slot_lock(&shared.slot);
        assert!(slot.resources.as_ref().is_none_or(|resources| {
            resources.endpoint.is_none()
                && resources.ygg.is_none()
                && resources.maintenance.is_none()
                && resources.owner.is_none()
        }));
    }
    drop(UdpSocket::bind(native).expect("the native port is free"));
    probe_claim_free(seeds(case).0, "a start without names").await;
}

/// Acceptance 1 and 2; a cancelled waiter leaves the start waiting for a fresh resolution.
#[tokio::test]
async fn native_and_ygg_start_before_the_names_and_mainline_uses_the_resolved_nodes() {
    let mut peer = LoopbackPeer::bind().await;
    let SocketAddr::V4(node) = peer.address else {
        panic!("the loopback Mainline peer binds IPv4");
    };
    let mut case = case(1, "seed.invalid:6881", true).await;
    let shared = Arc::clone(&case.start.shared);
    assert!(case.start.awaits_names());

    {
        let (_answer, resolution) = held();
        let mut naming = Box::pin(case.start.name_bootstrap(resolution));
        up_to_the_bridge(&mut case.controls, &shared, &mut naming).await;
    }
    assert!(
        case.start.awaits_names(),
        "a cancelled wait hands nothing over"
    );

    let network = case.config.network().expect("network section");
    let mainline = network.mainline().expect("mainline section");
    let resolved = network.with_mainline(mainline.with_resolved(&[node]));
    let named = case
        .start
        .name_bootstrap(async { Ok(Some(resolved.clone())) })
        .await
        .expect("the resolution succeeds");
    assert_eq!(named, Some(resolved));

    let (resources, (source, transaction, _signed, _item)) = tokio::time::timeout(BUDGET, async {
        tokio::join!(wait_admitted(&mut case.start), peer.capture_put_record())
    })
    .await
    .expect("admission and the publication to the resolved node");
    peer.acknowledge(source, &transaction).await;
    assert!(matches!(
        published_on_watch(&resources).await,
        PublicationStatus::Published { .. }
    ));
    tokio::time::timeout(BUDGET, case.start.shutdown())
        .await
        .expect("shutdown bound")
        .expect("clean shutdown");
    case.transit.close().await.expect("transit closes");
}

/// Acceptance 3.
#[tokio::test]
async fn a_failed_resolution_keeps_its_error_and_closes_what_was_started() {
    let mut case = case(2, "seed.invalid:6881", true).await;
    let shared = Arc::clone(&case.start.shared);
    let (answer, resolution) = held();
    let unnamed = {
        let mut naming = Box::pin(case.start.name_bootstrap(resolution));
        up_to_the_bridge(&mut case.controls, &shared, &mut naming).await;
        answer
            .send(Err(StartupError::BootstrapUnresolved))
            .expect("the resolution is pending");
        tokio::time::timeout(BUDGET, naming)
            .await
            .expect("rollback bound")
            .expect_err("the failure stays fatal")
    };
    assert_eq!(unnamed.error, StartupError::BootstrapUnresolved);
    assert!(
        unnamed.closed,
        "the close is joined before the error returns"
    );
    assert_released(&shared, case.native, 2).await;
    assert_eq!(
        case.start.shutdown().await,
        Err(StartupError::BootstrapUnresolved)
    );
    case.transit.close().await.expect("transit closes");
}

/// Acceptance 4: an explicit shutdown after the waiter was cancelled.
#[tokio::test]
async fn shutdown_during_the_resolution_closes_everything() {
    let mut case = case(3, "seed.invalid:6881", true).await;
    let shared = Arc::clone(&case.start.shared);
    {
        let (_answer, resolution) = held();
        let mut naming = Box::pin(case.start.name_bootstrap(resolution));
        up_to_the_bridge(&mut case.controls, &shared, &mut naming).await;
    }
    tokio::time::timeout(BUDGET, case.start.shutdown())
        .await
        .expect("shutdown does not wait for the names")
        .expect("clean shutdown");
    assert!(matches!(*shared.status_rx.borrow(), Status::Closed));
    assert_released(&shared, case.native, 3).await;
    case.transit.close().await.expect("transit closes");
}

/// Acceptance 4: the handle is dropped while the names are pending.
#[tokio::test]
async fn dropping_the_start_during_the_resolution_closes_everything() {
    let mut case = case(4, "seed.invalid:6881", true).await;
    let shared = Arc::clone(&case.start.shared);
    let mut completion = case.start.completion_observer_for_tests();
    {
        let (_answer, resolution) = held();
        let mut naming = Box::pin(case.start.name_bootstrap(resolution));
        up_to_the_bridge(&mut case.controls, &shared, &mut naming).await;
    }
    drop(case.start);
    let outcome = tokio::time::timeout(BUDGET, completion.wait_for(Option::is_some))
        .await
        .expect("the owner task ends without the names")
        .expect("completion is published")
        .clone();
    assert_eq!(outcome, Some(Ok(())));
    assert_released(&shared, case.native, 4).await;
    case.transit.close().await.expect("transit closes");
}

/// Acceptance 5.
#[tokio::test]
async fn numeric_bootstrap_entries_start_without_a_resolution() {
    let mut case = case(5, "127.0.0.1:9", false).await;
    assert!(!case.start.awaits_names());
    let named = case
        .start
        .name_bootstrap(async { panic!("a numeric start resolves nothing") })
        .await
        .expect("nothing to fail");
    assert_eq!(named, None);
    wait_admitted(&mut case.start).await;
    tokio::time::timeout(BUDGET, case.start.shutdown())
        .await
        .expect("shutdown bound")
        .expect("clean shutdown");
    case.transit.close().await.expect("transit closes");
}
