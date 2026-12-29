//! The economical connection settings keep the failover criterion.

use super::super::own_listener;
use super::*;
use crate::ConnectionSettings;
use crate::startup::facade::tests::Flake959Guard;
use crate::startup::facade::{Client, Network, NetworkSpec};

/// The agreed time from a silent cut to the first byte over the standby.
const CRITERION: Duration = Duration::from_secs(10);

/// Turns red if the longer checks of the economical settings push the first byte of a new
/// stream past the criterion after the direct path dies without a word.
#[tokio::test]
async fn a_silent_cut_under_economical_settings_reaches_the_standby_within_the_criterion() {
    const SERVER: u8 = 230;
    const CLIENT: u8 = 231;
    let mut flake = Flake959Guard::new("setup", || "economical failover: 230 to 231".into());
    let settings = ConnectionSettings::economical();
    let (bootstrap, bootstrap_address) = bootstrap_loopback().await;
    let (socket, address) = own_listener::socket().await;
    drop(socket);
    let (probe, _served) = Probe::new(None);
    let server = own_listener::builder(
        SERVER,
        vec![key(CLIENT)],
        bootstrap_address.into(),
        address,
        vec![],
        probe,
    );
    let mut server = started(server.connection(settings).build().unwrap()).await;
    let network = NetworkSpec::new(
        vec![bootstrap_address.to_string()],
        vec![format!("tcp://{address}")],
    );
    let client = Client::builder(super::super::super::messenger::marked(CLIENT), key(SERVER))
        .server_address(loopback_of(server.local_addr().unwrap()))
        .network(Network::Custom(network))
        .fallback(Fallback::Standby)
        .connection(settings)
        .build()
        .unwrap();
    let client = timeout(WAIT, client.start()).await.unwrap().unwrap();
    let view = client.watch_connection();
    flake.mark("direct");
    let direct = timeout(WAIT, client.connect_with_path())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(direct.path(), StreamPath::Native);
    assert_reply(&exchange(direct, b"before").await, key(CLIENT), b"before");

    let gate = server.stack.as_ref().unwrap().dial.native_packet_gate();
    gate.set_blocked(true);
    let cut = std::time::Instant::now();
    flake.mark("cut");
    let after = timeout(WAIT, async {
        while view.snapshot().path != Some(StreamPath::YggdrasilStandby) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let opened = client.connect_with_path().await.unwrap();
        assert_eq!(opened.path(), StreamPath::YggdrasilStandby);
        exchange(opened, b"after").await
    })
    .await
    .expect("the standby serves a new stream");
    let took = cut.elapsed();
    assert_reply(&after, key(CLIENT), b"after");
    assert!(took <= CRITERION, "{took:?}");
    assert!(took >= Duration::from_secs(2), "the path was cut: {took:?}");

    flake.mark("shutdown");
    timeout(WAIT, client.shutdown()).await.unwrap().unwrap();
    stop(&mut server).await;
    drop(bootstrap);
}
