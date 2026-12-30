//! `Debug` of builders and built values carries no secret.

use super::{identity, key, spec, target};
use crate::identity::AddressKey;
use crate::startup::facade::{Client, Network, NetworkSpec, Server};

#[test]
fn builder_debug_output_leaks_no_key_material() {
    let bytes = [0xA1; 32];
    let secret = AddressKey::from_bytes(bytes);
    let text = secret.export_text().unwrap();
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let server = format!(
        "{:?}",
        Server::builder(identity(1)).address_key(secret.duplicate())
    );
    assert!(!server.contains(&hex), "server debug holds the raw bytes");
    assert!(
        !server.contains(text.as_str()),
        "server debug holds the text"
    );
    let client = format!(
        "{:?}",
        Client::builder(identity(2), key(1)).address_key(secret.duplicate())
    );
    assert!(!client.contains(&hex), "client debug holds the raw bytes");
    assert!(
        !client.contains(text.as_str()),
        "client debug holds the text"
    );
    let built_server = Server::builder(identity(1))
        .forward_to(target())
        .address_key(secret.duplicate())
        .build()
        .unwrap();
    let rendered = format!("{built_server:?}");
    assert!(
        !rendered.contains(&hex),
        "built server debug holds the bytes"
    );
    assert!(
        !rendered.contains(text.as_str()),
        "built server debug holds the text"
    );
    let built_client = Client::builder(identity(2), key(1))
        .server_address("198.51.100.8:49152".parse().unwrap())
        .address_key(secret.duplicate())
        .build()
        .unwrap();
    let rendered = format!("{built_client:?}");
    assert!(
        !rendered.contains(&hex),
        "built client debug holds the bytes"
    );
    assert!(
        !rendered.contains(text.as_str()),
        "built client debug holds the text"
    );
}

#[test]
fn network_spec_debug_redacts_peer_credentials_but_keeps_counts() {
    let secret_spec = NetworkSpec {
        bootstrap: vec!["192.0.2.10:6881".to_owned()],
        ygg_peers: vec!["tcp://192.0.2.30:1514?password=sentinel-password".to_owned()],
        ygg_listen: Some(vec!["tcp://sentinel-password".to_owned()]),
        ygg_listen_keys: Some(vec!["sentinel-password".to_owned()]),
        ygg_advertise: Some(vec!["tcp://sentinel-password".to_owned()]),
        bootstrap_dns: Some("sentinel-bootstrap-mode".to_owned()),
        pkarr_relays: Some(vec![
            "https://user:sentinel-pkarr-secret@relay.invalid".to_owned(),
        ]),
        relay: Some((
            "12D3KooWExamplePeerId".to_owned(),
            "192.0.2.20:4001".parse().unwrap(),
        )),
    };
    let client_builder =
        Client::builder(identity(2), key(1)).network(Network::Custom(secret_spec.clone()));
    let server_builder = Server::builder(identity(1))
        .forward_to(target())
        .network(Network::Custom(secret_spec.clone()));
    let cases: [(&str, String); 8] = [
        ("NetworkSpec {:?}", format!("{:?}", secret_spec.clone())),
        ("NetworkSpec {:#?}", format!("{:#?}", secret_spec.clone())),
        (
            "Network::Custom {:?}",
            format!("{:?}", Network::Custom(secret_spec.clone())),
        ),
        (
            "Network::Custom {:#?}",
            format!("{:#?}", Network::Custom(secret_spec.clone())),
        ),
        ("ClientBuilder {:?}", format!("{client_builder:?}")),
        ("ClientBuilder {:#?}", format!("{client_builder:#?}")),
        ("ServerBuilder {:?}", format!("{server_builder:?}")),
        ("ServerBuilder {:#?}", format!("{server_builder:#?}")),
    ];
    for (label, output) in &cases {
        assert!(
            !output.contains("sentinel-password"),
            "{label} reveals listener credentials: {output}"
        );
        assert!(
            !output.contains("tcp://192.0.2.30:1514?password=sentinel-password"),
            "{label} reveals the full peer URI: {output}"
        );
        assert!(
            !output.contains("192.0.2.20:4001"),
            "{label} reveals the relay address: {output}"
        );
        assert!(
            !output.contains("sentinel-pkarr-secret"),
            "{label} reveals a PKARR relay URL: {output}"
        );
        assert!(
            !output.contains("sentinel-bootstrap-mode"),
            "{label} reveals the bootstrap mode text: {output}"
        );
        // Useful nonsecret data is still exposed.
        assert!(
            output.contains("NetworkSpec"),
            "{label} lacks the name: {output}"
        );
        assert!(output.contains("bootstrap_count"), "{label}: {output}");
        assert!(output.contains("ygg_peer_count"), "{label}: {output}");
        assert!(output.contains("ygg_listen_count"), "{label}: {output}");
        assert!(
            output.contains("ygg_listen_keys_count"),
            "{label}: {output}"
        );
        assert!(output.contains("ygg_advertise_count"), "{label}: {output}");
        assert!(
            output.contains("bootstrap_dns_present"),
            "{label}: {output}"
        );
        assert!(output.contains("pkarr_relay_count"), "{label}: {output}");
        assert!(output.contains("relay_present"), "{label}: {output}");
    }
    // A spec without a relay still reports its absence, not a placeholder leak.
    let plain = spec();
    let output = format!("{plain:?}");
    assert!(output.contains("ygg_peer_count: 1"), "{output}");
    assert!(output.contains("ygg_listen_count: 0"), "{output}");
    assert!(output.contains("ygg_listen_keys_count: None"), "{output}");
    assert!(output.contains("relay_present: false"), "{output}");
}
