//! The frozen special-purpose IPv4 prefix table: one named test per prefix, its start,
//! end and the first addresses on both sides, plus public addresses outside every prefix.

use std::net::Ipv4Addr;

use super::super::wire::is_special_ipv4;

/// Per-prefix probes: every frozen prefix has its own named test with the
/// prefix start and end asserted special, plus the first addresses immediately
/// below and above the prefix checked against their expected status. Several
/// edges touch overlapping frozen prefixes (0/8's below probe is the broadcast
/// address, 224/4's above probe is inside reserved 240/4, 240/4's edges touch
/// multicast and broadcast, and 255.255.255.255/32 wraps into unspecified);
/// those probes are asserted special, not public.
fn assert_prefix(
    name: &str,
    start: [u8; 4],
    end: [u8; 4],
    below: ([u8; 4], bool),
    above: ([u8; 4], bool),
) {
    let start = Ipv4Addr::from(start);
    let end = Ipv4Addr::from(end);
    assert!(
        is_special_ipv4(start),
        "{name}: start {start} must be special"
    );
    assert!(is_special_ipv4(end), "{name}: end {end} must be special");
    let (below_bytes, below_special) = below;
    let below = Ipv4Addr::from(below_bytes);
    assert_eq!(
        is_special_ipv4(below),
        below_special,
        "{name}: below-probe {below}"
    );
    let (above_bytes, above_special) = above;
    let above = Ipv4Addr::from(above_bytes);
    assert_eq!(
        is_special_ipv4(above),
        above_special,
        "{name}: above-probe {above}"
    );
}

#[test]
fn prefix_unspecified_network_0_0_0_0_slash_8() {
    assert_prefix(
        "0.0.0.0/8",
        [0, 0, 0, 0],
        [0, 255, 255, 255],
        ([255, 255, 255, 255], true), // broadcast: also special
        ([1, 0, 0, 0], false),
    );
}

#[test]
fn prefix_private_10_slash_8() {
    assert_prefix(
        "10.0.0.0/8",
        [10, 0, 0, 0],
        [10, 255, 255, 255],
        ([9, 255, 255, 255], false),
        ([11, 0, 0, 0], false),
    );
}

#[test]
fn prefix_cgnat_100_64_slash_10() {
    assert_prefix(
        "100.64.0.0/10",
        [100, 64, 0, 0],
        [100, 127, 255, 255],
        ([100, 63, 255, 255], false),
        ([100, 128, 0, 0], false),
    );
}

#[test]
fn prefix_loopback_127_slash_8() {
    assert_prefix(
        "127.0.0.0/8",
        [127, 0, 0, 0],
        [127, 255, 255, 255],
        ([126, 255, 255, 255], false),
        ([128, 0, 0, 0], false),
    );
}

#[test]
fn prefix_link_local_169_254_slash_16() {
    assert_prefix(
        "169.254.0.0/16",
        [169, 254, 0, 0],
        [169, 254, 255, 255],
        ([169, 253, 255, 255], false),
        ([169, 255, 0, 0], false),
    );
}

#[test]
fn prefix_private_172_16_slash_12() {
    assert_prefix(
        "172.16.0.0/12",
        [172, 16, 0, 0],
        [172, 31, 255, 255],
        ([172, 15, 255, 255], false),
        ([172, 32, 0, 0], false),
    );
}

#[test]
fn prefix_ietf_protocol_192_0_0_slash_24() {
    assert_prefix(
        "192.0.0.0/24",
        [192, 0, 0, 0],
        [192, 0, 0, 255],
        ([191, 255, 255, 255], false),
        ([192, 0, 1, 0], false),
    );
}

#[test]
fn prefix_documentation_192_0_2_slash_24() {
    assert_prefix(
        "192.0.2.0/24",
        [192, 0, 2, 0],
        [192, 0, 2, 255],
        ([192, 0, 1, 255], false),
        ([192, 0, 3, 0], false),
    );
}

#[test]
fn prefix_private_192_168_slash_16() {
    assert_prefix(
        "192.168.0.0/16",
        [192, 168, 0, 0],
        [192, 168, 255, 255],
        ([192, 167, 255, 255], false),
        ([192, 169, 0, 0], false),
    );
}

#[test]
fn prefix_6to4_relay_192_88_99_slash_24() {
    assert_prefix(
        "192.88.99.0/24",
        [192, 88, 99, 0],
        [192, 88, 99, 255],
        ([192, 88, 98, 255], false),
        ([192, 88, 100, 0], false),
    );
}

#[test]
fn prefix_benchmarking_198_18_slash_15() {
    assert_prefix(
        "198.18.0.0/15",
        [198, 18, 0, 0],
        [198, 19, 255, 255],
        ([198, 17, 255, 255], false),
        ([198, 20, 0, 0], false),
    );
}

#[test]
fn prefix_documentation_198_51_100_slash_24() {
    assert_prefix(
        "198.51.100.0/24",
        [198, 51, 100, 0],
        [198, 51, 100, 255],
        ([198, 51, 99, 255], false),
        ([198, 51, 101, 0], false),
    );
}

#[test]
fn prefix_documentation_203_0_113_slash_24() {
    assert_prefix(
        "203.0.113.0/24",
        [203, 0, 113, 0],
        [203, 0, 113, 255],
        ([203, 0, 112, 255], false),
        ([203, 0, 114, 0], false),
    );
}

#[test]
fn prefix_multicast_224_slash_4() {
    assert_prefix(
        "224.0.0.0/4",
        [224, 0, 0, 0],
        [239, 255, 255, 255],
        ([223, 255, 255, 255], false),
        ([240, 0, 0, 0], true), // reserved 240/4: also special
    );
}

#[test]
fn prefix_reserved_240_slash_4() {
    assert_prefix(
        "240.0.0.0/4",
        [240, 0, 0, 0],
        [255, 255, 255, 254],
        ([239, 255, 255, 255], true), // multicast: also special
        ([255, 255, 255, 255], true), // broadcast: also special
    );
}

#[test]
fn prefix_broadcast_255_255_255_255_slash_32() {
    assert_prefix(
        "255.255.255.255/32",
        [255, 255, 255, 255],
        [255, 255, 255, 255],
        ([255, 255, 255, 254], true), // inside reserved 240/4
        ([0, 0, 0, 0], true),         // wraps into unspecified 0/8
    );
}

#[test]
fn public_addresses_outside_every_frozen_prefix_are_valid() {
    assert!(is_special_ipv4(Ipv4Addr::UNSPECIFIED));
    assert!(is_special_ipv4(Ipv4Addr::BROADCAST));
    assert!(!is_special_ipv4(Ipv4Addr::new(64, 112, 0, 5)));
    assert!(!is_special_ipv4(Ipv4Addr::new(9, 9, 9, 9)));
    assert!(!is_special_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
}
