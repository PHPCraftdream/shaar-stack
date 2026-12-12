//! Acceptance tests of the embedded eligible catalog: snapshot totals and the
//! independent expansion of first, last, and multi-address profiles.

use std::net::Ipv4Addr;

use super::reader::embedded;
use crate::startup::preflight::secure::select::descriptor::EndpointKind;

#[test]
fn embedded_snapshot_totals_are_intentional() {
    // A catalog refresh must intentionally update these literal contract totals.
    let catalog = embedded().expect("embedded catalog is valid");
    let doh_get = catalog
        .descriptors
        .iter()
        .filter(|item| matches!(item.kind, EndpointKind::DohGet { .. }))
        .count();
    let doh_post = catalog
        .descriptors
        .iter()
        .filter(|item| matches!(item.kind, EndpointKind::Doh { .. }))
        .count();
    let dot = catalog
        .descriptors
        .iter()
        .filter(|item| matches!(item.kind, EndpointKind::Dot))
        .count();
    assert_eq!(catalog.descriptors.len(), 146);
    assert_eq!(doh_get, 142);
    assert_eq!(doh_post, 0);
    assert_eq!(dot, 4);
    assert_eq!(catalog.distinct_ips, 141);
    assert_eq!(catalog.profiles, 130);
}

#[test]
fn first_last_and_multi_address_profiles_expand_independently() {
    let catalog = embedded().expect("embedded catalog is valid");
    let first = catalog
        .descriptors
        .iter()
        .filter(|item| item.tls_name == "dns.google")
        .collect::<Vec<_>>();
    assert_eq!(first.len(), 4);
    assert_eq!(
        first
            .iter()
            .filter(|item| item.ip == Ipv4Addr::new(8, 8, 4, 4))
            .count(),
        2
    );
    assert_eq!(
        first
            .iter()
            .filter(|item| item.ip == Ipv4Addr::new(8, 8, 8, 8))
            .count(),
        2
    );
    assert_eq!(
        first
            .iter()
            .filter(|item| matches!(item.kind, EndpointKind::Dot))
            .count(),
        2
    );

    let last = catalog
        .descriptors
        .iter()
        .filter(|item| item.tls_name == "sea01.dnscry.pt")
        .collect::<Vec<_>>();
    assert_eq!(last.len(), 1);
    assert_eq!(last[0].ip, Ipv4Addr::new(209, 182, 225, 103));
    assert!(matches!(last[0].kind, EndpointKind::DohGet { .. }));

    let multi = catalog
        .descriptors
        .iter()
        .filter(|item| item.tls_name == "private.canadianshield.cira.ca")
        .collect::<Vec<_>>();
    assert_eq!(multi.len(), 2);
    assert_eq!(
        multi
            .iter()
            .filter(|item| { item.ip == Ipv4Addr::new(149, 112, 121, 10) })
            .count(),
        1
    );
    assert_eq!(
        multi
            .iter()
            .filter(|item| { item.ip == Ipv4Addr::new(149, 112, 122, 10) })
            .count(),
        1
    );
}
