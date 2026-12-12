//! Reader tests: strict subset syntax, bounded expansion and catalog invariants.

use super::json::Parser;
use super::reader::parse;

const PROFILE: &str = concat!(
    r#"{"provider_id":"dns-00000000000000000001","#,
    r#""operator_id":"op-00000000000000000001","name":"one.example","#,
    r#""ipv4":["8.8.8.8"],"transports":[{"protocol":"doh","port":443,"#,
    r#""path":"/dns-query","method":"GET"}],"jurisdiction":"unknown","#,
    r#""filtering":"unfiltered","logging":"unknown","source_ids":["dnscrypt"],"#,
    r#""lineage_groups":["dnscrypt"],"#,
    r#""transport_lineages":{"doh:443:/dns-query":["dnscrypt"]},"#,
    r#""upstream_digest":"0000000000000000000000000000000000000000000000000000000000000000","#,
    r#""added":"2026-12-09","reviewed":"2026-12-09","#,
    r#""eligibility":{"state":"eligible","reason":"listed-not-filtering"}}"#,
);

fn source(profiles: &str) -> String {
    format!("{{\"catalog_version\":1,\"as_of\":\"2026-12-09\",\"profiles\":[{profiles}]}}")
}

fn rejected(raw: &[u8]) -> bool {
    parse(raw).is_err()
}

#[test]
fn syntax_duplicate_version_and_depth_fail_closed() {
    assert!(rejected(b"{"));
    let duplicate = source(PROFILE).replace(
        "\"catalog_version\":1",
        "\"catalog_version\":1,\"catalog_version\":1",
    );
    assert!(rejected(duplicate.as_bytes()));
    assert!(rejected(
        source(PROFILE)
            .replace("\"catalog_version\":1", "\"catalog_version\":2")
            .as_bytes()
    ));
    // Sixteen open brackets inside `profiles` alone exceed the depth bound;
    // the document is otherwise well-formed, so only depth can reject it.
    let nested = format!(
        "{{\"catalog_version\":1,\"as_of\":\"2026-12-09\",\"profiles\":[{}0{}]}}",
        "[".repeat(16),
        "]".repeat(16),
    );
    assert!(rejected(nested.as_bytes()));
}

#[test]
fn source_profile_and_expansion_limits_fail_before_descriptor_growth() {
    // Whitespace-padded but semantically valid: only the size guard can
    // reject this, a malformed-JSON-only input would fail regardless.
    let mut oversized = vec![b' '; 8 * 1024 * 1024 + 1];
    let document = b"{\"catalog_version\":1,\"as_of\":\"2026-12-09\",\"profiles\":[]}";
    oversized[..document.len()].copy_from_slice(document);
    assert!(rejected(&oversized));

    let first = expanded_profile(16, 8, 1);
    let second = expanded_profile(16, 8, 2);
    let third = expanded_profile(1, 1, 3);
    assert!(rejected(
        source(&format!("{first},{second},{third}")).as_bytes()
    ));
}

#[test]
fn row_safety_eligibility_and_lineage_are_enforced() {
    for (from, to) in [
        ("\"state\":\"eligible\"", "\"state\":\"held\""),
        (
            "\"filtering\":\"unfiltered\"",
            "\"filtering\":\"filtering\"",
        ),
        ("/dns-query", "/dns-query?x"),
        ("8.8.8.8", "127.0.0.1"),
        ("one.example", "One.example"),
        (
            "\"path\":\"/dns-query\"",
            "\"path\":\"/dns-query\",\"unknown\":0",
        ),
    ] {
        assert!(rejected(source(&PROFILE.replace(from, to)).as_bytes()));
    }
    let bad_lineage = PROFILE.replace(
        "\"doh:443:/dns-query\":[\"dnscrypt\"]",
        "\"dot:853:-\":[\"dnscrypt\"]",
    );
    assert!(rejected(source(&bad_lineage).as_bytes()));

    // Expansion bound violations: too many IPs and too many transports.
    assert!(rejected(source(&expanded_profile(17, 1, 4)).as_bytes()));
    assert!(rejected(source(&expanded_profile(1, 9, 5)).as_bytes()));

    // Invalid transport port and method are rejected even with a valid lineage.
    let bad_port = PROFILE.replace("\"port\":443", "\"port\":442").replace(
        "\"doh:443:/dns-query\":[\"dnscrypt\"]",
        "\"doh:442:/dns-query\":[\"dnscrypt\"]",
    );
    assert!(rejected(source(&bad_port).as_bytes()));
    let bad_method = PROFILE.replace("\"method\":\"GET\"", "\"method\":\"DELETE\"");
    assert!(rejected(source(&bad_method).as_bytes()));
}

#[test]
fn descriptor_257_is_rejected_and_complete_ids_are_not_truncated() {
    let many = (0..33)
        .map(|index| expanded_profile(1, 8, index + 1))
        .collect::<Vec<_>>()
        .join(",");
    assert!(rejected(source(&many).as_bytes()));

    let second = PROFILE
        .replace("dns-00000000000000000001", "dns-0000000000000000abcd")
        .replace("op-00000000000000000001", "op-0000000000000000abcd")
        .replace("one.example", "two.example")
        .replace("8.8.8.8", "1.1.1.1");
    let parsed = parse(source(&format!("{PROFILE},{second}")).as_bytes())
        .expect("full identifiers are interned");
    assert_eq!(parsed.provider_ids.len(), 2);
    assert!(
        parsed
            .provider_ids
            .contains(&"dns-00000000000000000001".to_owned())
    );
    assert!(
        parsed
            .provider_ids
            .contains(&"dns-0000000000000000abcd".to_owned())
    );
    // The operator IDs share their first 64 bits; the separate operator
    // intern table must still keep them distinct.
    assert_eq!(parsed.operator_ids.len(), 2);
    assert!(
        parsed
            .operator_ids
            .contains(&"op-00000000000000000001".to_owned())
    );
    assert!(
        parsed
            .operator_ids
            .contains(&"op-0000000000000000abcd".to_owned())
    );
}

#[test]
fn special_use_ipv4_addresses_are_denied() {
    for address in [
        "192.0.2.1",
        "192.0.0.1",
        "192.31.196.1",
        "192.52.193.1",
        "192.88.99.1",
        "192.175.48.1",
    ] {
        assert!(rejected(
            source(&PROFILE.replace("8.8.8.8", address)).as_bytes()
        ));
    }
}

fn expanded_profile(ip_count: usize, route_count: usize, seed: usize) -> String {
    let ips = (1..=ip_count)
        .map(|last| format!("\"8.8.{}.{}\"", seed, last))
        .collect::<Vec<_>>()
        .join(",");
    let routes = (0..route_count)
        .map(|index| {
            format!(
                "{{\"protocol\":\"doh\",\"port\":443,\"path\":\"/r{index}\",\"method\":\"GET\"}}"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let evidence = (0..route_count)
        .map(|index| format!("\"doh:443:/r{index}\":[\"dnscrypt\"]"))
        .collect::<Vec<_>>()
        .join(",");
    PROFILE
        .replace("dns-00000000000000000001", &format!("dns-{:020}", seed))
        .replace("op-00000000000000000001", &format!("op-{:020}", seed))
        .replace("one.example", &format!("profile{seed}.example"))
        .replace("[\"8.8.8.8\"]", &format!("[{ips}]"))
        .replace(
            "[{\"protocol\":\"doh\",\"port\":443,\"path\":\"/dns-query\",\"method\":\"GET\"}]",
            &format!("[{routes}]"),
        )
        .replace(
            "{\"doh:443:/dns-query\":[\"dnscrypt\"]}",
            &format!("{{{evidence}}}"),
        )
}

/// A syntactically valid value nested one level beyond MAX_DEPTH must be
/// rejected by the parser itself, independent of catalog schema checks.
#[test]
fn depth_guard_rejects_over_limit_nesting() {
    let mut input = "0".to_owned();
    for _ in 0..17 {
        input = format!("[{input}]");
    }
    assert!(Parser::new(input.as_bytes()).parse().is_err());
}

/// 10,001 syntactically valid `{}` profile entries: the JSON parser must
/// reject more than 10,000 profile entries before growing the array.
#[test]
fn parser_rejects_more_than_max_profiles_before_array_growth() {
    let input = format!(
        "{{\"catalog_version\":1,\"as_of\":\"2026-12-09\",\"profiles\":[{}]}}",
        vec!["{}"; 10_001].join(","),
    );
    assert!(Parser::new(input.as_bytes()).parse().is_err());
}
