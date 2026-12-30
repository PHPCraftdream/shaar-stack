// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::*;

const SERVER: [u8; 32] = [7; 32];
const OTHER_SERVER: [u8; 32] = [8; 32];
const STAMP: u64 = 1_700_000_000_000_000;

fn key(fill: u8) -> AddressKey {
    AddressKey::from_bytes([fill; KEY_BYTES])
}

fn mixed() -> Vec<SocketAddr> {
    vec![
        "203.0.113.7:4433".parse().unwrap(),
        "[2001:db8::7]:4433".parse().unwrap(),
        "10.0.0.2:40000".parse().unwrap(),
        "[2001:db8::8]:1".parse().unwrap(),
    ]
}

#[test]
fn a_holder_of_the_key_opens_the_exact_list_in_order() {
    let list = mixed();
    let value = seal_addresses(&key(1), &SERVER, STAMP, &list).unwrap();
    assert!(is_sealed(&value));
    assert!(value.len() <= MAX_USER_DATA, "{} characters", value.len());
    assert_eq!(
        open_addresses(&key(1), &SERVER, STAMP, &value).unwrap(),
        list
    );
    let one: Vec<SocketAddr> = vec!["198.51.100.9:9".parse().unwrap()];
    let value = seal_addresses(&key(1), &SERVER, STAMP, &one).unwrap();
    assert_eq!(
        open_addresses(&key(1), &SERVER, STAMP, &value).unwrap(),
        one
    );
}

#[test]
fn four_ipv6_addresses_still_fit_the_user_data_limit() {
    let list: Vec<SocketAddr> = (1..=4)
        .map(|index| {
            format!("[2001:db8::{index:x}]:{}", 40000 + index)
                .parse()
                .unwrap()
        })
        .collect();
    let value = seal_addresses(&key(1), &SERVER, STAMP, &list).unwrap();
    assert!(value.len() <= MAX_USER_DATA, "{} characters", value.len());
    assert_eq!(
        open_addresses(&key(1), &SERVER, STAMP, &value).unwrap(),
        list
    );
}

#[test]
fn every_publication_is_fresh_but_all_of_them_open() {
    let list = mixed();
    let first = seal_addresses(&key(1), &SERVER, STAMP, &list).unwrap();
    let second = seal_addresses(&key(1), &SERVER, STAMP, &list).unwrap();
    assert_ne!(first, second, "the salt is random per publication");
    for value in [first, second] {
        assert_eq!(
            open_addresses(&key(1), &SERVER, STAMP, &value).unwrap(),
            list
        );
    }
}

#[test]
fn timestamp_changes_the_live_ciphertext_key_even_with_the_same_salt() {
    let first = mixed();
    let second: Vec<SocketAddr> = first.iter().rev().copied().collect();
    let salt = [0xA5; SALT_BYTES];
    let first_plain = encode_payload(&first, &[]).unwrap();
    let second_plain = encode_payload(&second, &[]).unwrap();
    assert_eq!(first_plain.len(), second_plain.len());

    let first_value = seal_payload_with_salt(&key(1), &SERVER, STAMP, &first, &[], &salt).unwrap();
    let second_value =
        seal_payload_with_salt(&key(1), &SERVER, STAMP + 1, &second, &[], &salt).unwrap();
    assert_eq!(
        open_addresses(&key(1), &SERVER, STAMP, &first_value).unwrap(),
        first
    );
    assert_eq!(
        open_addresses(&key(1), &SERVER, STAMP + 1, &second_value).unwrap(),
        second
    );
    assert_eq!(
        open_addresses(&key(1), &SERVER, STAMP + 1, &first_value),
        Err(SealError::Authentication)
    );

    let first_blob = base64url_decode(first_value.strip_prefix(MARK).unwrap()).unwrap();
    let second_blob = base64url_decode(second_value.strip_prefix(MARK).unwrap()).unwrap();
    // Both records use the same injected salt; only timestamp and equal-size payload differ.
    assert_eq!(&first_blob[..SALT_BYTES], &salt);
    assert_eq!(&second_blob[..SALT_BYTES], &salt);
    let first_ciphertext = &first_blob[SALT_BYTES..][..first_plain.len()];
    let second_ciphertext = &second_blob[SALT_BYTES..][..second_plain.len()];
    let ciphertext_xor: Vec<u8> = first_ciphertext
        .iter()
        .zip(second_ciphertext)
        .map(|(left, right)| *left ^ *right)
        .collect();
    let plaintext_xor: Vec<u8> = first_plain
        .iter()
        .zip(second_plain.iter())
        .map(|(left, right)| *left ^ *right)
        .collect();
    assert_ne!(ciphertext_xor, plaintext_xor, "the AEAD tags are excluded");
}

#[test]
fn old_sealed_mark_is_recognized_but_refused_without_fallback() {
    let current = seal_addresses(&key(1), &SERVER, STAMP, &mixed()).unwrap();
    let old = format!("shaar1.{}", current.strip_prefix(MARK).unwrap());
    assert!(is_sealed(&old));
    assert_eq!(
        open_payload(&key(1), &SERVER, STAMP, &old),
        Err(SealError::UnsupportedVersion)
    );
}

#[test]
fn a_wrong_key_server_or_timestamp_does_not_open() {
    let value = seal_addresses(&key(1), &SERVER, STAMP, &mixed()).unwrap();
    for (label, result) in [
        ("key", open_addresses(&key(2), &SERVER, STAMP, &value)),
        (
            "server",
            open_addresses(&key(1), &OTHER_SERVER, STAMP, &value),
        ),
        (
            "timestamp",
            open_addresses(&key(1), &SERVER, STAMP + 1, &value),
        ),
    ] {
        assert_eq!(result, Err(SealError::Authentication), "{label}");
    }
}

#[test]
fn a_flipped_character_is_rejected_at_every_position() {
    let value = seal_addresses(&key(1), &SERVER, STAMP, &mixed()).unwrap();
    for index in MARK.len()..value.len() {
        let mut bytes = value.clone().into_bytes();
        bytes[index] = if bytes[index] == b'A' { b'B' } else { b'A' };
        let altered = String::from_utf8(bytes).unwrap();
        assert!(
            open_addresses(&key(1), &SERVER, STAMP, &altered).is_err(),
            "position {index}"
        );
    }
}

#[test]
fn malformed_values_are_format_errors() {
    let value = seal_addresses(&key(1), &SERVER, STAMP, &mixed()).unwrap();
    let encoded = &value[MARK.len()..];
    let cases = [
        ("no mark", encoded.to_owned()),
        ("other mark", format!("shaar3.{encoded}")),
        ("empty body", MARK.to_owned()),
        ("too short", format!("{MARK}AAAA")),
        ("padding", format!("{value}=")),
        (
            "outside alphabet",
            format!("{MARK}{}+", &encoded[..encoded.len() - 1]),
        ),
        ("impossible length", format!("{value}A")),
        ("truncated", value[..value.len() - 4].to_owned()),
    ];
    for (label, text) in cases {
        let result = open_addresses(&key(1), &SERVER, STAMP, &text);
        assert!(result.is_err(), "{label}: {result:?}");
    }
    assert_eq!(
        open_addresses(&key(1), &SERVER, STAMP, "plain"),
        Err(SealError::Format)
    );
}

#[test]
fn the_address_count_is_bounded_on_both_sides() {
    let five: Vec<SocketAddr> = (1..=5)
        .map(|index| format!("198.51.100.{index}:9").parse().unwrap())
        .collect();
    assert_eq!(
        seal_addresses(&key(1), &SERVER, STAMP, &five),
        Err(SealError::Addresses)
    );
    assert_eq!(
        seal_addresses(&key(1), &SERVER, STAMP, &[]),
        Err(SealError::Addresses)
    );
    assert_eq!(parse_payload(&[]), Err(SealError::Addresses));
    assert_eq!(parse_payload(&[0]), Err(SealError::Addresses));
    assert_eq!(parse_payload(&[5]), Err(SealError::Addresses));
    assert_eq!(
        parse_payload(&[1, 4, 1, 2, 3, 4, 0]),
        Err(SealError::Addresses),
        "short port"
    );
    assert_eq!(
        parse_payload(&[1, 5, 1, 2, 3, 4, 0, 9]),
        Err(SealError::Addresses),
        "unknown family"
    );
    assert_eq!(
        parse_payload(&[1, 4, 1, 2, 3, 4, 0, 9]).unwrap(),
        (vec!["1.2.3.4:9".parse::<SocketAddr>().unwrap()], Vec::new())
    );
}

#[test]
fn base64url_matches_the_rfc_vectors_and_round_trips() {
    for (plain, encoded) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
        (&[0xfb, 0xff], "-_8"),
        (&[0xff, 0xff, 0xff], "____"),
    ] {
        assert_eq!(base64url_encode(plain), encoded);
        assert_eq!(base64url_decode(encoded).as_deref(), Some(plain));
    }
    for length in 0..=64u8 {
        let plain: Vec<u8> = (0..length).map(|byte| byte.wrapping_mul(37)).collect();
        assert_eq!(
            base64url_decode(&base64url_encode(&plain)).as_deref(),
            Some(&plain[..])
        );
    }
    // Non-canonical trailing bits and lengths that no encoder produces are refused.
    assert_eq!(base64url_decode("Zh"), None);
    assert_eq!(base64url_decode("Zm9"), None, "\"fo\" encodes to Zm8");
    assert_eq!(base64url_decode("Zm_"), None);
    assert_eq!(base64url_decode("A"), None);
    assert_eq!(base64url_decode("Zg=="), None);
}

#[test]
fn the_key_never_shows_in_debug_output() {
    let text = format!("{:?}", key(0xAB));
    assert_eq!(text, "AddressKey(..)");
}

#[test]
fn a_key_file_of_the_identity_format_loads_and_a_malformed_one_does_not() {
    let directory = std::env::temp_dir().join(format!(
        "shaar-address-key-{}-{}",
        std::process::id(),
        iroh_base::SecretKey::generate().public()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("address.key");
    super::super::store::create_new_blocking(&path, &[0x5A; 32]).unwrap();
    let loaded = AddressKey::load_blocking(&path).unwrap();
    let value = seal_addresses(&loaded, &SERVER, STAMP, &mixed()).unwrap();
    assert_eq!(
        open_addresses(&key(0x5A), &SERVER, STAMP, &value).unwrap(),
        mixed()
    );
    assert!(AddressKey::load_blocking(&directory.join("missing.key")).is_err());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn no_extension_preserves_the_exact_legacy_plaintext() {
    let addresses = ["127.0.0.1:9000".parse().unwrap()];
    let legacy = [1, 4, 127, 0, 0, 1, 0x23, 0x28];
    assert_eq!(encode_payload(&addresses, &[]).unwrap().as_slice(), legacy);
    assert_eq!(
        parse_payload(&legacy).unwrap(),
        (addresses.to_vec(), vec![])
    );
}

#[test]
fn malformed_optional_data_never_discards_authenticated_direct_addresses() {
    let base = [1, 4, 127, 0, 0, 1, 0x23, 0x28];
    let direct: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    for suffix in [
        b"unknown".as_slice(),
        b"YG2",
        b"YG2\x00",
        b"YG2\x03",
        b"YG2\x02\x14\x7f\0\0\x01\0\x09",
        b"YG2\x01\x14\x7f\0\0\x01\0",
        b"YG2\x01\x14\x7f\0\0\x01\0\x09x",
        b"YG2\x01\x34\x7f\0\0\x01\0\x09",
        b"YG2\x01\x15\x7f\0\0\x01\0\x09",
        b"YG2\x01\x14\x7f\0\0\x01\0\0",
        b"YG2\x01\x14\0\0\0\0\0\x09",
    ] {
        assert!(parse_listener_text(&base64url_encode(suffix)).is_empty());
        let plain = [base.as_slice(), suffix].concat();
        let value = seal_plain(&key(1), &SERVER, STAMP, &plain).unwrap();
        assert_eq!(
            open_payload(&key(1), &SERVER, STAMP, &value).unwrap(),
            (vec![direct], Vec::new())
        );
    }
}

#[test]
fn maximum_binary_payload_fits_the_sealed_record_budget() {
    let addresses = ["[::1]:65535".parse().unwrap(); 4];
    let peers = ["tcp://[::1]:65535", "tls://[::1]:65534"].map(str::to_owned);
    let plain = encode_payload(&addresses, &peers).unwrap();
    assert_eq!(plain.len(), 119);
    assert_eq!(
        listener_text(&peers).unwrap(),
        base64url_encode(&plain[77..])
    );
    let value = seal_payload(&key(1), &SERVER, STAMP, &addresses, &peers).unwrap();
    assert_eq!(value.len(), 209);
    assert_eq!(
        open_payload(&key(1), &SERVER, STAMP, &value).unwrap(),
        (addresses.to_vec(), peers.to_vec())
    );
}
