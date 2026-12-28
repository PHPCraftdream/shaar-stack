// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use super::super::{PUB1, id};
use crate::native_discovery::codec::parse_dns_profile;

/// A string that begins with `=` belongs to the value like any other.
#[test]
fn a_string_that_begins_with_an_equals_sign_is_not_dropped() {
    let key = id(PUB1);
    let owner = format!("_iroh.{}", key.to_z32());
    let profile = |records: &[&[&str]]| {
        let mut packet = simple_dns::Packet::new_reply(0);
        for strings in records {
            let mut txt = simple_dns::rdata::TXT::new();
            for string in *strings {
                txt.add_string(string).expect("TXT string");
            }
            packet.answers.push(simple_dns::ResourceRecord::new(
                simple_dns::Name::new(&owner).expect("owner name"),
                simple_dns::CLASS::IN,
                1,
                simple_dns::rdata::RData::TXT(txt),
            ));
        }
        let dns = packet.build_bytes_vec_compressed().expect("TXT packet");
        parse_dns_profile(&dns, key)
    };
    assert!(profile(&[&["addr=127.0.0.1:9", "=junk"]]).is_err());
    let split = profile(&[&["addr=127.0.0.1:9"], &["user-data=a", "=b"]]).expect("one value");
    assert_eq!(split.metadata, [("user-data".to_owned(), "a=b".to_owned())]);
}
