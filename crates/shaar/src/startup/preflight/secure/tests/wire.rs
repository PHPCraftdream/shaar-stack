//! Wire codec tests: question building, response parsing, the frozen
//! special-purpose IPv4 prefixes with one named test per prefix, and hostile
//! responses (short or wrong question echo, truncation, CNAME conflicts and
//! loops, additional-section answers, record ceilings).

use std::net::Ipv4Addr;

use super::super::transport::WireError;
use super::super::wire::{MAX_RECORDS, build_question, is_special_ipv4, parse_answer};
use super::fixtures;

const QUESTION_ID: u16 = 0x4a_61;

fn question_bytes(name: &str) -> Vec<u8> {
    build_question(QUESTION_ID, name).expect("valid question")
}

fn answer(response: &[u8], request: &[u8]) -> Result<(Vec<Ipv4Addr>, u32), WireError> {
    parse_answer(request, response).map(|set| (set.addresses, set.min_ttl))
}

fn a_record(owner: &[u8], ttl: u32, octets: [u8; 4]) -> (&[u8], u32, [u8; 4]) {
    (owner, ttl, octets)
}

/// The QNAME wire bytes of the first question of `request`.
fn qname_of(request: &[u8]) -> Vec<u8> {
    let mut offset = 12;
    while request[offset] != 0 {
        offset += usize::from(request[offset]) + 1;
    }
    request[12..offset + 1].to_vec()
}

#[test]
fn numeric_question_is_single_in_a() {
    let question = question_bytes("peer.example.test");
    assert_eq!(&question[0..2], &QUESTION_ID.to_be_bytes());
    assert_eq!(&question[2..4], &[0x01, 0x00]); // RD only
    assert_eq!(&question[4..6], &1u16.to_be_bytes()); // QDCOUNT
    assert_eq!(&question[6..12], &[0; 6]); // other counts zero
    assert_eq!(&question[question.len() - 4..], &[0, 1, 0, 1]); // A, IN
    assert!(question.len() <= 512);
}

#[test]
fn question_rejects_bad_names() {
    assert_eq!(build_question(1, ""), Err(WireError::Malformed));
    assert_eq!(build_question(1, "under dot"), Err(WireError::Malformed));
    assert_eq!(build_question(1, "trailing."), Err(WireError::Malformed));
    let long_label = "a".repeat(64);
    assert_eq!(build_question(1, &long_label), Err(WireError::Malformed));
    let long_name = format!("{}.{}", "a".repeat(60), "b".repeat(200));
    assert_eq!(build_question(1, &long_name), Err(WireError::Malformed));
}

#[test]
fn good_answer_returns_only_chain_addresses() {
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[
            a_record(&owner, 300, [64, 112, 0, 5]),
            a_record(&owner, 100, [9, 9, 9, 9]),
        ],
    );
    let (addresses, min_ttl) = answer(&response, &request).expect("good answer");
    assert_eq!(
        addresses,
        vec![Ipv4Addr::new(64, 112, 0, 5), Ipv4Addr::new(9, 9, 9, 9)]
    );
    assert_eq!(min_ttl, 100);
}

#[test]
fn mixed_public_and_special_answers_return_only_public() {
    // Special-purpose records are ignored, not fatal: a mixed answer still
    // returns its public values with the smallest seen public TTL.
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[
            a_record(&owner, 300, [10, 0, 0, 1]),   // private: filtered
            a_record(&owner, 150, [64, 112, 0, 5]), // public: kept
            a_record(&owner, 90, [127, 0, 0, 1]),   // loopback: filtered
            a_record(&owner, 60, [1, 2, 3, 4]),     // public: kept
        ],
    );
    let (addresses, min_ttl) = answer(&response, &request).expect("mixed answer");
    assert_eq!(
        addresses,
        vec![Ipv4Addr::new(64, 112, 0, 5), Ipv4Addr::new(1, 2, 3, 4)]
    );
    assert_eq!(min_ttl, 60);
    // An all-special answer yields no addresses rather than an error.
    let response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[
            a_record(&owner, 60, [169, 254, 0, 9]),
            a_record(&owner, 60, [192, 168, 1, 1]),
        ],
    );
    let (addresses, _min_ttl) = answer(&response, &request).expect("all-special answer");
    assert!(addresses.is_empty());
}

#[test]
fn answer_within_cname_chain_is_returned() {
    let request = question_bytes("alias.example.test");
    let owner = qname_of(&request);
    let mut response = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    // One CNAME answer record, then an A record for the chain end.
    let target = qname_of(&question_bytes("target.example.test"));
    response.extend_from_slice(&owner);
    response.extend_from_slice(&5u16.to_be_bytes()); // TYPE: CNAME
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
    response.extend_from_slice(&200u32.to_be_bytes());
    response.extend_from_slice(&(target.len() as u16).to_be_bytes());
    response.extend_from_slice(&target);
    response.extend_from_slice(&target);
    response.extend_from_slice(&1u16.to_be_bytes()); // TYPE: A
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
    response.extend_from_slice(&90u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[1, 2, 3, 4]);
    response[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT: CNAME and A
    let (addresses, min_ttl) = answer(&response, &request).expect("chain answer");
    assert_eq!(addresses, vec![Ipv4Addr::new(1, 2, 3, 4)]);
    assert_eq!(min_ttl, 90);
}

#[test]
fn min_ttl_bounded_by_traversed_cname_ttl() {
    // The answer must not be cached past an alias that expires earlier than
    // the terminal A records: a CNAME on the traversed chain with a smaller
    // TTL bounds the set's TTL.
    let request = question_bytes("alias.example.test");
    let owner = qname_of(&request);
    let mut response = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    let target = qname_of(&question_bytes("target.example.test"));
    response.extend_from_slice(&owner);
    response.extend_from_slice(&5u16.to_be_bytes()); // TYPE: CNAME
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
    response.extend_from_slice(&30u32.to_be_bytes());
    response.extend_from_slice(&(target.len() as u16).to_be_bytes());
    response.extend_from_slice(&target);
    response.extend_from_slice(&target);
    response.extend_from_slice(&1u16.to_be_bytes()); // TYPE: A
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
    response.extend_from_slice(&90u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[1, 2, 3, 4]);
    response[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT: CNAME and A
    let (addresses, min_ttl) = answer(&response, &request).expect("chain answer");
    assert_eq!(addresses, vec![Ipv4Addr::new(1, 2, 3, 4)]);
    assert_eq!(min_ttl, 30);
}

#[test]
fn wrong_transaction_id_is_rejected() {
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let response = fixtures::encode_response(
        QUESTION_ID.wrapping_add(1),
        0x8180,
        &request,
        &[a_record(&owner, 60, [1, 2, 3, 4])],
    );
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn wrong_question_echo_is_rejected() {
    let request = question_bytes("peer.example.test");
    let other = question_bytes("other.example.test");
    let owner = qname_of(&other);
    let response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &other,
        &[a_record(&owner, 60, [1, 2, 3, 4])],
    );
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn truncated_response_is_typed() {
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let response = fixtures::encode_response(
        QUESTION_ID,
        0x8380, // QR | RD | TC
        &request,
        &[a_record(&owner, 60, [1, 2, 3, 4])],
    );
    assert_eq!(answer(&response, &request), Err(WireError::Truncated));
}

#[test]
fn rcode_failures_are_typed() {
    let request = question_bytes("peer.example.test");
    let response = fixtures::encode_response(QUESTION_ID, 0x8182, &request, &[]); // SERVFAIL
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
    let response = fixtures::encode_response(QUESTION_ID, 0x8185, &request, &[]); // REFUSED
    assert_eq!(answer(&response, &request), Err(WireError::Refused));
    let response = fixtures::encode_response(QUESTION_ID, 0x8183, &request, &[]); // NXDOMAIN
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn cname_self_or_loop_target_is_rejected_immediately() {
    // A CNAME pointing at itself (or at any name already followed) is rejected
    // right away, not after the depth budget runs out.
    let request = question_bytes("loop.example.test");
    let owner = qname_of(&request);
    let mut response = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    for _ in 0..2 {
        response.extend_from_slice(&owner);
        response.extend_from_slice(&5u16.to_be_bytes()); // TYPE: CNAME
        response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&(owner.len() as u16).to_be_bytes());
        response.extend_from_slice(&owner);
    }
    response[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT: two CNAMEs
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn two_node_cname_cycle_is_rejected_without_addresses() {
    let request = question_bytes("a.example.test");
    let owner = qname_of(&request);
    let other = qname_of(&question_bytes("b.example.test"));
    let mut response = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    // a -> b -> a: the second CNAME targets a name already in the chain.
    for (from, to) in [
        (owner.as_slice(), other.as_slice()),
        (other.as_slice(), owner.as_slice()),
    ] {
        response.extend_from_slice(from);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&(to.len() as u16).to_be_bytes());
        response.extend_from_slice(to);
    }
    response[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT: two CNAMEs
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn additional_section_records_are_ignored_not_returned() {
    // A hostile A record smuggled into the additional section never reaches the
    // caller, while the valid answer address survives untouched.
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let mut response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[a_record(&owner, 60, [1, 2, 3, 4])],
    );
    response[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT
    response.extend_from_slice(&owner);
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&60u32.to_be_bytes());
    response.extend_from_slice(&4u16.to_be_bytes());
    response.extend_from_slice(&[9, 9, 9, 9]);
    let (addresses, min_ttl) = answer(&response, &request).expect("answer survives additional");
    assert_eq!(addresses, vec![Ipv4Addr::new(1, 2, 3, 4)]);
    assert_eq!(min_ttl, 60);
}

#[test]
fn total_record_ceiling_spans_all_sections() {
    // 64 records total is accepted; 65 across answer + additional is a
    // protocol failure even though the additional section is otherwise ignored.
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let answer_record = a_record(&owner, 60, [1, 2, 3, 4]);
    let mut at_cap = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        std::slice::from_ref(&answer_record),
    );
    let at_count = 63usize;
    at_cap[10..12].copy_from_slice(&(at_count as u16).to_be_bytes()); // ARCOUNT
    for _ in 0..at_count {
        at_cap.extend_from_slice(&owner);
        at_cap.extend_from_slice(&1u16.to_be_bytes()); // TYPE: A
        at_cap.extend_from_slice(&1u16.to_be_bytes());
        at_cap.extend_from_slice(&60u32.to_be_bytes());
        at_cap.extend_from_slice(&4u16.to_be_bytes());
        at_cap.extend_from_slice(&[9, 9, 9, 9]);
    }
    let (addresses, _) = answer(&at_cap, &request).expect("64 total records accepted");
    assert_eq!(addresses, vec![Ipv4Addr::new(1, 2, 3, 4)]);

    let mut over_cap = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        std::slice::from_ref(&answer_record),
    );
    let over_count = 64usize;
    over_cap[10..12].copy_from_slice(&(over_count as u16).to_be_bytes()); // ARCOUNT
    for _ in 0..over_count {
        over_cap.extend_from_slice(&owner);
        over_cap.extend_from_slice(&1u16.to_be_bytes());
        over_cap.extend_from_slice(&1u16.to_be_bytes());
        over_cap.extend_from_slice(&60u32.to_be_bytes());
        over_cap.extend_from_slice(&4u16.to_be_bytes());
        over_cap.extend_from_slice(&[9, 9, 9, 9]);
    }
    // 65 declared records: refused from the header, before any record is parsed.
    assert_eq!(answer(&over_cap, &request), Err(WireError::Oversize));
}

#[test]
fn non_in_answer_class_is_rejected() {
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let mut response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[a_record(&owner, 60, [1, 2, 3, 4])],
    );
    // Patch the first answer record's CLASS from IN (1) to CH (3). The first
    // answer record starts right after the echoed question's QNAME.
    let record_start = 12 + qname_of(&request).len();
    let class_offset = record_start + 2; // after TYPE
    response[class_offset..class_offset + 2].copy_from_slice(&3u16.to_be_bytes());
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn short_echoed_question_is_rejected_without_panic() {
    // A well-formed one-question response whose echoed name is shorter than
    // the request name must be a protocol failure, not an index panic.
    let request = question_bytes("peer.example.test");
    let mut response = Vec::new();
    response.extend_from_slice(&QUESTION_ID.to_be_bytes());
    response.extend_from_slice(&0x8180u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    response.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // other counts zero
    response.extend_from_slice(&[5, b's', b'h', b'o', b'r', b't', 0]); // short QNAME
    response.extend_from_slice(&[0, 1]); // QTYPE: A
    response.extend_from_slice(&[0, 1]); // QCLASS: IN
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn target_a_before_cname_resolves_in_any_order() {
    // The CNAME target's A record may appear earlier in wire order than the
    // CNAME itself; the chain must still resolve to that address.
    let request = question_bytes("alias.example.test");
    let owner = qname_of(&request);
    let target = qname_of(&question_bytes("target.example.test"));
    let mut response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[a_record(&target, 90, [1, 2, 3, 4])],
    );
    response[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT: two answers
    response.extend_from_slice(&owner);
    response.extend_from_slice(&5u16.to_be_bytes()); // TYPE: CNAME
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
    response.extend_from_slice(&200u32.to_be_bytes());
    response.extend_from_slice(&(target.len() as u16).to_be_bytes());
    response.extend_from_slice(&target);
    let (addresses, min_ttl) = answer(&response, &request).expect("chain resolves out of order");
    assert_eq!(addresses, vec![Ipv4Addr::new(1, 2, 3, 4)]);
    assert_eq!(min_ttl, 90);
}

#[test]
fn conflicting_cnames_for_one_owner_are_rejected() {
    // Two CNAME records for the same owner with different targets are a
    // protocol violation, not an arbitrary choice of one target.
    let request = question_bytes("fork.example.test");
    let owner = qname_of(&request);
    let left = qname_of(&question_bytes("left.example.test"));
    let right = qname_of(&question_bytes("right.example.test"));
    let mut response = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    response[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT
    for (from, to) in [
        (owner.as_slice(), left.as_slice()),
        (owner.as_slice(), right.as_slice()),
    ] {
        response.extend_from_slice(from);
        response.extend_from_slice(&5u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&(to.len() as u16).to_be_bytes());
        response.extend_from_slice(to);
    }
    assert_eq!(answer(&response, &request), Err(WireError::Protocol));
}

#[test]
fn a_record_at_redirected_name_is_not_returned() {
    // The A record at the CNAME source is irrelevant once the name is
    // redirected; only the terminal's address may reach the caller.
    let request = question_bytes("alias.example.test");
    let owner = qname_of(&request);
    let target = qname_of(&question_bytes("target.example.test"));
    let mut response = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[
            a_record(&owner, 60, [9, 9, 9, 9]),  // redirected: must be ignored
            a_record(&target, 90, [1, 2, 3, 4]), // terminal: kept
        ],
    );
    response[6..8].copy_from_slice(&3u16.to_be_bytes()); // ANCOUNT
    response.extend_from_slice(&owner);
    response.extend_from_slice(&5u16.to_be_bytes()); // TYPE: CNAME
    response.extend_from_slice(&1u16.to_be_bytes()); // CLASS: IN
    response.extend_from_slice(&200u32.to_be_bytes());
    response.extend_from_slice(&(target.len() as u16).to_be_bytes());
    response.extend_from_slice(&target);
    let (addresses, _) = answer(&response, &request).expect("chain resolves");
    assert_eq!(addresses, vec![Ipv4Addr::new(1, 2, 3, 4)]);
}

#[test]
fn oversized_response_is_typed() {
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let mut response = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    while response.len() <= 4096 {
        response.extend_from_slice(&owner);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[1, 2, 3, 4]);
    }
    let ancount = u16::try_from(response.len() / 16).expect("ancount fits u16");
    response[6..8].copy_from_slice(&ancount.to_be_bytes());
    assert_eq!(answer(&response, &request), Err(WireError::Oversize));
}

#[test]
fn declared_overcount_is_rejected_before_parsing_records() {
    // A tiny response whose header declares far more records than the frozen
    // ceiling must be rejected from the header alone, before any record bytes
    // are parsed or allocated.
    let request = question_bytes("peer.example.test");
    let mut hostile = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    let ancount = u16::try_from(MAX_RECORDS + 1).expect("ancount fits u16");
    hostile[6..8].copy_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    assert_eq!(answer(&hostile, &request), Err(WireError::Oversize));

    // The declared ceiling itself, split across answer + additional, is only
    // rejected once parsing fails: with 64 declared NS+AR records but no
    // record bytes supplied, `Packet::parse_exact` errors, and that parse
    // error is mapped to a malformed message, not a protocol failure.
    let mut at_cap = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    at_cap[8..10].copy_from_slice(&((MAX_RECORDS / 2) as u16).to_be_bytes()); // NSCOUNT
    at_cap[10..12].copy_from_slice(&((MAX_RECORDS / 2) as u16).to_be_bytes()); // ARCOUNT
    assert_eq!(answer(&at_cap, &request), Err(WireError::Malformed));
}

#[test]
fn wrong_declared_question_count_is_rejected_before_parsing() {
    // Zero or multiple declared questions are refused from the header alone.
    let request = question_bytes("peer.example.test");
    let owner = qname_of(&request);
    let mut zero = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[a_record(&owner, 60, [1, 2, 3, 4])],
    );
    zero[4..6].copy_from_slice(&0u16.to_be_bytes()); // QDCOUNT: zero
    assert_eq!(answer(&zero, &request), Err(WireError::Protocol));
    let mut two = fixtures::encode_response(
        QUESTION_ID,
        0x8180,
        &request,
        &[a_record(&owner, 60, [1, 2, 3, 4])],
    );
    two[4..6].copy_from_slice(&2u16.to_be_bytes()); // QDCOUNT: two
    assert_eq!(answer(&two, &request), Err(WireError::Protocol));
}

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
