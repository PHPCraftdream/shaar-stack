use std::net::Ipv4Addr;

use super::super::transport::WireError;
use super::super::wire::{MAX_RECORDS, MAX_RESPONSE_BYTES, build_question, parse_answer};
use super::fixtures;

const PROPERTY_SEED: u64 = 0x514_d15c_a11e_0001;
const QUESTION_ID: u16 = 0x4a_61;

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bounded(&mut self, upper: usize) -> usize {
        (self.next() as usize) % upper
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

fn question(name: &str) -> Vec<u8> {
    build_question(QUESTION_ID, name).expect("valid DNS question")
}

fn qname(request: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while request[end] != 0 {
        end += usize::from(request[end]) + 1;
    }
    request[12..=end].to_vec()
}

fn good_answer(request: &[u8], ttl: u32) -> Vec<u8> {
    let owner = qname(request);
    fixtures::encode_response(QUESTION_ID, 0x8180, request, &[(&owner, ttl, [9, 8, 7, 6])])
}

/// Only successful answers or the parser's bounded error variants are legal.
fn assert_bounded_outcome(request: &[u8], response: &[u8], seed: u64, case: usize) {
    let result = parse_answer(request, response);
    assert!(
        matches!(
            &result,
            Ok(_)
                | Err(WireError::Malformed)
                | Err(WireError::Protocol)
                | Err(WireError::Oversize)
                | Err(WireError::Truncated)
                | Err(WireError::Refused)
        ),
        "seed {seed:#018x} case {case}: expected bounded outcome, got {result:?}"
    );
}

/// The parser must reject the malformed response with this exact typed error;
/// a fixture that the parser wrongly accepted would fail the assertion.
fn assert_malformed(request: &[u8], response: &[u8], seed: u64, case: usize) {
    assert_eq!(
        parse_answer(request, response),
        Err(WireError::Malformed),
        "seed {seed:#018x} case {case}: malformed fixture accepted"
    );
}

fn assert_wire_error(request: &[u8], response: &[u8], seed: u64, case: usize) {
    let result = parse_answer(request, response);
    assert!(
        matches!(
            &result,
            Err(WireError::Malformed)
                | Err(WireError::Protocol)
                | Err(WireError::Oversize)
                | Err(WireError::Truncated)
                | Err(WireError::Refused)
        ),
        "seed {seed:#018x} case {case}: expected bounded WireError, got {result:?}"
    );
}

#[test]
fn random_bounded_bytes_return_bounded_outcomes() {
    let request = question("peer.example.test");
    let mut generator = Generator(PROPERTY_SEED);
    for case in 0..512 {
        let length = generator.bounded(640);
        let response = generator.bytes(length);
        assert_wire_error(&request, &response, PROPERTY_SEED, case);
    }
}

#[test]
fn mutations_of_a_valid_answer_stay_bounded() {
    let request = question("peer.example.test");
    let response = good_answer(&request, 120);
    let mut generator = Generator(PROPERTY_SEED ^ 0x9e37_79b9);
    for case in 0..256 {
        let mut mutated = response.clone();
        for _ in 0..1 + generator.bounded(4) {
            let at = generator.bounded(mutated.len());
            mutated[at] = generator.next() as u8;
        }
        assert_bounded_outcome(&request, &mutated, PROPERTY_SEED ^ 0x9e37_79b9, case);
    }
}

#[test]
fn responses_over_the_frozen_cap_are_oversize_before_any_parse() {
    let request = question("peer.example.test");
    let mut oversized = good_answer(&request, 60);
    assert!(
        parse_answer(&request, &oversized).is_ok(),
        "seed {PROPERTY_SEED:#018x}: valid baseline response rejected"
    );
    oversized.resize(MAX_RESPONSE_BYTES + 1, 0);
    assert_eq!(
        parse_answer(&request, &oversized),
        Err(WireError::Oversize),
        "seed {PROPERTY_SEED:#018x}: over-cap response not rejected as Oversize"
    );
}

#[test]
fn every_truncation_prefix_of_a_good_response_is_typed() {
    let request = question("peer.example.test");
    let response = good_answer(&request, 120);
    for end in 0..response.len() {
        assert_wire_error(&request, &response[..end], PROPERTY_SEED, end);
    }
    assert!(
        parse_answer(&request, &response).is_ok(),
        "seed {PROPERTY_SEED:#018x} case {}: valid response rejected",
        response.len()
    );
}

#[test]
fn header_and_record_mutations_have_bounded_outcomes() {
    let request = question("peer.example.test");
    let response = good_answer(&request, 120);

    let mut no_questions = response.clone();
    no_questions[4..6].copy_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        parse_answer(&request, &no_questions),
        Err(WireError::Protocol),
        "seed {PROPERTY_SEED:#018x} case 0"
    );

    let mut overdeclared = response.clone();
    overdeclared[6..8].copy_from_slice(&((MAX_RECORDS + 1) as u16).to_be_bytes());
    assert_eq!(
        parse_answer(&request, &overdeclared),
        Err(WireError::Oversize),
        "seed {PROPERTY_SEED:#018x} case 1"
    );

    let mut wrong_id = response.clone();
    wrong_id[1] ^= 1;
    assert_eq!(
        parse_answer(&request, &wrong_id),
        Err(WireError::Protocol),
        "seed {PROPERTY_SEED:#018x} case 2"
    );

    let mut truncated = response.clone();
    truncated[2] |= 0x02;
    assert_eq!(
        parse_answer(&request, &truncated),
        Err(WireError::Truncated),
        "seed {PROPERTY_SEED:#018x} case 3"
    );

    let mut wrong_echo = response.clone();
    wrong_echo[13] ^= 1;
    assert_eq!(
        parse_answer(&request, &wrong_echo),
        Err(WireError::Protocol),
        "seed {PROPERTY_SEED:#018x} case 4"
    );

    let mut wrong_rdlength = response.clone();
    let length_offset = response.len() - 6;
    wrong_rdlength[length_offset..length_offset + 2].copy_from_slice(&5u16.to_be_bytes());
    assert_wire_error(&request, &wrong_rdlength, PROPERTY_SEED, 5);

    // A first answer whose owner label declares 64 data bytes: the label
    // length ceiling is 63, so the whole packet is malformed no matter how
    // complete the rest of the record is. The echoed question is valid.
    let mut long_label = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    long_label[6..8].copy_from_slice(&1u16.to_be_bytes());
    long_label.push(64);
    long_label.extend_from_slice(&[b'a'; 64]);
    long_label.push(0);
    long_label.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    assert_malformed(&request, &long_label, PROPERTY_SEED, 6);
}

#[test]
fn cyclic_and_forward_compression_pointers_are_typed() {
    let request = question("peer.example.test");
    let mut cyclic = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    cyclic[6..8].copy_from_slice(&1u16.to_be_bytes());
    let start = cyclic.len();
    cyclic.extend_from_slice(&[0xc0 | ((start >> 8) as u8), start as u8]);
    cyclic.extend_from_slice(&1u16.to_be_bytes());
    cyclic.extend_from_slice(&1u16.to_be_bytes());
    cyclic.extend_from_slice(&60u32.to_be_bytes());
    cyclic.extend_from_slice(&4u16.to_be_bytes());
    cyclic.extend_from_slice(&[1, 2, 3, 4]);
    // The loop pointer targets its own offset, which the parser rejects as a
    // non-backward pointer target.
    assert_malformed(&request, &cyclic, PROPERTY_SEED, 7);

    // Both records are syntactically complete valid A records with a valid
    // echoed question, but the first owner is a pointer to the second RR's
    // owner, which lies later in the message: pointers must be backward.
    let mut forward = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    forward[6..8].copy_from_slice(&2u16.to_be_bytes());
    let second_owner = forward.len() + 16; // pointer owner (2) + first A RR (14)
    forward.extend_from_slice(&[0xc0 | ((second_owner >> 8) as u8), second_owner as u8]);
    forward.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    forward.extend_from_slice(&qname(&request));
    forward.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8]);
    assert_malformed(&request, &forward, PROPERTY_SEED, 8);
}

#[test]
fn overlong_wire_name_and_record_count_are_rejected() {
    let request = question("peer.example.test");
    // A syntactically complete A record whose owner name totals far more than
    // 255 bytes; the echoed question stays valid, so only the overlong name
    // can be the cause of rejection.
    let mut long_name = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    long_name[6..8].copy_from_slice(&1u16.to_be_bytes());
    for _ in 0..5 {
        long_name.push(63);
        long_name.extend_from_slice(&[b'a'; 63]);
    }
    long_name.push(0);
    long_name.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    assert_malformed(&request, &long_name, PROPERTY_SEED, 9);

    let mut too_many = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    too_many[6..8].copy_from_slice(&65u16.to_be_bytes());
    assert_eq!(
        parse_answer(&request, &too_many),
        Err(WireError::Oversize),
        "seed {PROPERTY_SEED:#018x} case 10"
    );

    // ANCOUNT is within MAX_RECORDS but the answer section holds no RR bytes
    // at all: the parser runs out of data mid-record and must report
    // Malformed, not Oversize. The echoed question stays valid and NS/AR are
    // zero, so the declared-but-absent answer is the only possible cause.
    let mut count_without_answers = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    count_without_answers[6..8].copy_from_slice(&1u16.to_be_bytes());
    assert_malformed(&request, &count_without_answers, PROPERTY_SEED, 16);
}

#[test]
fn mismatched_echo_id_and_tc_keep_their_error_distinctions() {
    let request = question("peer.example.test");
    let valid = good_answer(&request, 12);

    let mut wrong_id = valid.clone();
    wrong_id[0] ^= 0x80;
    assert_eq!(
        parse_answer(&request, &wrong_id),
        Err(WireError::Protocol),
        "seed {PROPERTY_SEED:#018x} case 11"
    );

    let mut wrong_echo = valid.clone();
    wrong_echo[13] ^= 1;
    assert_eq!(
        parse_answer(&request, &wrong_echo),
        Err(WireError::Protocol),
        "seed {PROPERTY_SEED:#018x} case 12"
    );

    let mut tc = valid;
    tc[2] |= 0x02;
    assert_eq!(
        parse_answer(&request, &tc),
        Err(WireError::Truncated),
        "seed {PROPERTY_SEED:#018x} case 13"
    );
}

#[test]
fn non_a_response_is_successfully_empty_and_cname_cycles_are_rejected() {
    let request = question("peer.example.test");
    let mut response = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&qname(&request));
    response.extend_from_slice(&28u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&42u32.to_be_bytes());
    response.extend_from_slice(&16u16.to_be_bytes());
    response.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let answer = parse_answer(&request, &response).unwrap_or_else(|error| {
        panic!("seed {PROPERTY_SEED:#018x} case 14: valid AAAA answer rejected: {error:?}")
    });
    assert!(
        answer.addresses.is_empty(),
        "seed {PROPERTY_SEED:#018x} case 14"
    );
    assert_eq!(
        answer.min_ttl,
        u32::MAX,
        "seed {PROPERTY_SEED:#018x} case 14"
    );

    let mut cname_cycle = fixtures::encode_response(QUESTION_ID, 0x8180, &request, &[]);
    cname_cycle[6..8].copy_from_slice(&2u16.to_be_bytes());
    let first = qname(&request);
    let other_request = question("other.example.test");
    let second = qname(&other_request);
    for (from, to) in [(&first, &second), (&second, &first)] {
        cname_cycle.extend_from_slice(from);
        cname_cycle.extend_from_slice(&5u16.to_be_bytes());
        cname_cycle.extend_from_slice(&1u16.to_be_bytes());
        cname_cycle.extend_from_slice(&30u32.to_be_bytes());
        cname_cycle.extend_from_slice(&(to.len() as u16).to_be_bytes());
        cname_cycle.extend_from_slice(to);
    }
    assert_eq!(
        parse_answer(&request, &cname_cycle),
        Err(WireError::Protocol),
        "seed {PROPERTY_SEED:#018x} case 15"
    );
}

#[test]
fn ttl_endpoints_survive_deterministic_chunk_reassembly() {
    let request = question("peer.example.test");
    for (case, ttl) in [0, u32::MAX].into_iter().enumerate() {
        let response = good_answer(&request, ttl);
        let parsed = parse_answer(&request, &response).unwrap_or_else(|error| {
            panic!("seed {PROPERTY_SEED:#018x} case {case}: valid A answer rejected: {error:?}")
        });
        assert_eq!(
            parsed.min_ttl, ttl,
            "seed {PROPERTY_SEED:#018x} case {case}"
        );
        assert_eq!(
            parsed.addresses,
            vec![Ipv4Addr::new(9, 8, 7, 6)],
            "seed {PROPERTY_SEED:#018x} case {case}: wrong parsed address"
        );

        let mut generator = Generator(PROPERTY_SEED ^ case as u64);
        let mut rebuilt = Vec::new();
        let mut position = 0;
        while position < response.len() {
            let length = 1 + generator.bounded(11);
            let end = (position + length).min(response.len());
            rebuilt.extend_from_slice(&response[position..end]);
            position = end;
        }
        assert_eq!(rebuilt, response, "seed {PROPERTY_SEED:#018x} case {case}");
        assert_eq!(
            parse_answer(&request, &rebuilt),
            Ok(parsed),
            "seed {PROPERTY_SEED:#018x} case {case}"
        );
    }
}
