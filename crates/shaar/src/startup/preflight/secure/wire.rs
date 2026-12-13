//! DNS wire codec for one bounded IN A question and its bounded answer.
//!
//! The question is hand-encoded: exactly one IN A query for a validated ASCII
//! name, at most 512 bytes. The response is parsed with the pinned
//! `simple-dns` strict parser: the transaction id and the echoed question must
//! match the request, a truncated flag or a non-`NOERROR` code is a typed
//! error, and a ceiling of 64 resource records total across all sections.
//! Only the answer section is trusted (additional records are ignored, never
//! returned), answer records must be IN class, and A records must belong to a
//! bounded CNAME chain rooted at the queried name with no loops. Addresses
//! inside the frozen special-purpose IPv4 prefix table are filtered out.

use std::net::Ipv4Addr;

use simple_dns::{CLASS, Packet, PacketFlag, RCODE, rdata::RData};

use super::transport::WireError;

/// A DNS question message may be at most 512 bytes (RFC 1035).
pub(super) const MAX_QUESTION_BYTES: usize = 512;
/// A DNS response message may be at most 4096 bytes.
pub(super) const MAX_RESPONSE_BYTES: usize = 4096;
/// A response may carry at most 64 resource records.
pub(super) const MAX_RECORDS: usize = 64;
/// A CNAME chain followed inside one answer must stay within this depth.
const MAX_CHAIN_DEPTH: usize = 8;

/// The IPv4 addresses of one answer, plus the smallest answer TTL seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::startup::preflight) struct AnswerSet {
    /// Public, non-special A addresses from the answer section only.
    pub(in crate::startup::preflight) addresses: Vec<Ipv4Addr>,
    /// The smallest TTL among the returned records; `u32::MAX` when empty.
    pub(in crate::startup::preflight) min_ttl: u32,
}

/// Frozen special-purpose prefixes: `(base bits, prefix length)` pairs.
/// Loopback, private, link-local, CGNAT, multicast, reserved, documentation,
/// unspecified, broadcast, `192.0.0.0/24`, and `198.18/15` are all unusable.
const SPECIAL_PREFIXES: [(u32, u8); 15] = [
    (0x0000_0000, 8),  // 0.0.0.0/8      unspecified and this network
    (0x0A00_0000, 8),  // 10.0.0.0/8     private
    (0x6440_0000, 10), // 100.64.0.0/10  carrier-grade NAT
    (0x7F00_0000, 8),  // 127.0.0.0/8    loopback
    (0xA9FE_0000, 16), // 169.254.0.0/16 link-local
    (0xAC10_0000, 12), // 172.16.0.0/12  private
    (0xC000_0000, 24), // 192.0.0.0/24   IETF protocol assignments
    (0xC000_0200, 24), // 192.0.2.0/24   documentation
    (0xC0A8_0000, 16), // 192.168.0.0/16 private
    (0xC612_0000, 15), // 198.18.0.0/15  benchmarking
    (0xC633_6400, 24), // 198.51.100.0/24 documentation
    (0xCB00_7100, 24), // 203.0.113.0/24 documentation
    (0xE000_0000, 4),  // 224.0.0.0/4    multicast
    (0xF000_0000, 4),  // 240.0.0.0/4    reserved
    (0xFFFF_FFFF, 32), // 255.255.255.255 broadcast
];

/// Whether `ip` falls into any frozen special-purpose prefix.
pub(super) fn is_special_ipv4(ip: Ipv4Addr) -> bool {
    let bits = ip.to_bits();
    SPECIAL_PREFIXES
        .iter()
        .any(|(base, len)| in_prefix(bits, *base, *len))
}

/// Prefix membership by shared top bits; `len` is never zero in the table.
fn in_prefix(bits: u32, base: u32, len: u8) -> bool {
    let shift = u32::from(32 - len);
    bits >> shift == base >> shift
}

/// Whether a name label is one ASCII `alphanumeric`, `-`, or `_` byte.
fn is_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Encode the requested name as uncompressed label bytes.
fn encode_name(name: &str) -> Result<Vec<u8>, WireError> {
    if name.is_empty() || !name.is_ascii() || name.ends_with('.') {
        return Err(WireError::Malformed);
    }
    let mut wire_name = Vec::new();
    for label in name.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 || !bytes.iter().all(|byte| is_label_byte(*byte)) {
            return Err(WireError::Malformed);
        }
        wire_name.push(bytes.len() as u8);
        wire_name.extend_from_slice(bytes);
    }
    // One byte is left for the root terminator of the encoded question.
    if wire_name.len() + 1 > 255 {
        return Err(WireError::Malformed);
    }
    wire_name.push(0);
    Ok(wire_name)
}

/// Build exactly one IN A question for `name`, bounded by 512 bytes.
pub(super) fn build_question(id: u16, name: &str) -> Result<Vec<u8>, WireError> {
    let wire_name = encode_name(name)?;
    let mut question = Vec::with_capacity(12 + wire_name.len() + 4);
    question.extend_from_slice(&id.to_be_bytes());
    // Standard query, recursion desired, no other header bits set.
    question.extend_from_slice(&[0x01, 0x00]);
    question.extend_from_slice(&[0, 1]); // QDCOUNT: one question
    question.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // other sections empty
    question.extend_from_slice(&wire_name);
    question.extend_from_slice(&[0, 1]); // QTYPE: A
    question.extend_from_slice(&[0, 1]); // QCLASS: IN
    if question.len() > MAX_QUESTION_BYTES {
        return Err(WireError::Oversize);
    }
    Ok(question)
}

/// The byte length of the request's question section, header excluded.
fn question_wire_len(request: &[u8]) -> Result<usize, WireError> {
    let mut offset = 12;
    loop {
        let byte = *request.get(offset).ok_or(WireError::Malformed)?;
        offset += 1;
        if byte == 0 {
            return Ok(offset - 12 + 4);
        }
        if byte & 0xC0 != 0 {
            return Err(WireError::Malformed);
        }
        offset += usize::from(byte);
    }
}

/// Case-insensitive DNS label-list equality for two `simple-dns` names.
fn names_match(left: &simple_dns::Name<'_>, right: &simple_dns::Name<'_>) -> bool {
    let left_labels: Vec<Vec<u8>> = left.as_bytes().map(|l| l.to_ascii_lowercase()).collect();
    let right_labels: Vec<Vec<u8>> = right.as_bytes().map(|l| l.to_ascii_lowercase()).collect();
    left_labels == right_labels
}

/// Parse a bounded response and return only the addresses of its A chain.
///
/// `request` must be a message this leaf built; the response must echo its id
/// and question section, must not be truncated, and must carry `NOERROR`.
pub(super) fn parse_answer(request: &[u8], response: &[u8]) -> Result<AnswerSet, WireError> {
    if response.len() < 12 {
        return Err(WireError::Malformed);
    }
    if response.len() > MAX_RESPONSE_BYTES {
        return Err(WireError::Oversize);
    }
    // Bound the parser's work and allocation from the header alone, before any
    // record is parsed: exactly one declared question and a declared total
    // record count within the frozen ceiling of all sections.
    if usize::from(header_count(response, 2)) != 1 {
        return Err(WireError::Protocol);
    }
    let declared_records = usize::from(header_count(response, 3))
        + usize::from(header_count(response, 4))
        + usize::from(header_count(response, 5));
    if declared_records > MAX_RECORDS {
        return Err(WireError::Oversize);
    }
    let packet = Packet::parse_exact(response).map_err(|_| WireError::Malformed)?;
    if packet.id() != u16::from_be_bytes([request[0], request[1]]) {
        return Err(WireError::Protocol);
    }
    if !packet.has_flags(PacketFlag::RESPONSE) {
        return Err(WireError::Protocol);
    }
    if packet.has_flags(PacketFlag::TRUNCATION) {
        return Err(WireError::Truncated);
    }
    match packet.rcode() {
        RCODE::NoError => {}
        RCODE::Refused => return Err(WireError::Refused),
        _ => return Err(WireError::Protocol),
    }
    let question_len = question_wire_len(request)?;
    // The echoed question is indexed only after its full length is proven to
    // exist in the response; a short echo is a protocol failure, never a panic.
    let echo_end = 12usize
        .checked_add(question_len)
        .ok_or(WireError::Protocol)?;
    let echo_matches =
        response.len() >= echo_end && response[12..echo_end] == request[12..echo_end];
    // The 64-resource-record ceiling spans all sections, counted from the
    // header before any record is parsed or accepted.
    let total_records = usize::from(header_count(response, 3))
        + usize::from(header_count(response, 4))
        + usize::from(header_count(response, 5));
    if packet.questions.len() != 1
        || usize::from(header_count(response, 2)) != 1
        || !echo_matches
        || total_records > MAX_RECORDS
        || !packet.name_servers.is_empty()
    {
        return Err(WireError::Protocol);
    }
    // Resolve the CNAME chain independently of answer-record order: collect
    // the answer-section CNAME links first, then walk them from the asked
    // owner, so a target-A-before-CNAME ordering resolves identically.
    let requested = &packet.questions[0].qname;
    // ...and their TTLs along the traversed chain.
    let mut links: Vec<(&simple_dns::Name<'_>, &simple_dns::Name<'_>, u32)> = Vec::new();
    for record in &packet.answers {
        if let RData::CNAME(target) = &record.rdata {
            if record.class != CLASS::IN {
                return Err(WireError::Protocol);
            }
            links.push((&record.name, &target.0, record.ttl));
        }
    }
    let mut chain: Vec<&simple_dns::Name<'_>> = vec![requested];
    // The TTL of the resolved answer is bounded by every CNAME traversed: if
    // any alias expires earlier than the terminal A records, the address set
    // must not be cached past that alias.
    let mut chain_ttl = u32::MAX;
    loop {
        let current = chain[chain.len() - 1];
        let Some(&(_, target, ttl)) = links
            .iter()
            .find(|&&(owner, _, _)| names_match(owner, current))
        else {
            break; // no further CNAME link: the chain ends at `current`
        };
        // Conflicting links (two CNAMEs for one owner with different targets),
        // self-references, and loops are rejected immediately.
        let conflicting = links
            .iter()
            .any(|&(owner, to, _)| names_match(owner, current) && !names_match(to, target));
        if conflicting
            || chain.iter().any(|name| names_match(name, target))
            || chain.len() >= MAX_CHAIN_DEPTH
        {
            return Err(WireError::Protocol);
        }
        chain.push(target);
        chain_ttl = chain_ttl.min(ttl);
    }
    // Only IN A records at the chain terminal are returned. Records at names
    // redirected away by a CNAME, and irrelevant records elsewhere in the
    // answer section, are ignored: their addresses never reach the caller.
    let terminal = chain[chain.len() - 1];
    let mut addresses = Vec::new();
    let mut min_ttl = chain_ttl;
    for record in &packet.answers {
        if names_match(terminal, &record.name)
            && let RData::A(address) = &record.rdata
        {
            if record.class != CLASS::IN {
                return Err(WireError::Protocol);
            }
            let address = Ipv4Addr::from(address.address);
            // Special-purpose addresses are filtered, not fatal: a mixed
            // answer returns only its public values.
            if !is_special_ipv4(address) {
                addresses.push(address);
                min_ttl = min_ttl.min(record.ttl);
            }
        }
    }
    Ok(AnswerSet { addresses, min_ttl })
}

/// One big-endian 16-bit count from the response header at `word` (0-based,
/// id is word 0, flags word 1, QDCOUNT word 2, ANCOUNT word 3).
fn header_count(response: &[u8], word: usize) -> u16 {
    u16::from_be_bytes([response[word * 2], response[word * 2 + 1]])
}
