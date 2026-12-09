//! RELAY-1B-A Stage A measurement budget and bounded DNS wire codec.
//!
//! This file is compiled twice: as a module of the `relay_measure` example
//! (`mod budget;`) and, under `#[cfg(test)]`, as the library module
//! `carrier::driver::relay_measure_budget` so the CI policy runner can select
//! its unit tests without ever building the example binary target.
//!
//! The budget tracks only what it is told about: every charge is an explicit
//! `charge_*` call made BEFORE the corresponding socket operation. It does not
//! observe kernel or interface wire accounting, and the receipt names admitted
//! (charged) and observed (measured) quantities separately.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Absolute Stage A process window.
pub const STAGE_WINDOW: Duration = Duration::from_secs(120);
/// Per-direction packet ceiling for the whole stage.
pub const STAGE_PACKETS: usize = 256;
/// Per-direction byte ceiling for the whole stage.
pub const STAGE_BYTES: usize = 65536;
/// Absolute DNS deadline per exchange.
pub const DNS_WINDOW: Duration = Duration::from_secs(2);
/// Test-only deterministic transaction identifier for fixtures; the public
/// path generates a fresh random identifier per exchange (see
/// `random_transaction_id`). No randomness is consulted in test builds.
#[cfg(test)]
pub const TXID: u16 = 0x1b0a;

/// Extracts the transaction identifier from the payload bytes of an Ed25519
/// public protobuf encoding. For Ed25519 the envelope is fixed:
/// `[0x08, 0x01, 0x12, 0x20]` (field 1 varint `type=Ed25519`, field 2 tag
/// `0x12` with length `0x20`) followed by the 32 random public key bytes, so
/// bytes `[4]` and `[5]` are genuine OS-entropy key payload — unlike bytes
/// `[0]`/`[1]`, which are the constant protobuf tag/length header. Returns a
/// nonzero identifier: an all-zero id is a classic off-path spoof amplifier
/// and is never emitted.
pub fn txid_from_entropy(encoded: &[u8]) -> u16 {
    let id = u16::from_be_bytes([
        encoded.get(4).copied().unwrap_or(0),
        encoded.get(5).copied().unwrap_or(0),
    ]);
    if id == 0 { 0x1b0a } else { id }
}

/// Fresh random DNS transaction identifier for the public exchange, derived
/// from per-process OS entropy without any new dependency: an ephemeral
/// Ed25519 identity is generated from the operating system's cryptographic
/// RNG and only payload bytes of its public protobuf encoding seed the
/// identifier (see `txid_from_entropy`); the key material itself is dropped
/// immediately and never stored, logged or printed. Never returns zero.
pub fn random_transaction_id() -> u16 {
    let key = libp2p::identity::Keypair::generate_ed25519();
    let encoded = key.public().encode_protobuf();
    txid_from_entropy(&encoded)
}

/// Pure absolute DNS deadline gate: fails closed once `now` has reached
/// `deadline`, independent of any socket readiness. The example calls this
/// directly at the send boundary and again after a successful receive so a
/// syscall that returns after the deadline can never admit a response.
pub fn dns_deadline_gate(now: Instant, deadline: Instant) -> Result<(), BudgetFail> {
    if now >= deadline {
        Err(BudgetFail::Deadline)
    } else {
        Ok(())
    }
}

/// Typed resolver-endpoint refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverFail {
    /// The endpoint is neither the exact approved public resolver nor a
    /// loopback address.
    NotApproved,
    /// The endpoint is not a parseable socket address.
    NotSocketAddr,
    /// The parsed port is zero.
    PortZero,
}

/// Strict resolver endpoint gate: the exact approved public string passes
/// before any parsing (so alternate spellings such as `1.1.1.1:053` are
/// refused); otherwise the string must parse and the address IP must be
/// exactly loopback, with a nonzero port. The loopback contract is IP-only so
/// an owned test resolver on an ephemeral loopback port is accepted.
pub fn parse_resolver(raw: &str) -> Result<SocketAddr, ResolverFail> {
    const APPROVED_PUBLIC_RESOLVER: &str = "1.1.1.1:53";
    if raw == APPROVED_PUBLIC_RESOLVER {
        return Ok(raw.parse().expect("approved resolver parses"));
    }
    let address = raw
        .parse::<SocketAddr>()
        .map_err(|_| ResolverFail::NotSocketAddr)?;
    if address.port() == 0 {
        return Err(ResolverFail::PortZero);
    }
    if address.ip().is_loopback() {
        Ok(address)
    } else {
        Err(ResolverFail::NotApproved)
    }
}
/// Pure mode/resolver gate applied before any socket is created: loopback
/// mode accepts only a nonzero-port IPv4 loopback endpoint (production binds
/// an IPv4 loopback socket, so IPv6 loopback is unreachable), while public mode
/// keeps the unchanged strict approved-resolver contract (exact raw string
/// first, then the approved endpoint via `parse_resolver`).
pub fn mode_resolver_gate(public: bool, raw: &str) -> Result<SocketAddr, ResolverFail> {
    if public && raw != "1.1.1.1:53" {
        return Err(ResolverFail::NotApproved);
    }
    let address = parse_resolver(raw)?;
    if !public && !(address.is_ipv4() && address.ip().is_loopback()) {
        return Err(ResolverFail::NotApproved);
    }
    Ok(address)
}

/// Receive buffers are one byte larger than the wire ceiling so an oversized
/// datagram is detected instead of silently truncated.
pub const WIRE_CEILING: usize = 512;

/// Typed, fail-closed budget refusal. Every variant means: do not send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetFail {
    /// The absolute stage deadline has passed.
    Deadline,
    /// The charged packet would exceed the direction packet ceiling.
    SentPackets,
    /// The charged bytes would exceed the direction byte ceiling.
    SentBytes,
    /// The admitted receive would exceed the direction packet ceiling.
    ReceivedPackets,
    /// The admitted receive would exceed the direction byte ceiling.
    ReceivedBytes,
    /// A one-shot logical charge was repeated.
    DuplicateCharge,
}

impl fmt::Display for BudgetFail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Deadline => "budget-deadline",
            Self::SentPackets => "budget-sent-packets",
            Self::SentBytes => "budget-sent-bytes",
            Self::ReceivedPackets => "budget-received-packets",
            Self::ReceivedBytes => "budget-received-bytes",
            Self::DuplicateCharge => "budget-duplicate-charge",
        };
        f.write_str(name)
    }
}

/// Typed bounded DNS wire refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireFail {
    /// The configured name is not an absolute ASCII name.
    Name,
    /// Encoding failed or exceeded the 512-byte wire ceiling.
    Encode,
    /// A received payload exceeded 512 bytes.
    Overflow,
    /// The payload is not a decodable DNS message.
    Decode,
    /// The header failed the strict response predicate.
    Header,
    /// A bounded DNS operation (bind, send or receive) exceeded the absolute
    /// DNS deadline capped by the remaining stage time.
    Timeout,
    /// The question section is not exactly one matching A question.
    Question,
    /// The answer section is not exactly one usable A record.
    Answer,
}

impl fmt::Display for WireFail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Name => "dns-wire-name",
            Self::Encode => "dns-wire-encode",
            Self::Overflow => "dns-wire-overflow",
            Self::Decode => "dns-wire-decode",
            Self::Header => "dns-wire-header",
            Self::Timeout => "dns-wire-timeout",
            Self::Question => "dns-wire-question",
            Self::Answer => "dns-wire-answer",
        };
        f.write_str(name)
    }
}

/// Admitted and observed counters, typed and bounded. Rendered as fixed ASCII
/// key/value pairs; no packet bytes, keys or peer-supplied text are exposed.
#[derive(Debug, Clone, Copy)]
pub struct Receipt {
    pub limit_packets: usize,
    pub limit_bytes: usize,
    pub admitted_sent_packets: usize,
    pub admitted_sent_bytes: usize,
    pub admitted_received_packets: usize,
    pub admitted_received_bytes: usize,
    pub observed_sent_packets: usize,
    pub observed_sent_bytes: usize,
    pub observed_received_packets: usize,
    pub observed_received_bytes: usize,
    pub dial_charged: bool,
    pub find_node_charged: bool,
    /// Monotonic elapsed milliseconds since the budget's start instant,
    /// sampled when `Budget::receipt` is called; never a wall-clock value.
    pub elapsed_ms: u128,
}

impl fmt::Display for Receipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "limit-packets={} limit-bytes={} admitted-sent-packets={} \
             admitted-sent-bytes={} admitted-received-packets={} \
             admitted-received-bytes={} observed-sent-packets={} \
             observed-sent-bytes={} observed-received-packets={} \
             observed-received-bytes={} dial-charged={} find-node-charged={} \
             elapsed-ms={}",
            self.limit_packets,
            self.limit_bytes,
            self.admitted_sent_packets,
            self.admitted_sent_bytes,
            self.admitted_received_packets,
            self.admitted_received_bytes,
            self.observed_sent_packets,
            self.observed_sent_bytes,
            self.observed_received_packets,
            self.observed_received_bytes,
            self.dial_charged,
            self.find_node_charged,
            self.elapsed_ms,
        )
    }
}

/// Explicit charge-before-operation budget. Admission is synchronous and
/// fail-closed; observation is a separate, best-effort measurement.
#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Monotonic start of the elapsed measurement window.
    started: Instant,
    deadline: Instant,
    admitted_sent_packets: usize,
    admitted_sent_bytes: usize,
    admitted_received_packets: usize,
    admitted_received_bytes: usize,
    observed_sent_packets: usize,
    observed_sent_bytes: usize,
    observed_received_packets: usize,
    observed_received_bytes: usize,
    dial_charged: bool,
    find_node_charged: bool,
}

impl Budget {
    /// Starts the absolute stage window at `now`; `now` is also retained as
    /// the elapsed measurement start so receipts measure from construction.
    pub fn new(now: Instant) -> Self {
        Self::initialize(now, now + STAGE_WINDOW)
    }

    /// A budget whose stage window already ends at `deadline`; elapsed time
    /// is measured from construction.
    #[cfg(test)]
    pub fn with_deadline(deadline: Instant) -> Self {
        Self::initialize(Instant::now(), deadline)
    }

    /// Shared initialization: `started` is the elapsed origin and `deadline`
    /// the absolute stage window end; every counter begins at zero.
    fn initialize(started: Instant, deadline: Instant) -> Self {
        Self {
            started,
            deadline,
            admitted_sent_packets: 0,
            admitted_sent_bytes: 0,
            admitted_received_packets: 0,
            admitted_received_bytes: 0,
            observed_sent_packets: 0,
            observed_sent_bytes: 0,
            observed_received_packets: 0,
            observed_received_bytes: 0,
            dial_charged: false,
            find_node_charged: false,
        }
    }

    /// Must be called before every operation; never admits after the deadline.
    pub fn charge_deadline(&self) -> Result<(), BudgetFail> {
        if Instant::now() >= self.deadline {
            Err(BudgetFail::Deadline)
        } else {
            Ok(())
        }
    }

    /// Remaining stage time, also used to cap per-operation windows.
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Operational cutoff: remaining time minus the reserved carrier-close
    /// window. All operational waits (DNS, dial, collection, readiness) must
    /// fit inside this cutoff so the close phase keeps its own hard deadline
    /// and no child work can linger past the parent stage deadline.
    pub fn remaining_operational(&self, reserve: Duration) -> Duration {
        self.remaining().saturating_sub(reserve)
    }

    /// Charges an outgoing payload; callers MUST send only after `Ok`.
    pub fn charge_send(&mut self, bytes: usize) -> Result<(), BudgetFail> {
        if self.admitted_sent_packets + 1 > STAGE_PACKETS {
            return Err(BudgetFail::SentPackets);
        }
        if bytes > WIRE_CEILING || self.admitted_sent_bytes + bytes > STAGE_BYTES {
            return Err(BudgetFail::SentBytes);
        }
        self.admitted_sent_packets += 1;
        self.admitted_sent_bytes += bytes;
        Ok(())
    }

    /// Admits a received payload; callers admit only after a bounded read.
    pub fn charge_recv(&mut self, bytes: usize) -> Result<(), BudgetFail> {
        if self.admitted_received_packets + 1 > STAGE_PACKETS {
            return Err(BudgetFail::ReceivedPackets);
        }
        if bytes > WIRE_CEILING || self.admitted_received_bytes + bytes > STAGE_BYTES {
            return Err(BudgetFail::ReceivedBytes);
        }
        self.admitted_received_packets += 1;
        self.admitted_received_bytes += bytes;
        Ok(())
    }

    /// One-shot logical dial-attempt charge. Counts one packet; the internal
    /// TCP/Noise byte totals are NOT observable through public APIs and are
    /// never invented here.
    pub fn charge_dial(&mut self) -> Result<(), BudgetFail> {
        if self.dial_charged {
            return Err(BudgetFail::DuplicateCharge);
        }
        self.charge_send(0)?;
        self.dial_charged = true;
        Ok(())
    }

    /// One-shot logical FIND_NODE charge, mirroring `charge_dial`.
    pub fn charge_find_node(&mut self) -> Result<(), BudgetFail> {
        if self.find_node_charged {
            return Err(BudgetFail::DuplicateCharge);
        }
        self.charge_send(0)?;
        self.find_node_charged = true;
        Ok(())
    }

    /// Records a measured send length; observation never changes admission.
    pub fn observe_sent(&mut self, bytes: usize) {
        self.observed_sent_packets += 1;
        self.observed_sent_bytes += bytes;
    }

    /// Records a measured receive length.
    pub fn observe_received(&mut self, bytes: usize) {
        self.observed_received_packets += 1;
        self.observed_received_bytes += bytes;
    }

    /// Bounded typed snapshot for the final receipt.
    pub fn receipt(&self) -> Receipt {
        Receipt {
            limit_packets: STAGE_PACKETS,
            limit_bytes: STAGE_BYTES,
            admitted_sent_packets: self.admitted_sent_packets,
            admitted_sent_bytes: self.admitted_sent_bytes,
            admitted_received_packets: self.admitted_received_packets,
            admitted_received_bytes: self.admitted_received_bytes,
            observed_sent_packets: self.observed_sent_packets,
            observed_sent_bytes: self.observed_sent_bytes,
            observed_received_packets: self.observed_received_packets,
            observed_received_bytes: self.observed_received_bytes,
            dial_charged: self.dial_charged,
            find_node_charged: self.find_node_charged,
            elapsed_ms: self.started.elapsed().as_millis(),
        }
    }
}

/// Minimal DNS A question/response codec over the existing hickory proto
/// APIs; no new dependencies, no retries, no TCP fallback.
pub mod wire {
    use super::{WIRE_CEILING, WireFail};
    use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_resolver::proto::rr::{DNSClass, Name, RData, RecordType};
    use std::net::Ipv4Addr;

    /// Encodes exactly one recursive A question, bounded to 512 bytes. The
    /// encoder itself enforces the absolute-name grammar: hickory's
    /// `Message::new` accepts malformed relative names, so the production
    /// encoder refuses any name that is not an exact absolute spelling.
    pub fn encode_question(id: u16, name: &str) -> Result<Vec<u8>, WireFail> {
        if !name.ends_with('.') {
            return Err(WireFail::Name);
        }
        let parsed = Name::from_ascii(name).map_err(|_| WireFail::Name)?;
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.queries = vec![Query::query(parsed, RecordType::A)];
        let encoded = message.to_vec().map_err(|_| WireFail::Encode)?;
        if encoded.len() > WIRE_CEILING {
            return Err(WireFail::Encode);
        }
        Ok(encoded)
    }

    /// Parses a bounded NoError response: verified id, response/query flags,
    /// exactly one matching A question with class IN, not truncated, exactly
    /// one source-matching A record with class IN. CNAME and every other
    /// record type are refused; no followup is ever chased.
    pub fn parse_a_response(
        bytes: &[u8],
        expected_id: u16,
        name: &str,
    ) -> Result<Ipv4Addr, WireFail> {
        if bytes.len() > WIRE_CEILING {
            return Err(WireFail::Overflow);
        }
        // Bounded header precheck before any decoding allocation: attacker
        // controlled section counts are rejected before `Message::from_vec`
        // sizes its vectors, mirroring the crate's `dns::wire` bounds.
        if !header_counts_acceptable(bytes) {
            return Err(WireFail::Header);
        }
        let expected = Name::from_ascii(name).map_err(|_| WireFail::Name)?;
        let message = Message::from_vec(bytes).map_err(|_| WireFail::Decode)?;
        let metadata = &message.metadata;
        if metadata.id != expected_id
            || metadata.message_type != MessageType::Response
            || metadata.op_code != OpCode::Query
            || metadata.truncation
            || metadata.response_code != ResponseCode::NoError
        {
            return Err(WireFail::Header);
        }
        if message.queries.len() != 1
            || message.queries[0].query_type() != RecordType::A
            || message.queries[0].query_class() != DNSClass::IN
            || message.queries[0].name() != &expected
        {
            return Err(WireFail::Question);
        }
        // Exactly one answer record, class IN, A type, matching owner name;
        // zero answers and every surplus or non-A record are refused.
        if message.answers.len() != 1 {
            return Err(WireFail::Answer);
        }
        let mut address = None;
        for record in &message.answers {
            if record.data.record_type() != RecordType::A || record.dns_class != DNSClass::IN {
                return Err(WireFail::Answer);
            }
            if record.name != expected {
                return Err(WireFail::Answer);
            }
            if address.is_some() {
                return Err(WireFail::Answer);
            }
            let RData::A(data) = &record.data else {
                return Err(WireFail::Answer);
            };
            address = Some(Ipv4Addr::from(*data));
        }
        // Refuse any CNAME in authority/additional sections; no followup is
        // ever performed, so a referral is rejected rather than chased.
        for record in message.authorities.iter().chain(message.additionals.iter()) {
            if record.data.record_type() == RecordType::CNAME {
                return Err(WireFail::Answer);
            }
        }
        address.ok_or(WireFail::Answer)
    }

    /// Minimal bounded precheck of the 12-byte DNS header: id/flags stay with
    /// the strict response predicate; here only the section counts are capped
    /// (at most one question, at most 64 records total) so no decoder can be
    /// driven into attacker-sized allocation before the message is validated.
    fn header_counts_acceptable(bytes: &[u8]) -> bool {
        if bytes.len() < 12 {
            return false;
        }
        let queries = u16::from_be_bytes([bytes[4], bytes[5]]);
        let answers = u16::from_be_bytes([bytes[6], bytes[7]]);
        let authorities = u16::from_be_bytes([bytes[8], bytes[9]]);
        let additionals = u16::from_be_bytes([bytes[10], bytes[11]]);
        queries <= 1 && u32::from(answers) + u32::from(authorities) + u32::from(additionals) <= 64
    }
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
