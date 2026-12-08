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
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Absolute Stage A process window.
pub const STAGE_WINDOW: Duration = Duration::from_secs(120);
/// Per-direction packet ceiling for the whole stage.
pub const STAGE_PACKETS: usize = 256;
/// Per-direction byte ceiling for the whole stage.
pub const STAGE_BYTES: usize = 65536;
/// Absolute DNS deadline per exchange.
pub const DNS_WINDOW: Duration = Duration::from_secs(2);
/// Fixed deterministic transaction identifier; no randomness is consulted.
pub const TXID: u16 = 0x1b0a;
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
    /// Starts the absolute stage window at `now`.
    pub fn new(now: Instant) -> Self {
        Self::with_deadline(now + STAGE_WINDOW)
    }

    /// A budget whose stage window already ends at `deadline`.
    pub fn with_deadline(deadline: Instant) -> Self {
        Self {
            started: Instant::now(),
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
    use hickory_resolver::proto::rr::rdata::A;
    use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;

    /// Encodes exactly one recursive A question, bounded to 512 bytes.
    pub fn encode_question(id: u16, name: &str) -> Result<Vec<u8>, WireFail> {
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
            if record.record_type() != RecordType::A
                || record.dns_class() != DNSClass::IN
            {
                return Err(WireFail::Answer);
            }
            if record.name() != &expected {
                return Err(WireFail::Answer);
            }
            if address.is_some() {
                return Err(WireFail::Answer);
            }
            let RData::A(data) = record.data() else {
                return Err(WireFail::Answer);
            };
            address = Some(Ipv4Addr::from(data.clone()));
        }
        // Refuse any CNAME in authority/additional sections; no followup is
        // ever performed, so a referral is rejected rather than chased.
        for record in message
            .authority
            .iter()
            .chain(message.additional.iter())
        {
            if record.record_type() == RecordType::CNAME {
                return Err(WireFail::Answer);
            }
        }
        address.ok_or(WireFail::Answer)
    }
}

#[cfg(test)]
mod tests {
    use super::{Budget, BudgetFail, TXID, WIRE_CEILING, Instant, WireFail, wire};
    use hickory_resolver::proto::op::{Message, MessageType, OpCode};
    use hickory_resolver::proto::rr::rdata::A;
    use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;
    use std::time::Duration;

    const NAME: &str = "am6.bootstrap.libp2p.io.";

    #[test]
    fn budget_fails_closed_on_the_257th_charged_packet() {
        let mut budget = Budget::new(Instant::now());
        for _ in 0..256 {
            budget.charge_send(1).expect("table admits 256 packets");
        }
        assert_eq!(budget.charge_send(1), Err(BudgetFail::SentPackets));
    }

    #[test]
    fn budget_fails_closed_on_the_first_byte_past_the_65536_ceiling() {
        let mut budget = Budget::new(Instant::now());
        // 128 datagrams of 512 bytes fill the 65,536-byte ceiling exactly;
        // no single datagram may exceed the 512-byte per-datagram cap.
        for _ in 0..128 {
            budget
                .charge_send(512)
                .expect("128 datagrams of 512 bytes fit exactly");
        }
        assert_eq!(budget.charge_send(1), Err(BudgetFail::SentBytes));
    }

    /// `elapsed_ms` is sampled from the monotonic start instant and is
    /// therefore nondecreasing across successive receipts.
    #[test]
    fn receipt_elapsed_ms_is_monotonic_across_successive_receipts() {
        let budget = Budget::with_deadline(Instant::now() + Duration::from_secs(5));
        let first = budget.receipt().elapsed_ms;
        let second = budget.receipt().elapsed_ms;
        assert!(second >= first, "elapsed_ms must be nondecreasing");
        let rendered = budget.receipt().to_string();
        assert!(rendered.contains("elapsed-ms="), "display exposes elapsed");
    }

    #[test]
    fn budget_rejects_every_operation_after_the_stage_deadline() {
        let budget = Budget::with_deadline(Instant::now());
        assert_eq!(budget.charge_deadline(), Err(BudgetFail::Deadline));
    }

    #[test]
    fn budget_charges_logical_dial_and_find_node_exactly_once() {
        let mut budget = Budget::new(Instant::now());
        budget.charge_dial().expect("first dial charge");
        budget.charge_find_node().expect("first query charge");
        assert_eq!(budget.charge_dial(), Err(BudgetFail::DuplicateCharge));
        assert_eq!(
            budget.charge_find_node(),
            Err(BudgetFail::DuplicateCharge)
        );
        let receipt = budget.receipt();
        assert!(receipt.dial_charged && receipt.find_node_charged);
        assert_eq!(receipt.admitted_sent_packets, 2);
    }

    #[test]
    fn wire_encodes_a_bounded_single_a_question() {
        let query = wire::encode_question(TXID, NAME).expect("bounded question");
        assert!(query.len() <= WIRE_CEILING);
        assert!(wire::encode_question(TXID, "relative.example").is_err());
    }

    /// A valid NoError response whose single A record carries a different
    /// owner name than the queried name must be rejected, and so must a
    /// referral via CNAME in the authority section; no followup is chased.
    #[test]
    fn wire_rejects_mismatched_owner_and_authority_cname() {
        let expected = Name::from_ascii(NAME).expect("approved name parses");
        let wrong = Name::from_ascii("other.example.").expect("name parses");
        let mut response = Message::new(TXID, MessageType::Response, OpCode::Query);
        response.metadata.recursion_available = true;
        response.queries = vec![hickory_resolver::proto::op::Query::query(
            expected.clone(),
            RecordType::A,
        )];
        response.answers = vec![Record::from_rdata(
            wrong.clone(),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        )];
        let encoded = response.to_vec().expect("encodes");
        assert_eq!(
            wire::parse_a_response(&encoded, TXID, NAME),
            Err(WireFail::Answer)
        );

        let mut referral = Message::new(TXID, MessageType::Response, OpCode::Query);
        referral.metadata.recursion_available = true;
        referral.queries = vec![hickory_resolver::proto::op::Query::query(
            expected,
            RecordType::A,
        )];
        referral.answers = vec![Record::from_rdata(
            Name::from_ascii(NAME).expect("approved name parses"),
            60,
            RData::A(A::new(192, 0, 2, 1)),
        )];
        referral.authority = vec![Record::from_rdata(
            Name::from_ascii("referral.example.").expect("name parses"),
            60,
            RData::CNAME(hickory_resolver::proto::rr::rdata::CNAME(wrong)),
        )];
        let encoded = referral.to_vec().expect("encodes");
        assert_eq!(
            wire::parse_a_response(&encoded, TXID, NAME),
            Err(WireFail::Answer)
        );
    }

    /// Loopback-only: one bounded A question to a 127.0.0.1 UDP resolver and
    /// one bounded answer, exercising the same charge-before-send helpers the
    /// example uses: deadline check, send charge before send, receive wait
    /// capped by the budget, and receive charge before admission.
    #[tokio::test(flavor = "current_thread")]
    async fn loopback_udp_dns_answers_one_bounded_a_question() {
        let mut budget = Budget::new(Instant::now());
        budget.charge_deadline().expect("stage window is open");
        let server = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let client = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = server.local_addr().unwrap();
        let query = wire::encode_question(TXID, NAME).expect("bounded question");
        let expected_query_len = query.len();
        budget
            .charge_send(query.len())
            .expect("charge admitted before the send");
        let server_task = tokio::spawn(async move {
            // Separate fixture budget: the server charges its own deadline
            // immediately before its response send, mirroring the client's
            // pre-send hook without sharing mutable budget state.
            let fixture_budget =
                Budget::with_deadline(Instant::now() + Duration::from_secs(5));
            let mut buffer = [0u8; 513];
            let (length, source) = server.recv_from(&mut buffer).await.unwrap();
            let question = Message::from_vec(&buffer[..length]).unwrap();
            assert_eq!(question.queries.len(), 1);
            assert_eq!(question.queries[0].query_type(), RecordType::A);
            assert_eq!(length, expected_query_len);
            let mut response = Message::new(TXID, MessageType::Response, OpCode::Query);
            response.metadata.recursion_available = true;
            let record = Record::from_rdata(
                question.queries[0].name().clone(),
                60,
                RData::A(A::new(192, 0, 2, 1)),
            );
            response.answers = vec![record];
            let encoded = response.to_vec().unwrap();
            assert!(encoded.len() <= WIRE_CEILING);
            fixture_budget
                .charge_deadline()
                .expect("fixture send-admission boundary before the deadline");
            server.send_to(&encoded, source).await.unwrap();
        });
        budget
            .charge_deadline()
            .expect("client send-admission boundary before the deadline");
        client.send_to(&query, endpoint).await.unwrap();
        let wait = budget.remaining().min(Duration::from_secs(5));
        budget
            .charge_deadline()
            .expect("receive-admission boundary before the deadline");
        let mut buffer = [0u8; 513];
        let received = tokio::time::timeout(wait, client.recv_from(&mut buffer))
            .await
            .expect("loopback resolver replies within the budget window")
            .expect("recv succeeds");
        assert!(received.0 <= WIRE_CEILING);
        budget
            .charge_recv(received.0)
            .expect("receive admitted before parsing");
        let address = wire::parse_a_response(&buffer[..received.0], TXID, NAME)
            .expect("bounded answer");
        assert_eq!(address, Ipv4Addr::new(192, 0, 2, 1));
        server_task.await.unwrap();
    }
}
