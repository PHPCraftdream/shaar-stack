use super::{
    Budget, BudgetFail, Instant, ResolverFail, TXID, WIRE_CEILING, WireFail, dns_deadline_gate,
    mode_resolver_gate, parse_resolver, random_transaction_id, txid_from_entropy, wire,
};
use hickory_resolver::proto::op::{Message, MessageType, OpCode};
use hickory_resolver::proto::rr::rdata::A;
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use std::net::{Ipv4Addr, SocketAddr};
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
fn random_transaction_id_is_nonzero() {
    assert_ne!(random_transaction_id(), 0);
}

/// The entropy extraction derives from the public key payload bytes, not
/// the constant protobuf header: two valid-shaped Ed25519 encodings that
/// share the fixed `[0x08, 0x01, 0x12, 0x20]` envelope but differ in the
/// payload bytes at `[4]`/`[5]` yield different identifiers, each equal to
/// the big-endian reading of those payload bytes. An all-zero payload
/// falls back to the fixed nonzero id.
#[test]
fn txid_from_entropy_derives_from_payload_bytes_not_protobuf_header() {
    let header = [0x08u8, 0x01, 0x12, 0x20];
    let mut first = Vec::from(header);
    first.resize(36, 0);
    first[4] = 0xAB;
    first[5] = 0xCD;
    let mut second = Vec::from(header);
    second.resize(36, 0);
    second[4] = 0x12;
    second[5] = 0x34;
    assert_eq!(txid_from_entropy(&first), u16::from_be_bytes([0xAB, 0xCD]));
    assert_eq!(txid_from_entropy(&second), u16::from_be_bytes([0x12, 0x34]));
    assert_ne!(txid_from_entropy(&first), txid_from_entropy(&second));
    let all_zero = vec![0u8; 36];
    assert_eq!(txid_from_entropy(&all_zero), 0x1b0a);
    assert_ne!(txid_from_entropy(&[]), 0);
}

/// The pure DNS deadline gate fails closed on expiry even when readiness
/// is present: it consults only the absolute instants, so a caller that
/// already holds a ready socket is still refused once the deadline has
/// passed.
#[test]
fn dns_deadline_gate_fails_on_expiry_even_with_readiness() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(2);
    assert_eq!(dns_deadline_gate(now, deadline), Ok(()));
    assert_eq!(
        dns_deadline_gate(deadline, deadline),
        Err(BudgetFail::Deadline)
    );
    assert_eq!(
        dns_deadline_gate(deadline + Duration::from_nanos(1), deadline),
        Err(BudgetFail::Deadline)
    );
}

/// The resolver gate accepts the exact approved public string, refuses
/// alternate public spellings before parsing, accepts any nonzero-port
/// loopback endpoint (ephemeral test resolvers), and refuses non-loopback
/// and zero-port endpoints.
#[test]
fn resolver_gate_accepts_public_exact_and_loopback_any_port() {
    assert_eq!(
        parse_resolver("1.1.1.1:53"),
        Ok(SocketAddr::from(([1, 1, 1, 1], 53)))
    );
    // Alternate public spelling is refused: the public contract is the
    // exact raw string, checked before any parsing.
    assert_eq!(
        parse_resolver("1.1.1.1:053"),
        Err(ResolverFail::NotApproved)
    );
    // Loopback with an ephemeral (non-53) port is accepted: the loopback
    // contract is IP-only.
    assert_eq!(
        parse_resolver("127.0.0.1:53531"),
        Ok(SocketAddr::from(([127, 0, 0, 1], 53531)))
    );
    assert_eq!(parse_resolver("8.8.8.8:53"), Err(ResolverFail::NotApproved));
    assert_eq!(parse_resolver("127.0.0.1:0"), Err(ResolverFail::PortZero));
    assert_eq!(
        parse_resolver("not-an-address"),
        Err(ResolverFail::NotSocketAddr)
    );
}

/// `elapsed_ms` measures from the budget's start instant: a budget
/// constructed on a known past `Instant` reports at least that age.
#[test]
fn receipt_elapsed_ms_measures_from_construction_instant() {
    let started = Instant::now() - Duration::from_secs(2);
    let budget = Budget::new(started);
    assert!(
        budget.receipt().elapsed_ms >= 2_000,
        "elapsed_ms must reflect at least the 2-second construction offset"
    );
}

/// The shared production mode gate in loopback mode accepts any nonzero-port
/// loopback endpoint, but refuses a parseable non-loopback address: the
/// approved public resolver is not approved for loopback mode.
#[test]
fn mode_resolver_gate_loopback_mode_refuses_public_endpoint() {
    assert_eq!(
        mode_resolver_gate(false, "127.0.0.1:53531"),
        Ok(SocketAddr::from(([127, 0, 0, 1], 53531)))
    );
    assert_eq!(
        mode_resolver_gate(false, "1.1.1.1:53"),
        Err(ResolverFail::NotApproved)
    );
    // IPv6 loopback is refused: production binds an IPv4 loopback socket.
    assert_eq!(
        mode_resolver_gate(false, "[::1]:53531"),
        Err(ResolverFail::NotApproved)
    );
}

/// Attacker-controlled header section counts are rejected by the bounded
/// precheck before any decoder allocation is attempted.
#[test]
fn wire_rejects_attacker_header_counts_before_decoding() {
    let mut two_questions = vec![0u8; 12];
    two_questions[2] = 0x84; // response + recursion available
    two_questions[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        wire::parse_a_response(&two_questions, TXID, NAME),
        Err(WireFail::Header)
    );
    let mut too_many_records = vec![0u8; 12];
    too_many_records[2] = 0x84;
    too_many_records[6..8].copy_from_slice(&65u16.to_be_bytes());
    assert_eq!(
        wire::parse_a_response(&too_many_records, TXID, NAME),
        Err(WireFail::Header)
    );
    let mut short = vec![0u8; 11];
    short[2] = 0x84;
    assert_eq!(
        wire::parse_a_response(&short, TXID, NAME),
        Err(WireFail::Header)
    );
}

/// The production encoder enforces the absolute-name grammar itself: a
/// malformed relative name is refused even though `Message::new` and
/// hickory's `Name` parser would accept it.
#[test]
fn wire_encoder_rejects_relative_names_before_encoding() {
    assert_eq!(
        wire::encode_question(TXID, "relative.example"),
        Err(WireFail::Name)
    );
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
    assert_eq!(budget.charge_find_node(), Err(BudgetFail::DuplicateCharge));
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
    referral.authorities = vec![Record::from_rdata(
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
        let fixture_budget = Budget::with_deadline(Instant::now() + Duration::from_secs(5));
        let mut buffer = [0u8; 513];
        let (length, source) = server.recv_from(&mut buffer).await.unwrap();
        let question = Message::from_vec(&buffer[..length]).unwrap();
        assert_eq!(question.queries.len(), 1);
        assert_eq!(question.queries[0].query_type(), RecordType::A);
        assert_eq!(length, expected_query_len);
        let mut response = Message::new(TXID, MessageType::Response, OpCode::Query);
        response.metadata.recursion_available = true;
        // A valid response echoes the single received question back; the
        // strict parser refuses any response without exactly one matching
        // question, so the fixture must echo it.
        response.queries = vec![question.queries[0].clone()];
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
    let address =
        wire::parse_a_response(&buffer[..received.0], TXID, NAME).expect("bounded answer");
    assert_eq!(address, Ipv4Addr::new(192, 0, 2, 1));
    server_task.await.unwrap();
}
