//! End-to-end transport tests over loopback fixtures only, in real time:
//! exact DoH/DoT answers, identity failures with zero questions, split DoT
//! frames, typed DoH failures, deadline, cancellation, and flood rejection.

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::super::transport::{Kind, Limits, Resolver, WireError, ask_a};
use super::super::wire::build_question;
use super::fixtures::{self, DohMode, DotMode};

const NAME: &str = "peer.example.test";

/// The exact wire bytes the client must send for `NAME`: one IN A question
/// with the attempt's fixed transaction id.
fn expected_question() -> Vec<u8> {
    build_question(super::super::transport::QUESTION_ID, NAME)
        .expect("the test name builds a valid question")
}

/// A resolver aimed at a running fixture; the catalog name is the fixture's.
fn make_resolver(server: &fixtures::FixtureServer, kind: Kind) -> Resolver {
    Resolver {
        addr: server.addr,
        tls_name: fixtures::TLS_NAME.to_owned(),
        kind,
    }
}

/// Limits trusting exactly the fixture's own CA root.
fn limits_with_roots(server: &fixtures::FixtureServer) -> Limits {
    Limits {
        extra_roots: Some(fixtures::fixture_roots(&server.ca)),
        ..Limits::default()
    }
}

/// Assert the fixture's socket count returned to zero.
async fn expect_all_closed(server: &fixtures::FixtureServer) {
    for _ in 0..100 {
        if server.opens.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.opens.load(Ordering::SeqCst), 0);
}

/// One DoT attempt against the good fixture, limits supplied by the caller.
async fn ask_dot(
    server: &fixtures::FixtureServer,
    limits: &Limits,
) -> Result<super::super::wire::AnswerSet, WireError> {
    let resolver = make_resolver(server, Kind::Dot);
    ask_a(&resolver, NAME, limits).await
}

/// One DoH attempt against the good fixture, limits supplied by the caller.
async fn ask_doh(
    server: &fixtures::FixtureServer,
    limits: &Limits,
) -> Result<super::super::wire::AnswerSet, WireError> {
    let resolver = make_resolver(
        server,
        Kind::Doh {
            path: fixtures::DOH_PATH.to_owned(),
        },
    );
    ask_a(&resolver, NAME, limits).await
}

/// One DoH GET attempt against a running fixture with the supplied path.
async fn ask_doh_get(
    server: &fixtures::FixtureServer,
    path: &str,
    limits: &Limits,
) -> Result<super::super::wire::AnswerSet, WireError> {
    let resolver = make_resolver(
        server,
        Kind::DohGet {
            path: path.to_owned(),
        },
    );
    ask_a(&resolver, NAME, limits).await
}

/// The expected single answer address of the fixtures: public, non-special.
const FIXTURE_ADDRESS: [u8; 4] = [1, 2, 3, 4];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dot_answers_exact_question_and_address() {
    let server = fixtures::start_dot(DotMode::Answer).await;
    let limits = limits_with_roots(&server);
    let set = ask_dot(&server, &limits).await.expect("dot answer");
    assert_eq!(set.addresses.len(), 1);
    assert_eq!(set.addresses[0], Ipv4Addr::from(FIXTURE_ADDRESS));
    assert_eq!(set.min_ttl, 120);
    let recorded = server.questions.lock().expect("fixture lock").clone();
    assert_eq!(recorded.len(), 1);
    // The recorded question bytes are exactly the intended question: its id,
    // flags, QDCOUNT, name, QTYPE (A), and QCLASS (IN) all match.
    assert_eq!(recorded[0], expected_question());
    // The loopback server saw the catalog TLS name as SNI at handshake.
    assert_eq!(
        server.sni.lock().expect("fixture lock").as_slice(),
        &[fixtures::TLS_NAME.to_owned()]
    );
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doh_answers_exact_question_and_address() {
    let server = fixtures::start_doh(DohMode::Answer).await;
    let limits = limits_with_roots(&server);
    let set = ask_doh(&server, &limits).await.expect("doh answer");
    assert_eq!(set.addresses[0], Ipv4Addr::from(FIXTURE_ADDRESS));
    let recorded = server.questions.lock().expect("fixture lock").clone();
    assert_eq!(recorded.len(), 1);
    // The recorded question bytes are exactly the intended question: its id,
    // flags, QDCOUNT, name, QTYPE (A), and QCLASS (IN) all match.
    assert_eq!(recorded[0], expected_question());
    let details = server.request_details.lock().expect("fixture lock").clone();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0].method, "POST");
    assert_eq!(details[0].body, expected_question());
    // The h2 request carried the catalog name as authority over the fixed path,
    // and the loopback server validated the same name at TLS handshake.
    assert_eq!(
        server.requests.lock().expect("fixture lock").as_slice(),
        &[format!(
            "https://{}{}",
            fixtures::TLS_NAME,
            fixtures::DOH_PATH
        )]
    );
    assert_eq!(
        server.sni.lock().expect("fixture lock").as_slice(),
        &[fixtures::TLS_NAME.to_owned()]
    );
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doh_get_answers_exact_question_and_address() {
    let server = fixtures::start_doh(DohMode::GetAnswer).await;
    let limits = limits_with_roots(&server);
    let set = ask_doh_get(&server, fixtures::DOH_PATH, &limits)
        .await
        .expect("doh GET answer");
    assert_eq!(set.addresses.len(), 1);
    assert_eq!(set.addresses[0], Ipv4Addr::from(FIXTURE_ADDRESS));
    assert_eq!(set.min_ttl, 120);
    let recorded = server.questions.lock().expect("fixture lock").clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0], expected_question());
    let details = server.request_details.lock().expect("fixture lock").clone();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0].method, "GET");
    let fixed_uri = format!("https://{}{}", fixtures::TLS_NAME, fixtures::DOH_PATH);
    assert_eq!(details[0].uri.split('?').next(), Some(fixed_uri.as_str()));
    assert!(details[0].uri.contains("?dns="));
    assert_eq!(details[0].accept, vec![b"application/dns-message".to_vec()]);
    assert!(details[0].body.is_empty());
    assert!(details[0].ended_at_headers);
    assert_eq!(
        server.sni.lock().expect("fixture lock").as_slice(),
        &[fixtures::TLS_NAME.to_owned()]
    );
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doh_get_method_rejection_is_typed_http() {
    let server = fixtures::start_doh(DohMode::ExpectPost).await;
    let limits = limits_with_roots(&server);
    let error = ask_doh_get(&server, fixtures::DOH_PATH, &limits)
        .await
        .expect_err("GET rejected by POST-only peer");
    assert_eq!(error, WireError::Http);
    let details = server.request_details.lock().expect("fixture lock").clone();
    assert_eq!(details.len(), 1);
    assert_eq!(details[0].method, "GET");
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identity_failures_record_zero_questions() {
    for mode in [DotMode::WrongSan, DotMode::Expired, DotMode::Untrusted] {
        let server = fixtures::start_dot(mode).await;
        let limits = limits_with_roots(&server);
        let error = ask_dot(&server, &limits)
            .await
            .expect_err("identity failure");
        assert_eq!(error, WireError::Identity, "mode {mode:?}");
        assert!(
            server.questions.lock().expect("fixture lock").is_empty(),
            "no DNS question may be recorded on identity failure"
        );
        expect_all_closed(&server).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dot_split_frames_still_answer() {
    let server = fixtures::start_dot(DotMode::SplitFrame).await;
    let limits = limits_with_roots(&server);
    let set = ask_dot(&server, &limits).await.expect("split-frame answer");
    assert_eq!(set.addresses[0], Ipv4Addr::from(FIXTURE_ADDRESS));
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doh_typed_http_failures() {
    let cases = [
        (DohMode::Redirect, WireError::Http),
        (DohMode::RateLimited, WireError::RateLimited),
        (DohMode::WrongContentType, WireError::Http),
        (DohMode::HugeHeaders, WireError::Http),
        (DohMode::HugeBody, WireError::Oversize),
    ];
    for (mode, expected) in cases {
        let server = fixtures::start_doh(mode).await;
        let limits = limits_with_roots(&server);
        let error = ask_doh(&server, &limits).await.expect_err("typed failure");
        assert_eq!(error, expected, "mode {mode:?}");
        expect_all_closed(&server).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_deadline_fires_and_socket_closes() {
    let server = fixtures::start_dot(DotMode::StallAfterQuestion).await;
    let limits = Limits {
        attempt: Duration::from_millis(200),
        ..limits_with_roots(&server)
    };
    let error = ask_dot(&server, &limits).await.expect_err("deadline");
    assert_eq!(error, WireError::Deadline);
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancellation_mid_handshake_leaves_no_socket() {
    let server = fixtures::start_dot(DotMode::StallTls).await;
    let limits = limits_with_roots(&server);
    {
        let attempt = ask_dot(&server, &limits);
        tokio::pin!(attempt);
        tokio::select! {
            result = &mut attempt => panic!("stalled TLS must not complete: {result:?}"),
            // Drop only once the server holds the socket, or "all closed" proves nothing.
            () = async {
                while server.opens.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            } => {}
        }
        // The block's end drops the attempt future, closing its socket.
    }
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn endless_flood_is_rejected_oversize() {
    // The fixture declares a 65535-byte frame and then floods; the client
    // must cut the stream typed `Oversize` on the declared frame length.
    // Note: this evidences the frame/message bound, not the 48 KiB socket
    // byte cap, which the single-frame read path cannot reach.
    let server = fixtures::start_dot(DotMode::Flood).await;
    let limits = limits_with_roots(&server);
    let error = ask_dot(&server, &limits).await.expect_err("flood cut");
    assert_eq!(error, WireError::Oversize);
    expect_all_closed(&server).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loopback_answer_is_rejected_by_the_production_selection_path() {
    // Seam-absent oracle (leaf DNS-A3): the real selector over the real
    // transport receives a loopback A answer from BOTH witnesses; the frozen
    // special-purpose prefix filter drops it, so no independent pair can
    // agree and selection fails. The A3 remap seam is not involved at all:
    // selection never yields an address to remap, so production loopback
    // rejection is proven unchanged outside the seam.
    use crate::startup::preflight::secure::BootstrapDnsFailure;
    use crate::startup::preflight::secure::a3;
    let first = a3::start_witness(
        Ipv4Addr::new(127, 0, 0, 1),
        "loop-a.loop-a.test".to_owned(),
        a3::doh_mode_loopback_answer(),
    )
    .await;
    let second = a3::start_witness(
        Ipv4Addr::new(127, 0, 1, 1),
        "loop-b.loop-b.test".to_owned(),
        a3::doh_mode_loopback_answer(),
    )
    .await;
    let error = a3::resolve_with_witnesses(&[&first, &second], NAME)
        .await
        .expect_err("a loopback answer must never verify");
    assert!(
        matches!(
            error,
            BootstrapDnsFailure::NoQuorum | BootstrapDnsFailure::NoEligibleOperators
        ),
        "loopback answers fail selection, not silently: {error:?}"
    );
    // Both witnesses really served a GET for the queried name with their own
    // TLS identity; the answer bytes they produced were still refused.
    for witness in [&first, &second] {
        let requests = witness.requests();
        assert!(!requests.is_empty(), "the witness served a GET");
        assert!(requests.iter().all(|(method, _)| method == "GET"));
        assert!(
            witness.snis().iter().all(|name| name == witness.tls_name()),
            "the witness saw its own TLS identity as SNI"
        );
        assert!(
            !witness.questions().is_empty(),
            "the witness received the question"
        );
    }
}
