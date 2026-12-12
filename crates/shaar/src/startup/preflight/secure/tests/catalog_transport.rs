//! Catalog-selected HTTP/2 GET transport contract: the descriptor chosen from
//! the embedded catalog, re-pointed at the loopback fixture, must send the
//! exact `build_question` bytes as a GET over the catalog path with an exact
//! `?dns=` query.

use std::net::Ipv4Addr;

use super::super::catalog::embedded;
use super::super::select::descriptor::EndpointKind;
use super::super::transport::{Limits, QUESTION_ID, ask_a};
use super::super::wire::build_question;
use super::fixtures::{self, DohMode};

const NAME: &str = "peer.example.test";

/// The exact wire bytes the client must send for `NAME`.
fn expected_question() -> Vec<u8> {
    build_question(QUESTION_ID, NAME).expect("the test name builds a valid question")
}

/// Encode with RFC 4648's URL-safe alphabet and no padding, mirroring the
/// transport's GET encoding without widening any transport visibility.
fn base64url_no_pad(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let bits = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        let digits = [
            (bits >> 18) & 63,
            (bits >> 12) & 63,
            (bits >> 6) & 63,
            bits & 63,
        ];
        let used = chunk.len() + 1;
        out.extend(digits[..used].iter().map(|d| ALPHABET[*d as usize] as char));
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selected_catalog_get_sends_exact_question_and_fixed_path() {
    let catalog = embedded().expect("embedded catalog");
    let endpoint = catalog
        .descriptors
        .iter()
        .find(|endpoint| {
            matches!(endpoint.kind, EndpointKind::DohGet { .. })
                && endpoint.tls_name == "dns.google"
                && endpoint.ip == Ipv4Addr::new(8, 8, 8, 8)
        })
        .expect("catalog GET endpoint");
    let route = match &endpoint.kind {
        EndpointKind::DohGet { path } => path.clone(),
        _ => unreachable!("selected endpoint is DoH GET"),
    };
    let server = fixtures::start_doh(DohMode::GetAnswer).await;
    // The catalog port (443) is replaced by the fixture's ephemeral port; the
    // TLS fixture name replaces the catalog name; the selected catalog
    // method/path stay untouched.
    let mut selected = endpoint.clone();
    selected.ip = *server.addr.ip();
    selected.port = server.addr.port();
    selected.tls_name = fixtures::TLS_NAME.to_owned();
    let limits = Limits {
        extra_roots: Some(fixtures::fixture_roots(&server.ca)),
        ..Limits::default()
    };
    let answer = ask_a(&selected.resolver(), NAME, &limits)
        .await
        .expect("catalog-selected GET completes over h2");
    assert_eq!(answer.addresses, vec![Ipv4Addr::from([1, 2, 3, 4])]);

    let question = expected_question();
    let expected_uri = format!(
        "https://{}{}?dns={}",
        fixtures::TLS_NAME,
        route,
        base64url_no_pad(&question),
    );
    let records = server.request_details.lock().expect("fixture lock").clone();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].method, "GET");
    assert_eq!(records[0].uri, expected_uri);
    assert_eq!(records[0].body, Vec::<u8>::new());
    assert_eq!(
        server.questions.lock().expect("fixture lock").as_slice(),
        &[question]
    );
    assert_eq!(
        server.sni.lock().expect("fixture lock").as_slice(),
        &[fixtures::TLS_NAME.to_owned()]
    );
}
