//! Test-only witness question oracle for the DNS-A3 production-path tests
//! in `resolve_downgrade_tests.rs`. It owns the DNS wire question encoding
//! and the per-witness proof that only the agreed name was ever asked and
//! that the system-fallback name never re-entered the resolver. Compiled
//! only when its `cfg(test)` parent module is included.

use crate::startup::preflight::secure::a3::WitnessHandle;

/// The wire-encoded DNS question name for `name` (length-prefixed labels
/// plus the root terminator).
pub(crate) fn qname(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

/// Every witness saw only the agreed name (never the fallback name), and
/// every TLS handshake presented that witness's own catalog TLS identity.
pub(crate) fn assert_witness_surface(witnesses: &[&WitnessHandle], agreed: &str, fallback: &str) {
    let agreed_qname = qname(agreed);
    let fallback_qname = qname(fallback);
    for witness in witnesses {
        for question in witness.questions() {
            assert!(
                question
                    .windows(agreed_qname.len())
                    .any(|w| w == agreed_qname),
                "the witness only ever saw the agreed name"
            );
            assert!(
                !question
                    .windows(fallback_qname.len())
                    .any(|w| w == fallback_qname),
                "the system fallback answer never re-entered the resolver"
            );
        }
        for sni in witness.snis() {
            assert_eq!(
                sni,
                witness.tls_name(),
                "the witness handshake carried its own catalog TLS identity"
            );
        }
    }
}
