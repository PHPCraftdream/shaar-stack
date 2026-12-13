//! Secure DNS wire format and encrypted upstream transport (leaf DNS-WIRE-TLS-2).
//!
//! The global design decision applies here: encrypted resolvers by default and
//! never a silent plaintext fallback. One attempt is exactly one connection
//! carrying at most one IN A question, over DoT (RFC 7858 length frames) or DoH
//! (HTTP/2 `POST`), to a numeric IPv4 address whose TLS identity is the catalog
//! name. A strict wire parser accepts only answers for the echoed question,
//! follows a bounded CNAME chain, and returns only public IPv4 addresses from
//! the answer section. Catalog composition and preflight wiring are later leaves; the module
//! includes resolver selection and exposes no public re-exports.

#[allow(dead_code)]
mod catalog;
#[allow(dead_code)]
mod select;

// The verified bootstrap adapter is wired into the preflight resolution; the
// failure class is the public typed payload of `StartupError::BootstrapDns`.
pub use select::BootstrapDnsFailure;
pub(crate) use select::verified_resolver;
// Test-only: the seam in `resolve` holds this resolver type.
#[cfg(test)]
pub(crate) use select::VerifiedResolver;

mod transport;
mod wire;

// Test-only campaign façade of leaf DNS-A3 (cold-start evidence): owns the
// loopback DoH GET witnesses and the single permitted seam install. Never
// compiled outside test builds; no production path references it.
#[cfg(test)]
pub(crate) mod a3;

#[cfg(test)]
mod tests;
