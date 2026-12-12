//! Resolver selection over catalog encrypted endpoints (leaf DNS-SELECT-1).
//!
//! The selector takes stable catalog descriptors and resolves one name by at
//! most three encrypted A attempts within one absolute batch deadline: the
//! first two start concurrently from the attempt windows that cover their own
//! admission, and an address is verified only when two answers whose
//! witnesses differ in both operator and provider agree on it. Failures cool
//! endpoints down with jittered exponential backoff, HTTP 429 cools the
//! operator down across roles through the cloneable shared state, and
//! certificate or scope violations make an endpoint ineligible for the
//! process. Agreed positives are cached with the smaller agreeing TTL capped
//! at five minutes; cache and health reset on a network-generation bump.
//! Equal names single-flight, and the outcome is a redacted bounded value
//! with no names, keys, or upstream text. Catalog composition and preflight
//! wiring are later leaves; this module exposes no public re-exports.
//!
//! The parent module already allows dead code for this not-yet-wired layer.

mod cache;
pub(super) mod descriptor;
mod engine;
mod health;
mod outcome;

#[cfg(test)]
mod tests;
