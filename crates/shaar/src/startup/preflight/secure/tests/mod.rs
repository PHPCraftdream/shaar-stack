//! Test entry points of the secure wire/transport leaf: loopback fixtures
//! only, real time, fresh certificates and ports per test.

mod catalog_transport;
// Reusable fixture machinery: `pub(super)` so the cfg(test) A3 campaign
// façade (`super::a3`) can start and observe the loopback witnesses.
pub(super) mod fixtures;
mod prefix;
mod transport;
mod wire;
mod wire_properties;
