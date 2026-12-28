//! Retained-role lifecycle regressions, split by scenario.

#[path = "endpoints/addresses.rs"]
mod addresses;
#[path = "endpoints/budget.rs"]
mod budget;
mod cancellation;
mod capacity;
mod client_starting;
mod efficiency;
mod helpers;
#[path = "endpoints/ipv6.rs"]
mod ipv6;
#[path = "endpoints/listener.rs"]
mod listener;
#[path = "endpoints/mapping.rs"]
mod mapping;
#[path = "endpoints/signed_record.rs"]
mod signed_record;
