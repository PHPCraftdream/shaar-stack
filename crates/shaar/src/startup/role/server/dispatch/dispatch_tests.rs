//! The test root of the dispatch module: each required test lives in its own
//! case file; the controlled transports and the counted oracles live in
//! `helpers`.

#[cfg(test)]
#[path = "tests/helpers.rs"]
mod helpers;

#[cfg(test)]
#[path = "tests/ingress_cases.rs"]
mod ingress_cases;

#[cfg(test)]
#[path = "tests/charge_cases.rs"]
mod charge_cases;

#[cfg(test)]
#[path = "tests/panic_cases.rs"]
mod panic_cases;

#[cfg(test)]
#[path = "tests/close_cases.rs"]
mod close_cases;

#[cfg(test)]
#[path = "tests/live_key_cases.rs"]
mod live_key_cases;
