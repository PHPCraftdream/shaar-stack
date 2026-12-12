//! Bounded reader for the compiler-emitted eligible resolver catalog.

mod json;
mod reader;

#[cfg(test)]
mod reader_tests;
#[cfg(test)]
mod tests;

// Consumed by leaf A2 (the verified bootstrap resolution); tests use them today.
#[allow(unused_imports)]
pub(super) use reader::{Catalog, embedded};
