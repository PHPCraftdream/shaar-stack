//! Bounded reader for the compiler-emitted eligible resolver catalog.

mod json;
mod reader;

#[cfg(test)]
mod reader_tests;
#[cfg(test)]
mod tests;

pub(super) use reader::{Catalog, embedded};
