//! The access denial that a native dialer received, in whichever phase of its attempts.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::network::NetworkError;

/// Set once by the first denial and never cleared; clones share it, so the candidate
/// connects of one dial can note theirs.
#[derive(Clone, Default)]
pub(in crate::startup) struct Denial(Arc<AtomicBool>);

impl Denial {
    /// Keeps a denial; every other failure changes nothing.
    pub(in crate::startup) fn note(&self, error: NetworkError) {
        if error == NetworkError::AccessDenied {
            self.0.store(true, Ordering::Release);
        }
    }

    pub(in crate::startup) fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}
