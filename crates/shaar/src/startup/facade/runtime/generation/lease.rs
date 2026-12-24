//! The per-role lease and the drop that finishes a role.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(test)]
use super::probe;
use super::{finalize_drain, lock, note_phase};

/// The per-role lease: counts live roles, marks a successful boot as ready,
/// and remembers which role's finish triggered the drain.
pub(in crate::startup::facade::runtime) struct Lease {
    announced: AtomicBool,
    triggered: AtomicBool,
    /// This role's generation ID, stamped by admission under the lock.
    generation_id: AtomicU64,
}

pub(in crate::startup::facade::runtime) fn new_lease() -> Arc<Lease> {
    Arc::new(Lease {
        announced: AtomicBool::new(false),
        triggered: AtomicBool::new(false),
        generation_id: AtomicU64::new(0),
    })
}

impl Lease {
    /// Stamps the admitting generation's ID under the lock, before any
    /// handle can observe the lease.
    pub(super) fn stamp(&self, generation_id: u64) {
        self.generation_id.store(generation_id, Ordering::SeqCst);
    }

    /// The generation this role was admitted into.
    pub(in crate::startup::facade::runtime) fn generation_id(&self) -> u64 {
        self.generation_id.load(Ordering::SeqCst)
    }

    /// Marks one successful boot announcement (a `Running` phase input).
    pub(in crate::startup::facade::runtime) fn mark_announced(&self) {
        if !self.announced.swap(true, Ordering::SeqCst) {
            let mut guard = lock();
            {
                let inner = guard.as_mut().expect("the generation is installed");
                inner.ready += 1;
            }
            note_phase(&mut guard);
        }
    }

    /// Whether this role's finish triggered the drain.
    pub(in crate::startup::facade::runtime) fn triggered(&self) -> bool {
        self.triggered.load(Ordering::SeqCst)
    }
}

/// Finishes one role: the lease drop runs after the role's outcome and
/// join report, so the last finish drains the generation.
pub(in crate::startup::facade::runtime) struct RoleLease(Arc<Lease>);

impl RoleLease {
    pub(in crate::startup::facade::runtime) fn adopt(lease: &Arc<Lease>) -> Self {
        Self(Arc::clone(lease))
    }
}

impl Drop for RoleLease {
    fn drop(&mut self) {
        let mut last_role = false;
        {
            let mut guard = lock();
            let matched = {
                let inner = guard.as_mut().expect("the generation is installed");
                // A live role pins its generation, so IDs always match on a
                // real drop; the check stops a stray drop corrupting a newer one.
                if self.0.generation_id() == inner.generation_id {
                    inner.live -= 1;
                    if self.0.announced.load(Ordering::SeqCst) {
                        inner.ready -= 1;
                    }
                    true
                } else {
                    false
                }
            };
            if matched {
                let (live_zero, recorded, draining) = {
                    let inner = guard.as_ref().expect("the generation is installed");
                    (
                        inner.live == 0,
                        inner.completions.contains_key(&inner.generation_id),
                        inner.draining,
                    )
                };
                if live_zero {
                    last_role = true;
                    if recorded {
                        // Defensive twin of the reservation path: reset
                        // to idle when THIS generation's record exists.
                        finalize_drain(&mut guard)
                    } else if !draining {
                        guard
                            .as_mut()
                            .expect("the generation is installed")
                            .draining = true;
                        self.0.triggered.store(true, Ordering::SeqCst);
                        note_phase(&mut guard);
                        guard
                            .as_ref()
                            .expect("the generation is installed")
                            .drain
                            .notify_one();
                    } else {
                        // Already draining with no record: the pending flip
                        // of this exact generation owns the finalize (a
                        // stale lease cannot reach here: `finalize_drain`
                        // bumps the ID, so the check above skips it).
                        note_phase(&mut guard);
                    }
                } else {
                    note_phase(&mut guard);
                }
            }
        }
        // Only the last role drains the bootstrap DNS cache writer (leaf
        // DNS-CACHE-B3b), bounded; this runs on the host thread, which keeps
        // the shared runtime alive until the drop returns.
        if last_role {
            #[cfg(test)]
            probe::note_last_role_drain();
            crate::startup::preflight::resolve::drain_last_role_finish();
        }
    }
}
