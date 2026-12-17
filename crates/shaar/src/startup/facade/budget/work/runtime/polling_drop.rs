//! The `PollingGuard` drop, split out of the budget module root to keep
//! that module under its line cap; the ancestor's private `settle` (and
//! its fields) stay visible to this descendant module.
impl Drop for super::super::super::PollingGuard {
    fn drop(&mut self) {
        self.settle(false);
    }
}
