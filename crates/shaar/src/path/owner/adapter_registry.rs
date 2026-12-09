// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bounded, immutable registry of enabled [`OverlayAdapter`] objects and
//! its builder.

use super::adapter::{AdapterError, OverlayAdapter};
use super::super::model::{BackupId, MAX_BACKUPS};

/// Builder of the bounded, immutable registry of enabled [`OverlayAdapter`]
/// objects. It owns the adapters outright: registration takes the object by
/// `Box`, rejects duplicate ids and sets above [`MAX_BACKUPS`] before any I/O,
/// and `build` freezes the set in rank order. This registry is a construction-
/// time seam only; the live `PathPolicy` keeps its existing id-only
/// `BackupRegistry` for admission checks and performs no carrier I/O through
/// the adapter set yet.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "exercised by the path adapter tests; carriers wire it in later leaves"
    )
)]
pub(crate) struct AdapterRegistryBuilder {
    adapters: Vec<Box<dyn OverlayAdapter>>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "exercised by the path adapter tests; carriers wire it in later leaves"
    )
)]
impl Default for AdapterRegistryBuilder {
    fn default() -> Self {
        Self {
            adapters: Vec::new(),
        }
    }
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "exercised by the path adapter tests; carriers wire it in later leaves"
    )
)]
impl AdapterRegistryBuilder {
    /// An empty builder.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Takes ownership of one adapter. Duplicate ids and sets above
    /// `MAX_BACKUPS` are rejected here, before any I/O; the id is read once
    /// from `adapter.id()` and the object itself is retained, never cloned.
    pub(crate) fn register(
        &mut self,
        adapter: Box<dyn OverlayAdapter>,
    ) -> Result<(), AdapterError> {
        let id = adapter.id();
        if self.adapters.iter().any(|known| known.id() == id) {
            return Err(AdapterError::Duplicate(id));
        }
        if self.adapters.len() >= MAX_BACKUPS {
            return Err(AdapterError::InvalidConfig("backup registry is full"));
        }
        self.adapters.push(adapter);
        Ok(())
    }

    /// Freezes the registry; the retained adapter objects are stored in rank
    /// order by their stable id. After `build` membership and order are
    /// immutable; the only mutation is `iter_mut` over the retained objects.
    pub(crate) fn build(self) -> AdapterRegistry {
        let mut adapters = self.adapters;
        adapters.sort_by_key(|adapter| adapter.id());
        AdapterRegistry { adapters }
    }
}

/// Immutable, bounded, rank-ordered set of the enabled adapter objects.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "exercised by the path adapter tests; carriers wire it in later leaves"
    )
)]
pub(crate) struct AdapterRegistry {
    adapters: Vec<Box<dyn OverlayAdapter>>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "exercised by the path adapter tests; carriers wire it in later leaves"
    )
)]
impl AdapterRegistry {
    /// How many adapters are enabled.
    pub(crate) fn len(&self) -> usize {
        self.adapters.len()
    }

    /// Whether no adapter is enabled.
    pub(crate) fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    /// Whether `id` is enabled.
    pub(crate) fn contains(&self, id: BackupId) -> bool {
        self.adapters.iter().any(|known| known.id() == id)
    }

    /// The enabled adapters for exclusive mutation, always in ascending rank
    /// order: dialing needs `&mut self`, so traversal hands out `&mut` guards
    /// one at a time with no locks or clones. Membership and order stay frozen.
    pub(crate) fn iter_mut(
        &mut self,
    ) -> impl Iterator<Item = &mut dyn OverlayAdapter> {
        self.adapters.iter_mut().map(|adapter| adapter.as_mut())
    }

    /// The retained adapter registered under `id`, if any. The returned
    /// reference is the very object that was registered, not a clone.
    pub(crate) fn get_mut(&mut self, id: BackupId) -> Option<&mut dyn OverlayAdapter> {
        for adapter in &mut self.adapters {
            if adapter.id() == id {
                return Some(adapter.as_mut());
            }
        }
        None
    }
}

