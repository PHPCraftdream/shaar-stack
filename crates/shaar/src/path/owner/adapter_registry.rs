// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The bounded, immutable registry of enabled [`OverlayAdapter`] objects and
//! its builder.

use super::super::model::{BackupId, MAX_BACKUPS};
use super::adapter::{AdapterError, OverlayAdapter};

/// Builder of the bounded, immutable registry of enabled [`OverlayAdapter`]
/// objects. It owns the adapters outright: registration takes the object by
/// `Box`, rejects duplicate ids and sets above [`MAX_BACKUPS`] before any I/O,
/// and `build` freezes the set in rank order. The server role freezes the
/// builder into the live `ServerParts` registry (ADAPTER-B4): when the live
/// ingress starts, every adapter moves into its own long-lived tracked
/// acceptor task, which loops bounded `accept`s and bounded carrier
/// handshakes and reports completed sessions through one bounded channel; the live
/// `PathPolicy` keeps its existing id-only `BackupRegistry` for admission
/// checks.
#[derive(Default)]
pub(crate) struct AdapterRegistryBuilder {
    adapters: Vec<(BackupId, Box<dyn OverlayAdapter>)>,
}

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
        if self.adapters.iter().any(|(known, _)| *known == id) {
            return Err(AdapterError::Duplicate(id));
        }
        if self.adapters.len() >= MAX_BACKUPS {
            return Err(AdapterError::InvalidConfig("backup registry is full"));
        }
        self.adapters.push((id, adapter));
        Ok(())
    }

    /// Freezes the registry; the retained adapter objects are stored in rank
    /// order by their stable id. After `build` membership and order are
    /// immutable; the only mutation is `iter_mut` over the retained objects.
    pub(crate) fn build(self) -> AdapterRegistry {
        let mut adapters = self.adapters;
        adapters.sort_by_key(|(id, _)| *id);
        AdapterRegistry { adapters }
    }
}

/// Immutable, bounded, rank-ordered set of the enabled adapter objects.
pub(crate) struct AdapterRegistry {
    adapters: Vec<(BackupId, Box<dyn OverlayAdapter>)>,
}

// Production use (ADAPTER-B4): the live ingress drives `is_empty`, `len` and
// `take_adapters` (one acceptor task per moved-out adapter), and a close that
// starts before the acceptors were spawned drives `iter_mut` over any adapters
// still here; only `contains`, `get_mut`, `slot_mut` and `ids` stay test-only
// and carry their own scoped `expect(dead_code)` below.
impl AdapterRegistry {
    /// How many adapters are enabled.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "constructed by carrier adapters and by tests only"
        )
    )]
    pub(crate) fn len(&self) -> usize {
        self.adapters.len()
    }

    /// Whether no adapter is enabled.
    pub(crate) fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    /// Whether `id` is enabled.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "exercised by the path adapter tests; the live admission path keeps its id-only registry"
        )
    )]
    pub(crate) fn contains(&self, id: BackupId) -> bool {
        self.adapters.iter().any(|(known, _)| *known == id)
    }

    /// The enabled adapters for exclusive mutation, always in ascending rank
    /// order: dialing needs `&mut self`, so traversal hands out `&mut` guards
    /// one at a time with no locks or clones. Membership and order stay frozen.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "used only to close unconsumed registry adapters before acceptors spawn"
        )
    )]
    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut (dyn OverlayAdapter + 'static)> {
        self.adapters
            .iter_mut()
            .map(|(_, adapter)| adapter.as_mut())
    }

    /// The retained adapter registered under `id`, if any. The returned
    /// reference is the very object that was registered, not a clone.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "exercised by the path adapter tests; the accept loop uses the fair `slot_mut` cursor instead"
        )
    )]
    pub(crate) fn get_mut(&mut self, id: BackupId) -> Option<&mut (dyn OverlayAdapter + 'static)> {
        for (known, adapter) in &mut self.adapters {
            if *known == id {
                return Some(adapter.as_mut());
            }
        }
        None
    }

    /// Moves every retained adapter out of the registry, ascending rank
    /// order, leaving the registry empty. The live role does this exactly
    /// once, when ingress starts: each adapter then lives inside its own
    /// tracked acceptor task, which owns and closes it; a close that starts
    /// before the acceptors were spawned closes the adapters still here.
    pub(crate) fn take_adapters(&mut self) -> Vec<(BackupId, Box<dyn OverlayAdapter>)> {
        std::mem::take(&mut self.adapters)
    }

    /// The adapter at `index` with its id, for a fair rotation sweep of the
    /// registry: the sweep visits every position once per turn, so a
    /// continuously ready lower rank cannot starve a higher one.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the live acceptors own their adapters directly; exercised by the overlay tests"
        )
    )]
    pub(crate) fn slot_mut(
        &mut self,
        index: usize,
    ) -> Option<(BackupId, &mut (dyn OverlayAdapter + 'static))> {
        self.adapters
            .get_mut(index)
            .map(|(id, adapter)| (*id, adapter.as_mut()))
    }

    /// The ids of every registered adapter, ascending rank order (test
    /// observation of the live transfer).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "exercised by the path adapter tests and the role's test-only live-transfer observation"
        )
    )]
    pub(crate) fn ids(&self) -> Vec<BackupId> {
        self.adapters.iter().map(|(id, _)| *id).collect()
    }
}
