// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Vocabulary of the path policy: parameters, observations and decisions.
//!
//! Time is a caller-supplied monotonic count of milliseconds; the policy never
//! reads a clock. Observations carry the generation of the connection they
//! describe so that late or reordered reports cannot undo newer facts. Backup
//! evidence is generalized to `(id, generation)`; today's Yggdrasil standby is
//! the backup with the stable id `BackupId::YGGDRASIL`.

/// Monotonic milliseconds from an injected clock; never wall-clock time.
pub(crate) type Millis = u64;

/// Stable identity of one enabled backup bearer. Ranks are fixed by the raw
/// number: the Yggdrasil standby is first, the future relay follows it, and
/// later custom or test adapters rank after that. Registration order and
/// completion order can never change a rank.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct BackupId(u8);

impl BackupId {
    /// The Yggdrasil standby route: the first backup by rank.
    pub(crate) const YGGDRASIL: Self = Self(1);
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "reserved for the future relay adapter")
    )]
    pub(crate) const RELAY: Self = Self(2);

    /// Builds an id from a raw number; zero is not a valid backup identity.
    pub(crate) fn new(raw: u8) -> Option<Self> {
        (raw != 0).then_some(Self(raw))
    }

    /// The raw rank number of this id.
    pub(crate) fn raw(&self) -> u8 {
        self.0
    }
}

/// Fallback mode of the node (`fallback` in the configuration).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Yggdrasil and libp2p carry negotiation only; payload stays on the native path.
    Signal,
    /// Yggdrasil may carry authenticated payload while the native path is unavailable.
    Standby,
}

/// Paths that can carry application payload. libp2p never appears here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathKind {
    /// The direct native path; always ranks first.
    Native,
    /// One enabled backup bearer, identified by its stable rank id.
    Backup(BackupId),
}

impl PathKind {
    /// Compatibility alias of today's Yggdrasil standby: `PathKind::Yggdrasil`
    /// keeps naming `Backup(BackupId::YGGDRASIL)` in expressions and patterns.
    #[allow(non_upper_case_globals)]
    pub(crate) const Yggdrasil: PathKind = PathKind::Backup(BackupId::YGGDRASIL);

    /// The deterministic policy rank: native is first, backups rank by ascending
    /// id; registration order and completion order cannot win.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "documents the ordering; callers rank through the registry"
        )
    )]
    pub(crate) fn rank(&self) -> u16 {
        match self {
            Self::Native => 0,
            Self::Backup(id) => u16::from(id.raw()),
        }
    }
}

/// Which payload path opened one stream, reported by the client handle.
/// More paths may be added in future versions: match with a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamPath {
    /// The direct native QUIC path.
    Native,
    /// The key-derived Yggdrasil standby path.
    YggdrasilStandby,
    /// A generic backup bearer that is not the Yggdrasil standby; no carrier materializes one yet.
    GenericBackup,
}

impl StreamPath {
    /// The established operator text of the path.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::YggdrasilStandby => "ygg-standby",
            Self::GenericBackup => "backup",
        }
    }

    pub(crate) const fn from_kind(kind: PathKind) -> Self {
        match kind {
            PathKind::Native => Self::Native,
            // The Yggdrasil standby keeps its historical label.
            PathKind::Yggdrasil => Self::YggdrasilStandby,
            // Future backups are labeled honestly as generic, never as Ygg.
            PathKind::Backup(_) => Self::GenericBackup,
        }
    }
}

impl std::fmt::Display for StreamPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Upper bound of simultaneously enabled backups; the registry is fixed size.
pub(crate) const MAX_BACKUPS: usize = 8;

/// Why a backup set was rejected before any I/O was attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegistryError {
    /// The id is zero or otherwise not a valid backup identity.
    InvalidId,
    /// The same id was registered twice.
    Duplicate(BackupId),
    /// More backups were registered than the fixed capacity allows.
    OverCap,
}

/// Bounded immutable set of enabled backups, held in rank order.
#[derive(Clone, Debug)]
pub(crate) struct BackupRegistry {
    ids: Vec<BackupId>,
}

/// Builder that validates ids, rejects duplicates and enforces the cap before
/// the registry is frozen; after `build` there are no mutators at all.
#[derive(Clone, Debug, Default)]
pub(crate) struct RegistryBuilder {
    ids: Vec<BackupId>,
}

impl RegistryBuilder {
    /// An empty builder.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Enables one backup by its raw id. Duplicate ids, id zero and sets above
    /// `MAX_BACKUPS` are rejected here, before any I/O.
    pub(crate) fn register(&mut self, raw: u8) -> Result<(), RegistryError> {
        let Some(id) = BackupId::new(raw) else {
            return Err(RegistryError::InvalidId);
        };
        if self.ids.contains(&id) {
            return Err(RegistryError::Duplicate(id));
        }
        if self.ids.len() >= MAX_BACKUPS {
            return Err(RegistryError::OverCap);
        }
        self.ids.push(id);
        Ok(())
    }

    /// Freezes the registry; ids are stored in rank order.
    pub(crate) fn build(self) -> BackupRegistry {
        let mut ids = self.ids;
        ids.sort();
        BackupRegistry { ids }
    }
}

impl BackupRegistry {
    /// The registry of today: the Yggdrasil standby alone. The single id is
    /// valid by construction, so registration cannot fail.
    pub(crate) fn yggdrasil_only() -> Self {
        let mut builder = RegistryBuilder::new();
        builder
            .register(BackupId::YGGDRASIL.raw())
            .expect("one valid backup id");
        builder.build()
    }

    /// The enabled backup ids, always in ascending rank order.
    pub(crate) fn enabled(&self) -> &[BackupId] {
        &self.ids
    }

    /// Whether `id` is enabled.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "admission checks are driven by the test-only adapter seam"
        )
    )]
    pub(crate) fn contains(&self, id: BackupId) -> bool {
        self.ids.contains(&id)
    }
}

/// Observations reported by the owners of the real paths. Reports of one
/// generation are applied in arrival order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    /// The native connection of this generation became usable.
    NativeUp { generation: u64 },
    /// The native connection of this generation was lost.
    NativeDown { generation: u64 },
    /// A requested native attempt ended without a connection. Attempt numbers are
    /// unique for the lifetime of the policy, so a late report cannot cancel a newer attempt.
    AttemptFailed { attempt: u64 },
    #[cfg(test)]
    /// The Yggdrasil route of this generation proved ready (authenticated probe delivered).
    /// Compatibility alias of `BackupReady` for `BackupId::YGGDRASIL`.
    YggdrasilReady { generation: u64 },
    #[cfg(test)]
    /// The Yggdrasil route of this generation was lost.
    /// Compatibility alias of `BackupDown` for `BackupId::YGGDRASIL`.
    YggdrasilDown { generation: u64 },
    /// The named enabled backup of this generation proved ready.
    BackupReady { backup: BackupId, generation: u64 },
    /// The named enabled backup of this generation was lost.
    BackupDown { backup: BackupId, generation: u64 },
    /// Time passed; carries no new fact.
    Tick,
    /// A native link is in hand and waits for an attempt to take it (leaf BDAY-6b): the next
    /// attempt starts now instead of at the end of the backoff.
    Expedite,
    /// The node is shutting down; every later step answers `Closed`.
    Shutdown,
}

/// What the owner must do next. At most one decision is returned per step; the
/// owner steps again with `Tick` while `next_wakeup` is not in the future.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Nothing to do.
    Wait,
    /// Carry payload on this path from now on.
    Use(PathKind),
    /// Start native attempt number `attempt`; it must report before `deadline`.
    AttemptNative { attempt: u64, deadline: Millis },
    /// The ordinary attempt budget is spent; the owner may continue bounded
    /// maintenance only while a usable Standby fallback is retained.
    NativeExhausted,
    /// No path can carry payload right now.
    NoPath,
    /// The policy is closed.
    Closed,
}

/// Why a parameter set is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigError {
    /// The named parameter must be greater than zero.
    Zero(&'static str),
    /// The first backoff delay exceeds the cap.
    BackoffAboveCap,
}

/// Tunable bounds of the policy. All durations are milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyConfig {
    /// How long the native path must stay down before payload fails over.
    pub loss_grace: Millis,
    /// Deadline of one native attempt.
    pub attempt_timeout: Millis,
    /// Delay before the second attempt; doubles per attempt up to the cap.
    pub backoff_base: Millis,
    /// Upper bound of the delay between ordinary attempts, and the first maintenance pause.
    pub backoff_cap: Millis,
    /// Upper bound of the maintenance pause, which doubles from `backoff_cap`; a smaller
    /// value keeps the pause at `backoff_cap`.
    pub maintenance_cap: Millis,
    /// Ordinary attempts before the finite burst budget is spent.
    pub max_attempts: u32,
    /// How long the native path must stay up before the attempt budget is refilled,
    /// an on-demand standby is released and, once a native link was lost, payload
    /// leaves a usable backup for it.
    pub stable_hold: Millis,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            loss_grace: 2_000,
            attempt_timeout: 3_000,
            backoff_base: 500,
            backoff_cap: 4_000,
            maintenance_cap: 60_000,
            max_attempts: 6,
            stable_hold: 5_000,
        }
    }
}

impl PolicyConfig {
    /// The pause that follows `previous` (zero for none): `backoff_cap`, then double up to
    /// `maintenance_cap`, never below `backoff_cap`.
    pub(crate) fn next_pause(&self, previous: Millis) -> Millis {
        previous
            .saturating_mul(2)
            .min(self.maintenance_cap)
            .max(self.backoff_cap)
    }

    /// Reject parameter sets that would make the policy degenerate.
    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        let required = [
            ("loss_grace", self.loss_grace),
            ("attempt_timeout", self.attempt_timeout),
            ("backoff_base", self.backoff_base),
            ("backoff_cap", self.backoff_cap),
            ("maintenance_cap", self.maintenance_cap),
            ("max_attempts", u64::from(self.max_attempts)),
            ("stable_hold", self.stable_hold),
        ];
        if let Some(name) = required
            .iter()
            .find(|(_, value)| *value == 0)
            .map(|(name, _)| *name)
        {
            return Err(ConfigError::Zero(name));
        }
        if self.backoff_base > self.backoff_cap {
            return Err(ConfigError::BackoffAboveCap);
        }
        Ok(())
    }
}
