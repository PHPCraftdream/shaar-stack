//! Startup configuration layer: ktav 0.9.* schemas, parsing, merging,
//! and validation for the Sha'ar Server and Client.
//!
//! Pure parsing and merging are synchronous; file loading is asynchronous
//! and bounded by [`MAX_CONFIG_BYTES`] (the read is limited via
//! `AsyncReadExt::take` before any read request is issued; the pure
//! `from_text` entry points enforce the same byte bound on their
//! argument). Fallback semantics: [`Fallback::Signal`] is
//! alternative-path negotiation only; [`Fallback::Standby`] (the
//! default) permits the Yggdrasil DATA fallback when direct is
//! unavailable; libp2p is never an application-data fallback. This
//! layer performs no writes, no networking, and never exposes secret
//! key material.

mod client;
mod error;
mod load;
mod network;
mod raw;
mod server;

pub(crate) use client::ClientParts;
pub use client::{ClientConfig, ClientEndpointOverrides, ClientOverrides};
pub use error::{ConfigError, LoadKind, ValidationKind};
pub use load::{
    load_client, load_client_with_endpoint_overrides, load_server,
    load_server_with_endpoint_overrides,
};
pub use network::{
    BootstrapDns, BootstrapDnsDowngrade, BootstrapDnsDowngradeReason, MainlineNetwork,
    NetworkSettings, OwnRelayNetwork, RelayPeerId, RelayPeerIdError, SignalingNetwork, YggNetwork,
};
pub(crate) use network::{BootstrapHost, BootstrapStartNote};
pub(crate) use network::{MainlineFile, NetworkFile, SignalingFile, YggFile};
pub(crate) use raw::address_scope;
pub use raw::{Fallback, PublishAddress};
pub(crate) use server::DEFAULT_KEY_FILE;
pub(crate) use server::ServerParts;
pub use server::{ServerConfig, ServerEndpointOverrides, ServerOverrides};

/// Hard upper bound on configuration file size in bytes (1 MiB).
///
/// Loading reads at most one byte more than this bound before rejecting
/// the file, so an oversized file is never read into memory in full.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Connection timing and failover settings for SDK-built roles.
///
/// Values omitted by callers retain the current transport and policy defaults.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionSettings {
    pub check_interval_ms: u64,
    pub path_idle_ms: u64,
    pub idle_ms: u64,
    pub loss_grace_ms: u64,
    pub retry_base_ms: u64,
    pub retry_cap_ms: u64,
    pub maintenance_cap_ms: u64,
    pub max_attempts: u64,
    pub slow_failover: bool,
}

impl Default for ConnectionSettings {
    fn default() -> Self {
        let (check_interval_ms, path_idle_ms, idle_ms) = crate::network::connection_defaults();
        let policy = crate::path::PolicyConfig::default();
        Self {
            check_interval_ms,
            path_idle_ms,
            idle_ms,
            loss_grace_ms: policy.loss_grace,
            retry_base_ms: policy.backoff_base,
            retry_cap_ms: policy.backoff_cap,
            maintenance_cap_ms: policy.maintenance_cap,
            max_attempts: u64::from(policy.max_attempts),
            slow_failover: false,
        }
    }
}

impl ConnectionSettings {
    /// Sets the interval between liveness checks.
    pub const fn with_check_interval_ms(mut self, value: u64) -> Self {
        self.check_interval_ms = value;
        self
    }

    /// Sets how long an idle path is retained.
    pub const fn with_path_idle_ms(mut self, value: u64) -> Self {
        self.path_idle_ms = value;
        self
    }

    /// Sets the idle timeout.
    pub const fn with_idle_ms(mut self, value: u64) -> Self {
        self.idle_ms = value;
        self
    }

    /// Sets the grace period after path loss.
    pub const fn with_loss_grace_ms(mut self, value: u64) -> Self {
        self.loss_grace_ms = value;
        self
    }

    /// Sets the first retry pause.
    pub const fn with_retry_base_ms(mut self, value: u64) -> Self {
        self.retry_base_ms = value;
        self
    }

    /// Sets the retry pause cap.
    pub const fn with_retry_cap_ms(mut self, value: u64) -> Self {
        self.retry_cap_ms = value;
        self
    }

    /// Sets the maintenance pause cap.
    pub const fn with_maintenance_cap_ms(mut self, value: u64) -> Self {
        self.maintenance_cap_ms = value;
        self
    }

    /// Sets the attempts in one retry burst.
    pub const fn with_max_attempts(mut self, value: u64) -> Self {
        self.max_attempts = value;
        self
    }

    /// Enables or disables slow failover.
    pub const fn with_slow_failover(mut self, value: bool) -> Self {
        self.slow_failover = value;
        self
    }

    /// Checks every 2.5 s instead of every 1.5 s, so a pair that is idle sends about 40% fewer
    /// packets once both ends use it. A dead direct path is still left for a payload standby
    /// inside the same budget of 8.5 s: the longer silence is paid with a shorter grace.
    pub fn economical() -> Self {
        Self {
            check_interval_ms: 2_500,
            path_idle_ms: 5_100,
            idle_ms: 5_300,
            loss_grace_ms: 700,
            ..Self::default()
        }
    }

    pub(crate) fn policy(self) -> crate::path::PolicyConfig {
        crate::path::PolicyConfig {
            loss_grace: self.loss_grace_ms,
            backoff_base: self.retry_base_ms,
            backoff_cap: self.retry_cap_ms,
            maintenance_cap: self.maintenance_cap_ms,
            max_attempts: self.max_attempts as u32,
            ..crate::path::PolicyConfig::default()
        }
    }

    /// Validates bounds, ordering, and the nominal payload-standby interruption budget.
    pub fn validate(&self, payload_standby: bool) -> Result<(), &'static str> {
        if !(500..=5_000).contains(&self.check_interval_ms) {
            return Err("connection.check_interval_ms");
        }
        if self.path_idle_ms <= self.check_interval_ms.saturating_mul(2)
            || self.path_idle_ms > 15_000
        {
            return Err("connection.path_idle_ms");
        }
        if self.idle_ms <= self.path_idle_ms || self.idle_ms > 60_000 {
            return Err("connection.idle_ms");
        }
        if !(100..=10_000).contains(&self.loss_grace_ms) {
            return Err("connection.loss_grace_ms");
        }
        if !(100..=300_000).contains(&self.retry_base_ms) {
            return Err("connection.retry_base_ms");
        }
        if !(100..=300_000).contains(&self.retry_cap_ms) || self.retry_cap_ms < self.retry_base_ms {
            return Err("connection.retry_cap_ms");
        }
        if !(100..=300_000).contains(&self.maintenance_cap_ms)
            || self.maintenance_cap_ms < self.retry_cap_ms
        {
            return Err("connection.maintenance_cap_ms");
        }
        if !(1..=32).contains(&self.max_attempts) {
            return Err("connection.max_attempts");
        }
        if payload_standby
            && !self.slow_failover
            && self
                .idle_ms
                .saturating_add(self.check_interval_ms)
                .saturating_add(self.loss_grace_ms)
                > 8_500
        {
            return Err("connection.slow_failover");
        }
        Ok(())
    }
}

#[cfg(test)]
mod connection_settings_tests {
    use super::ConnectionSettings;

    #[test]
    fn setters_replace_only_the_named_connection_setting() {
        let default = ConnectionSettings::default();
        let changed = default
            .with_check_interval_ms(2_000)
            .with_path_idle_ms(4_500)
            .with_idle_ms(5_500)
            .with_loss_grace_ms(1_500)
            .with_retry_base_ms(600)
            .with_retry_cap_ms(3_500)
            .with_maintenance_cap_ms(50_000)
            .with_max_attempts(7)
            .with_slow_failover(true);
        assert_eq!(changed.check_interval_ms, 2_000);
        assert_eq!(changed.path_idle_ms, 4_500);
        assert_eq!(changed.idle_ms, 5_500);
        assert_eq!(changed.loss_grace_ms, 1_500);
        assert_eq!(changed.retry_base_ms, 600);
        assert_eq!(changed.retry_cap_ms, 3_500);
        assert_eq!(changed.maintenance_cap_ms, 50_000);
        assert_eq!(changed.max_attempts, 7);
        assert!(changed.slow_failover);
        assert_eq!(default.check_interval_ms, 1_500);
    }

    #[test]
    fn the_economical_values_fit_the_failover_budget_without_a_slow_failover() {
        let settings = ConnectionSettings::economical();
        assert!(!settings.slow_failover);
        assert_eq!(settings.validate(true), Ok(()));
        let slower = settings.with_loss_grace_ms(settings.loss_grace_ms + 1);
        assert_eq!(slower.validate(true), Err("connection.slow_failover"));
    }

    #[test]
    fn defaults_match_transport_and_policy_defaults() {
        let settings = ConnectionSettings::default();
        let policy = crate::path::PolicyConfig::default();
        assert_eq!(
            settings,
            ConnectionSettings::default()
                .with_check_interval_ms(1_500)
                .with_path_idle_ms(4_000)
                .with_idle_ms(5_000)
                .with_loss_grace_ms(2_000)
                .with_retry_base_ms(500)
                .with_retry_cap_ms(4_000)
                .with_maintenance_cap_ms(60_000)
                .with_max_attempts(6)
                .with_slow_failover(false)
        );
        assert_eq!(settings.policy(), policy);
        assert_eq!(settings.validate(true), Ok(()));
    }

    #[test]
    fn transport_bounds_accept_edges_and_reject_adjacent_values() {
        let mut settings = ConnectionSettings::default()
            .with_check_interval_ms(500)
            .with_path_idle_ms(1_001)
            .with_idle_ms(60_000);
        assert_eq!(settings.validate(false), Ok(()));

        settings.check_interval_ms = 5_000;
        settings.path_idle_ms = 15_000;
        settings.idle_ms = 60_000;
        assert_eq!(settings.validate(false), Ok(()));

        settings.check_interval_ms = 499;
        assert_eq!(
            settings.validate(false),
            Err("connection.check_interval_ms")
        );
        settings.check_interval_ms = 5_001;
        assert_eq!(
            settings.validate(false),
            Err("connection.check_interval_ms")
        );
        settings.check_interval_ms = 5_000;
        settings.path_idle_ms = 10_000;
        assert_eq!(settings.validate(false), Err("connection.path_idle_ms"));
        settings.path_idle_ms = 15_001;
        assert_eq!(settings.validate(false), Err("connection.path_idle_ms"));
        settings.path_idle_ms = 10_001;
        settings.idle_ms = 10_001;
        assert_eq!(settings.validate(false), Err("connection.idle_ms"));
        settings.idle_ms = 60_001;
        assert_eq!(settings.validate(false), Err("connection.idle_ms"));
    }

    #[test]
    fn loss_grace_retry_bounds_and_ordering_are_validated() {
        let mut settings = ConnectionSettings::default().with_loss_grace_ms(100);
        assert_eq!(settings.validate(false), Ok(()));
        settings.loss_grace_ms = 10_000;
        assert_eq!(settings.validate(false), Ok(()));
        settings.loss_grace_ms = 99;
        assert_eq!(settings.validate(false), Err("connection.loss_grace_ms"));
        settings.loss_grace_ms = 10_001;
        assert_eq!(settings.validate(false), Err("connection.loss_grace_ms"));

        settings = ConnectionSettings::default();
        settings.retry_base_ms = 100;
        assert_eq!(settings.validate(false), Ok(()));
        settings.retry_base_ms = 300_000;
        settings.retry_cap_ms = 300_000;
        settings.maintenance_cap_ms = 300_000;
        assert_eq!(settings.validate(false), Ok(()));
        settings.retry_base_ms = 300_001;
        assert_eq!(settings.validate(false), Err("connection.retry_base_ms"));
        settings.retry_base_ms = 99;
        assert_eq!(settings.validate(false), Err("connection.retry_base_ms"));
        settings.retry_base_ms = 100;
        settings.retry_cap_ms = 100;
        settings.maintenance_cap_ms = 100;
        assert_eq!(settings.validate(false), Ok(()));
        settings.retry_cap_ms = 300_000;
        settings.maintenance_cap_ms = 300_000;
        assert_eq!(settings.validate(false), Ok(()));
        settings.retry_cap_ms = 99;
        assert_eq!(settings.validate(false), Err("connection.retry_cap_ms"));
        settings.retry_cap_ms = 301;
        settings.retry_base_ms = 302;
        assert_eq!(settings.validate(false), Err("connection.retry_cap_ms"));
        settings.retry_base_ms = 100;
        settings.retry_cap_ms = 300_001;
        assert_eq!(settings.validate(false), Err("connection.retry_cap_ms"));

        settings.retry_cap_ms = 100;
        settings.maintenance_cap_ms = 100;
        assert_eq!(settings.validate(false), Ok(()));
        settings.maintenance_cap_ms = 300_000;
        assert_eq!(settings.validate(false), Ok(()));
        settings.maintenance_cap_ms = 99;
        assert_eq!(
            settings.validate(false),
            Err("connection.maintenance_cap_ms")
        );
        settings.retry_cap_ms = 101;
        settings.maintenance_cap_ms = 100;
        assert_eq!(
            settings.validate(false),
            Err("connection.maintenance_cap_ms")
        );
        settings.maintenance_cap_ms = 300_001;
        assert_eq!(
            settings.validate(false),
            Err("connection.maintenance_cap_ms")
        );

        settings = ConnectionSettings::default();
        settings.max_attempts = 1;
        assert_eq!(settings.validate(false), Ok(()));
        settings.max_attempts = 32;
        assert_eq!(settings.validate(false), Ok(()));
        settings.max_attempts = 0;
        assert_eq!(settings.validate(false), Err("connection.max_attempts"));
        settings.max_attempts = 33;
        assert_eq!(settings.validate(false), Err("connection.max_attempts"));
    }

    #[test]
    fn standby_budget_and_policy_mapping_are_preserved() {
        let mut settings = ConnectionSettings::default();
        assert_eq!(
            settings.idle_ms + settings.check_interval_ms + settings.loss_grace_ms,
            8_500
        );
        assert_eq!(settings.validate(true), Ok(()));
        settings.idle_ms += 1;
        assert_eq!(settings.validate(true), Err("connection.slow_failover"));
        assert_eq!(settings.validate(false), Ok(()));
        settings.slow_failover = true;
        assert_eq!(settings.validate(true), Ok(()));

        settings = ConnectionSettings::default()
            .with_loss_grace_ms(700)
            .with_retry_base_ms(800)
            .with_retry_cap_ms(1_600)
            .with_maintenance_cap_ms(9_000)
            .with_max_attempts(4);
        assert_eq!(
            settings.policy(),
            crate::path::PolicyConfig {
                loss_grace: 700,
                backoff_base: 800,
                backoff_cap: 1_600,
                maintenance_cap: 9_000,
                max_attempts: 4,
                ..crate::path::PolicyConfig::default()
            }
        );
    }
}
