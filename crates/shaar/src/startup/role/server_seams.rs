//! Controlled retained-server startup seams.

#![forbid(unsafe_code)]

use super::*;
use crate::identity::PeerKey;
use crate::network::{NetworkError, Session};
use crate::startup::resources::SharedResources;

#[test]
fn server_constructor_resolves_policy_over_composed_config() {
    use crate::config::{Fallback, ServerConfig, ServerOverrides};
    use crate::path::PolicyConfig;

    let text = format!(
        "{}\nconnection: {{\n    loss_grace_ms: 200\n}}\n",
        include_str!("../../../../../docs/guide/examples/server-composed.ktav")
    );
    let config =
        ServerConfig::from_text(&text, &ServerOverrides::default()).expect("server config");
    assert_eq!(config.fallback(), Fallback::Standby);
    let identity = Identity::from_seed([0xA8; 32]);
    let limits = Limits::default();
    let allowlist = Allowlist::default();

    let role = ServerRole::new(
        config.clone(),
        &identity,
        allowlist.clone(),
        limits,
        RoleOptions::default(),
    )
    .expect("config policy accepted");
    assert_eq!(role.policy.loss_grace, 200);

    let role = ServerRole::new(
        config.clone(),
        &identity,
        allowlist.clone(),
        limits,
        RoleOptions {
            policy: Some(PolicyConfig::default()),
            ..RoleOptions::default()
        },
    )
    .expect("explicit default policy accepted");
    assert_eq!(role.policy, PolicyConfig::default());
    assert_ne!(
        role.policy.loss_grace,
        config.connection().policy().loss_grace
    );

    let custom = PolicyConfig {
        attempt_timeout: 1_234,
        loss_grace: 456,
        ..PolicyConfig::default()
    };
    let role = ServerRole::new(
        config.clone(),
        &identity,
        allowlist.clone(),
        limits,
        RoleOptions {
            policy: Some(custom),
            ..RoleOptions::default()
        },
    )
    .expect("custom policy accepted");
    assert_eq!(role.policy, custom);

    let over_budget = PolicyConfig {
        loss_grace: 2_001,
        ..PolicyConfig::default()
    };
    assert!(matches!(
        ServerRole::new(
            config,
            &identity,
            allowlist,
            limits,
            RoleOptions {
                policy: Some(over_budget),
                ..RoleOptions::default()
            }
        ),
        Err(StartupError::InvalidConnectionSetting(
            "connection.slow_failover"
        ))
    ));
}

#[cfg(test)]
impl ServerParts {
    pub(super) async fn note_hit_receiver_closed_for_tests(&mut self) {
        crate::startup::role::emit_hit_receiver_closed(self.events.as_ref());
        tokio::task::yield_now().await;
    }
}

impl ServerRole {
    /// Builds the real seamed start with shared admission and optional gates.
    /// Attaches the test observer, leaves the role in `Starting`, and returns
    /// controls for the armed gate; `start()` resumes construction.
    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "Test seam exposes independent startup gates"
    )]
    pub(crate) fn with_events_seamed_for_tests(
        config: ServerConfig,
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        options: RoleOptions,
        events: RoleEventLog,
        cleanup_hold: bool,
        pause_after_bridge: bool,
    ) -> Result<(Self, crate::startup::resources::StageControls), StartupError> {
        let _policy = options.effective_policy(
            config.connection(),
            config.network().is_some() && config.fallback() == crate::config::Fallback::Standby,
        )?;
        let keys: Vec<PeerKey> = allowlist.keys().collect();
        let plan = preflight_server(&config, identity, &keys)?;
        let (start, controls) = SharedResourcesStart::start_shared_seamed_for_tests(
            identity,
            &plan,
            limits,
            true,
            cleanup_hold,
            pause_after_bridge,
        );
        // Same composition as `with_events` + the seamed starting phase:
        // `Self::new` validates the options, the role skips `new`'s `New`
        // phase by entering `Starting` directly; `start()` resumes it.
        let mut role = Self::new(config, identity, allowlist, limits, options)?;
        role.events = Some(events);
        role.phase = ServerPhase::Starting(start);
        Ok((role, controls))
    }

    /// Real retained server composition restricted to the controlled IPv6 socket.
    pub(crate) fn with_events_ipv6_only_for_tests(
        config: ServerConfig,
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        options: RoleOptions,
        events: RoleEventLog,
    ) -> Result<Self, StartupError> {
        let _policy = options.effective_policy(
            config.connection(),
            config.network().is_some() && config.fallback() == crate::config::Fallback::Standby,
        )?;
        let keys: Vec<PeerKey> = allowlist.keys().collect();
        let plan = preflight_server(&config, identity, &keys)?;
        let start = SharedResourcesStart::start_ipv6_only_for_tests(identity, &plan, limits, true);
        let mut role = Self::new(config, identity, allowlist, limits, options)?;
        role.events = Some(events);
        role.phase = ServerPhase::Starting(start);
        Ok(role)
    }

    /// The next hit session of a live role starts with a synthetic path loss, so its resume
    /// handshake runs through the real loop.
    #[cfg(test)]
    pub(crate) fn force_next_hit_path_loss_for_tests(&mut self) -> Result<(), ()> {
        match &mut self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                parts.force_next_hit_path_loss = true;
                Ok(())
            }
            _ => Err(()),
        }
    }

    /// Installs a controlled hit receiver on a live role and suppresses its responder.
    #[cfg(test)]
    pub(crate) fn install_hit_receiver_for_tests(
        &mut self,
        receiver: tokio::sync::mpsc::Receiver<crate::network::Session>,
    ) -> Result<(), ()> {
        match &mut self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                parts.hits = Some(receiver);
                parts.hits_down = false;
                parts.punch_task = Some(tokio::spawn(std::future::pending::<()>()));
                Ok(())
            }
            _ => Err(()),
        }
    }

    /// Drops the hit receiver on a live role, exercising the disabled-arm path.
    #[cfg(test)]
    pub(crate) fn remove_hit_receiver_for_tests(&mut self) -> Result<(), ()> {
        match &mut self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                parts.hits = None;
                parts.punch_task = Some(tokio::spawn(std::future::pending::<()>()));
                Ok(())
            }
            _ => Err(()),
        }
    }

    /// Test-only constructor attaching the event observer; otherwise identical
    /// to [`ServerRole::new`].
    #[cfg(test)]
    pub(crate) fn with_events(
        config: ServerConfig,
        identity: &Identity,
        allowlist: Allowlist,
        limits: Limits,
        options: RoleOptions,
        events: RoleEventLog,
    ) -> Result<Self, StartupError> {
        let mut role = Self::new(config, identity, allowlist, limits, options)?;
        role.events = Some(events);
        Ok(role)
    }

    /// Test-only: the native UDP local address and a clone of the mapping
    /// keeper's state watch, when the started role holds both.
    #[cfg(test)]
    pub(crate) fn native_mapping_for_tests(
        &self,
    ) -> Option<(
        std::net::SocketAddr,
        tokio::sync::watch::Receiver<crate::network::ports::mapping::State>,
    )> {
        let parts = match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => parts,
            _ => return None,
        };
        let endpoint = parts.endpoint.as_ref()?;
        let keeper = parts.mapping.as_ref()?;
        Some((endpoint.local_addr(), keeper.watch()))
    }

    /// Test-only handle to THIS role's retained Yggdrasil bridge (a real
    /// `Arc<YggBridge>` clone; its dropped-datagram counter is the carrier
    /// peer filter observation). `Err(())` when no live composition.
    #[cfg(test)]
    pub(crate) fn ygg_bridge_for_tests(&self) -> Result<std::sync::Arc<shaar_ygg::YggBridge>, ()> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                parts.resources.ygg_bridge_for_tests()
            }
            _ => Err(()),
        }
    }

    /// Test-only receiver of the retained Yggdrasil endpoint's parked-handshake
    /// mirror; `Err(())` before the payload pair is live.
    #[cfg(test)]
    pub(crate) fn ygg_parked_for_tests(&self) -> Result<tokio::sync::watch::Receiver<usize>, ()> {
        match &self.phase {
            ServerPhase::Live(parts) => parts
                .payload
                .as_ref()
                .map(|pair| pair.0.parked_for_tests())
                .ok_or(()),
            _ => Err(()),
        }
    }

    /// Test-only installation of the pending-handshake release gate on THIS
    /// role's live Yggdrasil endpoint (`YggEndpoint::install_release_gate_
    /// for_tests`): handshakes parked after the installation await the gate's
    /// release before their completion is polled. `Err(())` before the
    /// payload pair is live.
    #[cfg(test)]
    pub(crate) fn ygg_install_release_gate_for_tests(
        &mut self,
        gate: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), ()> {
        match &mut self.phase {
            ServerPhase::Live(parts) => parts
                .payload
                .as_mut()
                .map(|pair| pair.0.install_release_gate_for_tests(gate))
                .ok_or(()),
            _ => Err(()),
        }
    }

    /// Test-only clone of THIS role's native Endpoint admission semaphore —
    /// the pool the hit handover shares since B1 — for fixtures and oracles.
    /// `Err(())` outside Live or without the owned endpoint.
    #[cfg(test)]
    pub(crate) fn admission_slots_for_tests(&self) -> Result<crate::network::AdmissionSlots, ()> {
        match &self.phase {
            ServerPhase::Live(parts) => match parts.endpoint.as_ref() {
                Some(endpoint) => Ok(endpoint.admission_slots()),
                None => Err(()),
            },
            _ => Err(()),
        }
    }

    /// Test-only: the gate that drops every native IP datagram of THIS role's endpoint,
    /// discovered alternate routes included. `Err(())` outside Live or without the endpoint.
    #[cfg(test)]
    pub(crate) fn native_packet_gate_for_tests(
        &self,
    ) -> Result<std::sync::Arc<iroh::endpoint::NativePacketGate>, ()> {
        match &self.phase {
            ServerPhase::Live(parts) => parts
                .endpoint
                .as_ref()
                .map(|endpoint| endpoint.native_packet_gate())
                .ok_or(()),
            _ => Err(()),
        }
    }

    /// Test-only accept over THIS role's owned native Endpoint: borrows the
    /// `Live` phase's endpoint and awaits its real `accept`, returning the
    /// endpoint's own `Result<Session, NetworkError>`. This observes the
    /// production accept arm directly — it never binds a second endpoint over
    /// the shared admission pool and never closes it. `Err(NetworkError::
    /// Closed)` outside Live or without the owned endpoint.
    #[cfg(test)]
    pub(crate) async fn native_accept_for_tests(&mut self) -> Result<Session, NetworkError> {
        match &mut self.phase {
            ServerPhase::Live(parts) => match parts.endpoint.as_mut() {
                Some(endpoint) => endpoint.accept().await,
                None => Err(NetworkError::Closed),
            },
            _ => Err(NetworkError::Closed),
        }
    }

    /// Test-only observer of the armed Mainline cleanup hold; `None` before
    /// the composition's owner stage stored it.
    #[cfg(test)]
    pub(crate) fn mainline_cleanup_observer_for_tests(&self) -> Option<n0_mainline::Observer> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                parts.resources.mainline_cleanup_observer_for_tests()
            }
            _ => None,
        }
    }

    /// Test-only Mainline cleanup hold over the retained composition.
    #[cfg(test)]
    pub(crate) fn mainline_cleanup_hold_for_tests(&self) -> Result<n0_mainline::CleanupHold, ()> {
        match &self.phase {
            ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                parts.resources.mainline_cleanup_hold_for_tests()
            }
            _ => Err(()),
        }
    }
}

#[cfg(test)]
#[path = "../tests/role_tests/signal_cases/server_hit_arm_case.rs"]
mod server_hit_arm_case;
