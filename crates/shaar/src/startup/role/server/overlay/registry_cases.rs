// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
//! The registry-ownership live-role cases: the started role holds the adapter
//! registry through the start transfer and refuses late registrations, the
//! returned adapters come back after the joined shutdown, and a shutdown
//! issued BEFORE `start` also closes the registry.

use std::time::Duration;

use tokio::time::timeout;

use crate::identity::PeerKey;
use crate::network::{Allowlist, Limits};
use crate::path::AdapterError;
use crate::startup::role::server::ServerRole;
use crate::startup::role::{RoleEventLog, RoleOptions};

use super::tests::{ScriptedAdapter, echo_target, marked, standby_role_config, transit_listener};

/// Hard bound for one whole registry case.
const CASE: Duration = Duration::from_secs(120);

/// Turns red if the live start transfer (`overlay.take().build()` in
/// `ServerRole::start`) is deleted, if the role's registry is not empty
/// after start, if a LIVE late registration is not refused with the typed
/// `AdapterError::ClosedRegistry` (without consuming the role), if a
/// registration AFTER `shutdown` is not refused the same way (the shutdown
/// marker must close the registry even before any builder-consumption), or
/// if the original adapter 3 does not come back to the role's returned
/// registry after `shutdown`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_started_role_holds_the_registry_and_refuses_late_registration() {
    let registry_empty = std::cell::Cell::new(false);
    let returned_adapter = std::cell::Cell::new(false);
    let mut flake = crate::startup::facade::tests::Flake959Guard::new("setup", || {
        format!(
            "registry_empty={}; returned_adapter={}",
            registry_empty.get(),
            returned_adapter.get()
        )
    });
    timeout(
        CASE,
        the_started_role_holds_the_registry(&mut flake, &registry_empty, &returned_adapter),
    )
    .await
    .expect("the registry-transfer case finishes in time");
}

async fn the_started_role_holds_the_registry(
    flake: &mut crate::startup::facade::tests::Flake959Guard<'_>,
    registry_empty: &std::cell::Cell<bool>,
    returned_adapter: &std::cell::Cell<bool>,
) {
    let server = marked(0x41);
    let client = marked(0x42);
    let client_key = PeerKey::of(&client);
    let (transit, transit_port) = transit_listener(0xF4).await;
    let (target, _accepts, _accept_loop) = echo_target().await;
    let events = RoleEventLog::new();
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        Limits::new(4).expect("the limits build"),
        RoleOptions::default(),
        events,
    )
    .expect("the standby role builds");
    role.with_overlay_adapter(Box::new(ScriptedAdapter::bytes(3, b"x").0))
        .expect("the standby role registers adapter 3");
    flake.mark("role_start");
    role.start().await.expect("the real role starts");
    // After start the builder was consumed by the live transfer: the role's
    // own registry is EMPTY, and the adapter lives in the spawned acceptor.
    let ids = role.overlay_ids_for_tests();
    registry_empty.set(ids.is_empty());
    assert!(
        ids.is_empty(),
        "the role registry is empty after start: {ids:?}"
    );
    // A LIVE late registration is refused with the typed closed-registry
    // error; the role is retained (`&mut self`), so it still serves.
    let error = role
        .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(4, b"x").0))
        .expect_err("a live late registration is refused");
    assert!(
        matches!(error, AdapterError::ClosedRegistry),
        "unexpected late-registration error: {error:?}"
    );
    assert!(
        role.native_addr().is_some(),
        "the refused registration did not consume the role"
    );
    flake.mark("role_shutdown");
    role.shutdown()
        .await
        .expect("the started role closes cleanly");
    // The acceptor owned adapter 3, closed it on stop, and returned the
    // exact object to the role's returned registry: id 3 is back.
    let returned = role.overlay_returned_ids_for_tests();
    returned_adapter.set(returned.iter().any(|id| id.raw() == 3));
    assert!(
        returned.iter().any(|id| id.raw() == 3),
        "the returned registry holds id 3 again: {returned:?}"
    );
    // A registration AFTER shutdown is refused with the same typed error:
    // shutdown closed the registry, whatever the builder slot now holds.
    let error = role
        .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(4, b"x").0))
        .expect_err("a post-shutdown registration is refused");
    assert!(
        matches!(error, AdapterError::ClosedRegistry),
        "unexpected post-shutdown registration error: {error:?}"
    );
    transit.close().await.expect("the transit listener closes");
}

/// Turns red if a shutdown issued BEFORE `start` leaves the adapter registry
/// open: the very first shutdown step must close the registry (deleting the
/// `registry_closed = true` assignment at the top of `ServerRole::shutdown`
/// in `role/server/mod.rs` turns this case red), so a late registration on
/// the still-unconsumed builder is refused with the typed
/// `AdapterError::ClosedRegistry` exactly as after a started shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_before_start_closes_the_registry() {
    timeout(CASE, shutdown_before_start_closes_registry())
        .await
        .expect("the pre-start shutdown registry case finishes in time");
}

async fn shutdown_before_start_closes_registry() {
    let server = marked(0x52);
    let client = marked(0x53);
    let client_key = PeerKey::of(&client);
    let (transit, transit_port) = transit_listener(0x1C).await;
    let (target, _accepts, _accept_loop) = echo_target().await;
    let events = RoleEventLog::new();
    let mut role = ServerRole::with_events(
        standby_role_config(target, transit_port),
        &server,
        Allowlist::new(&[client_key]).expect("the allowlist builds"),
        Limits::new(4).expect("the limits build"),
        RoleOptions::default(),
        events,
    )
    .expect("the standby role builds");
    role.with_overlay_adapter(Box::new(ScriptedAdapter::bytes(3, b"x").0))
        .expect("adapter 3 registers on the not-yet-started role");
    // SHUTDOWN BEFORE START: the phase is still `New`, so this only parks the
    // phase as `Done(Ok)` — but it must STILL close the registry, even with
    // the builder unconsumed and the role otherwise untouched.
    role.shutdown()
        .await
        .expect("the pre-start shutdown closes cleanly");
    // A late registration after that shutdown is refused with the typed
    // error: no pre-start shutdown path may leave registrations open.
    let error = role
        .with_overlay_adapter(Box::new(ScriptedAdapter::bytes(4, b"x").0))
        .expect_err("a post-pre-start-shutdown registration is refused");
    assert!(
        matches!(error, AdapterError::ClosedRegistry),
        "unexpected post-pre-start-shutdown registration error: {error:?}"
    );
    transit.close().await.expect("the transit listener closes");
}
