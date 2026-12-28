//! The owner task of one composed start: the stages in order and the cleanup service.

use std::sync::Arc;

use shaar_ygg::{YggBridge, YggError};
use tokio::sync::{mpsc, oneshot};

use crate::config::{Fallback, PublishAddress};
use crate::identity::{AddressKey, Identity};
use crate::native_discovery::runtime::owner::RuntimeOwner;
use crate::network::{Allowlist, Limits, SignaledEndpoint, YggEndpoint};
use crate::startup::StartupError;
use crate::startup::resources::close::{quiesce_native, run_ordered_close};
use crate::startup::resources::maintain::{Maintenance, replacement};
use crate::startup::resources::native;
#[cfg(test)]
use crate::startup::resources::test_access::{StageGates, register_owner_for_tests};
use crate::startup::resources::{
    OwnerRequest, SharedState, StartupResources, Status, YggResources, slot_lock,
};
use crate::startup::ygg_start::start_ygg_same_identity_with_listener;

use super::{MainlineStart, StartupSettings};

pub(super) async fn run_startup(
    shared: &Arc<SharedState>,
    identity: &Identity,
    settings: StartupSettings,
    limits: Limits,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
    #[cfg(test)] controls: Option<StageGates>,
) -> Result<(), StartupError> {
    let StartupSettings {
        signaling_bind,
        mainline,
        ygg_peers,
        ygg_listen,
        ygg_listen_keys,
        app_peers,
        allowlist,
        mode,
        publish,
        publishes,
        address_key,
        shared_admission,
        withheld,
        connection,
        names,
    } = settings;
    #[cfg(test)]
    let (after_bridge, after_native_close, native_bind) =
        controls.map_or((None, None, None), |gates| {
            (
                gates.after_bridge,
                gates.after_native_close,
                gates.native_bind,
            )
        });
    #[cfg(test)]
    let (mut after_bridge_entered, mut after_bridge_release) = after_bridge
        .map_or((None, None), |(entered, release)| {
            (Some(entered), Some(release))
        });
    #[cfg(test)]
    let (after_native_close_entered, after_native_close_release) = after_native_close
        .map_or((None, None), |(entered, release)| {
            (Some(entered), Some(release))
        });
    let (signaling_bind, mainline, ygg_peers) = match (signaling_bind, mainline, ygg_peers) {
        (Some(signaling), Some(mainline), Some(ygg)) => (signaling, mainline, ygg),
        _ => return finish_fatal(shared, StartupError::NetworkRequired, owner_requests).await,
    };
    // The address key is read before anything binds, so a bad key fails the start cleanly.
    let address_key = match native::load_address_key(address_key).await {
        Ok(key) => key,
        Err(()) => return finish_fatal(shared, StartupError::AddressKey, owner_requests).await,
    };
    if publish == PublishAddress::Encrypted && address_key.is_none() {
        return finish_fatal(shared, StartupError::AddressKey, owner_requests).await;
    }

    // One shared admission pool when requested, created BEFORE the signaling
    // endpoint bind; otherwise each endpoint keeps a fresh per-endpoint pool.
    let shared_slots = if shared_admission {
        Some(crate::network::AdmissionSlots::of(limits.sessions))
    } else {
        None
    };
    // One live allowlist table for the native endpoint and the Ygg payload endpoint:
    // the caller's own, or one built from the plan's peers.
    let allowlist = match allowlist {
        Some(allowlist) => allowlist,
        None => match Allowlist::new(&app_peers) {
            Ok(allowlist) => allowlist,
            Err(_) => return finish_fatal(shared, StartupError::NativeBind, owner_requests).await,
        },
    };
    // Resolve listener keys once before any networking: explicit configuration wins;
    // otherwise snapshot only active Server keys. With no listener, do not snapshot.
    let ygg_allowed_public_keys = if ygg_listen.is_empty() {
        Vec::new()
    } else {
        ygg_listen_keys.unwrap_or_else(|| allowlist.keys().map(|key| *key.as_bytes()).collect())
    };
    if !ygg_listen.is_empty() && ygg_allowed_public_keys.is_empty() {
        return finish_fatal(
            shared,
            StartupError::from_ygg(YggError::InvalidConfig {
                field: "network.ygg.listen_keys",
            }),
            owner_requests,
        )
        .await;
    }
    // Every use of the carrier needs a relay: without one none starts and nothing listens.
    let carrier_bind = shared.configured_relay.map(|_| signaling_bind);
    let endpoint_result = native::bind(
        identity,
        carrier_bind,
        allowlist.clone(),
        limits,
        shared_slots.clone(),
        connection,
        #[cfg(test)]
        native_bind,
    )
    .await;
    let endpoint = match endpoint_result {
        Ok(endpoint) => endpoint,
        Err(_) => return finish_fatal(shared, StartupError::NativeBind, owner_requests).await,
    };
    slot_lock(&shared.slot).resources = Some(StartupResources {
        endpoint: Some(endpoint),
        native_transferred: false,
        native_quiesced: false,
        maintenance: None,
        owner: None,
        withdrawal_done: false,
        ygg: None,
    });

    let inputs = MainlineInputs {
        mainline,
        address_key,
        publish,
        publishes,
        withheld,
    };
    // Numeric settings start Mainline here; named ones start Yggdrasil first and wait below.
    let late = match names {
        Some(names) => Some((names, inputs)),
        None => {
            if let Err(error) = start_mainline(shared, identity, inputs).await {
                return finish_fatal(shared, error, owner_requests).await;
            }
            None
        }
    };

    let retained = start_ygg_same_identity_with_listener(
        identity,
        &ygg_peers,
        &ygg_listen,
        ygg_allowed_public_keys,
    );
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .expect("resource slot installed")
        .ygg = Some(YggResources {
        start: Some(retained),
        bridge: None,
        payload: None,
        payload_transferred: false,
    });
    let admitted_result = {
        let mut retained = slot_lock(&shared.slot)
            .resources
            .as_mut()
            .and_then(|resources| resources.ygg.as_mut())
            .and_then(|resources| resources.start.take())
            .expect("retained start installed");
        let result = retained.wait().await;
        slot_lock(&shared.slot)
            .resources
            .as_mut()
            .and_then(|resources| resources.ygg.as_mut())
            .expect("Ygg stage retained")
            .start = Some(retained);
        result
    };
    let admitted = match admitted_result {
        Ok(admitted) => admitted,
        Err(error) => return finish_fatal(shared, error, owner_requests).await,
    };
    let transport = match admitted.take_transport() {
        Some(transport) => transport,
        None => {
            return finish_fatal(
                shared,
                StartupError::from_ygg(YggError::Closed),
                owner_requests,
            )
            .await;
        }
    };
    // Probe replies follow the live table: none for a removed or refused key.
    let served = allowlist.clone();
    let bridge = Arc::new(YggBridge::with_filter(transport, move |peer| {
        served.contains_bytes(peer)
    }));
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .and_then(|resources| resources.ygg.as_mut())
        .expect("Ygg stage retained")
        .bridge = Some(Arc::clone(&bridge));

    #[cfg(test)]
    if let Some(release) = after_bridge_release.take() {
        if let Some(entered) = after_bridge_entered.take() {
            let _ = entered.send(());
        }
        let _ = release.await;
    }

    // Also without a key in a place: the bindings follow the table and the lanes' claims.
    let payload = if mode == Fallback::Signal {
        None
    } else {
        #[cfg(test)]
        if shared
            .payload_fault_for_tests
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return finish_fatal(shared, StartupError::YggPayload, owner_requests).await;
        }
        let bind_result = match shared_slots.as_ref() {
            // Shared admission pool with the native/signaling endpoint.
            Some(slots) => {
                YggEndpoint::bind_shared_slots(identity, &bridge, allowlist, limits, slots.clone())
                    .await
            }
            None => YggEndpoint::bind(identity, &bridge, allowlist, limits).await,
        };
        match bind_result {
            Ok(pair) => Some(pair),
            Err(_) => return finish_fatal(shared, StartupError::YggPayload, owner_requests).await,
        }
    };
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .and_then(|resources| resources.ygg.as_mut())
        .expect("Ygg stage retained")
        .payload = payload;
    if let Some((mut names, mut inputs)) = late {
        inputs.mainline.bootstrap = loop {
            tokio::select! {
                biased;
                named = &mut names => match named {
                    Ok(Ok(bootstrap)) => break bootstrap,
                    Ok(Err(error)) => return finish_fatal(shared, error, owner_requests).await,
                    // The handle is gone, and its command route with it.
                    Err(_) => return serve_unnamed(shared, owner_requests).await,
                },
                request = owner_requests.recv() => match request {
                    Some(OwnerRequest::Shutdown(reply)) => {
                        return shutdown_unnamed(shared, reply, owner_requests).await;
                    }
                    Some(OwnerRequest::QuiesceNative(reply)) => {
                        let _ = reply.send(false);
                    }
                    None => return serve_unnamed(shared, owner_requests).await,
                },
            }
        };
        if let Err(error) = start_mainline(shared, identity, inputs).await {
            return finish_fatal(shared, error, owner_requests).await;
        }
    }
    shared.set_status(Status::Admitted);
    service_cleanup(
        shared,
        owner_requests,
        None,
        #[cfg(test)]
        after_native_close_entered,
        #[cfg(test)]
        after_native_close_release,
    )
    .await
}

/// What the Mainline stage takes over.
struct MainlineInputs {
    mainline: MainlineStart,
    address_key: Option<AddressKey>,
    publish: PublishAddress,
    publishes: bool,
    withheld: bool,
}

/// Starts the owned Mainline runtime and its maintenance over the installed native endpoint.
/// cancel-safe: NO — only the retained startup owner drives it.
async fn start_mainline(
    shared: &Arc<SharedState>,
    identity: &Identity,
    inputs: MainlineInputs,
) -> Result<(), StartupError> {
    let MainlineInputs {
        mainline:
            MainlineStart {
                bind,
                bootstrap,
                relays,
            },
        address_key,
        publish,
        publishes,
        withheld,
    } = inputs;
    let restart = replacement::restart(identity, bind, &bootstrap, address_key.as_ref(), &relays);
    let owner = match RuntimeOwner::start_mirrored(
        identity.clone(),
        bind,
        &bootstrap,
        address_key,
        &relays,
        // The warm-cache directory resolves internally (leaf DHT-WARM-1 B2).
        None,
    )
    .await
    {
        Ok(owner) => owner,
        Err(_) => return Err(StartupError::MainlineStart),
    };
    #[cfg(test)]
    register_owner_for_tests(shared, &owner).await;
    let watcher = {
        #[cfg(test)]
        {
            if shared
                .cleanup_hold_armed_for_tests
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                let observer = owner
                    .dht_handle()
                    .expect("owned mainline DHT handle")
                    .publication_observer();
                *shared
                    .cleanup_hold_observer_for_tests
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(observer);
            }
        }
        let slot = slot_lock(&shared.slot);
        slot.resources
            .as_ref()
            .and_then(|resources| resources.endpoint.as_ref())
            .map(SignaledEndpoint::native_addr_watcher)
            .expect("native endpoint stage installed")
    };
    let maintenance = if publishes {
        Maintenance::spawn_replacing(owner, watcher, publish, withheld, Some(restart))
    } else {
        Maintenance::spawn_dial_only(owner, watcher, Some(restart))
    };
    slot_lock(&shared.slot)
        .resources
        .as_mut()
        .expect("native endpoint stage installed")
        .maintenance = Some(maintenance);
    Ok(())
}

/// Closes what a start still waiting for its names has acquired, once the handle is gone.
async fn serve_unnamed(
    shared: &Arc<SharedState>,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
) -> Result<(), StartupError> {
    service_cleanup(
        shared,
        owner_requests,
        None,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await
}

/// The shutdown that arrives while the names are still pending.
async fn shutdown_unnamed(
    shared: &Arc<SharedState>,
    reply: oneshot::Sender<bool>,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
) -> Result<(), StartupError> {
    let complete = run_ordered_close(
        shared,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await;
    // No admission can follow: waiters of an incomplete close must not stay pending.
    shared.set_status(Status::Closed);
    let _ = reply.send(complete);
    if complete {
        return terminal_result(shared, None);
    }
    serve_unnamed(shared, owner_requests).await
}

async fn finish_fatal(
    shared: &Arc<SharedState>,
    fatal: StartupError,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
) -> Result<(), StartupError> {
    let _ = run_ordered_close(
        shared,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await;
    // Publish failure only after the acquired prefix has received its first
    // ordered rollback attempt. If cleanup remains pending, later shutdown
    // commands repeat it while waiters can observe the original fatal error.
    shared.set_status(Status::Failed(fatal.clone()));
    service_cleanup(
        shared,
        owner_requests,
        Some(fatal),
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
    .await
}

async fn service_cleanup(
    shared: &Arc<SharedState>,
    owner_requests: &mut mpsc::Receiver<OwnerRequest>,
    fatal: Option<StartupError>,
    #[cfg(test)] mut after_native_close_entered: Option<oneshot::Sender<()>>,
    #[cfg(test)] mut after_native_close_release: Option<oneshot::Receiver<()>>,
) -> Result<(), StartupError> {
    loop {
        let Some(request) = owner_requests.recv().await else {
            let complete = run_ordered_close(
                shared,
                #[cfg(test)]
                None,
                #[cfg(test)]
                None,
            )
            .await;
            if complete {
                return terminal_result(shared, fatal);
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            continue;
        };
        match request {
            OwnerRequest::QuiesceNative(reply) => {
                let complete = quiesce_native(shared).await;
                let _ = reply.send(complete);
            }
            OwnerRequest::Shutdown(reply) => {
                let complete = run_ordered_close(
                    shared,
                    #[cfg(test)]
                    after_native_close_entered.take(),
                    #[cfg(test)]
                    after_native_close_release.take(),
                )
                .await;
                let _ = reply.send(complete);
                if complete {
                    return terminal_result(shared, fatal);
                }
            }
        }
    }
}

fn terminal_result(
    shared: &Arc<SharedState>,
    fatal: Option<StartupError>,
) -> Result<(), StartupError> {
    let result = fatal.map_or_else(|| shared.first_error().map_or(Ok(()), Err), Err);
    shared.set_status(Status::Closed);
    let _ = shared.completion_tx.send_replace(Some(result.clone()));
    result
}
