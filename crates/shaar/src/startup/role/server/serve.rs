// The live accept loop, split out of the role module body to keep
// each file within its size limit. Every accepted Session of every arm
// passes through the single dispatcher ingress before it is served.

use super::server_close;
use super::*;
use crate::network::{Limits, NetworkError, observe};
use crate::path::{AdapterError, PathKind};
use crate::startup::StartupError;
use crate::startup::facade::{SdkError, attach_config_budget, attach_sdk_config_budget};
use crate::startup::role::server::dispatch::{Dispatcher, admit_or_reject};
#[cfg(test)]
use crate::startup::role::{RoleEvent, emit};

pub(super) async fn drive_loop(
    parts: &mut ServerParts,
    limits: Limits,
    dispatcher: &Dispatcher,
    shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Option<StartupError> {
    if let Some(error) = parts.outcome.clone() {
        return Some(error);
    }
    // Owned receiver, initialized before the first `select!`: every parked
    // count change below arrives through it, so a select that recomputes its
    // guards never sleeps through a concurrent park or release.
    let mut parked_wake = parts.parked_notify.subscribe();
    #[cfg(test)]
    super::super::emit_server_admission(parts);
    // The endpoint slots borrow is retained here: the ONE admission pool
    // this Server serves through is cloned from its native endpoint (its
    // `_native_slots` binding documents the pool every adapter acceptance
    // and carrier handshake shares), while the acceptor tasks themselves
    // spawned earlier, at role START (`ServerRole::start`, ADAPTER-B4
    // FOLLOW-UP-3), so this loop only receives their outcomes.
    let _native_slots = parts
        .endpoint
        .as_ref()
        .expect("server holds the native endpoint while live")
        .admission_slots();
    loop {
        // Reap finished sessions without blocking on the accept arms.
        while let Some(joined) = parts.sessions.try_join_next() {
            match joined {
                Ok(outcome) => {
                    #[cfg(test)]
                    parts.record_worker_label_for_tests(&outcome);
                    if server_close::reap_session(&outcome) {
                        parts.outcome = Some(StartupError::Close {
                            stage: "session-serve",
                        });
                    }
                }
                Err(_) => {
                    parts.outcome = Some(StartupError::Close {
                        stage: "session-serve",
                    });
                }
            }
        }
        if parts.outcome.is_some() {
            break;
        }
        // Split borrows: Ygg `accept(&mut self)` requires the exclusive
        // mutable endpoint, so both the endpoint and the pump are
        // split-borrowed mutably.
        let (mut ygg_endpoint, mut pump) = match parts.payload.as_mut() {
            Some(pair) => (Some(&mut pair.0), Some(&mut pair.1)),
            None => (None, None),
        };
        let mut hits = parts.hits.as_mut();
        // Parked hit resumes stay in the set without a live session or a slot: count live
        // sessions without them; parked resumes are bounded independently at the resume
        // reservation point in `server_close`, never here. A concurrent park or release
        // publishes through `parked_wake`, whose select arm below forces a recompute.
        let parked = parts.hit_parked.load(std::sync::atomic::Ordering::Relaxed);
        let live_sessions = parts.sessions.len().saturating_sub(parked);
        // The ONE admission pool this Server serves through is the retained
        // `_native_slots` pool above;
        // computed once above; every adapter acceptance and carrier handshake
        // shares this exact pool and slot bound.
        tokio::select! {
            // Default (unbiased) select order: tokio picks a uniformly random
            // ready arm each poll, so no arm — including the acceptor channel
            // and the shutdown arm — can structurally starve another. The
            // acceptor channel is level-triggered (a message waits in the
            // bounded channel), so a lost race only delays it by one poll.
            () = &mut *shutdown => break,
            // Bounded gate: sessions are reaped before admitting more.
            result = parts.sessions.join_next(), if live_sessions >= limits.sessions => {
                match result {
                    Some(Ok(outcome)) => {
                        #[cfg(test)]
                        parts.record_worker_label_for_tests(&outcome);
                        if server_close::reap_session(&outcome) {
                            parts.outcome =
                                Some(StartupError::Close { stage: "session-serve" });
                            break;
                        }
                    }
                    Some(Err(_)) => {
                        parts.outcome = Some(StartupError::Close { stage: "session-serve" });
                        break;
                    }
                    None => {}
                }
            }
            // The overlay adapter ingress (ADAPTER-B4): the tracked acceptor
            // tasks report their completed outcomes through one bounded
            // channel as one more arm of this select, so a pending acceptance
            // or carrier handshake never pauses the native, Yggdrasil, hit,
            // pump or shutdown arms. A full channel blocks only the one
            // acceptor. The completed Session still goes through the SAME
            // dispatcher ingress (`admit_or_reject` exactly once) and is
            // served under its distinct `PathKind::Backup(id)` label. With
            // the default-empty registry the guard is false and the loop is
            // exactly the previous one.
            offered = async {
                parts.acceptor_rx
                    .as_mut()
                    .expect("acceptor arm is guarded")
                    .recv()
                    .await
            }, if parts.acceptor_rx.is_some() && !parts.acceptors_down => match offered {
                Some(super::overlay::AcceptorMessage::Session(id, Ok(session))) => {
                    if let Some(admitted) = admit_or_reject(dispatcher, *session) {
                        #[cfg(test)]
                        emit(
                            parts.events.as_ref(),
                            RoleEvent::SessionAdmitted(PathKind::Backup(id)),
                        );
                        spawn_admitted(
                            parts,
                            dispatcher,
                            PathKind::Backup(id),
                            admitted,
                            limits.sessions,
                            false,
                        );
                    }
                }
                // `_id` is only the capacity event's label under test; the
                // production capacity line carries no adapter id, so the
                // binding is intentionally unused outside `cfg(test)`.
                Some(super::overlay::AcceptorMessage::Session(_id, Err(AdapterError::Capacity))) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionCapacity(PathKind::Backup(_id)),
                    );
                    observe::emit_str("shaar: rejected/failed session");
                }
                Some(super::overlay::AcceptorMessage::Session(_id, Err(_))) => {
                    observe::emit_str("shaar: rejected/failed session");
                }
                // No carrier handshake, no authenticated Session, no recorded
                // provenance: the bearer was dropped before any handler or
                // target, exactly like an ingress refusal. `_id` is only the
                // refusal event's label under test; the production refusal
                // line carries no adapter id, so the binding is intentionally
                // unused outside `cfg(test)`.
                Some(super::overlay::AcceptorMessage::Refused(_id)) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::OverlayRefused(_id),
                    );
                }
                // Every acceptor ended (closed adapters, senders dropped):
                // disable the arm exactly like the hit arm below.
                None => parts.acceptors_down = true,
            },
            accepted = parts
                .endpoint
                .as_mut()
                .expect("server holds the native endpoint while live")
                .accept() => match accepted {
                Ok(session) => {
                    observe::emit(observe::server_route(observe::RoutePath::Native));
                    #[cfg(test)]
                    if let Some(events) = &parts.events {
                        events.capture_native(&session);
                    }
                    if let Some(admitted) =
                        admit_or_reject(dispatcher, session)
                    {
                        #[cfg(test)]
                        emit(
                            parts.events.as_ref(),
                            RoleEvent::SessionAdmitted(PathKind::Native),
                        );
                        spawn_admitted(
                            parts,
                            dispatcher,
                            PathKind::Native,
                            admitted,
                            limits.sessions,
                            false,
                        );
                    }
                }
                // Endpoint closed: serving cannot continue truthfully.
                Err(NetworkError::Closed) => {
                    parts.outcome = Some(StartupError::Close {
                        stage: "native-accept",
                    });
                    break;
                }
                Err(NetworkError::AccessDenied) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionDenied(PathKind::Native),
                    );
                    observe::emit_str("shaar: rejected/failed session");
                }
                Err(NetworkError::Capacity) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionCapacity(PathKind::Native),
                    );
                    observe::emit_str("shaar: rejected/failed session");
                }
                // Single rejected/failed admission attempt; the loop serves on.
                Err(error) => observe::emit(error.rejected_line()),
            },
            accepted = async {
                ygg_endpoint
                    .as_mut()
                    .expect("ygg accept arm is guarded")
                    .accept()
                    .await
            }, if ygg_endpoint.is_some() && !parts.ygg_down => match accepted {
                Ok(session) => {
                    observe::emit(observe::server_route(observe::RoutePath::YggStandby));
                    if let Some(admitted) =
                        admit_or_reject(dispatcher, session)
                    {
                        #[cfg(test)]
                        emit(
                            parts.events.as_ref(),
                            RoleEvent::SessionAdmitted(PathKind::Yggdrasil),
                        );
                        spawn_admitted(
                            parts,
                            dispatcher,
                            PathKind::Yggdrasil,
                            admitted,
                            limits.sessions,
                            false,
                        );
                    }
                }
                Err(NetworkError::Closed) => parts.ygg_down = true,
                Err(NetworkError::Capacity) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionCapacity(PathKind::Yggdrasil),
                    );
                    observe::emit_str("shaar: rejected/failed session");
                }
                Err(error) => observe::emit(error.rejected_line()),
            },
            // A session that a birthday-trial hit made (leaf BDAY-2c-2): direct, so Native, and
            // counted by the same session cap as any other.
            // A hit is admitted whenever live sessions are below the cap; the
            // parked-resume count never gates an admission (at cap one, a
            // parked resume must not disable dequeueing the freed slot).
            hit = async {
                hits.as_mut()
                    .expect("hit arm is guarded")
                    .recv()
                    .await
            }, if hits.is_some()
                && !parts.hits_down
                && live_sessions < limits.sessions =>
            match hit {
                Some(session) => {
                    observe::emit(observe::server_route(observe::RoutePath::Native));
                    if let Some(admitted) =
                        admit_or_reject(dispatcher, session)
                    {
                        // Exactly one admitted event after ingress, as on the
                        // native and Yggdrasil arms: the hit session counts
                        // as a Native-path session.
                        #[cfg(test)]
                        emit(
                            parts.events.as_ref(),
                            RoleEvent::SessionAdmitted(PathKind::Native),
                        );
                        #[cfg(test)]
                        let forced = std::mem::take(&mut parts.force_next_hit_path_loss);
                        #[cfg(test)]
                        spawn_admitted(
                            parts,
                            dispatcher,
                            PathKind::Native,
                            admitted,
                            limits.sessions,
                            forced,
                        );
                        #[cfg(not(test))]
                        spawn_admitted(
                            parts,
                            dispatcher,
                            PathKind::Native,
                            admitted,
                            limits.sessions,
                            false,
                        );
                    }
                }
                None => {
                    #[cfg(test)]
                    parts.note_hit_receiver_closed_for_tests().await;
                    parts.hits_down = true;
                }
            },
            // A session task parked or released a resume: the parked count
            // changed, so recompute the guards. The arm stays unconditional;
            // the loop's top re-snapshot is the single source of truth.
            _ = async {
                let _ = parked_wake.changed().await;
            } => {},
            driven = async {
                pump.as_mut()
                    .expect("pump arm is guarded")
                    .run()
                    .await
            }, if pump.is_some() && !parts.pump_finished => {
                parts.pump_finished = true;
                if driven.is_err() {
                    parts.ygg_down = true;
                }
            },
        }
    }
    parts.outcome.clone()
}

/// Spawns one admitted session into the bounded session set through the
/// dispatcher's plan and gate. The hit arm of a controlled fixture may force
/// the first serve of a session into a lost path, so the real resume
/// handshake runs.
fn spawn_admitted(
    parts: &mut ServerParts,
    dispatcher: &Dispatcher,
    kind: PathKind,
    admitted: crate::startup::role::server::dispatch::ingress::AdmittedSession,
    resume_cap: usize,
    #[cfg(test)] forced_first_path_loss: bool,
    #[cfg(not(test))] _forced_first_path_loss: bool,
) {
    #[cfg(test)]
    let spawn = if forced_first_path_loss {
        server_close::spawn_session_forced_path_loss_for_tests
    } else {
        server_close::spawn_session
    };
    #[cfg(not(test))]
    let spawn = server_close::spawn_session;
    spawn(
        &mut parts.sessions,
        kind,
        admitted.into_inner(),
        dispatcher.clone(),
        &parts.stop.as_ref().expect("server holds the stop watch").1,
        resume_cap,
        parts.hit_parked.clone(),
        parts.parked_notify.clone(),
    );
}

/// Shared attachment contract: [`ServerRole::new`] and the public attachment
/// hook use the same atomic transaction; configured threads are accepted through
/// the SDK entry; failures are reduced to typed [`StartupError::Budget`].
pub(super) fn attach_budget(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, StartupError> {
    let result = if config.program_threads().is_some() {
        attach_sdk_config_budget(config, identity)
    } else {
        attach_config_budget(config, identity)
    };
    result.map_err(|error| match error {
        SdkError::Budget(budget) => StartupError::Budget(budget),
        // The shared attachment fails only with budget errors.
        _ => StartupError::Close {
            stage: "stream-budget",
        },
    })
}
