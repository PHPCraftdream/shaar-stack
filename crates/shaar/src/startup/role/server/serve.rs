// The live accept loop, split out of the role module body to keep
// each file within its size limit. Every accepted Session of every arm
// passes through the single dispatcher ingress before it is served.

use super::server_close;
use super::*;
use crate::network::{Limits, NetworkError, observe};
use crate::path::PathKind;
use crate::startup::StartupError;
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
    loop {
        // Reap finished sessions without blocking on the accept arms.
        while let Some(joined) = parts.sessions.try_join_next() {
            match joined {
                Ok(outcome) => {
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
        tokio::select! {
            biased;
            () = &mut *shutdown => break,
            // Bounded gate: sessions are reaped before admitting more.
            result = parts.sessions.join_next(), if live_sessions >= limits.sessions => {
                match result {
                    Some(Ok(outcome)) => {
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
                        admit_or_reject(dispatcher, session, live_sessions)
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
                        admit_or_reject(dispatcher, session, live_sessions)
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
                        admit_or_reject(dispatcher, session, live_sessions)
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
