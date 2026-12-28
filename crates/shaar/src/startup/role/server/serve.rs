// The live accept loop, split out of the role module body to keep
// each file within its size limit. Every accepted Session of every arm
// passes through the single dispatcher ingress before it is served.

use super::dispatch;
use super::server_close;
use super::*;

use crate::network::{
    Accepted, ControlConnection, ControlContext, ControlSlots, Limits, NetworkError, RefusalLines,
    observe,
};
use crate::path::{AdapterError, PathKind};
use crate::startup::StartupError;
use crate::startup::facade::{SdkError, attach_config_budget};
use crate::startup::role::server::dispatch::{Dispatcher, Rejection, admit_bounded};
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
        let mut hit_controls = parts.hit_controls.as_mut();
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
        let refusals_due = parts.refusals.deadline();
        tokio::select! {
            // Default (unbiased) select order: tokio picks a uniformly random
            // ready arm each poll, so no arm — including the acceptor channel
            // and the shutdown arm — can structurally starve another. The
            // acceptor channel is level-triggered (a message waits in the
            // bounded channel), so a lost race only delays it by one poll.
            () = &mut *shutdown => break,
            () = RefusalLines::wait(refusals_due) => parts.refusals.flush(),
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
                    if let Some(admitted) =
                        admit_bounded(dispatcher, *session, &mut parts.refusals)
                    {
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
                    parts.refusals.refused("shaar: rejected/failed session");
                }
                Some(super::overlay::AcceptorMessage::Session(_id, Err(_))) => {
                    parts.refusals.refused("shaar: rejected/failed session");
                }
                // No carrier handshake, no authenticated Session, no recorded
                // provenance: the bearer was dropped before any handler or
                // target, exactly like an ingress refusal, and its one line is
                // printed here, under the loop's bound. `_id` is only the
                // refusal event's label under test; the production refusal
                // line carries no adapter id, so the binding is intentionally
                // unused outside `cfg(test)`.
                Some(super::overlay::AcceptorMessage::Refused(_id)) => {
                    parts.refusals.refused(Rejection::NoProvenance.line());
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
                .accept_any() => match accepted {
                Ok(Accepted::Data(session)) => {
                    #[cfg(test)]
                    if let Some(events) = &parts.events {
                        events.capture_native(&session);
                    }
                    if let Some(admitted) =
                        admit_bounded(dispatcher, session, &mut parts.refusals)
                    {
                        observe::emit(observe::server_route(observe::RoutePath::Native));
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
                Ok(Accepted::Control(control)) => spawn_control(parts, control),
                // Endpoint closed: serving cannot continue truthfully.
                Err(NetworkError::Closed) => {
                    parts.outcome = Some(StartupError::Close {
                        stage: "native-accept",
                    });
                    break;
                }
                Err(error @ NetworkError::AccessDenied) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionDenied(PathKind::Native),
                    );
                    parts.refusals.refused(&error.rejected_line());
                }
                Err(error @ NetworkError::Capacity) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionCapacity(PathKind::Native),
                    );
                    parts.refusals.refused(&error.rejected_line());
                }
                // Single rejected/failed admission attempt; the loop serves on.
                Err(error) => parts.refusals.refused(&error.rejected_line()),
            },
            accepted = async {
                ygg_endpoint
                    .as_mut()
                    .expect("ygg accept arm is guarded")
                    .accept_any()
                    .await
            }, if ygg_endpoint.is_some() && !parts.ygg_down => match accepted {
                Ok(Accepted::Data(session)) => {
                    if let Some(admitted) =
                        admit_bounded(dispatcher, session, &mut parts.refusals)
                    {
                        observe::emit(observe::server_route(observe::RoutePath::YggStandby));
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
                Ok(Accepted::Control(control)) => spawn_control(parts, control),
                Err(NetworkError::Closed) => parts.ygg_down = true,
                Err(error @ NetworkError::Capacity) => {
                    #[cfg(test)]
                    emit(
                        parts.events.as_ref(),
                        RoleEvent::AdmissionCapacity(PathKind::Yggdrasil),
                    );
                    parts.refusals.refused(&error.rejected_line());
                }
                Err(error) => parts.refusals.refused(&error.rejected_line()),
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
                    if let Some(admitted) =
                        admit_bounded(dispatcher, session, &mut parts.refusals)
                    {
                        observe::emit(observe::server_route(observe::RoutePath::Native));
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
            // Control connections of the hit endpoints (leaf L4a): unconditional
            // on the live-session count, exactly like the data hit arm's channel.
            hit_control = async {
                hit_controls
                    .as_mut()
                    .expect("hit control arm is guarded")
                    .recv()
                    .await
            }, if hit_controls.is_some() && !parts.hit_controls_down => match hit_control {
                Some(control) => spawn_control(parts, control),
                None => parts.hit_controls_down = true,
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
/// hook use the same atomic transaction; failures are reduced to typed
/// [`StartupError::Budget`].
pub(super) fn attach_budget(
    config: &ServerConfig,
    identity: &Identity,
) -> Result<Option<ServerBudget>, StartupError> {
    attach_config_budget(config, identity).map_err(|error| match error {
        SdkError::Budget(budget) => StartupError::Budget(budget),
        // The shared attachment fails only with budget errors.
        _ => StartupError::Close {
            stage: "stream-budget",
        },
    })
}

/// Spawns one control connection into the parts' bounded task set; the tasks
/// close on the stop watch and are joined by the close.
fn spawn_control(parts: &mut ServerParts, control: ControlConnection) {
    let stop = parts
        .stop
        .as_ref()
        .expect("server holds the stop watch")
        .1
        .clone();
    crate::network::spawn_control(&mut parts.controls, control, stop);
}

impl ServerRole {
    /// Resumable accept loop over the native endpoint and, while the
    /// transferred payload pair is live, the Yggdrasil endpoint, with the
    /// pump drive and a bounded session set. Cancel-safe: YES — ownership
    /// is retained across cancellation (the phase keeps every owner), and
    /// both accept arms are cancel-safe per `network/admission/mod.rs` and
    /// `network/admission/ygg/mod.rs`: a losing select arm parks the polled
    /// attempt in its endpoint (bounded by the pending cap), the next run
    /// completes the SAME handshake, and a failed parked handshake is
    /// returned as its own error; close drops still-parked handshakes.
    pub async fn run(
        &mut self,
        shutdown: &mut std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
    ) -> Result<(), StartupError> {
        if !matches!(self.phase, ServerPhase::Live(_)) {
            // Terminal or not-yet-live phases are answered untouched.
            let phase = std::mem::replace(&mut self.phase, ServerPhase::Done(Ok(())));
            let error = match &phase {
                ServerPhase::Closing(_) => Some(StartupError::Close {
                    stage: "role-closing",
                }),
                ServerPhase::Done(result) => result.clone().err(),
                _ => Some(StartupError::Close {
                    stage: "role-not-started",
                }),
            };
            self.phase = phase;
            return match error {
                Some(error) => Err(error),
                None => Ok(()),
            };
        }
        let ServerPhase::Live(parts) = &mut self.phase else {
            unreachable!("re-seated live phase")
        };
        if parts.stop.is_none() {
            parts.stop = Some(tokio::sync::watch::channel(false));
        }
        // Attach the control context ONCE, before the responder spawn below:
        // the same gate clone as the dispatcher and ControlCell, and the slot
        // pool persists across a cancelled `run` so re-entry never replaces it.
        if parts.control.is_none() {
            let control = ControlContext::new(ControlSlots::of(), self.admission.clone())
                .with_desk(self.rotation.clone());
            if let Some(endpoint) = parts.endpoint.as_mut() {
                endpoint.attach_control(control.clone());
            }
            if let Some((ygg, _)) = parts.payload.as_mut() {
                ygg.attach_control(control.clone());
            }
            parts.control = Some(control);
        }
        // Relay-less compositions answer authenticated punch offers over the
        // retained Yggdrasil bridge (leaf L4), a pinned relay over the carrier
        // side channel (leaf L4b); the responder owns burst execution END TO
        // END, off the accept loop and capped (Finding 1).
        if parts.punch_task.is_none() {
            server_close::spawn_responders(
                parts,
                &self.identity,
                &self.allowlist,
                self.limits,
                self.config.connection(),
            );
        }
        // In standby the Yggdrasil payload bindings follow the live table and the lanes (PDN-3).
        if parts.bindings_task.is_none() {
            parts.bindings_task = server_close::follow_payload_table(parts);
        }
        let budget = parts.budget.clone();
        // The single ingress provenance of this Server: its local key, the
        // exact bound pool the sessions are served through, the live
        // allowed-key storage and the live-session pool bound, with the
        // configured Target-or-Handler selection and the budget gate.
        let slots = parts
            .endpoint
            .as_ref()
            .expect("server holds the native endpoint while live")
            .admission_slots();
        let plan = match self.handler.clone() {
            Some(handler) => dispatch::ServicePlan::of_handler(handler),
            None => dispatch::ServicePlan::of_target(
                self.config
                    .forward_target()
                    .ok_or(StartupError::ServiceRequired)?,
            ),
        };
        let dispatcher =
            dispatch::Dispatcher::new(&self.identity, &slots, &self.allowlist, plan, budget)
                .with_gate(self.admission.clone());
        let outcome = drive_loop(parts, self.limits, &dispatcher, shutdown).await;
        let parts = match std::mem::replace(&mut self.phase, ServerPhase::Done(Ok(()))) {
            ServerPhase::Live(parts) => parts,
            _ => unreachable!("re-seated live phase"),
        };
        self.phase = ServerPhase::Live(parts);
        match outcome {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Resumable joined shutdown. The joined cleanup is stored as a boxed
    /// continuation, so cancelling this waiter keeps it resumable.
    /// Cancel-safe: YES.
    pub async fn shutdown(&mut self) -> Result<(), StartupError> {
        // The registry is closed from the FIRST shutdown step onward, before
        // any phase branch: a shutdown before the start transfer must leave
        // `with_overlay_adapter` refused, even with the builder still held.
        // Regression: `a_shutdown_before_start_closes_the_registry` in
        // `overlay/role_cases.rs` turns red if this assignment is removed.
        self.registry_closed = true;
        // Incomplete cleanup leaves the phase `Starting`, so command/join
        // routes stay owned for retry; the result is cached once.
        if let ServerPhase::Starting(start) = &mut self.phase {
            let result = crate::startup::role::shutdown_start(start).await;
            let cached = result.clone();
            self.phase = ServerPhase::Done(cached);
            return result;
        }
        loop {
            match std::mem::replace(&mut self.phase, ServerPhase::Done(Ok(()))) {
                ServerPhase::New => return Ok(()),
                // Handled above, before the phase take.
                ServerPhase::Starting(_) => unreachable!("Starting handled before the phase take"),
                ServerPhase::Done(result) => {
                    self.phase = ServerPhase::Done(result.clone());
                    return result;
                }
                ServerPhase::Admitted(parts) | ServerPhase::Live(parts) => {
                    self.phase = ServerPhase::Closing(Box::pin(server_close::close_parts(*parts)));
                }
                ServerPhase::Closing(continuation) => {
                    self.phase = ServerPhase::Closing(continuation);
                    let ServerPhase::Closing(continuation) = &mut self.phase else {
                        unreachable!("re-seated closing phase")
                    };
                    let result = continuation.as_mut().await;
                    self.phase = ServerPhase::Done(result.clone());
                    return result;
                }
            }
        }
    }

    /// Boxes the joined close continuation and awaits it; `parts.outcome` is seeded first.
    pub(super) async fn begin_close(
        &mut self,
        parts: Box<ServerParts>,
    ) -> Result<(), StartupError> {
        self.phase = ServerPhase::Closing(Box::pin(server_close::close_parts(*parts)));
        self.shutdown().await
    }
}
