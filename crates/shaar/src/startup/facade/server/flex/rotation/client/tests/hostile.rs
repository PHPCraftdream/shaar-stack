//! Answers that no honest Server sends, from a raw endpoint with a fixed desk.

use std::net::SocketAddr;

use futures::FutureExt;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::super::verify_offer;
use super::*;
use crate::network::{
    Accepted, AdmissionGate, Allowlist, Answer, AnswerFuture, ControlContext, ControlSlots,
    Endpoint, Gone, Limits, NetworkError, Request, RotationAnswers, spawn_control,
};
use crate::startup::facade::server::peer::Route;
use crate::{RotationError, RotationFailure};

struct Fixed(Answer);

impl RotationAnswers for Fixed {
    fn answer<'a>(&'a self, _: PeerKey, _: Request, _: Gone<'a>) -> AnswerFuture<'a> {
        let answer = self.0;
        Box::pin(async move { answer })
    }
}

/// Answers that nothing is offered, once the test opens the gate for the request.
struct Gated {
    entered: mpsc::UnboundedSender<()>,
    gate: Arc<Semaphore>,
}

impl RotationAnswers for Gated {
    fn answer<'a>(&'a self, _: PeerKey, _: Request, _: Gone<'a>) -> AnswerFuture<'a> {
        Box::pin(async move {
            let _ = self.entered.send(());
            if let Ok(permit) = self.gate.acquire().await {
                permit.forget();
            }
            Answer::NoRotation
        })
    }
}

/// A control server under the key of `tag` with a desk of its own.
struct Liar {
    target: PeerTarget,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Liar {
    async fn start(tag: u8, contact: PeerKey, answer: Answer) -> Self {
        Self::with_desk(tag, contact, Arc::new(Fixed(answer))).await
    }

    /// The same server with a desk of the test's own.
    async fn with_desk(tag: u8, contact: PeerKey, desk: Arc<dyn RotationAnswers>) -> Self {
        let mut endpoint = Endpoint::bind(
            &cl_identity(tag),
            loopback(),
            Allowlist::new(&[contact]).expect("the test allowlist is valid"),
            Limits::new(1).expect("the server limits are valid"),
        )
        .await
        .expect("the raw endpoint binds");
        let context =
            ControlContext::new(ControlSlots::of(), AdmissionGate::new()).with_desk(Some(desk));
        endpoint.attach_control(context);
        let address: SocketAddr = endpoint.local_addr();
        let (stop, mut stopped) = watch::channel(false);
        let serving = stopped.clone();
        let task = tokio::spawn(async move {
            let mut controls = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stopped.changed() => break,
                    accepted = endpoint.accept_any() => match accepted {
                        Ok(Accepted::Control(control)) => {
                            spawn_control(&mut controls, control, serving.clone());
                        }
                        Err(NetworkError::Closed) => break,
                        _ => {}
                    },
                }
            }
            endpoint.close().await;
        });
        Self {
            target: PeerTarget::direct(cl_key(tag), address),
            stop,
            task,
        }
    }

    async fn stop(self) {
        let _ = self.stop.send(true);
        timeout(WAIT, self.task)
            .await
            .expect("the raw server stops in time")
            .expect("the raw server task joins");
    }
}

#[tokio::test]
async fn an_answer_is_judged_before_the_program_sees_it() {
    const ME: u8 = 60;
    const OLD: u8 = 61;
    const TARGET: u8 = 62;
    const OTHER: u8 = 63;
    let now = unix_now();
    let for_another = cl_identity(OLD)
        .rotate_to(&cl_key(TARGET), &cl_key(OTHER), [1; 16], now, now + 60)
        .expect("a genuine proof for another contact");
    let me = peer_of(ME, OLD).await;

    let liar = Liar::start(OLD, cl_key(ME), Answer::Proof(for_another.to_bytes())).await;
    let outcome = ask(&me, liar.target).await;
    assert!(
        matches!(
            outcome,
            Err(SdkError::Rotation(RotationFailure::Proof(
                RotationError::WrongAudience
            )))
        ),
        "{outcome:?}"
    );
    liar.stop().await;

    let liar = Liar::start(OLD, cl_key(ME), Answer::Accepted).await;
    let outcome = ask(&me, liar.target).await;
    assert!(
        matches!(outcome, Err(SdkError::Network(NetworkError::Protocol))),
        "{outcome:?}"
    );
    liar.stop().await;

    let liar = Liar::start(OLD, cl_key(ME), Answer::WindowClosed).await;
    let outcome = ask(&me, liar.target).await;
    assert!(
        matches!(outcome, Ok(RotationNotice::WindowClosed)),
        "{outcome:?}"
    );
    liar.stop().await;

    stop_peer(me).await;
}

#[tokio::test]
async fn each_answer_to_an_acceptance_has_its_own_outcome() {
    const ME: u8 = 64;
    const OLD: u8 = 65;
    const TARGET: u8 = 66;
    let now = unix_now();
    let proof = cl_identity(OLD)
        .rotate_to(&cl_key(TARGET), &cl_key(ME), [1; 16], now, now + 60)
        .expect("a genuine proof");
    let rotation = verify_offer(&proof.to_bytes(), now, &cl_key(OLD), &cl_key(ME))
        .expect("the proof verifies");
    let me = peer_of(ME, OLD).await;
    // Any answer of the target proves that it admits us.
    let target = Liar::start(TARGET, cl_key(ME), Answer::NoRotation).await;

    for (answer, expected) in [
        (Answer::NoRotation, RotationFailure::NoRotation),
        (Answer::WindowClosed, RotationFailure::WindowClosed),
        (Answer::Refused, RotationFailure::Refused),
        (Answer::Stale, RotationFailure::Stale),
    ] {
        let old = Liar::start(OLD, cl_key(ME), answer).await;
        let outcome = accept(&me, &rotation, old.target, target.target).await;
        assert!(
            matches!(&outcome, Err(SdkError::Rotation(failure)) if *failure == expected),
            "{outcome:?}"
        );
        old.stop().await;
    }
    let old = Liar::start(OLD, cl_key(ME), Answer::Proof(proof.to_bytes())).await;
    let outcome = accept(&me, &rotation, old.target, target.target).await;
    assert!(
        matches!(outcome, Err(SdkError::Network(NetworkError::Protocol))),
        "{outcome:?}"
    );
    old.stop().await;

    target.stop().await;
    stop_peer(me).await;
}

#[tokio::test]
async fn a_fifth_rotation_request_of_a_peer_waits_for_a_slot() {
    const ME: u8 = 80;
    const SERVERS: [u8; 4] = [81, 82, 83, 84];
    const FIFTH: u8 = 85;
    let me = peer_of(ME, SERVERS[0]).await;
    let gate = Arc::new(Semaphore::new(0));
    let (entered_tx, mut entered) = mpsc::unbounded_channel();
    let mut servers = Vec::with_capacity(SERVERS.len());
    for tag in SERVERS {
        let desk = Gated {
            entered: entered_tx.clone(),
            gate: Arc::clone(&gate),
        };
        servers.push(Liar::with_desk(tag, cl_key(ME), Arc::new(desk)).await);
    }
    // A request over no candidate ends at its first poll, unless it waits for a slot.
    let endpoint = Endpoint::bind(
        &cl_identity(FIFTH),
        loopback(),
        Allowlist::default(),
        Limits::new(1).expect("the client limits are valid"),
    )
    .await
    .expect("the client endpoint binds");
    let route = Route::Native(endpoint.dial_handle(), Vec::new());
    let ask_proof = Request::AskProof;
    let fifth = || me.request(cl_key(FIFTH), &route, &ask_proof);
    assert!(fifth().now_or_never().is_some(), "a free slot");

    let asked = async {
        tokio::join!(
            me.ask_rotation(servers[0].target),
            me.ask_rotation(servers[1].target),
            me.ask_rotation(servers[2].target),
            me.ask_rotation(servers[3].target),
        )
    };
    let checked = async {
        for _ in SERVERS {
            entered.recv().await.expect("the request arrives");
        }
        let mut waiting = std::pin::pin!(fifth());
        assert!(
            waiting.as_mut().now_or_never().is_none(),
            "four requests hold the four slots"
        );
        gate.add_permits(SERVERS.len());
        let outcome = waiting.await;
        assert!(
            matches!(outcome, Err(SdkError::Network(NetworkError::Closed))),
            "it waited and then ran: {outcome:?}"
        );
    };
    let ((first, second, third, fourth), ()) =
        timeout(WAIT, async { tokio::join!(asked, checked) })
            .await
            .expect("the five requests resolve in time");
    for outcome in [first, second, third, fourth] {
        assert!(
            matches!(outcome, Ok(RotationNotice::NotOffered)),
            "{outcome:?}"
        );
    }

    drop(route);
    timeout(WAIT, endpoint.close())
        .await
        .expect("the client endpoint closes in time");
    for server in servers {
        server.stop().await;
    }
    stop_peer(me).await;
}
