//! Answers that no honest Server sends, from a raw endpoint with a fixed desk.

use std::net::SocketAddr;

use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use super::super::verify_offer;
use super::*;
use crate::network::{
    Accepted, AdmissionGate, Allowlist, Answer, AnswerFuture, ControlContext, ControlSlots,
    Endpoint, Gone, Limits, NetworkError, Request, RotationAnswers, spawn_control,
};
use crate::{RotationError, RotationFailure};

struct Fixed(Answer);

impl RotationAnswers for Fixed {
    fn answer<'a>(&'a self, _: PeerKey, _: Request, _: Gone<'a>) -> AnswerFuture<'a> {
        let answer = self.0;
        Box::pin(async move { answer })
    }
}

/// A control server under the key of `tag` that gives `answer` to every request.
struct Liar {
    target: PeerTarget,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl Liar {
    async fn start(tag: u8, contact: PeerKey, answer: Answer) -> Self {
        let mut endpoint = Endpoint::bind(
            &cl_identity(tag),
            loopback(),
            Allowlist::new(&[contact]).expect("the test allowlist is valid"),
            Limits::new(1).expect("the server limits are valid"),
        )
        .await
        .expect("the raw endpoint binds");
        let context = ControlContext::new(ControlSlots::of(), AdmissionGate::new())
            .with_desk(Some(Arc::new(Fixed(answer))));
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
        .rotate_to(
            &cl_key(TARGET),
            &cl_key(OTHER),
            [1; 16],
            now,
            now + 60,
        )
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
