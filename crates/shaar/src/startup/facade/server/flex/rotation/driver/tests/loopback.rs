//! The acceptance on Direct loopback: of three contacts of one source two move to
//! keys of their own, the third is not touched, and a restart of the source from the
//! journal keeps the moved ones out of its data sessions.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::super::RotationStage;
use super::*;
use crate::network::ServiceStream;
use crate::startup::facade::tests::direct::{WAIT, loopback};
use crate::startup::facade::{Peer, PeerTarget};
use crate::{AllowList, RotationNotice, RunningServer, Server, ServerBuilder};

const HOME: u16 = 0x100;
const FIRST: u16 = 0x101;
const SECOND: u16 = 0x102;
const THIRD: u16 = 0x103;
const NEW_FIRST: u16 = 0x104;
const NEW_SECOND: u16 = 0x105;

/// A Direct Server that answers a finished request with the same bytes.
pub(super) fn echo(tag: u16, allowed: &[u16]) -> ServerBuilder {
    let allow = AllowList::new(allowed.iter().map(|&tag| key(tag))).expect("a list");
    Server::builder(identity(tag))
        .allow(allow)
        .bind(loopback())
        .handler(|_: PeerKey, mut stream: ServiceStream| async move {
            let mut request = Vec::new();
            if stream.read_to_end(&mut request).await.is_ok() {
                let _ = stream.write_all(&request).await;
                let _ = stream.shutdown().await;
            }
        })
}

pub(super) async fn started(builder: ServerBuilder) -> RunningServer {
    let server = builder.build().expect("the Server builds");
    timeout(WAIT, server.start())
        .await
        .expect("the Server starts in time")
        .expect("the Server starts")
}

pub(super) async fn contact(tag: u16) -> Peer {
    let server = echo(tag, &[]).build().expect("the Server builds");
    timeout(WAIT, Peer::start(server))
        .await
        .expect("the Peer starts in time")
        .expect("the Peer starts")
}

fn at(server: &RunningServer) -> PeerTarget {
    PeerTarget::direct(
        server.address(),
        server.local_addr().expect("a started Server is bound"),
    )
}

/// Whether `peer` gets a data stream of `server` and its bytes back.
pub(super) async fn served(peer: &Peer, server: &RunningServer) -> bool {
    // The key may name a lane of an earlier start.
    peer.forget(server.address()).await.expect("forgotten");
    let opened = timeout(WAIT * 4, peer.connect(at(server)))
        .await
        .expect("the connect resolves in time");
    let Ok(opened) = opened else {
        return false;
    };
    let mut stream = opened.into_stream();
    stream.write_all(b"ping").await.expect("written");
    stream.shutdown().await.expect("finished");
    let mut reply = Vec::new();
    timeout(WAIT, stream.read_to_end(&mut reply))
        .await
        .expect("the reply arrives in time")
        .expect("read");
    reply == b"ping"
}

pub(super) fn host_server(server: &RunningServer) -> TargetServer {
    TargetServer {
        key: server.address(),
        control: server.control(),
    }
}

/// Asks `home` and accepts: the move of `peer` to `target`.
pub(super) async fn moves(peer: &Peer, home: &RunningServer, target: &RunningServer) {
    let notice = timeout(WAIT * 4, peer.ask_rotation(at(home)))
        .await
        .expect("asking resolves in time")
        .expect("the source answers");
    let RotationNotice::Offered(rotation) = notice else {
        panic!("expected an offer: {notice:?}");
    };
    assert_eq!(rotation.target(), target.address());
    timeout(
        WAIT * 4,
        peer.accept_rotation(&rotation, at(home), at(target)),
    )
    .await
    .expect("accepting resolves in time")
    .expect("accepted");
}

pub(super) async fn stop(server: RunningServer) {
    timeout(WAIT, server.shutdown())
        .await
        .expect("the Server stops in time")
        .expect("the Server stops cleanly");
}

#[tokio::test]
async fn two_of_three_contacts_move_and_stay_moved_after_a_restart_of_the_source() {
    let scratch = Scratch::create();
    let script = Arc::new(Script::default());
    let open = || Rotator::open(scratch.journal(), Arc::clone(&script));
    // The targets admit nobody at their start: the rotator admits the contacts.
    let new_first = started(echo(NEW_FIRST, &[])).await;
    let new_second = started(echo(NEW_SECOND, &[])).await;
    script.answer(0, host_server(&new_first));
    script.answer(1, host_server(&new_second));
    let contacts = [FIRST, SECOND, THIRD];

    let rotator = open().await.expect("opened");
    let builder = rotator
        .attach(echo(HOME, &contacts))
        .await
        .expect("attached");
    let home = started(builder).await;
    script.run(host_server(&home));
    let first = contact(FIRST).await;
    let second = contact(SECOND).await;
    let third = contact(THIRD).await;

    let known: Vec<Contact> = contacts
        .iter()
        .map(|&tag| Contact {
            key: key(tag),
            state: ContactState::Active,
        })
        .collect();
    let planned = plan_rotation(&RotationRequest {
        source: key(HOME),
        contacts: &known,
        chosen: &[key(FIRST), key(SECOND)],
        grouping: Grouping::PerContact,
        targets: &[RotationTarget::Fresh, RotationTarget::Fresh],
        bounds: RotationBounds::DEFAULT,
    })
    .expect("plan");
    let id = rotator
        .begin(planned, Duration::from_secs(3600))
        .await
        .expect("begun");
    rotator.advance(id).await.expect("advanced");

    moves(&first, &home, &new_first).await;
    moves(&second, &home, &new_second).await;
    let none = timeout(WAIT * 4, third.ask_rotation(at(&home)))
        .await
        .expect("asking resolves in time")
        .expect("the source answers");
    assert_eq!(none, RotationNotice::NotOffered);
    assert!(served(&third, &home).await);
    assert!(served(&first, &new_first).await);
    assert!(served(&second, &new_second).await);
    assert_eq!(status(&rotator, id).stage, RotationStage::Finished);
    assert_eq!(progress(&rotator, id), [ContactProgress::Moved; 2]);

    // The restart: only the journal file and the program's own lists are left.
    script.stop(home.address());
    stop(home).await;
    rotator.close().await;
    let rotator = open().await.expect("reopened");
    rotator.advance(id).await.expect("the targets are served");
    let builder = rotator
        .attach(echo(HOME, &contacts))
        .await
        .expect("attached");
    let home = started(builder).await;
    script.run(host_server(&home));
    rotator.advance(id).await.expect("advanced again");

    assert!(!served(&first, &home).await, "moved: no data session");
    assert!(!served(&second, &home).await, "moved: no data session");
    assert!(served(&third, &home).await);
    // A moved contact still learns its target.
    moves(&first, &home, &new_first).await;

    for mut peer in [first, second, third] {
        peer.request_stop();
        timeout(WAIT, peer.wait())
            .await
            .expect("the joined stop resolves in time")
            .expect("the joined stop is clean");
    }
    for server in [home, new_first, new_second] {
        stop(server).await;
    }
    rotator.close().await;
}
