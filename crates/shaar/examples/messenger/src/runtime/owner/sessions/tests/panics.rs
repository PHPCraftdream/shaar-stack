//! A walk, a release or a session task that panics leaves nothing stuck.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use shaar::{AccessError, ControlError, SdkError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;
use crate::core::proto::Dialer;
use crate::runtime::net::Host;

/// A stream that panics at its first use.
struct Broken;

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        panic!("the scripted panic of a read")
    }
}

impl AsyncWrite for Broken {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        panic!("the scripted panic of a write")
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("the scripted panic of a flush")
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("the scripted panic of a shutdown")
    }
}

/// A host whose dials and releases panic.
struct BrokenHost;

impl Dialer for BrokenHost {
    type Stream = Broken;

    async fn open(&self, _: PeerKey) -> Result<Broken, SdkError> {
        panic!("the scripted panic of an open")
    }

    async fn release(&self, _: PeerKey) -> Result<(), SdkError> {
        panic!("the scripted panic of a release")
    }
}

impl Host for BrokenHost {
    fn allow(&self, _: PeerKey) -> Result<(), AccessError> {
        Ok(())
    }

    fn remove(&self, _: PeerKey) -> Result<(), AccessError> {
        Ok(())
    }

    fn status(&self) -> watch::Receiver<ServingState> {
        watch::channel(ServingState::Serving).1
    }

    fn request_stop(&self) {}

    async fn pause(&self) -> Result<(), ControlError> {
        Ok(())
    }

    async fn resume(&self) -> Result<(), ControlError> {
        Ok(())
    }

    async fn join(self) -> Result<(), SdkError> {
        Ok(())
    }
}

struct BrokenNet;

impl Net for BrokenNet {
    type Stream = Broken;
    type Host = BrokenHost;

    fn key_capacity(&self) -> usize {
        16
    }

    async fn start(
        &self,
        _: Identity,
        _: AllowList,
        _: bool,
        _: Inbox<Broken>,
    ) -> Result<BrokenHost, SdkError> {
        Err(SdkError::Closed)
    }
}

type Broke = (
    BrokenNet,
    MemoryKeys,
    MemoryJournal,
    MemoryPicker,
    MemoryClock,
);

/// An owner whose address is up and serving on a broken host.
async fn broken() -> Owner<Broke> {
    let journal = MemoryJournal::default();
    journal.append(vec![Record::Model(model().snapshot())]);
    let saved = journal.load().await;
    let (inbound, _) = mpsc::channel(1);
    let (notes, _) = mpsc::channel(1);
    let (qr, _) = watch::channel(QrKeys::new());
    let seams = (
        BrokenNet,
        MemoryKeys::default(),
        journal,
        MemoryPicker::default(),
        MemoryClock::default(),
    );
    let mut owner = Owner::new(seams, inbound, notes, qr);
    owner.load(saved);
    let serving = Command::ObserveServing {
        address: HOME,
        serving: ServingState::Serving,
    };
    owner.model.apply(serving).expect("the command applies");
    owner.lifecycle.hosts.insert(HOME, Arc::new(BrokenHost));
    owner.sessions.keep_identity(HOME, identity(0x71));
    owner
}

/// Takes the results of every call.
async fn finish(owner: &mut Owner<Broke>) {
    while let Some(done) = owner.calls.join_next().await {
        owner.finish(done);
    }
}

fn idle(owner: &Owner<Broke>) -> bool {
    let talk = owner.sessions.talks.get(&BOB).expect("Bob has a talk");
    matches!(talk.dial, Dial::Idle) && talk.session.is_none()
}

#[tokio::test]
async fn a_walk_that_panics_is_retried() {
    let mut owner = broken().await;
    owner.wake_talk(BOB);
    assert!(!idle(&owner));
    finish(&mut owner).await;
    assert!(idle(&owner));
    assert!(owner.sessions.next_due().is_some());
}

#[tokio::test]
async fn a_release_that_panics_frees_the_contact() {
    let mut owner = broken().await;
    owner.release(BOB, HOME, PeerKey::of(&identity(0x72)));
    assert!(!idle(&owner));
    finish(&mut owner).await;
    assert!(idle(&owner));
}

#[tokio::test]
async fn a_session_that_panics_ends_without_its_conversation() {
    let mut owner = broken().await;
    owner.admit(Inbound {
        address: HOME,
        peer: PeerKey::of(&identity(0x72)),
        stream: Broken,
    });
    assert!(owner.sessions.live_on(HOME));
    finish(&mut owner).await;
    assert!(!owner.sessions.live_on(HOME), "the host can be stopped");
    assert!(idle(&owner));
    let talk = owner.sessions.talks.get(&BOB).expect("Bob has a talk");
    assert!(talk.conversation.is_none());
}
