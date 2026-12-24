//! A walk, a release or a session task that panics leaves nothing stuck.

use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use shaar::{AccessError, ControlError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::*;
use crate::core::proto::Dialer;
use crate::runtime::net::Host;

/// A stream that yields `hello` and panics at its next read once `fuse` fires or is
/// dropped. What is written to it goes nowhere.
struct Broken {
    hello: Vec<u8>,
    read: usize,
    fuse: oneshot::Receiver<()>,
}

impl Broken {
    /// Panics at its first read.
    fn at_once() -> Self {
        Self {
            hello: Vec::new(),
            read: 0,
            fuse: oneshot::channel().1,
        }
    }
}

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read < this.hello.len() {
            let end = this.hello.len().min(this.read + buffer.remaining());
            buffer.put_slice(&this.hello[this.read..end]);
            this.read = end;
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut this.fuse).poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(_) => panic!("the scripted panic of a read"),
        }
    }
}

impl AsyncWrite for Broken {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The keys a host was asked to release.
type Released = Arc<Mutex<Vec<PeerKey>>>;

/// A host whose dials panic, and whose releases panic or are recorded.
struct BrokenHost {
    release_panics: bool,
    released: Released,
}

impl Dialer for BrokenHost {
    type Stream = Broken;

    async fn open(&self, _: PeerKey) -> Result<Broken, SdkError> {
        panic!("the scripted panic of an open")
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        assert!(!self.release_panics, "the scripted panic of a release");
        self.released.lock().expect("the lock").push(key);
        Ok(())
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
        _: Vec<PeerKey>,
        _: bool,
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

/// An owner whose address is up and serving on a broken host, what it released and what
/// its sessions report.
async fn broken(release_panics: bool) -> (Owner<Broke>, Released, mpsc::Receiver<Note>) {
    let journal = MemoryJournal::default();
    journal.append(vec![Record::Model(model().snapshot())]);
    let saved = journal.load().await;
    let (inbound, _) = mpsc::channel(1);
    let (notes, reported) = mpsc::channel(8);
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
    let released = Released::default();
    let host = BrokenHost {
        release_panics,
        released: Arc::clone(&released),
    };
    owner.lifecycle.hosts.insert(HOME, Arc::new(host));
    owner.sessions.keep_identity(HOME, identity(0x71));
    (owner, released, reported)
}

/// Takes the results of every call.
async fn finish(owner: &mut Owner<Broke>) {
    while let Some(done) = bounded(owner.calls.join_next()).await {
        owner.finish(done);
    }
}

fn idle(owner: &Owner<Broke>) -> bool {
    let talk = owner.sessions.talks.get(&BOB).expect("Bob has a talk");
    matches!(talk.dial, Dial::Idle) && talk.session.is_none()
}

#[tokio::test]
async fn a_walk_that_panics_frees_the_keys_and_is_retried() {
    let (mut owner, released, _) = broken(false).await;
    owner.wake_talk(BOB);
    assert!(!idle(&owner));
    finish(&mut owner).await;
    assert!(idle(&owner));
    assert!(owner.sessions.next_due().is_some());
    let released = released.lock().expect("the lock");
    assert_eq!(*released, [PeerKey::of(&identity(0x72))]);
}

#[tokio::test]
async fn a_release_that_panics_frees_the_contact() {
    let (mut owner, _, _) = broken(true).await;
    owner.release(BOB, HOME, vec![PeerKey::of(&identity(0x72))]);
    assert!(!idle(&owner));
    finish(&mut owner).await;
    assert!(idle(&owner));
}

#[tokio::test]
async fn a_key_being_freed_is_not_dialed_until_it_is() {
    let (mut owner, _, _) = broken(false).await;
    // An earlier contact with Bob's key, removed: its lane is still being freed.
    let key = PeerKey::of(&identity(0x72));
    owner.release(ContactId::new(9), HOME, vec![key]);
    owner.wake_talk(BOB);
    assert_eq!(owner.calls.len(), 1, "no walk beside the release");
    let done = bounded(owner.calls.join_next()).await;
    owner.finish(done.expect("the release is a call"));
    let talk = owner.sessions.talks.get(&BOB).expect("Bob has a talk");
    assert!(matches!(talk.dial, Dial::Walking(_)));
}

#[tokio::test]
async fn a_session_that_panics_ends_without_its_conversation() {
    let (mut owner, _, _) = broken(false).await;
    owner.admit(Inbound {
        address: HOME,
        peer: PeerKey::of(&identity(0x72)),
        stream: Broken::at_once(),
        queued: None,
    });
    assert!(owner.sessions.live_on(HOME));
    finish(&mut owner).await;
    assert!(!owner.sessions.live_on(HOME), "the host can be stopped");
    assert!(idle(&owner));
    let talk = owner.sessions.talks.get(&BOB).expect("Bob has a talk");
    assert!(talk.conversation.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_session_that_panics_after_each_hello_is_dialed_ever_more_slowly() {
    let (mut owner, _, mut notes) = broken(false).await;
    let frame = hello().encode().expect("the hello encodes");
    let length = u32::try_from(frame.len()).expect("the length fits");
    let mut wire = length.to_be_bytes().to_vec();
    wire.extend_from_slice(&frame);
    for delay in [30, 60, 120] {
        let (fire, fuse) = oneshot::channel();
        owner.admit(Inbound {
            address: HOME,
            peer: PeerKey::of(&identity(0x72)),
            stream: Broken {
                hello: wire.clone(),
                read: 0,
                fuse,
            },
            queued: None,
        });
        let note = bounded(notes.recv()).await;
        owner.on_note(note.expect("the Hello is reported"));
        fire.send(()).expect("the session reads");
        finish(&mut owner).await;
        let due = owner.sessions.next_due().expect("a retry");
        assert_eq!(due - Instant::now(), Duration::from_secs(delay));
    }
}
