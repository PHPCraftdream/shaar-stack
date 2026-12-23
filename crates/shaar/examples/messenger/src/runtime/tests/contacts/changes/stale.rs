//! A walk that a key change supersedes while it releases a key: its failure is not counted.

use std::sync::Arc;

use shaar::identity::Identity;
use shaar::startup::facade::PeerError;
use shaar::{
    AccessError, AllowList, ControlError, PeerKey, RotatorError, SdkError, ServiceStream,
    ServingState, VerifiedRotation,
};
use tokio::sync::{Semaphore, mpsc, watch};

use super::super::super::{key, within};
use super::super::rotation::{Folder, app_of, gone, net_over, raw_peer};
use super::super::{accept, add, named, page_address};
use super::{accept_move, all_serving, moved, offered, rotation_start, until};
use crate::bridge::{Action, EventBody, Grouping};
use crate::core::proto::Dialer;
use crate::runtime::Runtime;
use crate::runtime::data::{MemoryClock, MemoryPicker};
use crate::runtime::net::{Directory, Host, Inbox, Net, Rotations, SdkHost, SdkNet};

/// What the case sees and holds of the dials of one key.
struct Watched {
    key: PeerKey,
    /// The own key of every host that opened it.
    opens: mpsc::UnboundedSender<PeerKey>,
    /// A release of it has begun.
    releasing: mpsc::UnboundedSender<()>,
    /// Its releases end once this has a permit.
    free: Semaphore,
}

/// The SDK network, on which the watched key answers no open.
struct HeldNet {
    inner: SdkNet,
    watched: Arc<Watched>,
}

impl Net for HeldNet {
    type Stream = ServiceStream;
    type Host = HeldHost;

    fn key_capacity(&self) -> usize {
        self.inner.key_capacity()
    }

    async fn open_rotations(&self) -> Option<Result<Rotations, RotatorError>> {
        self.inner.open_rotations().await
    }

    async fn start(
        &self,
        identity: Identity,
        allow: AllowList,
        places: Vec<PeerKey>,
        start_paused: bool,
        router_mapping: bool,
        inbox: Inbox<ServiceStream>,
    ) -> Result<HeldHost, SdkError> {
        let own = PeerKey::of(&identity);
        let inner = self
            .inner
            .start(identity, allow, places, start_paused, router_mapping, inbox)
            .await?;
        Ok(HeldHost {
            own,
            inner,
            watched: Arc::clone(&self.watched),
        })
    }
}

struct HeldHost {
    own: PeerKey,
    inner: SdkHost,
    watched: Arc<Watched>,
}

impl Dialer for HeldHost {
    type Stream = ServiceStream;

    async fn open(&self, key: PeerKey) -> Result<ServiceStream, SdkError> {
        if key != self.watched.key {
            return self.inner.open(key).await;
        }
        let _ = self.watched.opens.send(self.own);
        Err(SdkError::Peer(PeerError::PeerDown))
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        if key == self.watched.key {
            let _ = self.watched.releasing.send(());
            // The semaphore is never closed.
            let _ = self.watched.free.acquire().await;
        }
        self.inner.release(key).await
    }
}

impl Host for HeldHost {
    fn allow(&self, key: PeerKey) -> Result<(), AccessError> {
        self.inner.allow(key)
    }

    fn remove(&self, key: PeerKey) -> Result<(), AccessError> {
        self.inner.remove(key)
    }

    fn status(&self) -> watch::Receiver<ServingState> {
        self.inner.status()
    }

    fn request_stop(&self) {
        self.inner.request_stop();
    }

    async fn pause(&self) -> Result<(), ControlError> {
        self.inner.pause().await
    }

    async fn resume(&self) -> Result<(), ControlError> {
        self.inner.resume().await
    }

    async fn ask(&self, old: PeerKey) -> Result<Option<VerifiedRotation>, SdkError> {
        self.inner.ask(old).await
    }

    async fn accept(&self, offer: VerifiedRotation) -> Result<(), SdkError> {
        self.inner.accept(offer).await
    }

    async fn join(self) -> Result<(), SdkError> {
        self.inner.join().await
    }
}

/// The contact moves to a new address while the walk of its refused key is in the release:
/// the dial from there follows at once, not after the pause of a failure. The wait for it is
/// shorter than that pause.
#[tokio::test]
async fn a_walk_superseded_during_its_release_does_not_pause_the_next_dial() {
    let case = 150;
    let contact = key(case, 11);
    let folder = Folder::new();
    let store = folder.made();
    let directory = Directory::default();
    let (inner, _) = net_over(&store, &directory);
    let (opens, mut opened) = mpsc::unbounded_channel();
    let (releasing, mut held) = mpsc::unbounded_channel();
    let watched = Arc::new(Watched {
        key: contact,
        opens,
        releasing,
        free: Semaphore::new(0),
    });
    let net = HeldNet {
        inner,
        watched: Arc::clone(&watched),
    };
    let mut app = app_of(Runtime::start(
        net,
        store.keys(),
        store.journal().expect("the journal opens"),
        MemoryPicker::default(),
        MemoryClock::default(),
    ));

    app.send(Action::PageReady);
    app.send(Action::AddressCreate {
        name: named("Home"),
    });
    until(
        &mut app,
        |body| matches!(body, EventBody::Addresses(view) if view.addresses.len() == 1),
    )
    .await;
    app.send(Action::ShareExport {
        address_id: page_address(1),
    });
    let mut source = None;
    until(&mut app, |body| {
        if let EventBody::ShareCode(view) = body {
            source = PeerKey::from_share_code(view.code.as_str()).ok();
        }
        source.is_some()
    })
    .await;
    let source = source.expect("the code was waited for");
    app.send(Action::AddressStart {
        address_id: page_address(1),
    });
    until(&mut app, |body| all_serving(body, 1)).await;
    let peer = raw_peer(case, 11, source).await;
    app.send(add(1, contact, "Bob"));
    app.send(accept(1, 1));
    assert_eq!(within(opened.recv()).await, Some(source));
    within(held.recv()).await.expect("the release has begun");

    app.send(rotation_start(&[1], Grouping::PerContact));
    offered(&mut app, 1).await;
    let new = accept_move(&peer, &directory, source).await;
    moved(&mut app, 1).await;
    assert!(opened.try_recv().is_err(), "the walk is still releasing");

    watched.free.add_permits(1);
    assert_eq!(within(opened.recv()).await, Some(new));

    within(app.handle.shutdown()).await;
    gone(peer).await;
}
