//! The seam over the SDK: one [`Peer`] per address.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use shaar::identity::Identity;
use shaar::{
    AccessError, AllowList, ControlError, JournalSeal, Network, Peer, PeerError, PeerKey,
    PeerTarget, RotationFailure, RotationNotice, RotatorError, SdkError, Server, ServerControl,
    ServiceStream, ServingState, SessionClose, StreamPath, VerifiedRotation,
};
use tokio::sync::watch;

use super::rotation::{Listed, Rotations, Shelf};
use super::{Host, Inbox, Net, Refusals};
use crate::core::proto::Dialer;

/// Where Direct hosts find each other. A started host enters its own address, which is a
/// loopback one; an entry stays after its host has ended. An address elsewhere, such as one on
/// a LAN, can be entered to be dialed.
#[derive(Clone, Default)]
pub struct Directory(Arc<Mutex<HashMap<PeerKey, SocketAddr>>>);

impl Directory {
    /// Sets the address `key` is dialed at.
    pub fn insert(&self, key: PeerKey, address: SocketAddr) {
        self.entries().insert(key, address);
    }

    /// The address of `key`, when one is known.
    pub fn get(&self, key: PeerKey) -> Option<SocketAddr> {
        self.entries().get(&key).copied()
    }

    fn entries(&self) -> MutexGuard<'_, HashMap<PeerKey, SocketAddr>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// [`Net`] over the SDK.
#[derive(Clone)]
pub struct SdkNet {
    /// `None` is a composed network: `network`.
    directory: Option<Directory>,
    network: Network,
    /// `None` keeps no rotations.
    shelf: Option<Arc<Shelf>>,
}

impl SdkNet {
    /// The composed public network: a contact is dialed by its key alone.
    pub fn public() -> Self {
        Self {
            directory: None,
            network: Network::Public,
            shelf: None,
        }
    }

    /// Direct sockets, listening on loopback, with the addresses of `directory`: for tests.
    pub fn direct(directory: Directory) -> Self {
        Self {
            directory: Some(directory),
            network: Network::Public,
            shelf: None,
        }
    }

    /// A composed network of one's own hosts and peers: for tests.
    #[cfg(test)]
    pub(crate) fn custom(spec: shaar::NetworkSpec) -> Self {
        Self {
            network: Network::Custom(spec),
            ..Self::public()
        }
    }

    /// Keeps the rotation journal in `file`, sealed by `seal`. [`Net::open_rotations`]
    /// opens it, and every host started from then on restores what it records.
    pub fn with_rotations(mut self, file: impl Into<PathBuf>, seal: impl JournalSeal) -> Self {
        self.shelf = Some(Arc::new(Shelf::new(file.into(), seal)));
        self
    }
}

impl Net for SdkNet {
    type Stream = ServiceStream;
    type Host = SdkHost;

    fn key_capacity(&self) -> usize {
        AllowList::MAX_ENTRIES
    }

    async fn open_rotations(&self) -> Option<Result<Rotations, RotatorError>> {
        self.shelf.as_ref()?.open().await
    }

    async fn start(
        &self,
        identity: Identity,
        allow: AllowList,
        places: Vec<PeerKey>,
        start_paused: bool,
        router_mapping: bool,
        inbox: Inbox<ServiceStream>,
    ) -> Result<SdkHost, SdkError> {
        let builder = Server::builder(identity).allow(allow).handler(
            move |peer: PeerKey, stream: ServiceStream| {
                inbox.deliver(peer, stream);
                std::future::ready(())
            },
        );
        let mut builder = match self.directory {
            Some(_) => builder.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            None => builder.network(self.network.clone()),
        };
        builder = builder.fallback_priority(places);
        if start_paused {
            builder = builder.start_paused();
        }
        if router_mapping {
            builder = builder.router_mapping();
        }
        // Right before the start: the journal as it is now.
        if let Some(shelf) = &self.shelf {
            builder = shelf
                .attach(builder)
                .await
                .map_err(|_| SdkError::Setup("the rotation journal did not attach"))?;
        }
        let peer = Peer::start(builder.build()?).await?;
        if let Some(directory) = &self.directory
            && let Some(address) = peer.local_addr()
        {
            directory.insert(peer.key(), address);
        }
        let control = peer.server_control();
        let listed = self
            .shelf
            .as_ref()
            .map(|shelf| shelf.hosts.list(peer.key(), control.clone(), !start_paused));
        Ok(SdkHost {
            refusals: control.refusal_observer(),
            overflow: std::sync::atomic::AtomicU64::new(0),
            control,
            peer,
            directory: self.directory.clone(),
            listed,
        })
    }
}

/// One address on a [`Peer`].
///
/// Dropping it without [`Host::join`] is best effort: the Server and every dial lane are
/// asked to stop and nothing is waited for. The key stays leased until the Server has really
/// ended, so an immediate start of it may answer `AddressError::KeyInUse`; the lanes close on
/// the caller's runtime and need it to keep running.
pub struct SdkHost {
    peer: Peer,
    control: ServerControl,
    refusals: shaar::network::RefusalReceiver,
    overflow: std::sync::atomic::AtomicU64,
    directory: Option<Directory>,
    /// Where the Rotator finds this host.
    listed: Option<Listed>,
}

impl SdkHost {
    /// Where `key` is reached, as [`Dialer::open`] reaches it.
    fn destination(&self, key: PeerKey) -> Result<PeerTarget, SdkError> {
        let Some(directory) = &self.directory else {
            return Ok(PeerTarget::by_key(key));
        };
        let address = directory
            .get(key)
            .ok_or(SdkError::Peer(PeerError::NotFound))?;
        Ok(PeerTarget::direct(key, address))
    }

    fn set_open(&self, open: bool) {
        if let Some(listed) = &self.listed {
            listed.set_open(open);
        }
    }
}

impl Dialer for SdkHost {
    type Stream = ServiceStream;

    async fn open(&self, key: PeerKey) -> Result<ServiceStream, SdkError> {
        Ok(self.open_on(key).await?.0)
    }

    async fn open_on(&self, key: PeerKey) -> Result<(ServiceStream, Option<StreamPath>), SdkError> {
        // A Peer would still dial after its Server was asked to stop.
        if matches!(
            self.control.state(),
            ServingState::Stopping | ServingState::Stopped
        ) {
            return Err(SdkError::Closed);
        }
        let opened = match &self.directory {
            None => self.peer.open(key).await?,
            Some(_) => self.peer.connect(self.destination(key)?).await?,
        };
        let path = opened.path();
        Ok((opened.into_stream(), Some(path)))
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        match self.peer.release(key).await {
            // A host asked to stop gives up every key by itself.
            Err(SdkError::Closed) => Ok(()),
            released => released,
        }
    }
}

impl Host for SdkHost {
    fn refusals(&self) -> Refusals {
        let rows = self.refusals.take();
        let count = self.refusals.overflow_count();
        let last = self
            .overflow
            .swap(count, std::sync::atomic::Ordering::Relaxed);
        let rows = rows.into_iter().map(|r| (r.key, r.at_millis)).collect();
        (rows, count.saturating_sub(last))
    }

    fn allow(&self, key: PeerKey) -> Result<(), AccessError> {
        self.control.allow_key(key)
    }

    fn remove(&self, key: PeerKey) -> Result<(), AccessError> {
        self.control.remove_key(key, SessionClose::CloseLive)
    }

    fn status(&self) -> watch::Receiver<ServingState> {
        self.control.status()
    }

    fn request_stop(&self) {
        if let Some(listed) = &self.listed {
            listed.retire();
        }
        self.control.request_stop();
    }

    async fn pause(&self) -> Result<(), ControlError> {
        // First, so that no advance takes the host from here on.
        self.set_open(false);
        self.control.pause().await
    }

    async fn resume(&self) -> Result<(), ControlError> {
        self.set_open(true);
        self.control.resume().await
    }

    async fn ask(&self, old: PeerKey) -> Result<Option<VerifiedRotation>, SdkError> {
        let notice = self.peer.ask_rotation(self.destination(old)?).await?;
        Ok(match notice {
            RotationNotice::Offered(offer) => Some(offer),
            RotationNotice::NotOffered | RotationNotice::WindowClosed => None,
        })
    }

    async fn accept(&self, offer: VerifiedRotation) -> Result<(), SdkError> {
        let old = self.destination(offer.old())?;
        // As the SDK answers a target it cannot reach.
        let target = self
            .destination(offer.target())
            .map_err(|_| SdkError::from(RotationFailure::TargetUnreachable))?;
        self.peer.accept_rotation(&offer, old, target).await
    }

    async fn join_observed(mut self) -> (Result<(), SdkError>, Refusals) {
        self.peer.request_stop();
        let joined = self.peer.wait().await;
        (joined, self.refusals())
    }

    async fn join(mut self) -> Result<(), SdkError> {
        self.peer.request_stop();
        self.peer.wait().await
    }
}
