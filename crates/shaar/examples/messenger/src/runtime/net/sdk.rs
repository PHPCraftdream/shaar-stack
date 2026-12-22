//! The seam over the SDK: one [`Peer`] per address.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use shaar::identity::Identity;
use shaar::startup::MAX_STARTUP_APP_PEERS;
use shaar::startup::facade::{Peer, PeerError, PeerTarget};
use shaar::{
    AccessError, AllowList, ControlError, Network, PeerKey, SdkError, Server, ServerControl,
    ServiceStream, ServingState, SessionClose,
};
use tokio::sync::watch;

use super::{Host, Inbox, Net};
use crate::core::proto::Dialer;

/// Most keys a Direct Server admits: the SDK's allow list bound, which it does not export.
const DIRECT_KEYS: usize = 256;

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
    /// `None` is the composed public network.
    directory: Option<Directory>,
}

impl SdkNet {
    /// The composed public network: a contact is dialed by its key alone.
    pub fn public() -> Self {
        Self { directory: None }
    }

    /// Direct sockets, listening on loopback, with the addresses of `directory`: for tests.
    pub fn direct(directory: Directory) -> Self {
        Self {
            directory: Some(directory),
        }
    }
}

impl Net for SdkNet {
    type Stream = ServiceStream;
    type Host = SdkHost;

    fn key_capacity(&self) -> usize {
        match self.directory {
            Some(_) => DIRECT_KEYS,
            None => MAX_STARTUP_APP_PEERS,
        }
    }

    async fn start(
        &self,
        identity: Identity,
        allow: AllowList,
        start_paused: bool,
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
            None => builder.network(Network::Public),
        };
        if start_paused {
            builder = builder.start_paused();
        }
        let peer = Peer::start(builder.build()?).await?;
        if let Some(directory) = &self.directory
            && let Some(address) = peer.local_addr()
        {
            directory.insert(peer.address(), address);
        }
        Ok(SdkHost {
            control: peer.server_control(),
            peer,
            directory: self.directory.clone(),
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
    directory: Option<Directory>,
}

impl Dialer for SdkHost {
    type Stream = ServiceStream;

    async fn open(&self, key: PeerKey) -> Result<ServiceStream, SdkError> {
        // A Peer would still dial after its Server was asked to stop.
        if matches!(
            self.control.state(),
            ServingState::Stopping | ServingState::Stopped
        ) {
            return Err(SdkError::Closed);
        }
        let opened = match &self.directory {
            None => self.peer.open(key).await?,
            Some(directory) => {
                let address = directory
                    .get(key)
                    .ok_or(SdkError::Peer(PeerError::NotFound))?;
                self.peer.connect(PeerTarget::direct(key, address)).await?
            }
        };
        Ok(opened.into_stream())
    }

    async fn release(&self, key: PeerKey) -> Result<(), SdkError> {
        self.peer.release(key).await
    }
}

impl Host for SdkHost {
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
        self.control.request_stop();
    }

    async fn pause(&self) -> Result<(), ControlError> {
        self.control.pause().await
    }

    async fn resume(&self) -> Result<(), ControlError> {
        self.control.resume().await
    }

    async fn join(mut self) -> Result<(), SdkError> {
        self.peer.wait().await
    }
}
