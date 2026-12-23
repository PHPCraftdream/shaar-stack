//! The network seam between the owner and the SDK.
//!
//! A [`Net`] brings up one [`Host`] per running address. [`SdkNet`] is the real one; the
//! runtime tests script the same traits. A network may keep the key rotations too, through
//! [`Rotations`].

mod rotation;
mod sdk;

pub use crate::core::rotation::{Progress, RotationId};
pub use rotation::{KeyGroup, Rotation, Rotations, ViewChanges};
pub use sdk::{Directory, SdkHost, SdkNet};

use std::future::Future;

use shaar::identity::Identity;
use shaar::{
    AccessError, AllowList, ControlError, PeerKey, RotatorError, SdkError, ServingState,
    StreamPath, VerifiedRotation,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};

use crate::core::proto::Dialer;
use crate::core::state::AddressId;

/// The byte stream of one session, dialed or admitted.
pub trait Wire: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Wire for T {}

/// One admitted stream on its way to the owner.
pub struct Inbound<S> {
    /// The address that admitted it.
    pub address: AddressId,
    /// The key the dialer proved.
    pub peer: PeerKey,
    /// The stream.
    pub stream: S,
}

/// Where one host hands over the streams it admits.
pub struct Inbox<S> {
    address: AddressId,
    sender: mpsc::Sender<Inbound<S>>,
}

impl<S> Inbox<S> {
    /// The inbox of the host of `address`.
    pub fn new(address: AddressId, sender: mpsc::Sender<Inbound<S>>) -> Self {
        Self { address, sender }
    }

    /// Hands one stream over without waiting: a full or closed channel drops it.
    pub fn deliver(&self, peer: PeerKey, stream: S) {
        let _ = self.sender.try_send(Inbound {
            address: self.address,
            peer,
            stream,
        });
    }
}

/// The network under the runtime.
pub trait Net: Send + Sync + 'static {
    /// The stream of dialed and admitted sessions alike.
    type Stream: Wire;
    /// One running address.
    type Host: Host<Stream = Self::Stream>;

    /// Most keys one host admits at a time.
    fn key_capacity(&self) -> usize;

    /// Opens the rotation journal of this network, once and before the first start: the
    /// hosts started after it restore what it records. `None` when it keeps none; after an
    /// error they start without it.
    ///
    /// cancel-safe: NO: the journal is not asked for again.
    fn open_rotations(
        &self,
    ) -> impl Future<Output = Option<Result<Rotations, RotatorError>>> + Send {
        std::future::ready(None)
    }

    /// Brings one address up. It admits the keys of `allow` and hands their streams to
    /// `inbox`; a `start_paused` host admits nobody until [`Host::resume`].
    /// `places` are keys of `allow`, at most 16, that get hole punching and Yggdrasil standby
    /// before the others, most wanted first; empty names none.
    ///
    /// cancel-safe: NO: a dropped call asks what it started to stop and waits for nothing.
    fn start(
        &self,
        identity: Identity,
        allow: AllowList,
        places: Vec<PeerKey>,
        start_paused: bool,
        inbox: Inbox<Self::Stream>,
    ) -> impl Future<Output = Result<Self::Host, SdkError>> + Send;
}

/// One running address. It dials as a [`Dialer`]: `release` cuts only the streams dialed to
/// that key, and a key whose open failed is released before it is opened again.
///
/// Once stopped, `open`, `allow`, `remove`, `pause` and `resume` answer their `Closed`
/// error; `release` still works. Dropping a host without [`Host::join`] asks for the stop and
/// waits for nothing: see the implementation for what may still be running then.
pub trait Host: Dialer + Send + Sync + 'static {
    /// Admits `key` from now on; a key already admitted is kept.
    fn allow(&self, key: PeerKey) -> Result<(), AccessError>;

    /// Refuses `key` from now on and closes every live stream it dialed to this host. The
    /// streams this host dialed to it stay until [`Dialer::release`].
    fn remove(&self, key: PeerKey) -> Result<(), AccessError>;

    /// A watch of the serving state; it changes also when the host ends on its own.
    fn status(&self) -> watch::Receiver<ServingState>;

    /// Watches which path a new stream dialed to `key` would take, none while the lane holds
    /// no route. `None` when the network watches nothing for `key`; the watch closes when
    /// the lane goes.
    fn watch_path(&self, key: PeerKey) -> Option<watch::Receiver<Option<StreamPath>>> {
        let _ = key;
        None
    }

    /// Asks for the stop, synchronously and idempotently: admitted streams close and no
    /// further open starts. Dialed streams end at [`Host::join`] at the latest.
    fn request_stop(&self);

    /// Closes admission of new sessions; live sessions go on and still open streams.
    fn pause(&self) -> impl Future<Output = Result<(), ControlError>> + Send;

    /// Reopens admission.
    fn resume(&self) -> impl Future<Output = Result<(), ControlError>> + Send;

    /// Asks the Server at `old`, under the key of this host, whether it moved. `Some` is an
    /// offer whose proof passed every check. A network without key changes has none.
    ///
    /// cancel-safe: YES.
    fn ask(
        &self,
        old: PeerKey,
    ) -> impl Future<Output = Result<Option<VerifiedRotation>, SdkError>> + Send {
        let _ = old;
        std::future::ready(Ok(None))
    }

    /// Accepts an offer that [`Host::ask`] gave to a host of this key.
    ///
    /// cancel-safe: NO: the acceptance may be recorded; repeat the call.
    fn accept(&self, offer: VerifiedRotation) -> impl Future<Output = Result<(), SdkError>> + Send {
        let _ = offer;
        std::future::ready(Err(SdkError::Closed))
    }

    /// Stops and waits for everything the host started; all of its streams end.
    ///
    /// cancel-safe: NO: a dropped call drops the host, see above.
    fn join(self) -> impl Future<Output = Result<(), SdkError>> + Send;
}
