//! The network seam between the owner and the SDK.
//!
//! A [`Net`] brings up one [`Host`] per running address. [`SdkNet`] is the real one; the
//! runtime tests script the same traits. A network may keep the key rotations too, through
//! [`Rotations`].

mod rotation;
mod sdk;
#[cfg(test)]
pub(in crate::runtime) mod trace;

pub use crate::core::rotation::{Progress, RotationId};
pub use rotation::{KeyGroup, Rotation, Rotations, ViewChanges};
pub use sdk::{Directory, SdkHost, SdkNet};

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use shaar::identity::Identity;
use shaar::{
    AccessError, AllowList, ControlError, PeerKey, RotatorError, SdkError, ServingState,
    VerifiedRotation,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};

use crate::core::proto::Dialer;
use crate::core::state::AddressId;

/// Refused unknown keys with the time of each, and how many found the log full.
pub(crate) type Refusals = (Vec<(PeerKey, u64)>, u64);

/// The byte stream of one session, dialed or admitted.
pub trait Wire: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Wire for T {}

/// Most streams of one key of one address that wait for the owner: one, and the redial that
/// replaces it.
const WAITING_PER_KEY: u8 = 2;

/// How many streams of each key wait. A lock, held for one lookup: hosts deliver from any
/// thread. At most as many entries as streams wait.
type Waiting = Arc<Mutex<HashMap<PeerKey, u8>>>;

/// One of the places of a key among the waiting streams; dropping it frees it.
pub struct Queued {
    waiting: Waiting,
    peer: PeerKey,
}

impl Queued {
    fn take(waiting: &Waiting, peer: PeerKey) -> Option<Self> {
        let mut counts = waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(peer).or_default();
        if *count >= WAITING_PER_KEY {
            return None;
        }
        *count += 1;
        Some(Self {
            waiting: Arc::clone(waiting),
            peer,
        })
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        let mut counts = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.peer);
            }
        }
    }
}

/// One admitted stream on its way to the owner.
pub struct Inbound<S> {
    /// The address that admitted it.
    pub address: AddressId,
    /// The key the dialer proved.
    pub peer: PeerKey,
    /// The stream.
    pub stream: S,
    /// Its place in the queue, freed when the owner takes it.
    pub queued: Option<Queued>,
}

/// Where one host hands over the streams it admits.
pub struct Inbox<S> {
    address: AddressId,
    sender: mpsc::Sender<Inbound<S>>,
    waiting: Waiting,
}

impl<S> Inbox<S> {
    /// The inbox of the host of `address`.
    pub fn new(address: AddressId, sender: mpsc::Sender<Inbound<S>>) -> Self {
        Self {
            address,
            sender,
            waiting: Waiting::default(),
        }
    }

    /// Hands one stream over without waiting. It is dropped when the channel is full or
    /// closed, or when `WAITING_PER_KEY` streams of the key wait already.
    pub fn deliver(&self, peer: PeerKey, stream: S) {
        let Some(queued) = Queued::take(&self.waiting, peer) else {
            return;
        };
        let _ = self.sender.try_send(Inbound {
            address: self.address,
            peer,
            stream,
            queued: Some(queued),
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
    /// before the others, most wanted first; empty names none. With `router_mapping` the host
    /// asks the home router to open its port.
    ///
    /// cancel-safe: NO: a dropped call asks what it started to stop and waits for nothing.
    fn start(
        &self,
        identity: Identity,
        allow: AllowList,
        places: Vec<PeerKey>,
        start_paused: bool,
        router_mapping: bool,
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
    /// Drains the bounded SDK log and overflow since the previous drain.
    fn refusals(&self) -> Refusals {
        (Vec::new(), 0)
    }

    /// Admits `key` from now on; a key already admitted is kept.
    fn allow(&self, key: PeerKey) -> Result<(), AccessError>;

    /// Refuses `key` from now on and closes every live stream it dialed to this host. The
    /// streams this host dialed to it stay until [`Dialer::release`].
    fn remove(&self, key: PeerKey) -> Result<(), AccessError>;

    /// A watch of the serving state; it changes also when the host ends on its own.
    fn status(&self) -> watch::Receiver<ServingState>;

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

    /// Return the last batch with the join outcome. Hosts with live observers
    /// must override this to drain only after their producers have stopped.
    fn join_observed(self) -> impl Future<Output = (Result<(), SdkError>, Refusals)> + Send
    where
        Self: Sized,
    {
        async move { (self.join().await, Default::default()) }
    }

    /// Stops and waits for everything the host started; all of its streams end.
    ///
    /// cancel-safe: NO: a dropped call drops the host, see above.
    fn join(self) -> impl Future<Output = Result<(), SdkError>> + Send;
}

#[cfg(test)]
mod tests {
    use shaar::identity::Identity;

    use super::*;

    #[test]
    fn one_key_leaves_room_in_the_queue_for_another() {
        let key = |seed| PeerKey::of(&Identity::from_seed([seed; 32]));
        let (sender, mut inbound) = mpsc::channel(8);
        let inbox = Inbox::new(AddressId::new(1), sender);
        for number in 0..16 {
            inbox.deliver(key(1), number);
        }
        inbox.deliver(key(2), 100);
        let mut taken = || inbound.try_recv().ok().map(|found| found.stream);
        let waiting = [taken(), taken(), taken(), taken()];
        assert_eq!(waiting, [Some(0), Some(1), Some(100), None]);
        // What was taken holds no place any more.
        inbox.deliver(key(1), 200);
        assert_eq!(taken(), Some(200));
    }
}
