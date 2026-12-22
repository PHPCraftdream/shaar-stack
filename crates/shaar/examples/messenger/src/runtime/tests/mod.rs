//! The fixtures of the runtime tests, and the behavior of the network seam: each case runs on
//! the SDK's loopback network and on the scripted one.

mod scripted;

use std::future::Future;
use std::time::Duration;

use shaar::identity::Identity;
use shaar::network::{ForwardError, NetworkError};
use shaar::startup::facade::PeerError;
use shaar::{AccessError, AddressError, AllowList, ControlError, PeerKey, SdkError, ServingState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::core::proto::Dialer;
use crate::core::state::AddressId;
use crate::runtime::net::{Directory, Host, Inbound, Inbox, Net, SdkNet, Wire};

const WAIT: Duration = Duration::from_secs(20);
/// Room of an inbound channel unless a case needs another.
const QUEUE: usize = 8;

/// Server keys are distinct per case: the SDK leases a key process-wide.
fn identity(case: u8, index: u8) -> Identity {
    let mut seed = [case; 32];
    seed[..4].copy_from_slice(b"mNet");
    seed[4] = case;
    seed[5] = index;
    Identity::from_seed(seed)
}

fn key(case: u8, index: u8) -> PeerKey {
    PeerKey::of(&identity(case, index))
}

async fn within<T>(step: impl Future<Output = T>) -> T {
    timeout(WAIT, step).await.expect("the step ends in time")
}

/// One started host with its inbound channel.
struct Node<N: Net> {
    key: PeerKey,
    address: AddressId,
    host: N::Host,
    inbound: mpsc::Receiver<Inbound<N::Stream>>,
    sender: mpsc::Sender<Inbound<N::Stream>>,
}

async fn start<N: Net>(net: &N, case: u8, index: u8, allow: &[PeerKey]) -> Node<N> {
    launch(net, case, index, allow, false, QUEUE).await
}

async fn launch<N: Net>(
    net: &N,
    case: u8,
    index: u8,
    allow: &[PeerKey],
    start_paused: bool,
    queue: usize,
) -> Node<N> {
    let address = AddressId::new(u64::from(index));
    let (sender, inbound) = mpsc::channel(queue);
    let allow = AllowList::new(allow.iter().copied()).expect("the test list is valid");
    let inbox = Inbox::new(address, sender.clone());
    let host = within(net.start(identity(case, index), allow, start_paused, inbox))
        .await
        .expect("the host starts");
    Node {
        key: key(case, index),
        address,
        host,
        inbound,
        sender,
    }
}

impl<N: Net> Node<N> {
    async fn dial(&self, key: PeerKey) -> N::Stream {
        within(self.host.open(key))
            .await
            .expect("the open succeeds")
    }

    /// The open is denied; the key is then released, as a walk releases a failed one.
    async fn refused(&self, key: PeerKey) {
        match within(self.host.open(key)).await {
            Ok(_) => panic!("a refused key was admitted"),
            Err(error) => assert!(
                matches!(
                    error,
                    SdkError::Network(NetworkError::AccessDenied)
                        | SdkError::Forward(ForwardError::AccessDenied)
                ),
                "{error}"
            ),
        }
        self.release(key).await;
    }

    async fn release(&self, key: PeerKey) {
        within(self.host.release(key))
            .await
            .expect("the release succeeds");
    }

    async fn admitted(&mut self) -> Inbound<N::Stream> {
        within(self.inbound.recv())
            .await
            .expect("the inbound channel is open")
    }

    async fn join(self) {
        within(self.host.join()).await.expect("the host joins");
    }
}

/// Exact bytes both ways.
async fn exchange<S: Wire>(dialed: &mut S, admitted: &mut S) {
    within(async {
        let mut got = [0; 4];
        dialed.write_all(b"ping").await.expect("the dialer writes");
        dialed.flush().await.expect("the dialer flushes");
        admitted.read_exact(&mut got).await.expect("the host reads");
        assert_eq!(&got, b"ping");
        admitted.write_all(b"pong").await.expect("the host writes");
        admitted.flush().await.expect("the host flushes");
        dialed.read_exact(&mut got).await.expect("the dialer reads");
        assert_eq!(&got, b"pong");
    })
    .await;
}

/// The stream yields no further byte.
async fn ended<S: Wire>(stream: &mut S) {
    let mut byte = [0; 1];
    let read = within(stream.read(&mut byte)).await;
    assert!(
        !matches!(read, Ok(count) if count > 0),
        "the stream is still live"
    );
}

/// An open whose stream the far side drops: it fails or ends without a byte.
async fn dropped<S: Wire>(opened: Result<S, SdkError>) {
    if let Ok(mut stream) = opened {
        ended(&mut stream).await;
    }
}

async fn hosts_exchange_bytes_both_ways<N: Net>(net: N) {
    let mut a = start(&net, 1, 1, &[key(1, 2)]).await;
    let mut b = start(&net, 1, 2, &[key(1, 1)]).await;
    let status = a.host.status();
    assert_eq!(*status.borrow(), ServingState::Serving);

    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    assert_eq!(inbound.peer, a.key);
    assert_eq!(inbound.address, b.address);
    exchange(&mut dialed, &mut inbound.stream).await;

    let mut back = b.dial(a.key).await;
    let mut inbound_back = a.admitted().await;
    assert_eq!(inbound_back.peer, b.key);
    assert_eq!(inbound_back.address, a.address);
    exchange(&mut back, &mut inbound_back.stream).await;

    a.join().await;
    b.join().await;
}

async fn a_key_is_refused_until_it_is_allowed<N: Net>(net: N) {
    let a = start(&net, 2, 1, &[]).await;
    let mut b = start(&net, 2, 2, &[]).await;
    a.refused(b.key).await;
    assert!(b.inbound.try_recv().is_err(), "nothing was handed over");

    b.host.allow(a.key).expect("the key is allowed");
    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    assert_eq!(inbound.peer, a.key);
    exchange(&mut dialed, &mut inbound.stream).await;

    a.join().await;
    b.join().await;
}

async fn remove_closes_the_live_stream_until_the_key_is_allowed_again<N: Net>(net: N) {
    let a = start(&net, 3, 1, &[]).await;
    let mut b = start(&net, 3, 2, &[a.key]).await;
    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    exchange(&mut dialed, &mut inbound.stream).await;

    b.host.remove(a.key).expect("the key is removed");
    ended(&mut dialed).await;
    ended(&mut inbound.stream).await;
    b.host.remove(a.key).expect("a repeated removal succeeds");
    a.release(b.key).await;
    a.refused(b.key).await;

    b.host.allow(a.key).expect("the key is allowed again");
    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    exchange(&mut dialed, &mut inbound.stream).await;

    a.join().await;
    b.join().await;
}

async fn release_cuts_only_its_key<N: Net>(net: N) {
    let a = start(&net, 4, 1, &[]).await;
    let mut b = start(&net, 4, 2, &[a.key]).await;
    let mut c = start(&net, 4, 3, &[a.key]).await;
    let mut to_b = a.dial(b.key).await;
    let mut at_b = b.admitted().await;
    let mut to_c = a.dial(c.key).await;
    let mut at_c = c.admitted().await;
    exchange(&mut to_b, &mut at_b.stream).await;
    exchange(&mut to_c, &mut at_c.stream).await;

    a.release(b.key).await;
    ended(&mut to_b).await;
    ended(&mut at_b.stream).await;
    exchange(&mut to_c, &mut at_c.stream).await;

    // A key with nothing left is released again without effect.
    a.release(b.key).await;
    let mut again = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    exchange(&mut again, &mut inbound.stream).await;

    a.join().await;
    b.join().await;
    c.join().await;
}

async fn a_full_or_closed_inbound_channel_drops_the_stream<N: Net>(net: N) {
    let a = start(&net, 5, 1, &[]).await;
    let mut b = launch(&net, 5, 2, &[a.key], false, 1).await;
    let mut first = a.dial(b.key).await;
    // Taken and put back, so the one place is known to be full.
    let held = b.admitted().await;
    assert!(b.sender.try_send(held).is_ok());
    dropped(within(a.host.open(b.key)).await).await;
    let mut held = b.admitted().await;
    assert!(b.inbound.try_recv().is_err(), "the second stream is gone");
    exchange(&mut first, &mut held.stream).await;

    b.inbound.close();
    dropped(within(a.host.open(b.key)).await).await;
    exchange(&mut first, &mut held.stream).await;

    a.join().await;
    b.join().await;
}

async fn pause_closes_admission_and_resume_reopens_it<N: Net>(net: N) {
    let a = start(&net, 6, 1, &[]).await;
    let c = start(&net, 6, 3, &[]).await;
    let mut b = start(&net, 6, 2, &[a.key, c.key]).await;
    let mut live = c.dial(b.key).await;
    let mut inbound = b.admitted().await;
    let status = b.host.status();

    within(b.host.pause()).await.expect("the pause");
    assert_eq!(*status.borrow(), ServingState::Paused);
    a.refused(b.key).await;
    exchange(&mut live, &mut inbound.stream).await;
    // A session that is already up still opens streams.
    let mut more = c.dial(b.key).await;
    let mut admitted = b.admitted().await;
    exchange(&mut more, &mut admitted.stream).await;

    within(b.host.resume()).await.expect("the resume");
    assert_eq!(*status.borrow(), ServingState::Serving);
    let mut dialed = a.dial(b.key).await;
    let mut resumed = b.admitted().await;
    exchange(&mut dialed, &mut resumed.stream).await;

    a.join().await;
    c.join().await;
    b.join().await;
}

async fn a_start_paused_host_admits_nobody_until_resumed<N: Net>(net: N) {
    let a = start(&net, 7, 1, &[]).await;
    let mut b = launch(&net, 7, 2, &[a.key], true, QUEUE).await;
    let status = b.host.status();
    assert_eq!(*status.borrow(), ServingState::Paused);
    a.refused(b.key).await;

    within(b.host.resume()).await.expect("the resume");
    assert_eq!(*status.borrow(), ServingState::Serving);
    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    exchange(&mut dialed, &mut inbound.stream).await;

    a.join().await;
    b.join().await;
}

async fn a_stop_with_open_streams_ends_them_and_join_follows<N: Net>(net: N) {
    let mut a = start(&net, 8, 1, &[key(8, 2)]).await;
    let mut b = start(&net, 8, 2, &[key(8, 1)]).await;
    let mut to_b = a.dial(b.key).await;
    let mut at_b = b.admitted().await;
    let mut to_a = b.dial(a.key).await;
    let mut at_a = a.admitted().await;
    exchange(&mut to_b, &mut at_b.stream).await;
    exchange(&mut to_a, &mut at_a.stream).await;
    let status = b.host.status();

    b.host.request_stop();
    b.host.request_stop();
    ended(&mut to_b).await;
    ended(&mut at_b.stream).await;
    assert!(matches!(
        within(b.host.open(a.key)).await,
        Err(SdkError::Closed)
    ));
    assert_eq!(b.host.allow(a.key), Err(AccessError::Closed));
    assert_eq!(b.host.remove(a.key), Err(AccessError::Closed));
    assert_eq!(within(b.host.pause()).await, Err(ControlError::Closed));
    assert_eq!(within(b.host.resume()).await, Err(ControlError::Closed));
    b.release(key(8, 9)).await;

    b.join().await;
    assert_eq!(*status.borrow(), ServingState::Stopped);
    ended(&mut to_a).await;
    ended(&mut at_a.stream).await;
    a.join().await;
}

async fn join_alone_stops_the_host_and_frees_its_key<N: Net>(net: N) {
    let a = start(&net, 9, 1, &[]).await;
    let (sender, _inbound) = mpsc::channel(1);
    let inbox = Inbox::new(a.address, sender);
    let second = within(net.start(identity(9, 1), AllowList::empty(), false, inbox)).await;
    assert!(matches!(
        second,
        Err(SdkError::Address(AddressError::KeyInUse))
    ));
    let status = a.host.status();

    a.join().await;
    assert_eq!(*status.borrow(), ServingState::Stopped);
    start(&net, 9, 1, &[]).await.join().await;
}

async fn a_host_dropped_without_join_stops_on_its_own<N: Net>(net: N) {
    let a = start(&net, 10, 1, &[]).await;
    let mut b = start(&net, 10, 2, &[a.key]).await;
    let mut dialed = a.dial(b.key).await;
    let mut inbound = b.admitted().await;
    exchange(&mut dialed, &mut inbound.stream).await;
    let mut status = a.host.status();

    drop(a.host);
    ended(&mut inbound.stream).await;
    ended(&mut dialed).await;
    within(status.wait_for(|state| *state == ServingState::Stopped))
        .await
        .expect("the host reports its end");
    b.join().await;
}

async fn a_host_admits_key_capacity_keys_and_no_more<N: Net>(net: N) {
    let limit = net.key_capacity();
    let a = start(&net, 11, 1, &[]).await;
    let numbered = |index: usize| {
        let mut seed = [0x4b; 32];
        seed[..8].copy_from_slice(&(index as u64).to_le_bytes());
        PeerKey::of(&Identity::from_seed(seed))
    };
    for index in 0..limit {
        a.host.allow(numbered(index)).expect("within the capacity");
    }
    assert_eq!(
        a.host.allow(numbered(limit)),
        Err(AccessError::KeyLimit { limit })
    );
    a.host.allow(numbered(0)).expect("a present key is kept");
    a.host.remove(numbered(0)).expect("the key is removed");
    a.host
        .allow(numbered(limit))
        .expect("the freed place is used");
    a.join().await;
}

async fn a_key_without_an_address_is_not_found<N: Net>(net: N) {
    let a = start(&net, 12, 1, &[]).await;
    let unknown = key(12, 9);
    assert!(matches!(
        within(a.host.open(unknown)).await,
        Err(SdkError::Peer(PeerError::NotFound))
    ));
    a.release(unknown).await;
    a.join().await;
}

macro_rules! on_both_nets {
    ($($case:ident),+ $(,)?) => {
        mod over_loopback {
            $(
                #[tokio::test]
                async fn $case() {
                    let net = super::SdkNet::direct(super::Directory::default());
                    super::$case(net).await;
                }
            )+
        }

        mod over_script {
            $(
                #[tokio::test]
                async fn $case() {
                    super::$case(super::scripted::ScriptNet::default()).await;
                }
            )+
        }
    };
}

on_both_nets!(
    hosts_exchange_bytes_both_ways,
    a_key_is_refused_until_it_is_allowed,
    remove_closes_the_live_stream_until_the_key_is_allowed_again,
    release_cuts_only_its_key,
    a_full_or_closed_inbound_channel_drops_the_stream,
    pause_closes_admission_and_resume_reopens_it,
    a_start_paused_host_admits_nobody_until_resumed,
    a_stop_with_open_streams_ends_them_and_join_follows,
    join_alone_stops_the_host_and_frees_its_key,
    a_host_dropped_without_join_stops_on_its_own,
    a_host_admits_key_capacity_keys_and_no_more,
    a_key_without_an_address_is_not_found,
);

#[test]
fn the_key_capacity_follows_the_network_shape() {
    assert_eq!(SdkNet::public().key_capacity(), 16);
    assert_eq!(SdkNet::direct(Directory::default()).key_capacity(), 256);
}
