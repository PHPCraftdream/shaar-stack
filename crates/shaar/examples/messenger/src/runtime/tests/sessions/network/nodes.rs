//! The nodes of two custom networks on loopback: one Mainline node that keeps what is put to
//! it, and for each side an Yggdrasil node of its own for its Servers to peer with.

use std::collections::{HashMap, HashSet};
use std::net::TcpListener;

use n0_mainline::{Id, MutableItem};
use serde_bencode::value::Value;
use shaar::{NetworkSpec, PeerKey};
use shaar_ygg::{YggConfig, YggError, YggTransport};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::super::super::within;
use crate::runtime::net::SdkNet;

const MAX_PACKET: usize = 2048;
const NODE_ID: [u8; 20] = [0x41; 20];
const TOKEN: &[u8] = b"ok";

type Fields = HashMap<Vec<u8>, Value>;
/// The `k`, `sig`, `seq` and `v` of each record, as they were put.
type Records = HashMap<Id, [(&'static [u8], Value); 4]>;

pub(super) struct Nodes {
    bootstrap: String,
    /// The keys that have a record.
    published: watch::Receiver<HashSet<[u8; 32]>>,
    mainline: JoinHandle<()>,
    /// Not peered with each other, each with its port.
    transits: [(YggTransport, u16); 2],
}

impl Nodes {
    pub(super) async fn start() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("a free port");
        let bootstrap = socket.local_addr().expect("a bound socket");
        let (keys, published) = watch::channel(HashSet::new());
        let mainline = tokio::spawn(serve(socket, keys));
        let transits = [transit(0).await, transit(1).await];
        Self {
            bootstrap: bootstrap.to_string(),
            published,
            mainline,
            transits,
        }
    }

    /// The network of side 0 or 1.
    pub(super) fn net(&self, side: usize) -> SdkNet {
        let (_, port) = &self.transits[side];
        SdkNet::custom(NetworkSpec {
            bootstrap: vec![self.bootstrap.clone()],
            ygg_peers: vec![format!("tcp://127.0.0.1:{port}")],
            relay: None,
        })
    }

    /// Waits until the record of `key` can be looked up.
    pub(super) async fn published(&self, key: PeerKey) {
        let mut published = self.published.clone();
        within(published.wait_for(|keys| keys.contains(key.as_bytes())))
            .await
            .expect("the Mainline node runs");
    }

    pub(super) async fn close(self) {
        self.mainline.abort();
        for (transit, _) in self.transits {
            within(transit.close()).await.expect("the transit closes");
        }
    }
}

async fn transit(side: u8) -> (YggTransport, u16) {
    let mut seed = [0x5a; 32];
    seed[..4].copy_from_slice(b"msgT");
    seed[4] = side;
    // The reserved port can be taken before the node listens on it.
    for _ in 0..50 {
        let reservation = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let port = reservation.local_addr().expect("a bound port").port();
        drop(reservation);
        let config = YggConfig {
            seed,
            listen: vec![format!("tcp://127.0.0.1:{port}")],
            peers: Vec::new(),
            allowed_public_keys: Vec::new(),
            group_password: None,
        };
        match within(YggTransport::start(config)).await {
            Ok(transit) => return (transit, port),
            Err(YggError::Start { .. }) => {}
            Err(error) => panic!("the loopback transit failed: {error}"),
        }
    }
    panic!("no port for the loopback transit");
}

/// Answers queries until it is aborted.
async fn serve(socket: UdpSocket, published: watch::Sender<HashSet<[u8; 32]>>) {
    let mut records = Records::new();
    let mut packet = [0; MAX_PACKET];
    loop {
        // On Windows, a reply to a socket that has gone fails a later receive.
        let Ok((length, source)) = socket.recv_from(&mut packet).await else {
            continue;
        };
        if let Some(reply) = answer(&packet[..length], &mut records, &published) {
            // A lost reply is asked for again.
            let _ = socket.send_to(&reply, source).await;
        }
    }
}

fn answer(
    packet: &[u8],
    records: &mut Records,
    published: &watch::Sender<HashSet<[u8; 32]>>,
) -> Option<Vec<u8>> {
    let Value::Dict(query) = serde_bencode::from_bytes::<Value>(packet).ok()? else {
        return None;
    };
    if bytes(&query, b"y")? != b"q" {
        return None;
    }
    let Value::Dict(arguments) = query.get(b"a".as_slice())? else {
        return None;
    };
    let mut reply = vec![(b"id".as_slice(), Value::Bytes(NODE_ID.to_vec()))];
    match bytes(&query, b"q")? {
        b"get" => {
            reply.push((b"token", Value::Bytes(TOKEN.to_vec())));
            let target = <[u8; 20]>::try_from(bytes(arguments, b"target")?).ok()?;
            if let Some(record) = records.get(&Id::from(target)) {
                reply.extend(record.iter().cloned());
            }
        }
        b"put" => {
            let key = <[u8; 32]>::try_from(bytes(arguments, b"k")?).ok()?;
            let field = |name: &'static [u8]| {
                let value = arguments.get(name)?;
                Some((name, value.clone()))
            };
            let record = [field(b"k")?, field(b"sig")?, field(b"seq")?, field(b"v")?];
            records.insert(MutableItem::target_from_key(&key, None), record);
            published.send_modify(|keys| {
                keys.insert(key);
            });
        }
        b"find_node" => reply.push((b"nodes", Value::Bytes(Vec::new()))),
        b"ping" => {}
        _ => return None,
    }
    let message = dict([
        (b"r".as_slice(), dict(reply)),
        (b"t", Value::Bytes(bytes(&query, b"t")?.to_vec())),
        (b"y", Value::Bytes(b"r".to_vec())),
    ]);
    serde_bencode::to_bytes(&message).ok()
}

fn bytes<'a>(fields: &'a Fields, name: &[u8]) -> Option<&'a [u8]> {
    match fields.get(name)? {
        Value::Bytes(bytes) => Some(bytes),
        _ => None,
    }
}

fn dict(entries: impl IntoIterator<Item = (&'static [u8], Value)>) -> Value {
    Value::Dict(
        entries
            .into_iter()
            .map(|(name, value)| (name.to_vec(), value))
            .collect(),
    )
}
