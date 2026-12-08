// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub(crate) const MAX_PACKET: usize = 2048;
const NODE_ID: [u8; 20] = [0x41; 20];
const TOKEN: &[u8] = b"ok";
type Value = serde_bencode::value::Value;

fn dict(entries: impl IntoIterator<Item = (&'static [u8], Value)>) -> Value {
    Value::Dict(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_vec(), value))
            .collect::<HashMap<_, _>>(),
    )
}

fn field<'a>(value: &'a Value, name: &[u8]) -> Option<&'a Value> {
    let Value::Dict(fields) = value else {
        return None;
    };
    fields.get(name)
}

fn bytes_field<'a>(value: &'a Value, name: &[u8]) -> Option<&'a [u8]> {
    match field(value, name)? {
        Value::Bytes(bytes) => Some(bytes),
        _ => None,
    }
}

fn integer_field(value: &Value, name: &[u8]) -> Option<i64> {
    match field(value, name)? {
        Value::Int(number) => Some(*number),
        _ => None,
    }
}

fn encode(value: &Value) -> Vec<u8> {
    let packet = serde_bencode::to_bytes(value).expect("encode bounded KRPC value");
    assert!(packet.len() <= MAX_PACKET, "bounded KRPC reply");
    packet
}

// cfg(test)-only fixture shared by native runtime and startup role regressions; `capture_get`/`reply_get` are crate-visible for startup observation and the denial case.
pub(crate) struct LoopbackPeer {
    socket: UdpSocket,
    pub(crate) address: SocketAddr,
    pending_puts: Vec<(SocketAddr, Vec<u8>)>,
    namespace_sources: bool,
    report_observed: bool,
}

pub(super) fn source_allowed(ip: std::net::IpAddr, namespace: bool) -> bool {
    ip.is_loopback()
        || (namespace
            && matches!(ip, std::net::IpAddr::V4(ip)
            if matches!(ip.octets(), [203, 0, 113, 1 | 2 | 10])))
}

impl LoopbackPeer {
    /// cancel-safe: NO — terminal fixture cancellation may interrupt an ACK; caller aborts and joins.
    #[allow(dead_code)] // Called by the separate real-process integration test crate.
    pub(crate) async fn serve_composed(
        self,
        record: tokio::sync::watch::Receiver<Option<std::sync::Arc<CapturedPut>>>,
        publications: tokio::sync::mpsc::Sender<std::sync::Arc<CapturedPut>>,
        mut service_get: Option<tokio::sync::oneshot::Sender<()>>,
    ) {
        loop {
            let mut packet = [0; MAX_PACKET];
            let (length, source) = self
                .socket
                .recv_from(&mut packet)
                .await
                .expect("owned KRPC receive");
            assert!(
                source_allowed(source.ip(), self.namespace_sources),
                "owned fixture query source"
            );
            let parsed: Value = serde_bencode::from_bytes(&packet[..length]).expect("bounded KRPC");
            assert_eq!(bytes_field(&parsed, b"y"), Some(b"q".as_slice()));
            let transaction = bytes_field(&parsed, b"t").expect("transaction");
            let arguments = field(&parsed, b"a").expect("query arguments");
            let reply = match bytes_field(&parsed, b"q").expect("method") {
                b"put" => {
                    let captured = std::sync::Arc::new(CapturedPut::from_arguments(arguments));
                    let _ = captured.signed_packet();
                    publications
                        .try_send(captured)
                        .expect("bounded publication observation capacity");
                    response(transaction, ReplyKind::PutAcknowledgement)
                }
                b"get" => {
                    // Copy the Arc out: no watch guard survives socket I/O.
                    let current = record.borrow().clone();
                    let current = current.filter(|item| {
                        let key: [u8; 32] =
                            item.key.as_slice().try_into().expect("captured key length");
                        let target = n0_mainline::MutableItem::target_from_key(&key, None);
                        bytes_field(arguments, b"target")
                            .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok())
                            .map(n0_mainline::Id::from)
                            == Some(target)
                    });
                    match current {
                        Some(item) => {
                            eprintln!("composed KRPC GET served: sequence={}", item.sequence);
                            if let Some(observed) = service_get.take() {
                                // The parent may have cancelled; this single notification is best effort.
                                let _ = observed.send(());
                            }
                            dict([
                                (
                                    b"r".as_slice(),
                                    dict([
                                        (b"id".as_slice(), Value::Bytes(NODE_ID.to_vec())),
                                        (b"token".as_slice(), Value::Bytes(TOKEN.to_vec())),
                                        (b"k".as_slice(), Value::Bytes(item.key.clone())),
                                        (b"sig".as_slice(), Value::Bytes(item.signature.clone())),
                                        (b"seq".as_slice(), Value::Int(item.sequence)),
                                        (b"v".as_slice(), Value::Bytes(item.value.clone())),
                                    ]),
                                ),
                                (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
                                (b"y".as_slice(), Value::Bytes(b"r".to_vec())),
                            ])
                        }
                        None => response(transaction, ReplyKind::Get),
                    }
                }
                b"find_node" => response(transaction, ReplyKind::FindNode),
                b"ping" => response(transaction, ReplyKind::Ping),
                other => panic!("unexpected composed KRPC method: {other:?}"),
            };
            self.reply(source, reply).await;
        }
    }

    pub(crate) async fn bind() -> Self {
        Self::bind_at("127.0.0.1:0", false).await
    }

    #[allow(dead_code)] // Used only by the explicitly ignored namespace integration helper.
    pub(crate) async fn bind_namespace() -> Self {
        Self::bind_at("203.0.113.10:0", true).await
    }

    async fn bind_at(address: &str, namespace_sources: bool) -> Self {
        let socket = UdpSocket::bind(address)
            .await
            .expect("bind owned fixture peer");
        let address = socket.local_addr().expect("peer local address");
        Self {
            socket,
            address,
            pending_puts: Vec::new(),
            namespace_sources,
            report_observed: false,
        }
    }

    /// Opt-in: every KRPC reply then carries the BEP 42 `ip` vote of the observed requester, like a real Mainline node; no current caller chains it.
    #[allow(dead_code)] // Opt-in for the future vote cases; current cases keep the default.
    pub(crate) fn report_observed(mut self, enabled: bool) -> Self {
        self.report_observed = enabled;
        self
    }

    /// One owned KRPC reply: the option stamps the BEP 42 requester vote before the unchanged encoder, with the same bound/expect semantics as the direct sends.
    async fn reply(&self, source: SocketAddr, mut reply: Value) {
        if self.report_observed
            && let Some(vote) = observed_vote(source)
        {
            let Value::Dict(fields) = &mut reply else {
                panic!("KRPC replies are dictionaries");
            };
            fields.insert(b"ip".to_vec(), vote);
        }
        let packet = encode(&reply);
        self.socket
            .send_to(&packet, source)
            .await
            .expect("owned KRPC response");
    }

    /// cancel-safe: NO — cancellation may interrupt an ancillary ACK; retain or terminate the waiter.
    pub(crate) async fn capture_get(&mut self, target: n0_mainline::Id) -> (SocketAddr, Vec<u8>) {
        loop {
            let mut packet = [0; MAX_PACKET];
            let (length, source) = self
                .socket
                .recv_from(&mut packet)
                .await
                .expect("receive query");
            let parsed: Value = serde_bencode::from_bytes(&packet[..length]).expect("bounded KRPC");
            assert_eq!(bytes_field(&parsed, b"y"), Some(b"q".as_slice()));
            let transaction = bytes_field(&parsed, b"t").expect("transaction id");
            let query = bytes_field(&parsed, b"q").expect("method");
            if query == b"get" {
                let arguments = field(&parsed, b"a").expect("GET arguments");
                let raw = bytes_field(arguments, b"target").expect("GET target");
                let actual =
                    n0_mainline::Id::from(<[u8; 20]>::try_from(raw).expect("target length"));
                if actual == target {
                    return (source, transaction.to_vec());
                }
            }
            let kind = match query {
                b"get" => ReplyKind::Get,
                b"find_node" => ReplyKind::FindNode,
                b"ping" => ReplyKind::Ping,
                b"put" => {
                    // Publication retries can already be queued when the initial ACK is sent.
                    let captured =
                        CapturedPut::from_arguments(field(&parsed, b"a").expect("PUT arguments"));
                    let _ = captured.signed_packet();
                    eprintln!(
                        "KRPC PUT acknowledged while resolving: sequence={}",
                        captured.sequence
                    );
                    ReplyKind::PutAcknowledgement
                }
                other => panic!("unexpected method while resolving: {other:?}"),
            };
            self.reply(source, response(transaction, kind)).await;
        }
    }

    pub(crate) async fn reply_empty_get(&self, source: SocketAddr, transaction: &[u8]) {
        self.reply(source, response(transaction, ReplyKind::Get))
            .await;
    }

    /// GET response with top-level BEP 42 `ip` field (6 bytes, port 6881) when `vote` is `Some`.
    #[allow(dead_code)] // Used by the owner seam tests; the composed #[path] inclusion does not call it.
    pub(crate) async fn reply_get_vote(
        &self,
        source: SocketAddr,
        transaction: &[u8],
        vote: Option<std::net::Ipv4Addr>,
    ) {
        let mut top = vec![
            (b"r".as_slice(), response_dict()),
            (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
            (b"y".as_slice(), Value::Bytes(b"r".to_vec())),
        ];
        if let Some(vote) = vote {
            let mut ip = Vec::with_capacity(6);
            ip.extend_from_slice(&vote.octets());
            ip.extend_from_slice(&6881_u16.to_be_bytes());
            top.push((b"ip".as_slice(), Value::Bytes(ip)));
        }
        let packet = encode(&dict(top));
        self.socket
            .send_to(&packet, source)
            .await
            .expect("voting GET response");
    }

    pub(crate) async fn reply_get(
        &self,
        source: SocketAddr,
        transaction: &[u8],
        item: &n0_mainline::MutableItem,
    ) {
        let fields = vec![
            (b"id".as_slice(), Value::Bytes(NODE_ID.to_vec())),
            (b"token".as_slice(), Value::Bytes(TOKEN.to_vec())),
            (b"k".as_slice(), Value::Bytes(item.key().to_vec())),
            (b"sig".as_slice(), Value::Bytes(item.signature().to_vec())),
            (b"seq".as_slice(), Value::Int(item.seq())),
            (b"v".as_slice(), Value::Bytes(item.value().to_vec())),
        ];
        self.reply(
            source,
            dict([
                (b"r".as_slice(), dict(fields)),
                (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
                (b"y".as_slice(), Value::Bytes(b"r".to_vec())),
            ]),
        )
        .await;
    }

    pub(crate) async fn serve_record(&mut self, item: &n0_mainline::MutableItem) {
        let target = n0_mainline::MutableItem::target_from_key(item.key(), None);
        loop {
            let (source, transaction) = self.capture_get(target).await;
            self.reply_get(source, &transaction, item).await;
        }
    }

    /// 26-byte compact node info (BEP 5 `nodes`): 20-byte id + IPv4 + port.
    fn compact_node(id: [u8; 20], address: &SocketAddr) -> Vec<u8> {
        let SocketAddr::V4(v4) = address else {
            panic!("IPv4 referral peer");
        };
        let mut node = Vec::with_capacity(26);
        node.extend_from_slice(&id);
        node.extend_from_slice(&v4.ip().octets());
        node.extend_from_slice(&v4.port().to_be_bytes());
        node
    }

    /// GET response carrying `r={id, token, nodes}` — the referral shape.
    fn referral_reply(id: [u8; 20], node: &[u8], transaction: &[u8]) -> Value {
        let fields = vec![
            (b"id".as_slice(), Value::Bytes(id.to_vec())),
            (b"token".as_slice(), Value::Bytes(TOKEN.to_vec())),
            (b"nodes".as_slice(), Value::Bytes(node.to_vec())),
        ];
        dict([
            (b"r".as_slice(), dict(fields)),
            (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
            (b"y".as_slice(), Value::Bytes(b"r".to_vec())),
        ])
    }

    /// Receives and parses one KRPC query (source, transaction, method, GET target).
    async fn recv_query(
        &mut self,
        context: &'static str,
    ) -> (SocketAddr, Vec<u8>, Vec<u8>, Option<n0_mainline::Id>) {
        let mut packet = [0; MAX_PACKET];
        let (length, source) = self.socket.recv_from(&mut packet).await.expect(context);
        let parsed: Value = serde_bencode::from_bytes(&packet[..length]).expect("bounded KRPC");
        assert_eq!(bytes_field(&parsed, b"y"), Some(b"q".as_slice()));
        let transaction = bytes_field(&parsed, b"t").expect("transaction id").to_vec();
        let method = bytes_field(&parsed, b"q").expect("KRPC method").to_vec();
        let target = field(&parsed, b"a")
            .and_then(|a| bytes_field(a, b"target"))
            .and_then(|bytes| <[u8; 20]>::try_from(bytes).ok())
            .map(n0_mainline::Id::from);
        (source, transaction, method, target)
    }

    /// Prompt reply for the non-GET KRPC methods; `None` = unexpected method.
    fn other_reply(method: &[u8], transaction: &[u8]) -> Option<Value> {
        let kind = match method {
            b"find_node" => ReplyKind::FindNode,
            b"ping" => ReplyKind::Ping,
            b"put" => ReplyKind::PutAcknowledgement,
            _ => return None,
        };
        Some(response(transaction, kind))
    }

    /// GET response carrying the signed record under `id` — valid-record shape.
    fn record_reply(id: [u8; 20], item: &n0_mainline::MutableItem, transaction: &[u8]) -> Value {
        let fields = vec![
            (b"id".as_slice(), Value::Bytes(id.to_vec())),
            (b"token".as_slice(), Value::Bytes(TOKEN.to_vec())),
            (b"k".as_slice(), Value::Bytes(item.key().to_vec())),
            (b"sig".as_slice(), Value::Bytes(item.signature().to_vec())),
            (b"seq".as_slice(), Value::Int(item.seq())),
            (b"v".as_slice(), Value::Bytes(item.value().to_vec())),
        ];
        dict([
            (b"r".as_slice(), dict(fields)),
            (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
            (b"y".as_slice(), Value::Bytes(b"r".to_vec())),
        ])
    }

    /// Parked-walk re-seed case: `nodes` referrals go only to the query's private shortlist;
    /// ONLY the responder `(id, source)` of an expected response enters the shared routing table.
    /// Target/method-aware single receive loop; EVERY datagram answered immediately.
    /// The referral reply uses its own id (`0x44`): the table refuses a same-IP node whose
    /// id equals a stored one, so reusing B's id `0x42` would keep B out of the table.
    pub(crate) async fn serve_target_aware_bootstrap(
        &mut self,
        record_target: n0_mainline::Id,
        synthetic_target: n0_mainline::Id,
        referral: SocketAddr,
        record_empty: tokio::sync::oneshot::Sender<()>,
        synthetic_served: tokio::sync::oneshot::Sender<()>,
    ) {
        let node = Self::compact_node([0x42; 20], &referral);
        // Each one-shot signal fires once; `take` moves the sender out exactly once.
        let (mut record_empty, mut synthetic_served) = (Some(record_empty), Some(synthetic_served));
        loop {
            let (source, transaction, method, target) = self.recv_query("bootstrap receive").await;
            let reply = match (method.as_slice(), target) {
                (b"get", Some(actual)) if actual == synthetic_target => {
                    Self::referral_reply([0x44; 20], &node, &transaction)
                }
                (b"get", _) => response(&transaction, ReplyKind::Get),
                _ => Self::other_reply(&method, &transaction).expect("bootstrap KRPC method"),
            };
            self.reply(source, reply).await;
            if let (b"get", Some(actual)) = (method.as_slice(), target) {
                if actual == record_target
                    && let Some(signal) = record_empty.take()
                {
                    let _ = signal.send(());
                }
                if actual == synthetic_target
                    && let Some(signal) = synthetic_served.take()
                {
                    let _ = signal.send(());
                }
            }
        }
    }

    /// With `referral` set it is peer B: a `synthetic_target` GET gets `nodes -> C`; B's
    /// response enters the ordinary shared routing table, C stays in the private shortlist.
    /// With `referral` `None` it is peer C: synthetic GETs answered empty; `record_target`
    /// GETs get the valid signed record. `gate_entered` fires once B has actually RECEIVED
    /// the first trigger GET; `hold_synthetic` then deterministically gates only that
    /// FIRST synthetic GET reply (a task-scheduling gate, no timed sleep). All other RPC
    /// replies are prompt — no 60s watcher; every other datagram is answered immediately.
    pub(crate) async fn serve_referral_holder(
        &mut self,
        item: &n0_mainline::MutableItem,
        synthetic_target: n0_mainline::Id,
        referral: Option<SocketAddr>,
        node_id: [u8; 20],
        mut gate_entered: Option<tokio::sync::oneshot::Sender<()>>,
        mut hold_synthetic: Option<tokio::sync::oneshot::Receiver<()>>,
    ) {
        let record_target = n0_mainline::MutableItem::target_from_key(item.key(), None);
        let c_node = referral.map(|peer| Self::compact_node([0x43; 20], &peer));
        loop {
            let (source, transaction, method, target) =
                self.recv_query("referral holder receive").await;
            let reply = match (method.as_slice(), target) {
                (b"get", Some(actual)) if actual == synthetic_target => {
                    // Deterministic gate (see `hold_synthetic`): only the FIRST trigger GET
                    // signals receipt, then waits. The signal proves the request reached B
                    // and B is holding its reply behind the gate.
                    if let Some(entered) = gate_entered.take() {
                        let _ = entered.send(());
                    }
                    if let Some(gate) = hold_synthetic.take() {
                        let _ = gate.await;
                    }
                    match &c_node {
                        Some(node) => Self::referral_reply([0x42; 20], node, &transaction),
                        None => response(&transaction, ReplyKind::Get),
                    }
                }
                (b"get", Some(actual)) if actual == record_target => {
                    Self::record_reply(node_id, item, &transaction)
                }
                (b"get", _) => response(&transaction, ReplyKind::Get),
                _ => Self::other_reply(&method, &transaction).expect("referred holder method"),
            };
            self.reply(source, reply).await;
        }
    }

    pub(crate) async fn serve_until_put(&mut self) -> CapturedPut {
        let captured = self.serve_puts(1).await;
        self.acknowledge_next().await;
        captured.into_iter().next().expect("one captured PUT")
    }

    pub(crate) async fn assert_no_put_for(&mut self, duration: std::time::Duration) {
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            let mut packet = [0; MAX_PACKET];
            match tokio::time::timeout_at(deadline, self.socket.recv_from(&mut packet)).await {
                Err(_) => return,
                Ok(Err(error)) => panic!("loopback no-PUT observation failed: {error}"),
                Ok(Ok((length, source))) => {
                    let parsed: Value = serde_bencode::from_bytes(&packet[..length])
                        .expect("bounded KRPC during no-PUT observation");
                    assert_eq!(bytes_field(&parsed, b"y"), Some(b"q".as_slice()));
                    let transaction = bytes_field(&parsed, b"t").expect("transaction id");
                    let query = bytes_field(&parsed, b"q").expect("KRPC method");
                    assert_ne!(
                        query, b"put",
                        "readiness observation caused an extra real PUT"
                    );
                    let kind = match query {
                        b"get" => ReplyKind::Get,
                        b"find_node" => ReplyKind::FindNode,
                        b"ping" => ReplyKind::Ping,
                        other => panic!("unexpected KRPC query in bounded observation: {other:?}"),
                    };
                    self.reply(source, response(transaction, kind)).await;
                }
            }
        }
    }

    /// Reads queued datagrams until quiet for `quiet`: lookups answered as usual, PUTs dropped unanswered and not retained, so a following capture sees only a PUT sent after this call.
    pub(crate) async fn discard_queued(&mut self, quiet: std::time::Duration) {
        loop {
            let mut packet = [0; MAX_PACKET];
            let Ok(Ok((length, source))) =
                tokio::time::timeout(quiet, self.socket.recv_from(&mut packet)).await
            else {
                return;
            };
            let parsed: Value = serde_bencode::from_bytes(&packet[..length])
                .expect("bounded KRPC while discarding");
            assert_eq!(bytes_field(&parsed, b"y"), Some(b"q".as_slice()));
            let transaction = bytes_field(&parsed, b"t").expect("transaction id");
            let kind = match bytes_field(&parsed, b"q").expect("KRPC method") {
                b"put" => continue,
                b"get" => ReplyKind::Get,
                b"find_node" => ReplyKind::FindNode,
                b"ping" => ReplyKind::Ping,
                other => panic!(
                    "unexpected Mainline query: {:?}",
                    String::from_utf8_lossy(other)
                ),
            };
            self.reply(source, response(transaction, kind)).await;
        }
    }

    pub(crate) async fn capture_put(&mut self) -> (SocketAddr, Vec<u8>, CapturedPut) {
        let captured = self.serve_puts(1).await;
        let (source, transaction) = self
            .pending_puts
            .last()
            .cloned()
            .expect("pending PUT retained");
        (
            source,
            transaction,
            captured.into_iter().next().expect("one captured PUT"),
        )
    }

    pub(crate) async fn acknowledge(&mut self, source: SocketAddr, transaction: &[u8]) {
        self.pending_puts
            .retain(|(pending_source, pending_transaction)| {
                *pending_source != source || pending_transaction.as_slice() != transaction
            });
        self.reply(source, response(transaction, ReplyKind::PutAcknowledgement))
            .await;
    }

    pub(crate) async fn reject(&mut self, source: SocketAddr, transaction: &[u8]) {
        self.pending_puts
            .retain(|(pending_source, pending_transaction)| {
                *pending_source != source || pending_transaction.as_slice() != transaction
            });
        let error = Value::List(vec![
            Value::Int(201),
            Value::Bytes(b"PUT rejected".to_vec()),
        ]);
        self.reply(
            source,
            dict([
                (b"e".as_slice(), error),
                (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
                (b"y".as_slice(), Value::Bytes(b"e".to_vec())),
            ]),
        )
        .await;
    }

    pub(crate) async fn acknowledge_next(&mut self) {
        let (source, transaction) = self.pending_puts.pop().expect("held PUT exists");
        self.acknowledge(source, &transaction).await;
    }

    pub(crate) async fn serve_puts(&mut self, count: usize) -> Vec<CapturedPut> {
        let mut captured = Vec::with_capacity(count);
        while captured.len() < count {
            let mut packet = [0; MAX_PACKET];
            let (length, source) = self
                .socket
                .recv_from(&mut packet)
                .await
                .expect("receive Mainline datagram");
            assert!(length <= MAX_PACKET);
            let parsed: Value =
                serde_bencode::from_bytes(&packet[..length]).expect("bounded KRPC bencode");
            assert_eq!(bytes_field(&parsed, b"y"), Some(b"q".as_slice()));
            let transaction = bytes_field(&parsed, b"t").expect("transaction id");
            assert!(
                matches!(transaction.len(), 2 | 4),
                "valid transaction id length"
            );
            let transaction = transaction.to_vec();
            let query = bytes_field(&parsed, b"q").expect("KRPC method");
            match query {
                b"put" => {
                    assert!(
                        self.pending_puts.len() < 16,
                        "bounded held PUT fixture capacity"
                    );
                    let arguments = field(&parsed, b"a").expect("PUT arguments");
                    let item = CapturedPut::from_arguments(arguments);
                    self.pending_puts.push((source, transaction));
                    captured.push(item);
                }
                b"get" => {
                    self.reply(source, response(&transaction, ReplyKind::Get))
                        .await;
                }
                b"find_node" => {
                    self.reply(source, response(&transaction, ReplyKind::FindNode))
                        .await;
                }
                b"ping" => {
                    self.reply(source, response(&transaction, ReplyKind::Ping))
                        .await;
                }
                other => panic!(
                    "unexpected Mainline query: {:?}",
                    String::from_utf8_lossy(other)
                ),
            }
        }
        captured
    }
}

pub(crate) struct CapturedPut {
    pub(crate) key: Vec<u8>,
    pub(crate) signature: Vec<u8>,
    pub(crate) value: Vec<u8>,
    pub(crate) sequence: i64,
}

impl CapturedPut {
    fn from_arguments(arguments: &Value) -> Self {
        let key = bytes_field(arguments, b"k").expect("mutable key");
        let signature = bytes_field(arguments, b"sig").expect("mutable signature");
        let value = bytes_field(arguments, b"v").expect("signed DNS value");
        let sequence = integer_field(arguments, b"seq").expect("mutable sequence");
        assert_eq!(key.len(), 32);
        assert_eq!(signature.len(), 64);
        assert!(value.len() <= 1000);
        assert!(sequence >= 0);
        Self {
            key: key.to_vec(),
            signature: signature.to_vec(),
            value: value.to_vec(),
            sequence,
        }
    }

    pub(super) fn signed_envelope(&self) -> Vec<u8> {
        let mut envelope = Vec::with_capacity(104 + self.value.len());
        envelope.extend_from_slice(&self.key);
        envelope.extend_from_slice(&self.signature);
        envelope.extend_from_slice(&self.sequence.to_be_bytes());
        envelope.extend_from_slice(&self.value);
        envelope
    }

    pub(crate) fn signed_packet(&self) -> iroh_dns::pkarr::SignedPacket {
        iroh_dns::pkarr::SignedPacket::from_bytes(&self.signed_envelope())
            .expect("captured signature verifies")
    }
}

fn response_dict() -> Value {
    dict([
        (b"id".as_slice(), Value::Bytes(NODE_ID.to_vec())),
        (b"token".as_slice(), Value::Bytes(TOKEN.to_vec())),
    ])
}

enum ReplyKind {
    Get,
    FindNode,
    Ping,
    PutAcknowledgement,
}

/// BEP 42 observed-address vote: the requester endpoint in the 6-byte compact IPv4 form the pinned parser accepts (four address octets, big-endian port); an IPv6 source omits the field and the 18-byte form is rejected.
fn observed_vote(source: SocketAddr) -> Option<Value> {
    let SocketAddr::V4(observed) = source else {
        return None;
    };
    let mut endpoint = [0_u8; 6];
    endpoint[..4].copy_from_slice(&observed.ip().octets());
    endpoint[4..].copy_from_slice(&observed.port().to_be_bytes());
    Some(Value::Bytes(endpoint.to_vec()))
}

fn response(transaction: &[u8], kind: ReplyKind) -> Value {
    let mut fields = vec![(b"id" as &'static [u8], Value::Bytes(NODE_ID.to_vec()))];
    match kind {
        ReplyKind::Get => fields.push((b"token", Value::Bytes(TOKEN.to_vec()))),
        ReplyKind::FindNode => fields.push((b"nodes", Value::Bytes(Vec::new()))),
        ReplyKind::Ping | ReplyKind::PutAcknowledgement => {}
    }
    dict([
        (b"r".as_slice(), dict(fields)),
        (b"t".as_slice(), Value::Bytes(transaction.to_vec())),
        (b"y".as_slice(), Value::Bytes(b"r".to_vec())),
    ])
}
