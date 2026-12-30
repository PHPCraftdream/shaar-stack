# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact hunks for crates/ironwood/src/core.rs: a peer proves its key before it is routed."""

ORIGINAL_SHA256 = "3a08dcd97bad87b5e194eaff64bb633aa73c763455faae6618a971091986451f"
PATCHED_SHA256 = "3d3a1edee358be3c5ba88f083aa129ff0ce01162e755ec617ac8170e5c9e040e"

HUNKS = (
    (
        b'''use ed25519_dalek::SigningKey;
use tokio::sync::{mpsc, oneshot, Mutex};
''',
        b'''use ed25519_dalek::SigningKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};
''',
    ),
    (
        b'''const ROUTER_CHANNEL_SIZE: usize = 4096;
''',
        b'''const ROUTER_CHANNEL_SIZE: usize = 4096;

/// How long a new peer may take to prove that it holds its key.
const PEER_PROOF_TIMEOUT: Duration = Duration::from_secs(6);

/// Bytes a peer may send before its proof, kept for the router.
const PEER_PROOF_BACKLOG: usize = 256 * 1024;

/// Takes a peer that never reached the router out of the peer manager again.
struct UnprovenPeer {
    peers: Arc<Mutex<Peers>>,
    id: PeerId,
    key: PublicKey,
    armed: bool,
}

impl Drop for UnprovenPeer {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut peers) = self.peers.try_lock() {
            peers.remove_peer(self.id, &self.key);
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (peers, id, key) = (self.peers.clone(), self.id, self.key);
            runtime.spawn(async move {
                peers.lock().await.remove_peer(id, &key);
            });
        }
    }
}
''',
    ),
    (
        b'''    async fn handle_conn(&self, key: Addr, conn: Box<dyn AsyncConn>, prio: u8) -> Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(Error::Closed);
        }

        let peer_key = key.0;

        // Don't connect to ourselves
        if peer_key == self.pub_key {
            return Err(Error::BadKey);
        }

        // Split connection into read and write halves
        let (read_half, write_half) = tokio::io::split(conn);

        // Create writer channel and cancellation token for this peer
        let (writer_tx, writer_rx) = mpsc::channel(PEER_WRITER_CHANNEL_SIZE);
        let peer_cancel = CancellationToken::new();
        let _cancel_on_drop = peer_cancel.clone().drop_guard();

        // Allocate the peer in the peers manager
        let handle = {
            let mut peers = self.peers.lock().await;
            peers.allocate_peer(
                peer_key,
                prio,
                writer_tx.clone(),
                peer_cancel.clone(),
                self.config.peer_max_message_size,
            )
        };

        let peer_id = handle.id;
        let entry = handle.to_entry();
        let port = handle.port;
        let traffic_queue = handle.traffic_queue.clone();
        let traffic_notify = handle.traffic_notify.clone();

        // Register with router actor and wait for completion.
        // This ensures the peer is in the router before the reader starts.
        let (done_tx, done_rx) = oneshot::channel();
        self.router_handle
            .send_wait(RouterMsg::AddPeer {
                entry,
                done: Some(done_tx),
            })
            .await;
        // Wait for the actor to process AddPeer and dispatch initial actions
        let _ = done_rx.await;

        // Send a keepalive as initial message
        let keepalive_frame = wire::encode_frame(wire::PacketType::KeepAlive, &[]);
        let _ = writer_tx
            .send(PeerMessage::SendFrame(keepalive_frame))
            .await;

        // Shared deadline: writer arms it on non-keepalive sends;
        // reader clears it on any receive.
        let read_deadline: ReadDeadline = Arc::new(std::sync::Mutex::new(None));

        // Diagnostic only: lets the disconnect summary say whether we were
        // still writing when the link ended.
        let last_write: LastWrite = Arc::new(std::sync::Mutex::new(None));

        // Writer stamps SigReq flushes; reader measures RTT from it.
        let sig_req_sent: SigReqSent = Arc::new(std::sync::Mutex::new(None));

        // Spawn writer task
        let writer_cancel = peer_cancel.clone();
        let _writer_handle = tokio::spawn(peer_writer(
            peer_id,
            peer_key,
            port,
            writer_rx,
            write_half,
            traffic_queue,
            traffic_notify,
            self.router_handle.clone(),
            self.peers.clone(),
            self.config.peer_keepalive_delay,
            self.config.peer_timeout,
            read_deadline.clone(),
            last_write.clone(),
            sig_req_sent.clone(),
            writer_cancel,
        ));

        // Run reader task (blocks until peer disconnects)
        let result = peer_reader(
            peer_id,
            peer_key,
            self.pub_key,
            read_half,
            self.router_handle.clone(),
            self.peers.clone(),
            writer_tx.clone(),
            peer_cancel.clone(),
            self.config.peer_max_message_size,
            self.config.peer_timeout,
            self.config.peer_probe_count,
            self.config.peer_keepalive_delay,
            read_deadline,
            last_write,
            sig_req_sent,
        )
        .await;

        result
    }
''',
        b'''    async fn handle_conn(&self, key: Addr, conn: Box<dyn AsyncConn>, prio: u8) -> Result<()> {
        self.handle_proven_conn(key, conn, prio, async { true }).await
    }
''',
    ),
    (
        b'''// ---------------------------------------------------------------------------
// Public types returned by query methods
''',
        b'''impl PacketConnImpl {
    /// `handle_conn` for a peer that first proves that it holds `key`: it answers a fresh
    /// signature request on this connection. Until then the router does not know it and nothing
    /// is routed to or for it. `admit` runs after the proof; `false` ends the connection.
    pub(crate) async fn handle_proven_conn(
        &self,
        key: Addr,
        conn: Box<dyn AsyncConn>,
        prio: u8,
        admit: impl std::future::Future<Output = bool> + Send,
    ) -> Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(Error::Closed);
        }

        let peer_key = key.0;

        // Don't connect to ourselves
        if peer_key == self.pub_key {
            return Err(Error::BadKey);
        }

        // Split connection into read and write halves
        let (mut read_half, mut write_half) = tokio::io::split(conn);

        // Create writer channel and cancellation token for this peer
        let (writer_tx, writer_rx) = mpsc::channel(PEER_WRITER_CHANNEL_SIZE);
        let peer_cancel = CancellationToken::new();
        let _cancel_on_drop = peer_cancel.clone().drop_guard();

        // Allocate the peer in the peers manager
        let handle = {
            let mut peers = self.peers.lock().await;
            peers.allocate_peer(
                peer_key,
                prio,
                writer_tx.clone(),
                peer_cancel.clone(),
                self.config.peer_max_message_size,
            )
        };

        let peer_id = handle.id;
        let entry = handle.to_entry();
        let port = handle.port;
        let traffic_queue = handle.traffic_queue.clone();
        let traffic_notify = handle.traffic_notify.clone();
        let mut unproven = UnprovenPeer {
            peers: self.peers.clone(),
            id: peer_id,
            key: peer_key,
            armed: true,
        };

        let proof = tokio::time::timeout(
            PEER_PROOF_TIMEOUT,
            self.prove_peer(&peer_key, port, &mut read_half, &mut write_half),
        );
        let backlog = tokio::select! {
            _ = peer_cancel.cancelled() => return Err(Error::Closed),
            proof = proof => proof.map_err(|_| Error::Timeout)??,
        };
        if !admit.await {
            return Err(Error::Closed);
        }
        // From here on the reader and the writer remove the peer.
        unproven.armed = false;
        // What the peer sent before its proof reaches the router in order.
        let read_half = std::io::Cursor::new(backlog).chain(read_half);

        // Register with router actor and wait for completion.
        // This ensures the peer is in the router before the reader starts.
        let (done_tx, done_rx) = oneshot::channel();
        self.router_handle
            .send_wait(RouterMsg::AddPeer {
                entry,
                done: Some(done_tx),
            })
            .await;
        // Wait for the actor to process AddPeer and dispatch initial actions
        let _ = done_rx.await;

        // Send a keepalive as initial message
        let keepalive_frame = wire::encode_frame(wire::PacketType::KeepAlive, &[]);
        let _ = writer_tx
            .send(PeerMessage::SendFrame(keepalive_frame))
            .await;

        // Shared deadline: writer arms it on non-keepalive sends;
        // reader clears it on any receive.
        let read_deadline: ReadDeadline = Arc::new(std::sync::Mutex::new(None));

        // Diagnostic only: lets the disconnect summary say whether we were
        // still writing when the link ended.
        let last_write: LastWrite = Arc::new(std::sync::Mutex::new(None));

        // Writer stamps SigReq flushes; reader measures RTT from it.
        let sig_req_sent: SigReqSent = Arc::new(std::sync::Mutex::new(None));

        // Spawn writer task
        let writer_cancel = peer_cancel.clone();
        let _writer_handle = tokio::spawn(peer_writer(
            peer_id,
            peer_key,
            port,
            writer_rx,
            write_half,
            traffic_queue,
            traffic_notify,
            self.router_handle.clone(),
            self.peers.clone(),
            self.config.peer_keepalive_delay,
            self.config.peer_timeout,
            read_deadline.clone(),
            last_write.clone(),
            sig_req_sent.clone(),
            writer_cancel,
        ));

        // Run reader task (blocks until peer disconnects)
        let result = peer_reader(
            peer_id,
            peer_key,
            self.pub_key,
            read_half,
            self.router_handle.clone(),
            self.peers.clone(),
            writer_tx.clone(),
            peer_cancel.clone(),
            self.config.peer_max_message_size,
            self.config.peer_timeout,
            self.config.peer_probe_count,
            self.config.peer_keepalive_delay,
            read_deadline,
            last_write,
            sig_req_sent,
        )
        .await;

        result
    }

    /// Asks the peer for a signature over a fresh nonce and waits for it. The requests of the
    /// peer are answered meanwhile, so that two ends that both wait do not block each other;
    /// its other frames are returned, length-prefixed, for the reader.
    async fn prove_peer(
        &self,
        key: &PublicKey,
        port: u64,
        reader: &mut (impl AsyncRead + Unpin + Send),
        writer: &mut (impl AsyncWrite + Unpin + Send),
    ) -> Result<Vec<u8>> {
        let mut payload = Vec::new();
        // The router numbers its own requests from 1.
        let request = wire::SigReq { seq: 0, nonce: rand::random() };
        request.encode(&mut payload);
        writer
            .write_all(&wire::encode_frame(wire::PacketType::ProtoSigReq, &payload))
            .await?;
        writer.flush().await?;

        let mut backlog = Vec::new();
        let mut frame = Vec::new();
        loop {
            let mut prefix = Vec::with_capacity(10);
            let length = loop {
                prefix.push(reader.read_u8().await?);
                match wire::decode_uvarint(&prefix) {
                    Some((length, _)) => break length,
                    None if prefix.len() >= 10 => return Err(Error::Decode),
                    None => {}
                }
            };
            if length > PEER_PROOF_BACKLOG as u64 {
                return Err(Error::OversizedMessage);
            }
            frame.resize(length as usize, 0);
            reader.read_exact(&mut frame).await?;
            let Some((&kind, payload)) = frame.split_first() else {
                continue;
            };
            let Ok(kind) = wire::PacketType::try_from(kind) else {
                continue;
            };
            match kind {
                wire::PacketType::Dummy | wire::PacketType::KeepAlive => {}
                wire::PacketType::ProtoSigRes => {
                    let answer = wire::SigRes::decode(&mut wire::WireReader::new(payload))?;
                    if (answer.seq, answer.nonce) != (request.seq, request.nonce) {
                        continue;
                    }
                    if !Router::check_sig_res(&answer, &self.pub_key, key) {
                        return Err(Error::BadMessage);
                    }
                    return Ok(backlog);
                }
                wire::PacketType::ProtoSigReq => {
                    let asked = wire::SigReq::decode(&mut wire::WireReader::new(payload))?;
                    let signed = RouterAnnounce {
                        key: *key,
                        parent: self.pub_key,
                        seq: asked.seq,
                        nonce: asked.nonce,
                        port,
                        psig: [0; 64],
                        sig: [0; 64],
                    }
                    .bytes_for_sig();
                    let answer = wire::SigRes {
                        seq: asked.seq,
                        nonce: asked.nonce,
                        port,
                        psig: Crypto::sign_with_key(&self.signing_key, &signed),
                    };
                    let mut payload = Vec::new();
                    answer.encode(&mut payload);
                    writer
                        .write_all(&wire::encode_frame(wire::PacketType::ProtoSigRes, &payload))
                        .await?;
                    writer.flush().await?;
                }
                _ if backlog.len() + prefix.len() + frame.len() <= PEER_PROOF_BACKLOG => {
                    backlog.extend_from_slice(&prefix);
                    backlog.extend_from_slice(&frame);
                }
                // A packet can be lost like any other; the tree of a peer cannot.
                wire::PacketType::Traffic => {}
                _ => return Err(Error::OversizedMessage),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public types returned by query methods
''',
    ),
)
