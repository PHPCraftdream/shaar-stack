# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Exact lifecycle hunks for crates/yggdrasil/src/links.rs (leaf 53.2)."""

ORIGINAL_SHA256 = "23d9d8f8418c853a9acb54d6ac71e5ac04fe21702beef11b27b8ca6fd1a55624"
PATCHED_SHA256 = "a07a6e632b363cf0132476c4bf83bf79923fc4dcb00f2532afa2e7e68e7622c4"

HUNKS = (
    # Hunk 1: old = lines 12..12
    {
        "old": (
            b"use tokio::task::JoinHandle;\n",
        ),
        "new": (
            b"use tokio::task::JoinHandle;\n",
            b"use tokio::task::JoinSet;\n",
        ),
    },
    # Hunk 2: old = lines 574..575
    {
        "old": (
            b"    listeners: HashMap<String, (CancellationToken, JoinHandle<()>)>,\n",
            b"    rate_handle: Option<JoinHandle<()>>,\n",
        ),
        "new": (
            b"    listeners: HashMap<String, (CancellationToken, JoinHandle<()>)>,\n",
            b"    rate_handle: Option<JoinHandle<()>>,\n",
            b"    /// Cancellation token for the rate/cleanup task started by `set_core`.\n",
            b"    rate_cancel: Option<CancellationToken>,\n",
            b"    /// Detached per-connection tasks from listeners, aborted and joined on close.\n",
            b"    conn_tasks: Arc<Mutex<JoinSet<()>>>,\n",
        ),
    },
    # Hunk 3: old = lines 591..592
    {
        "old": (
            b"            listeners: HashMap::new(),\n",
            b"            rate_handle: None,\n",
        ),
        "new": (
            b"            listeners: HashMap::new(),\n",
            b"            rate_handle: None,\n",
            b"            rate_cancel: None,\n",
            b"            conn_tasks: Arc::new(Mutex::new(JoinSet::new())),\n",
        ),
    },
    # Hunk 4: old = lines 616..626
    {
        "old": (
            b"    /// Set the core reference. Must be called before listen/add_peer.\n",
            b"    pub fn set_core(&mut self, core: Arc<Core>) {\n",
            b"        self.core = Some(core);\n",
            b"        // Start rate update and ban list cleanup tasks\n",
            b"        let active = self.active.clone();\n",
            b"        self.rate_handle = Some(tokio::spawn(async move {\n",
            b"            let mut interval = tokio::time::interval(Duration::from_secs(1));\n",
            b"            let mut cleanup_counter = 0u32;\n",
            b"            loop {\n",
            b"                interval.tick().await;\n",
            b"                active.update_rates().await;\n",
        ),
        "new": (
            b"    /// Set the core reference. Must be called before listen/add_peer.\n",
            b"    pub fn set_core(&mut self, core: Arc<Core>) {\n",
            b"        self.core = Some(core);\n",
            b"        // Start rate update and ban list cleanup tasks; cancellable on close\n",
            b"        let active = self.active.clone();\n",
            b"        let rate_cancel = CancellationToken::new();\n",
            b"        self.rate_cancel = Some(rate_cancel.clone());\n",
            b"        self.rate_handle = Some(tokio::spawn(async move {\n",
            b"            let mut interval = tokio::time::interval(Duration::from_secs(1));\n",
            b"            let mut cleanup_counter = 0u32;\n",
            b"            loop {\n",
            b"                tokio::select! {\n",
            b"                    _ = rate_cancel.cancelled() => break,\n",
            b"                    _ = interval.tick() => {}\n",
            b"                }\n",
            b"                active.update_rates().await;\n",
        ),
    },
    # Hunk 5: old = lines 746..749
    {
        "old": (
            b"        // Shared semaphore \xe2\x80\x94 global limit across all listeners\n",
            b"        let connection_limiter = self.connection_limiter.clone();\n",
            b"\n",
            b"        let handle = tokio::spawn(async move {\n",
        ),
        "new": (
            b"        // Shared semaphore \xe2\x80\x94 global limit across all listeners\n",
            b"        let connection_limiter = self.connection_limiter.clone();\n",
            b"        let conn_tasks = self.conn_tasks.clone();\n",
            b"\n",
            b"        let handle = tokio::spawn(async move {\n",
        ),
    },
    # Hunk 6: old = lines 774..803
    {
        "old": (
            b"                                let core = core.clone();\n",
            b"                                let opts = options.clone();\n",
            b"                                let active = active.clone();\n",
            b"                                let acceptor = tls_acceptor.clone();\n",
            b"                                let remote_str = format_peer_uri(&scheme, &remote);\n",
            b"\n",
            b"                                tokio::spawn(async move {\n",
            b"                                    // Permit is held for the duration of this task\n",
            b"\n",
            b"                                    // Perform TLS and/or WebSocket handshakes as needed\n",
            b"                                    let wrapped_stream = match wrap_incoming(stream, acceptor, use_ws, remote).await {\n",
            b"                                        Ok(s) => s,\n",
            b"                                        Err(e) => {\n",
            b"                                            tracing::debug!(\"{} from {}\", e, remote);\n",
            b"                                            drop(permit);\n",
            b"                                            return;\n",
            b"                                        }\n",
            b"                                    };\n",
            b"\n",
            b"                                    let _ = handle_connection(\n",
            b"                                        LinkType::Incoming,\n",
            b"                                        opts,\n",
            b"                                        wrapped_stream,\n",
            b"                                        &core,\n",
            b"                                        &active,\n",
            b"                                        &remote_str,\n",
            b"                                    ).await;\n",
            b"                                    // Permit automatically released when dropped\n",
            b"                                    drop(permit);\n",
            b"                                });\n",
        ),
        "new": (
            b"                                let core = core.clone();\n",
            b"                                let opts = options.clone();\n",
            b"                                let active = active.clone();\n",
            b"                                let acceptor = tls_acceptor.clone();\n",
            b"                                let remote_str = format_peer_uri(&scheme, &remote);\n",
            b"\n",
            b"                                // Track the task so `Links::close` can abort and join it\n",
            b"                                let mut conns = conn_tasks.lock().await;\n",
            b"                                conns.spawn(async move {\n",
            b"                                    // Permit is held for the duration of this task\n",
            b"\n",
            b"                                    // Perform TLS and/or WebSocket handshakes as needed\n",
            b"                                    let wrapped_stream = match wrap_incoming(stream, acceptor, use_ws, remote).await {\n",
            b"                                        Ok(s) => s,\n",
            b"                                        Err(e) => {\n",
            b"                                            tracing::debug!(\"{} from {}\", e, remote);\n",
            b"                                            drop(permit);\n",
            b"                                            return;\n",
            b"                                        }\n",
            b"                                    };\n",
            b"\n",
            b"                                    let _ = handle_connection(\n",
            b"                                        LinkType::Incoming,\n",
            b"                                        opts,\n",
            b"                                        wrapped_stream,\n",
            b"                                        &core,\n",
            b"                                        &active,\n",
            b"                                        &remote_str,\n",
            b"                                    ).await;\n",
            b"                                    // Permit automatically released when dropped\n",
            b"                                    drop(permit);\n",
            b"                                });\n",
            b"                                // Reap finished tasks so the tracked set stays bounded\n",
            b"                                while conns.try_join_next().is_some() {}\n",
        ),
    },
    # Hunk 7: old = lines 1023..1037
    {
        "old": (
            b"    /// Stop all listeners and peers.\n",
            b"    pub async fn close(&mut self) {\n",
            b"        if let Some(h) = self.rate_handle.take() {\n",
            b"            h.abort();\n",
            b"        }\n",
            b"        for (_, (cancel, handle)) in self.listeners.drain() {\n",
            b"            cancel.cancel();\n",
            b"            handle.abort();\n",
            b"        }\n",
            b"        for (_, entry) in self.peers.drain() {\n",
            b"            entry.cancel.cancel();\n",
            b"            entry.handle.abort();\n",
            b"        }\n",
            b"        self.peer_addrs.clear();\n",
            b"    }\n",
        ),
        "new": (
            b"    /// Stop all listeners and peers, cancelling and joining every task.\n",
            b"    pub async fn close(&mut self) {\n",
            b"        if let Some(cancel) = self.rate_cancel.take() {\n",
            b"            cancel.cancel();\n",
            b"        }\n",
            b"        if let Some(h) = self.rate_handle.take() {\n",
            b"            let _ = h.await;\n",
            b"        }\n",
            b"        for (_, (cancel, handle)) in self.listeners.drain() {\n",
            b"            cancel.cancel();\n",
            b"            let _ = handle.await;\n",
            b"        }\n",
            b"        for (_, entry) in self.peers.drain() {\n",
            b"            entry.cancel.cancel();\n",
            b"            // The reconnect loop may sit inside a live connection: abort, then join.\n",
            b"            entry.handle.abort();\n",
            b"            let _ = entry.handle.await;\n",
            b"        }\n",
            b"        // Connection tasks block on ironwood reads; abort then join them.\n",
            b"        let mut conns = self.conn_tasks.lock().await;\n",
            b"        conns.abort_all();\n",
            b"        while conns.join_next().await.is_some() {}\n",
            b"        self.peer_addrs.clear();\n",
            b"        // Break the Core -> Links -> Core strong ownership cycle.\n",
            b"        self.core = None;\n",
            b"    }\n",
        ),
    },
)

HUNKS += (
    (
        b'const MAX_CONCURRENT_INCOMING: usize = 350;',
        b'const MAX_CONCURRENT_INCOMING: usize = 32;',
    ),
    (
        b'let wrapped_stream = match wrap_incoming(stream, acceptor, use_ws, remote).await {',
        b'''let wrapping = wrap_incoming(stream, acceptor, use_ws, remote);
                                    let Ok(wrapped) = tokio::time::timeout(HANDSHAKE_TIMEOUT, wrapping).await else {
                                        return;
                                    };
                                    let wrapped_stream = match wrapped {''',
    ),
)

HUNKS += (
    (
        b'const MAX_CONCURRENT_INCOMING: usize = 32;',
        b'''const MAX_CONCURRENT_INCOMING: usize = 32;

pub struct InboundReader<T> {
    inner: T,
    remaining: usize,
    reset: Pin<Box<tokio::time::Sleep>>,
}

impl<T> InboundReader<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            remaining: 16 * 1024 * 1024,
            reset: Box::pin(tokio::time::sleep(Duration::from_secs(1))),
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for InboundReader<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        if self.remaining == 0 {
            std::task::ready!(std::future::Future::poll(self.reset.as_mut(), cx));
        }
        if self.remaining == 0 || tokio::time::Instant::now() >= self.reset.deadline() {
            self.reset.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(1));
            self.remaining = 16 * 1024 * 1024;
        }
        let n = buf.remaining().min(self.remaining);
        let mut limited = ReadBuf::new(buf.initialize_unfilled_to(n));
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, &mut limited))?;
        let read = limited.filled().len();
        buf.advance(read);
        self.remaining -= read;
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for InboundReader<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}''',
    ),
    (
        b'''let result = core
        .handle_conn(remote_meta.public_key, Box::new(counting_stream), priority)''',
        b'''let conn: Box<dyn ironwood::types::AsyncConn> = if inbound {
        Box::new(InboundReader::new(counting_stream))
    } else {
        Box::new(counting_stream)
    };
    let result = core.handle_conn(remote_meta.public_key, conn, priority)''',
    ),
)

HUNKS += (
    (
        b'''    async fn register(&self, uri: String, inbound: bool, key: [u8; 32], priority: u8) -> Option<(u64, Arc<AtomicUsize>, Arc<AtomicUsize>)> {
''',
        b'''    async fn register(&self, uri: String, inbound: bool, key: [u8; 32], priority: u8, rx: Arc<AtomicUsize>, tx: Arc<AtomicUsize>) -> Option<u64> {
''',
    ),
    (
        b'''        inner.next_id += 1;
        let rx = Arc::new(AtomicUsize::new(0));
        let tx = Arc::new(AtomicUsize::new(0));
''',
        b'''        inner.next_id += 1;
''',
    ),
    (
        b'''                rx: rx.clone(),
                tx: tx.clone(),
''',
        b'''                rx,
                tx,
''',
    ),
    (
        b'''        Some((id, rx, tx))
''',
        b'''        Some(id)
''',
    ),
    (
        b'''    // Register in active links (rejects duplicate key+direction)
    let inbound = link_type == LinkType::Incoming;
    let (conn_id, rx_counter, tx_counter) = match active
        .register(uri.to_string(), inbound, remote_meta.public_key, priority)
        .await
    {
        Some(r) => r,
        None => return Err("duplicate connection".to_string()),
    };

''',
        b'''    let inbound = link_type == LinkType::Incoming;
    let rx_counter = Arc::new(AtomicUsize::new(0));
    let tx_counter = Arc::new(AtomicUsize::new(0));

''',
    ),
    (
        b'''    let counting_stream = CountingStream::new(stream, rx_counter, tx_counter);
''',
        b'''    let counting_stream = CountingStream::new(stream, rx_counter.clone(), tx_counter.clone());
''',
    ),
    (
        b'''    let result = core.handle_conn(remote_meta.public_key, conn, priority)
        .await
        .map_err(|e| format!("ironwood: {}", e));

    // Unregister when done
    active.unregister(conn_id).await;
''',
        b'''    // The metadata can be a copy: a link takes the one place of its key and direction only
    // after the peer has proven that it holds the key.
    let mut conn_id = None;
    let mut duplicate = false;
    let admit = async {
        conn_id = active
            .register(uri.to_string(), inbound, remote_meta.public_key, priority, rx_counter, tx_counter)
            .await;
        duplicate = conn_id.is_none();
        !duplicate
    };
    let result = core.handle_conn(remote_meta.public_key, conn, priority, admit)
        .await
        .map_err(|e| format!("ironwood: {}", e));
    if duplicate {
        return Err("duplicate connection".to_string());
    }

    // Unregister when done
    if let Some(conn_id) = conn_id {
        active.unregister(conn_id).await;
    }
''',
    ),
)

HUNKS += (
    (
        b'''use tokio_util::sync::CancellationToken;
''',
        b'''use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
''',
    ),
    (
        b'''    remaining: usize,
    reset: Pin<Box<tokio::time::Sleep>>,
}

impl<T> InboundReader<T> {
    pub fn new(inner: T) -> Self {
''',
        b'''    remaining: usize,
    reset: Pin<Box<tokio::time::Sleep>>,
    /// Ends the stream, and with it the link, in the way a peer that went away does.
    revoked: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<T> InboundReader<T> {
    pub fn new(inner: T, revoke: CancellationToken) -> Self {
''',
    ),
    (
        b'''            reset: Box::pin(tokio::time::sleep(Duration::from_secs(1))),
''',
        b'''            reset: Box::pin(tokio::time::sleep(Duration::from_secs(1))),
            revoked: Box::pin(revoke.cancelled_owned()),
''',
    ),
    (
        b'''        if buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        if self.remaining == 0 {
''',
        b'''        if buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        if std::future::Future::poll(self.revoked.as_mut(), cx).is_ready() {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        if self.remaining == 0 {
''',
    ),
    (
        b'''    last_rx: usize,
    last_tx: usize,
    up: Instant,
}
''',
        b'''    last_rx: usize,
    last_tx: usize,
    up: Instant,
    revoke: CancellationToken,
}
''',
    ),
    (
        b'''rx: Arc<AtomicUsize>, tx: Arc<AtomicUsize>) -> Option<u64> {
''',
        b'''rx: Arc<AtomicUsize>, tx: Arc<AtomicUsize>, revoke: CancellationToken) -> Option<u64> {
''',
    ),
    (
        b'''                last_tx: 0,
                up: Instant::now(),
''',
        b'''                last_tx: 0,
                up: Instant::now(),
                revoke,
''',
    ),
    (
        b'''    async fn unregister(&self, id: u64) {
''',
        b'''    /// Ends the inbound links whose key `keep` refuses; each leaves the registry as it ends.
    pub(crate) async fn revoke_inbound(&self, keep: impl Fn(&[u8; 32]) -> bool) {
        let inner = self.inner.lock().await;
        for conn in inner.connections.values() {
            if conn.inbound && !keep(&conn.key) {
                conn.revoke.cancel();
            }
        }
    }

    async fn unregister(&self, id: u64) {
''',
    ),
    (
        b'''            tracing::debug!("Rejected connection from {}: key not in allowed list", ip);
            // Record failure for unauthorized keys
            active.ban_list.record_failure(ip, "key not allowed").await;
''',
        b'''            // No fault of the address: other devices share it, and the key can be allowed later.
            tracing::debug!("Rejected connection from {}: key not in allowed list", ip);
''',
    ),
    (
        b'''        Box::new(InboundReader::new(counting_stream))
''',
        b'''        Box::new(InboundReader::new(counting_stream, revoke.clone()))
''',
    ),
    (
        b'''    let conn: Box<dyn ironwood::types::AsyncConn> = if inbound {
''',
        b'''    let revoke = CancellationToken::new();
    let conn: Box<dyn ironwood::types::AsyncConn> = if inbound {
''',
    ),
    (
        b'''priority, rx_counter, tx_counter)
            .await;
        duplicate = conn_id.is_none();
        !duplicate
''',
        b'''priority, rx_counter, tx_counter, revoke)
            .await;
        duplicate = conn_id.is_none();
        // Asked again once the link can be revoked: the key may have been removed meanwhile.
        !duplicate && (!inbound || core.is_key_allowed(&remote_meta.public_key))
''',
    ),
)

HUNKS += (
    (
        b'''/// Type of link connection.
''',
        b'''// Handshakes one source may hold at once: a source that says nothing leaves the rest of the
// places to the others. A link that has proven its key no longer counts.
const HANDSHAKES_PER_SOURCE: usize = MAX_CONCURRENT_INCOMING / 4;

/// The sources of the incoming handshakes that have not ended, over all listeners.
#[derive(Clone, Default)]
pub struct Handshakes(Arc<std::sync::Mutex<Vec<IpAddr>>>);

/// One running handshake of a source; dropping it ends it.
pub struct Handshake {
    all: Handshakes,
    source: IpAddr,
}

impl Handshakes {
    /// `None` when `ip`, or another address of its IPv6 /64, holds its whole share.
    pub fn begin(&self, ip: IpAddr) -> Option<Handshake> {
        let source = match ip.to_canonical() {
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) & (u128::MAX << 64)).into()),
            ip => ip,
        };
        let mut running = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if running.iter().filter(|other| **other == source).count() >= HANDSHAKES_PER_SOURCE {
            return None;
        }
        running.push(source);
        Some(Handshake { all: self.clone(), source })
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        let mut running = self.all.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(at) = running.iter().position(|other| *other == self.source) {
            running.swap_remove(at);
        }
    }
}

/// Type of link connection.
''',
    ),
    (
        b'''    connection_limiter: Arc<Semaphore>,
''',
        b'''    connection_limiter: Arc<Semaphore>,
    /// Shared across the TCP listeners as well.
    handshakes: Handshakes,
''',
    ),
    (
        b'''            connection_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_INCOMING)),
''',
        b'''            connection_limiter: Arc::new(Semaphore::new(MAX_CONCURRENT_INCOMING)),
            handshakes: Handshakes::default(),
''',
    ),
    (
        b'''        let conn_tasks = self.conn_tasks.clone();

''',
        b'''        let conn_tasks = self.conn_tasks.clone();
        let handshakes = self.handshakes.clone();

''',
    ),
    (
        b'''                                stream.set_nodelay(true).ok();
                                tracing::debug!("Accepted connection from {}", remote);
''',
        b'''                                let Some(handshake) = handshakes.begin(remote.ip()) else {
                                    tracing::debug!("Rejected connection from {} (too many handshakes of its source)", remote);
                                    continue;
                                };

                                stream.set_nodelay(true).ok();
                                tracing::debug!("Accepted connection from {}", remote);
''',
    ),
    (
        b'''                                    let _ = handle_connection(
                                        LinkType::Incoming,
                                        opts,
                                        wrapped_stream,
                                        &core,
                                        &active,
                                        &remote_str,
                                    ).await;
''',
        b'''                                    let _ = handle_handshake(
                                        LinkType::Incoming,
                                        opts,
                                        wrapped_stream,
                                        &core,
                                        &active,
                                        &remote_str,
                                        Some(handshake),
                                    ).await;
''',
    ),
    (
        b'''pub(crate) async fn handle_connection(
    link_type: LinkType,
    options: LinkOptions,
    mut stream: Stream,
    core: &Arc<Core>,
    active: &ActiveLinks,
    uri: &str,
) -> Result<(), String> {
''',
        b'''pub(crate) async fn handle_connection(
    link_type: LinkType,
    options: LinkOptions,
    stream: Stream,
    core: &Arc<Core>,
    active: &ActiveLinks,
    uri: &str,
) -> Result<(), String> {
    handle_handshake(link_type, options, stream, core, active, uri, None).await
}

/// `handle_connection` that ends `handshake` once the peer has proven its key.
async fn handle_handshake(
    link_type: LinkType,
    options: LinkOptions,
    mut stream: Stream,
    core: &Arc<Core>,
    active: &ActiveLinks,
    uri: &str,
    handshake: Option<Handshake>,
) -> Result<(), String> {
''',
    ),
    (
        b'''        // Asked again once the link can be revoked: the key may have been removed meanwhile.
''',
        b'''        drop(handshake);
        // Asked again once the link can be revoked: the key may have been removed meanwhile.
''',
    ),
)
