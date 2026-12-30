"""Ingress budgets: pending incoming data and connection capacity."""
from pathlib import Path

from .common import replace


def listener_limits(root: Path):
    endpoint = root / "src/endpoint.rs"
    socket = root / "src/socket.rs"
    text = endpoint.read_text(encoding="utf-8")
    if "incoming_limits:" in text or "pub fn incoming_limits(" in text:
        raise ValueError("listener limits source already modified")
    text = replace(text, "    configured_addrs: BTreeSet<SocketAddr>,", "    configured_addrs: BTreeSet<SocketAddr>,\n    incoming_limits: Option<(usize, u64, u64)>,")
    text = replace(text, "            configured_addrs: Default::default(),", "            configured_addrs: Default::default(),\n            incoming_limits: None,")
    text = replace(text, "            transport_config: self.transport_config.clone(),", "            transport_config: self.transport_config.clone(),\n            incoming_limits: self.incoming_limits,")
    text = replace(text, "    // # The final constructor that everyone needs.", """    /// Sets queued incoming count and per-incoming/total buffered-byte limits.
    /// Byte limits exclude the first packet, whose storage is bounded by count.
    /// Excess Initials or buffered packets may be dropped. Omission preserves defaults.
    pub fn incoming_limits(mut self, count: usize, per_incoming: u64, total: u64) -> Self {
        self.incoming_limits = Some((count, per_incoming, total));
        self
    }

    // # The final constructor that everyone needs.""")
    shared = socket.read_text(encoding="utf-8")
    shared = replace(shared, "    pub(crate) transport_config: QuicTransportConfig,", "    pub(crate) transport_config: QuicTransportConfig,\n    pub(crate) incoming_limits: Option<(usize, u64, u64)>,")
    shared = replace(shared, "        inner.transport_config(self.transport_config.to_inner_arc());", """        inner.transport_config(self.transport_config.to_inner_arc());
        if let Some((count, per_incoming, total)) = self.incoming_limits {
            inner.max_incoming(count);
            inner.incoming_buffer_size(per_incoming);
            inner.incoming_buffer_size_total(total);
        }""")
    shared = replace(shared, "            transport_config: QuicTransportConfig::default(),", "            transport_config: QuicTransportConfig::default(),\n            incoming_limits: None,", count=2)
    text = replace(text, "use pin_project::pin_project;", """#[cfg(any(unix, windows))]
#[doc(hidden)]
pub use noq::CustomUdpSocketRef;
use pin_project::pin_project;""")
    # Validate both complete transforms before writing either source file.
    endpoint.write_text(text, encoding="utf-8", newline="\n")
    socket.write_text(shared, encoding="utf-8", newline="\n")


def endpoint_capacity(root: Path):
    config_path = root / "src/config/mod.rs"
    endpoint_path = root / "src/endpoint.rs"
    config = config_path.read_text(encoding="utf-8")
    if "max_connections:" in config:
        raise ValueError("endpoint capacity source already modified")
    config = replace(config, "    pub(crate) max_udp_payload_size: VarInt,", "    pub(crate) max_udp_payload_size: VarInt,\n    pub(crate) max_connections: Option<usize>,")
    config = replace(config, "            reset_key,\n            max_udp_payload_size:", "            reset_key,\n            max_connections: None,\n            max_udp_payload_size:")
    config = replace(config, "    /// Supply a custom connection ID generator factory", """    /// Bounds allocated connection metadata, including closing/draining entries.
    /// Capacity is returned only on Drained. Pending Incoming storage has separate limits.
    /// Zero disables new connections; omission preserves the upstream allocation policy.
    pub fn max_connections(&mut self, limit: usize) -> &mut Self {
        self.max_connections = Some(limit);
        self
    }

    /// Supply a custom connection ID generator factory""")
    endpoint = endpoint_path.read_text(encoding="utf-8")
    endpoint = replace(endpoint, """    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        if self.cids_exhausted() {""", """    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        if self.connection_limit_reached() {
            return Err(ConnectError::TooManyConnections);
        }
        if self.cids_exhausted() {""")
    endpoint = replace(endpoint, "if self.cids_exhausted() || self.incoming_buffers.len() >= server_config.max_incoming {", "if self.connection_limit_reached() || self.cids_exhausted() || self.incoming_buffers.len() >= server_config.max_incoming {")
    endpoint = replace(endpoint, '        if self.cids_exhausted() {\n            debug!("refusing connection");', """        if self.connection_limit_reached() {
            self.index.remove_initial(dst_cid);
            return Err(Box::new(AcceptError {
                cause: TransportError::CONNECTION_REFUSED("connection limit reached").into(),
                response: Some(self.initial_close(
                    version,
                    incoming.network_path,
                    &incoming.crypto,
                    src_cid,
                    TransportError::CONNECTION_REFUSED("connection limit reached"),
                    buf,
                )),
            }));
        }
        if self.cids_exhausted() {
            debug!("refusing connection");""")
    endpoint = replace(endpoint, "    /// Whether we've used up 3/4 of the available CID space", """    fn connection_limit_reached(&self) -> bool {
        self.config.max_connections.is_some_and(|limit| self.connections.len() >= limit)
    }

    /// Whether we've used up 3/4 of the available CID space""")
    endpoint = replace(endpoint, "pub enum ConnectError {", """pub enum ConnectError {
    /// The configured allocated-connection metadata limit was reached.
    #[error("connection limit reached")]
    TooManyConnections,""")
    config_path.write_text(config, encoding="utf-8", newline="\n")
    endpoint_path.write_text(endpoint, encoding="utf-8", newline="\n")


def connection_limit_bridge(root: Path):
    endpoint_path = root / "src/endpoint.rs"
    socket_path = root / "src/socket.rs"
    endpoint = endpoint_path.read_text(encoding="utf-8")
    if "connection_limit:" in endpoint:
        raise ValueError("connection limit bridge already modified")
    endpoint = replace(endpoint, "    incoming_limits: Option<(usize, u64, u64)>,", "    incoming_limits: Option<(usize, u64, u64)>,\n    connection_limit: Option<usize>,")
    endpoint = replace(endpoint, "            incoming_limits: None,", "            incoming_limits: None,\n            connection_limit: None,")
    endpoint = replace(endpoint, "            incoming_limits: self.incoming_limits,", "            incoming_limits: self.incoming_limits,\n            connection_limit: self.connection_limit,")
    endpoint = replace(endpoint, "    // # The final constructor that everyone needs.", """    /// Bounds all allocated connections, including closing/draining metadata.
    /// Pending Incoming count/byte storage is configured separately with incoming_limits.
    pub fn connection_limit(mut self, limit: usize) -> Self {
        self.connection_limit = Some(limit);
        self
    }

    // # The final constructor that everyone needs.""")
    socket = socket_path.read_text(encoding="utf-8")
    socket = replace(socket, "    pub(crate) incoming_limits: Option<(usize, u64, u64)>,", "    pub(crate) incoming_limits: Option<(usize, u64, u64)>,\n    pub(crate) connection_limit: Option<usize>,")
    socket = replace(socket, "            incoming_limits: None,", "            incoming_limits: None,\n            connection_limit: None,", count=2)
    socket = replace(socket, "        endpoint_config.grease_quic_bit(false);", """        endpoint_config.grease_quic_bit(false);
        if let Some(limit) = static_config.connection_limit {
            endpoint_config.max_connections(limit);
        }""")
    endpoint_path.write_text(endpoint, encoding="utf-8", newline="\n")
    socket_path.write_text(socket, encoding="utf-8", newline="\n")


# A client Initial packet must carry the peer-supplied token, so the token and the
# reserved CONNECTION_CLOSE room together can exceed the datagram budget. The
# preflight stops the connection with PROTOCOL_VIOLATION instead of building an
# oversized packet; the ACK reservation keeps a pending ACK from crowding out a
# CONNECTION_CLOSE that must share the same packet.
INITIAL_TOKEN_PREFLIGHT = """        if space_id == SpaceId::Initial {
            let token = match &conn.side {
                ConnectionSide::Client { token, .. } => token.len(),
                ConnectionSide::Server { .. } => 0,
            };
            let token_width = match token {
                0..=63 => 1,
                64..=16383 => 2,
                16384..=1073741823 => 4,
                _ => 8,
            };
            let tag_len = packet_crypto.tag_len();
            let max_size = buffer.datagram_max_offset().saturating_sub(tag_len);
            let encoded = buffer
                .len()
                .saturating_add(9 + dst_cid.len() + conn.handshake_cid.len() + token_width)
                .saturating_add(token)
                .saturating_add(number.len());
            let min_size = Ord::max(
                encoded.saturating_add(
                    (header_crypto.sample_size() + 4).saturating_sub(number.len() + tag_len),
                ),
                buffer.len().saturating_add(dst_cid.len() + 6),
            );
            if max_size < min_size
                || max_size.saturating_sub(encoded)
                    < (frame::Crypto::SIZE_BOUND + 1).max(frame::ConnectionClose::SIZE_BOUND)
            {
                conn.kill(TransportError::PROTOCOL_VIOLATION("Initial token too large").into());
                return None;
            }
        }
        let partial_encode = header.encode(buffer);"""

ACK_RESERVE_SIGNATURE = """        stats: &mut FrameStats,
        space_has_keys: bool,
        reserve: usize,
    ) {"""
ACK_PLAIN_CALL_TAIL = """                    stats,
                    space_has_keys,
                    0,
                );"""
ACK_CLOSE_CALL_OLD = """                        &mut self.path_stats.get_mut(*path_id).frame_tx,
                        self.crypto_state.has_keys(space_id.encryption_level()),
                    );"""
ACK_CLOSE_CALL_TAIL = """                        &mut self.path_stats.get_mut(*path_id).frame_tx,
                        self.crypto_state.has_keys(space_id.encryption_level()),
                        frame::ConnectionClose::SIZE_BOUND,
                    );"""
INITIAL_BUILDER_IMPORT_OLD = "    frame::EncodableFrame,"
INITIAL_BUILDER_IMPORT_NEW = "    frame::{self, EncodableFrame, FrameStruct},"
INITIAL_BUILDER_ANCHOR_OLD = "        let partial_encode = header.encode(buffer);"
INITIAL_BUILDER_ANCHOR_NEW = INITIAL_TOKEN_PREFLIGHT
INITIAL_CASES_MODULE = (
    '#[cfg(all(test, feature = "rustls", any(feature = "aws-lc-rs", feature = "ring")))]'
    " mod initial_cases;"
)
WRITE_ACKED = """    /// Writes the ACK only if its exact encoded size fits, keeping `reserve` bytes
    /// free for a frame that must not be crowded out (such as CONNECTION_CLOSE).
    /// The temporary buffer is bounded by the encoder: at most 64 ranges.
    fn write_acked(
        builder: &mut PacketBuilder<'_, '_>,
        stats: &mut FrameStats,
        frame: frame::EncodableFrame<'_>,
        reserve: usize,
    ) {
        if reserve == 0 {
            builder.write_frame(frame, stats);
            return;
        }
        let mut encoded = Vec::new();
        crate::coding::Encodable::encode(&frame, &mut encoded);
        if builder.frame_space_remaining() >= encoded.len() + reserve {
            builder.write_frame(frame, stats);
        }
    }

    fn close_common(&mut self) {"""


def initial_builder(text: str, *, reverse: bool = False) -> str:
    """Apply (or revert) the two exact packet_builder.rs replacements."""
    pairs = (
        (INITIAL_BUILDER_IMPORT_OLD, INITIAL_BUILDER_IMPORT_NEW),
        (INITIAL_BUILDER_ANCHOR_OLD, INITIAL_BUILDER_ANCHOR_NEW),
    )
    for old, new in pairs:
        text = replace(text, *( (new, old) if reverse else (old, new) ))
    return text


def initial_connection(text: str) -> str:
    """Apply the exact connection/mod.rs swaps for Initial ACK close room."""
    text = replace(text, """        stats: &mut FrameStats,
        space_has_keys: bool,
    ) {""", ACK_RESERVE_SIGNATURE)
    text = replace(text, ACK_CLOSE_CALL_OLD, ACK_CLOSE_CALL_TAIL)
    text = replace(text, """                    stats,
                    space_has_keys,
                );""", ACK_PLAIN_CALL_TAIL)
    text = replace(text, """                let frame = frame::PathAck::encoder(path_id, delay, ranges, ecn);
                builder.write_frame(frame, stats);""", """                let frame = frame::PathAck::encoder(path_id, delay, ranges, ecn).into();
                Self::write_acked(builder, stats, frame, reserve);""")
    text = replace(text, "            builder.write_frame(frame::Ack::encoder(delay, ranges, ecn), stats);",
                  """            let frame = frame::Ack::encoder(delay, ranges, ecn).into();
            Self::write_acked(builder, stats, frame, reserve);""")
    text = replace(text, "    fn close_common(&mut self) {", WRITE_ACKED)
    text = replace(text, "builder.frame_space_remaining() > frame::ConnectionClose::SIZE_BOUND",
                  "builder.frame_space_remaining() >= frame::ConnectionClose::SIZE_BOUND")
    text = replace(text, "frame::ConnectionClose::SIZE_BOUND < builder.frame_space_remaining()",
                  "frame::ConnectionClose::SIZE_BOUND <= builder.frame_space_remaining()")
    # The peer decides its RTT and max_ack_delay, so it must not decide how long a closed
    # connection takes a place in the bounded table. A late packet gets a stateless reset.
    text = replace(text, "now + cmp::min(3 * pto_max, MAX_THREE_PTO)",
                  "now + cmp::min(3 * pto_max, MAX_CLOSING)")
    text = replace(text, "const MAX_THREE_PTO: Duration = Duration::from_secs(60);",
                  "const MAX_THREE_PTO: Duration = Duration::from_secs(60);\n\n"
                  "/// The longest closing or draining period of a connection.\n"
                  "const MAX_CLOSING: Duration = Duration::from_secs(3);")
    # The regression cases live in a sibling module declared beside the tests.
    text = replace(text, "#[cfg(test)]\nmod tests {",
                  INITIAL_CASES_MODULE + "\n#[cfg(test)]\nmod tests {")
    return text


def initial_packet_capacity(root: Path):
    """Bounds Initial packet assembly: oversized peer tokens stop the connection
    instead of producing an oversized datagram, and ACKs reserve exact room for
    CONNECTION_CLOSE."""
    builder_path = root / "src/connection/packet_builder.rs"
    mod_path = root / "src/connection/mod.rs"
    ack_path = root / "src/connection/ack_frequency.rs"
    cases_path = root / "src/connection/initial_cases.rs"
    raw_builder = builder_path.read_text(encoding="utf-8")
    if "Initial token too large" in raw_builder:
        raise ValueError("initial packet capacity source already modified")
    builder = initial_builder(raw_builder)
    mod = mod_path.read_text(encoding="utf-8")
    if "fn write_acked(" in mod:
        raise ValueError("initial packet capacity source already modified")
    mod = initial_connection(mod)
    ack = ack_path.read_text(encoding="utf-8")
    if "let upper = rtt.max(" in ack:
        raise ValueError("initial packet capacity source already modified")
    ack = replace(ack, """        config
            .max_ack_delay
            .unwrap_or(self.peer_max_ack_delay)
            .clamp(min_ack_delay, rtt.max(MIN_AUTOMATIC_ACK_DELAY))""", """        let upper = rtt.max(MIN_AUTOMATIC_ACK_DELAY).max(min_ack_delay);
        config
            .max_ack_delay
            .unwrap_or(self.peer_max_ack_delay)
            .clamp(min_ack_delay, upper)""")
    # Defensive regression cases live beside the connection they exercise; the
    # limits fixture itself is never edited.
    cases = (Path(__file__).resolve().parents[1].joinpath("limits", "initial_cases.rs")
             .read_text(encoding="utf-8"))
    cases_path.write_text(cases, encoding="utf-8", newline="\n")
    builder_path.write_text(builder, encoding="utf-8", newline="\n")
    mod_path.write_text(mod, encoding="utf-8", newline="\n")
    ack_path.write_text(ack, encoding="utf-8", newline="\n")
