"""Published noq-proto memory limits (fixed upstream in 1.4.0 and 1.6.0), back-ported to 1.3.0."""
from pathlib import Path

from runtime import transform_abort

CID_LIMIT_HELPER = """/// Bounds the retirements a peer can queue ahead of sending; the limit is permissive.
fn queue_retired(
    pending: &mut Vec<(PathId, u64)>,
    path_id: PathId,
    retired: std::ops::Range<u64>,
) -> Result<(), TransportError> {
    const MAX_PENDING_RETIRED_CIDS: u64 = CidQueue::LEN as u64 * 10;
    // In-flight frames are not counted: congestion control bounds them.
    if (pending.len() as u64).saturating_add(retired.end.saturating_sub(retired.start))
        > MAX_PENDING_RETIRED_CIDS
    {
        return Err(TransportError::CONNECTION_ID_LIMIT_ERROR("queued too many retired CIDs"));
    }
    pending.extend(retired.map(|seq| (path_id, seq)));
    Ok(())
}

#[cfg(test)]
mod memory_limits {
    use super::*;

    #[test]
    fn repeated_retired_ids_stop_at_the_bound() {
        let limit = CidQueue::LEN * 10;
        let mut pending = Vec::new();
        for _ in 0..limit {
            queue_retired(&mut pending, PathId::ZERO, 7..8).unwrap();
        }
        for range in [7..8, 0..u64::MAX] {
            let error = queue_retired(&mut pending, PathId::ZERO, range).unwrap_err();
            assert_eq!(error.code, crate::TransportErrorCode::CONNECTION_ID_LIMIT_ERROR);
            assert_eq!(pending.len(), limit);
        }
    }

mod initial_cases {
""" + Path(__file__).with_name("initial_cases.rs").read_text(encoding="utf-8") + """}
}

"""

CHUNK_LIMIT = """    /// Merges every contiguous run, including well-utilized chunks `defragment` keeps apart.
    fn merge_spans(&mut self) {
        let mut chunks = mem::take(&mut self.data).into_vec();
        for chunk in &mut chunks {
            chunk.defragmented = false;
            chunk.allocation_size = usize::MAX;
        }
        self.data = chunks.into();
        self.defragment();
    }

"""

CHUNK_TESTS = """#[cfg(test)]
mod memory_limits {
    use bytes::Bytes;

    use super::{Assembler, COMPACT_THRESHOLD, MAX_CHUNKS};

    const WINDOW: usize = 768 * 1024;

    fn byte(offset: usize) -> u8 {
        (offset % 251) as u8
    }

    fn insert(x: &mut Assembler, offset: usize, len: usize, allocation: usize) -> bool {
        let data: Vec<u8> = (offset..offset + len).map(byte).collect();
        let kept = x.insert(offset as u64, Bytes::from(data), allocation);
        assert!(x.data.len() <= COMPACT_THRESHOLD);
        kept
    }

    fn drain(x: &mut Assembler, ordered: bool) -> usize {
        let mut total = 0;
        while let Some(chunk) = x.read(usize::MAX, ordered) {
            for (i, value) in chunk.bytes.iter().enumerate() {
                assert_eq!(*value, byte(chunk.offset as usize + i));
            }
            total += chunk.bytes.len();
        }
        total
    }

    #[test]
    fn gapped_one_byte_fragments_stop_at_the_cap() {
        let mut x = Assembler::new();
        for i in 0..COMPACT_THRESHOLD {
            assert!(insert(&mut x, 2 * i + 1, 1, 1));
        }
        let data = Bytes::from_static(b"x");
        assert!(!x.insert(2 * COMPACT_THRESHOLD as u64 + 1, data, 1));
    }

    #[test]
    fn contiguous_one_byte_fragments_are_merged() {
        let mut x = Assembler::new();
        for offset in 1..100_000 {
            assert!(insert(&mut x, offset, 1, 1));
        }
        assert!(insert(&mut x, 0, 1, 1));
        assert_eq!(drain(&mut x, true), 100_000);
    }

    #[test]
    fn a_lost_head_before_a_window_of_small_frames_is_delivered() {
        let mut x = Assembler::new();
        for offset in (100..WINDOW).step_by(100) {
            assert!(insert(&mut x, offset, 100.min(WINDOW - offset), 100));
        }
        assert!(insert(&mut x, 0, 100, 100));
        assert_eq!(drain(&mut x, true), WINDOW);
    }

    #[test]
    fn alternate_loss_across_a_window_is_delivered() {
        const LEN: usize = 1150;
        assert!(WINDOW / (2 * LEN) < MAX_CHUNKS);
        let mut x = Assembler::new();
        for first in [LEN, 0] {
            for offset in (first..WINDOW).step_by(2 * LEN).rev() {
                assert!(insert(&mut x, offset, LEN.min(WINDOW - offset), 1200));
            }
        }
        assert_eq!(drain(&mut x, true), WINDOW);
    }

    #[test]
    fn unordered_merge_keeps_data_below_the_read_count() {
        let mut x = Assembler::new();
        x.ensure_ordering(false).unwrap();
        assert!(insert(&mut x, 10_000, 10, 10));
        assert_eq!(drain(&mut x, false), 10);
        for offset in 0..4096 {
            assert!(insert(&mut x, offset, 1, 1));
        }
        assert_eq!(drain(&mut x, false), 4096);
    }
}

"""

STREAM_TESTS = """#[cfg(test)]
mod memory_limits {
    use bytes::Bytes;

    use crate::{Dir, Side, TransportErrorCode};

    use super::*;

    #[test]
    fn a_flood_of_gapped_frames_is_a_connection_error() {
        const WINDOW: u64 = 1 << 20;
        let mut stream = Recv::new(WINDOW);
        let mut received = 0;
        for i in 0..WINDOW / 2 {
            let frame = frame::Stream {
                id: StreamId::new(Side::Client, Dir::Uni, 0),
                offset: 2 * i + 1,
                fin: false,
                data: Bytes::from_static(b"x"),
            };
            match stream.ingest(frame, 1, received, WINDOW) {
                Ok((new_bytes, _)) => received += new_bytes,
                Err(error) => {
                    assert_eq!(error.code, TransportErrorCode::INTERNAL_ERROR);
                    assert!(i <= 2048, "the cap was passed at frame {i}");
                    return;
                }
            }
        }
        panic!("gapped frames were never refused");
    }
}

"""

UNSENT_CID_TESTS = """
#[cfg(test)]
mod memory_limits {
    use super::*;
    use crate::{ConnectionId, PathId, RESET_TOKEN_SIZE, TransportErrorCode};

    #[test]
    fn an_id_that_was_not_sent_cannot_be_retired() {
        let now = Instant::now();
        let mut state = CidState::new(8, None, now, 1);
        let queued: Vec<_> = (1..4)
            .map(|sequence| IssuedCid {
                path_id: PathId::ZERO,
                sequence,
                id: ConnectionId::new(&[sequence as u8; 8]),
                reset_token: [0; RESET_TOKEN_SIZE].into(),
            })
            .collect();
        state.new_cids(&queued, now);
        assert!(state.on_cid_retirement(0, 5).unwrap());
        for sequence in 1..5 {
            let error = state.on_cid_retirement(sequence, 5).unwrap_err();
            assert_eq!(error.code, TransportErrorCode::PROTOCOL_VIOLATION);
        }
        // The highest sequence sent counts: a lost frame of a lower one is sent again.
        state.on_cid_sent(2);
        state.on_cid_sent(1);
        assert!(state.on_cid_retirement(1, 5).unwrap());
        assert!(state.on_cid_retirement(2, 5).unwrap());
        assert!(state.on_cid_retirement(3, 5).is_err());
    }
}
"""

PROTO_LIMIT_SWAPS = {
    "src/connection/mod.rs": (
        ("""                            let pending_retired =
                                &mut self.spaces[SpaceId::Data].pending.retire_cids;
                            /// Ensure `pending_retired` cannot grow without bound. Limit is
                            /// somewhat arbitrary but very permissive.
                            const MAX_PENDING_RETIRED_CIDS: u64 = CidQueue::LEN as u64 * 10;
                            // We don't bother counting in-flight frames because those are bounded
                            // by congestion control.
                            if (pending_retired.len() as u64)
                                .saturating_add(retired.end.saturating_sub(retired.start))
                                > MAX_PENDING_RETIRED_CIDS
                            {
                                return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(
                                    "queued too many retired CIDs",
                                ));
                            }
                            pending_retired.extend(retired.map(|seq| (path_id, seq)));
""", """                            let pending = &mut self.spaces[SpaceId::Data].pending;
                            queue_retired(&mut pending.retire_cids, path_id, retired)?;
"""),
        ("""                            self.spaces[SpaceId::Data]
                                .pending
                                .retire_cids
                                .push((path_id, frame.sequence));
                            continue;
""", """                            let pending = &mut self.spaces[SpaceId::Data].pending;
                            let retired = frame.sequence..frame.sequence.saturating_add(1);
                            queue_retired(&mut pending.retire_cids, path_id, retired)?;
                            continue;
"""),
        ("""        crypto_space
            .crypto_stream
            .insert(crypto.offset, crypto.data.clone(), payload_len);
""", """        if !crypto_space
            .crypto_stream
            .insert(crypto.offset, crypto.data.clone(), payload_len)
        {
            return Err(TransportError::INTERNAL_ERROR("too many gaps in crypto stream buffer"));
        }
"""),
        ("let Some(cid_state) = self.local_cid_state.get(&issued.path_id) else {",
         "let Some(cid_state) = self.local_cid_state.get_mut(&issued.path_id) else {"),
        ("""            let retire_prior_to = cid_state.retire_prior_to();

            let cid_path_id = match is_multipath_negotiated {
""", """            cid_state.on_cid_sent(issued.sequence);
            let retire_prior_to = cid_state.retire_prior_to();

            let cid_path_id = match is_multipath_negotiated {
"""),
        ("#[cfg(test)]\nmod tests {\n", CID_LIMIT_HELPER + "#[cfg(test)]\nmod tests {\n"),
    ),
    # Each retirement queues a replacement ID, so a peer must not retire a queued one.
    "src/connection/cid_state.rs": (
        ("""    /// Number of local connection IDs that have been issued in NEW_CONNECTION_ID frames.
    ///
    /// This is thus also the sequence number of the next CID to be issued.
    issued: u64,
""", """    /// Local connection IDs below this sequence number have been sent to the peer.
    sent: u64,
"""),
        ("""            issued,
            active_seq,
""", """            sent: issued,
            active_seq,
"""),
        ("""        self.issued += ids.len() as u64;
        // Record the timestamp of CID with the largest seq number
""", """        // Record the timestamp of CID with the largest seq number
"""),
        ("""    /// Update CidState for receipt of a `RETIRE_CONNECTION_ID` frame
""", """    /// Records that the local connection ID with `sequence` was sent to the peer.
    pub(crate) fn on_cid_sent(&mut self, sequence: u64) {
        self.sent = self.sent.max(sequence.saturating_add(1));
    }

    /// Update CidState for receipt of a `RETIRE_CONNECTION_ID` frame
"""),
        ("""        if sequence > self.issued {
            debug!(
                sequence,
                "got RETIRE_CONNECTION_ID for unissued sequence number"
            );
            return Err(TransportError::PROTOCOL_VIOLATION(
                "RETIRE_CONNECTION_ID for unissued sequence number",
""", """        if sequence >= self.sent {
            debug!(
                sequence,
                "got RETIRE_CONNECTION_ID for unsent sequence number"
            );
            return Err(TransportError::PROTOCOL_VIOLATION(
                "RETIRE_CONNECTION_ID for unsent sequence number",
"""),
        ("""    /// Timestamp when cid needs to be retired
    timestamp: Instant,
}
""", """    /// Timestamp when cid needs to be retired
    timestamp: Instant,
}
""" + UNSENT_CID_TESTS),
    ),
    "src/connection/streams/recv.rs": (
        ("""        if !self.stopped {
            self.assembler.insert(frame.offset, frame.data, payload_len);
        }
""", """        if !self.stopped && !self.assembler.insert(frame.offset, frame.data, payload_len) {
            return Err(TransportError::INTERNAL_ERROR("too many gaps in stream buffer"));
        }
"""),
        ("#[cfg(test)]\nmod tests {\n", STREAM_TESTS + "#[cfg(test)]\nmod tests {\n"),
    ),
    "src/connection/assembler.rs": (
        ("/// Helper to assemble unordered stream frames into an ordered stream\n",
         """/// Most separate spans a stream may keep once compacted; the value of noq-proto 1.4.0.
const MAX_CHUNKS: usize = 1024;
/// Chunk count that forces compaction; the headroom keeps its cost amortized.
const COMPACT_THRESHOLD: usize = 2 * MAX_CHUNKS;

/// Helper to assemble unordered stream frames into an ordered stream
"""),
        # Unordered `bytes_read` is a count, not an offset: it must not trim unread data.
        ("""        self.buffered = 0;
        let mut fragmented_buffered = 0;
        let mut offset = self.bytes_read;
""", """        self.buffered = 0;
        let mut fragmented_buffered = 0;
        let floor = if self.state.is_ordered() { self.bytes_read } else { 0 };
        let mut offset = floor;
"""),
        ("""        let mut buffer = BytesMut::with_capacity(fragmented_buffered);
        let mut offset = self.bytes_read;
""", """        let mut buffer = BytesMut::with_capacity(fragmented_buffered);
        let mut offset = floor;
"""),
        ("    // Note: If a packet contains many frames from the same stream",
         CHUNK_LIMIT + "    // Note: If a packet contains many frames from the same stream"),
        ("""    pub(super) fn insert(&mut self, mut offset: u64, mut bytes: Bytes, allocation_size: usize) {
""", """    ///
    /// Returns false when more than `MAX_CHUNKS` separate spans remain: close the connection.
    pub(super) fn insert(
        &mut self,
        mut offset: u64,
        mut bytes: Bytes,
        allocation_size: usize,
    ) -> bool {
"""),
        ("""                return;
            } else {
""", """                return true;
            } else {
"""),
        # No early return: the unordered loop above may already have pushed pieces.
        ("""        if bytes.is_empty() {
            return;
        }
        let buffer = Buffer::new(offset, bytes, allocation_size);
        self.buffered += buffer.bytes.len();
        self.allocated += buffer.allocation_size;
        self.data.push(buffer);
""", """        if !bytes.is_empty() {
            let buffer = Buffer::new(offset, bytes, allocation_size);
            self.buffered += buffer.bytes.len();
            self.allocated += buffer.allocation_size;
            self.data.push(buffer);
        }
"""),
        ("""        if over_allocation > threshold {
            self.defragment()
        }
    }
""", """        if over_allocation > threshold {
            self.defragment()
        }
        // Small gapped or well-utilized frames stay below the threshold: bound the count too.
        if self.data.len() > COMPACT_THRESHOLD {
            self.merge_spans();
            return self.data.len() <= MAX_CHUNKS;
        }
        true
    }
"""),
        ("#[cfg(test)]\nmod test {\n", CHUNK_TESTS + "#[cfg(test)]\nmod test {\n"),
    ),
}

# Close-path ACK call: reserve exactly one CONNECTION_CLOSE frame of space.
CLOSE_CALL_TAIL = """                        &mut self.path_stats.get_mut(path_id).frame_tx,
                        self.crypto_state.has_keys(space_id.encryption_level()),
                    );"""
CLOSE_CALL_RESERVED = """                        &mut self.path_stats.get_mut(path_id).frame_tx,
                        self.crypto_state.has_keys(space_id.encryption_level()),
                        frame::ConnectionClose::SIZE_BOUND,
                    );"""
# Plain ACK call (Data-space regular path) reserves nothing.
PLAIN_CALL_TAIL = """                    stats,
                    space_has_keys,
                );"""
PLAIN_CALL_RESERVED = """                    stats,
                    space_has_keys,
                    0,
                );"""
HELPER_ANCHOR = "    fn close_common(&mut self) {"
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

"""
PACKACK_LINE = "                let frame = frame::PathAck::encoder(path_id, delay, ranges, ecn);"
ACKCALL_LINE = "            builder.write_frame(frame::Ack::encoder(delay, ranges, ecn), stats);"
SIG_TAIL = """        stats: &mut FrameStats,
        space_has_keys: bool,
    ) {"""
SIG_RESERVED = """        stats: &mut FrameStats,
        space_has_keys: bool,
        reserve: usize,
    ) {"""
ASSERT_ROOM = 'builder.frame_space_remaining() > frame::ConnectionClose::SIZE_BOUND'
CLOSE_ROOM = 'frame::ConnectionClose::SIZE_BOUND < builder.frame_space_remaining()'
PROTO_LIMIT_SWAPS['src/connection/mod.rs'] += (
    (CLOSE_CALL_TAIL, CLOSE_CALL_RESERVED),
    (PLAIN_CALL_TAIL, PLAIN_CALL_RESERVED),
    (SIG_TAIL, SIG_RESERVED),
    (PACKACK_LINE, PACKACK_LINE[:-1] + ".into();"),
    (PACKACK_LINE[:-1] + ".into();\n                builder.write_frame(frame, stats);",
     PACKACK_LINE[:-1] + ".into();\n                Self::write_acked(builder, stats, frame, reserve);"),
    (ACKCALL_LINE,
     "            let frame = frame::Ack::encoder(delay, ranges, ecn).into();\n"
     "            Self::write_acked(builder, stats, frame, reserve);"),
    (HELPER_ANCHOR, WRITE_ACKED + HELPER_ANCHOR),
    (ASSERT_ROOM, ASSERT_ROOM.replace(' > ', ' >= ')),
    (CLOSE_ROOM, CLOSE_ROOM.replace(' < ', ' <= ')),
)

PACKET_BUILDER_SWAPS = (
    # The preflight names frame constants, so the module and its sizing trait
    # must be in scope for `ConnectionClose::SIZE_BOUND`.
    ("    frame::EncodableFrame,", "    frame::{self, EncodableFrame, FrameStruct},"),
    ("        let partial_encode = header.encode(buffer);", '''        if space_id == SpaceId::Initial {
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
        let partial_encode = header.encode(buffer);'''),
)
PROTO_LIMIT_SWAPS['src/connection/packet_builder.rs'] = PACKET_BUILDER_SWAPS


def apply(root: Path):
    # Validate every exact-count edit and its reversal before writing any source.
    outputs = {}
    for relative, swaps in PROTO_LIMIT_SWAPS.items():
        text = (root / relative).read_text(encoding="utf-8")
        if "mod memory_limits {" in text:
            raise ValueError("unexpected existing protocol memory limits")
        outputs[relative] = transform_abort(text, swaps)
        if transform_abort(outputs[relative], swaps, reverse=True) != text:
            raise ValueError("protocol memory limit reversal mismatch")
    for relative, text in outputs.items():
        (root / relative).write_text(text, encoding="utf-8", newline="\n")
