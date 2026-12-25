"""Native paths: CID readiness, explicit establishment and retention."""
from pathlib import Path

from .common import replace


NATIVE_CID_EVENT = """    /// The first usable remote connection ID was accepted for this path.
    #[non_exhaustive]
    RemoteCidsAvailable {
        /// Path whose remote connection IDs changed from absent to accepted.
        id: PathId,
    },
"""
NATIVE_CID_FIRST = "                    let first_for_path = !self.remote_cids.contains_key(&path_id);\n"
NATIVE_CID_READY = """                    if first_for_path {
                        self.events.push_back(PathEvent::RemoteCidsAvailable { id: path_id }.into());
                    }

"""


def native_cid_events(root: Path):
    paths_path = root / "src/connection/paths.rs"
    connection_path = root / "src/connection/mod.rs"
    paths = paths_path.read_text(encoding="utf-8")
    connection = connection_path.read_text(encoding="utf-8")
    if "RemoteCidsAvailable" in paths or "first_for_path" in connection:
        raise ValueError("unexpected existing native CID readiness bridge")
    paths = replace(paths, "pub enum PathEvent {\n", "pub enum PathEvent {\n" + NATIVE_CID_EVENT)
    connection = replace(connection, """                    let remote_cids = self
                        .remote_cids
                        .entry(path_id)
                        .or_insert_with(|| CidQueue::new(frame.id));""", NATIVE_CID_FIRST + """                    let remote_cids = self
                        .remote_cids
                        .entry(path_id)
                        .or_insert_with(|| CidQueue::new(frame.id));""")
    connection = replace(connection, """                    if self.side.is_server()
                        && path_id == PathId::ZERO""", NATIVE_CID_READY + """                    if self.side.is_server()
                        && path_id == PathId::ZERO""")
    paths_path.write_text(paths, encoding="utf-8", newline="\n")
    connection_path.write_text(connection, encoding="utf-8", newline="\n")


NATIVE_PATH_API = """    /// Establishes an explicit native path on this authenticated client connection.
    /// The caller bounds the wait and closes an unpublished connection on failure.
    /// cancel-safe: NO — cancellation stops waiting, not admitted path validation.
    pub async fn ensure_native_path(&self, remote: std::net::SocketAddr) -> std::io::Result<()> {
        use futures_util::StreamExt;
        use std::{io, net::{IpAddr, SocketAddr}};
        let ip = remote.ip().to_canonical();
        let synthetic = matches!(ip, IpAddr::V6(ip)
            if ip.octets()[..6] == [0xfd, 0x15, 0x07, 0x0a, 0x51, 0x0b]);
        if self.side().is_server() || remote.port() == 0 || ip.is_unspecified()
            || ip.is_multicast() || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
            || synthetic
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "a native client path is required"));
        }
        let remote = if ip.is_ipv4() { SocketAddr::new(ip, remote.port()) } else { remote };
        let mut events = self.inner.path_events();
        let mut snapshots = self.paths_stream();
        let (opening, id) = loop {
            let opening = self.inner.open_path_ensure_retained(noq::FourTuple::new(remote, None), noq::PathStatus::Backup);
            if let Some(id) = opening.path_id() { break (opening, id); }
            match opening.await {
                Err(noq::PathError::RemoteCidsExhausted) => {}
                Err(error) => return Err(io::Error::other(error)),
                Ok(_) => return Err(io::Error::other("path admission omitted its identifier")),
            }
            loop {
                tokio::select! {
                    biased;
                    error = self.inner.closed() => return Err(io::Error::new(io::ErrorKind::BrokenPipe, error)),
                    event = events.next() => match event {
                        Some(Ok(noq::PathEvent::RemoteCidsAvailable { .. })) => break,
                        Some(Ok(_)) => {},
                        Some(Err(_)) => return Err(io::Error::other("native path event history lost")),
                        None => return Err(io::ErrorKind::BrokenPipe.into()),
                    }
                }
            }
        };
        tokio::pin!(opening);
        let (mut opened, mut observed) = (false, false);
        loop {
            tokio::select! {
                biased;
                error = self.inner.closed() => return Err(io::Error::new(io::ErrorKind::BrokenPipe, error)),
                event = events.next() => match event {
                    Some(Ok(noq::PathEvent::Abandoned { id: abandoned, reason, .. })) if abandoned == id => {
                        return Err(io::Error::new(io::ErrorKind::NotConnected,
                            format!("native path {id:?} was abandoned: {reason:?}")));
                    }
                    Some(Err(_)) => return Err(io::Error::other("native path event history lost")),
                    None => return Err(io::ErrorKind::BrokenPipe.into()),
                    Some(Ok(_)) => {}
                },
                result = &mut opening, if !opened => {
                    let _path = result.map_err(|error| match error {
                        noq::PathError::ValidationFailed => io::Error::new(io::ErrorKind::NotConnected, error),
                        error => io::Error::other(error),
                    })?;
                    opened = true;
                }
                snapshot = snapshots.next() => {
                    let Some(snapshot) = snapshot else { return Err(io::ErrorKind::BrokenPipe.into()); };
                    observed = snapshot.get(id).is_some_and(|path| matches!(path.remote_addr(),
                        iroh_base::TransportAddr::Ip(address)
                            if address.ip().to_canonical() == ip && address.port() == remote.port()));
                }
            }
            if opened && observed { return Ok(()); }
        }
    }

"""


ATTEMPT_ID_API = """    /// Names one attempt of a peer: length and bytes of its original destination CID.
    pub fn attempt_id(&self) -> [u8; 21] {
        let cid = self.inner.orig_dst_cid();
        let mut id = [0; 21];
        id[0] = cid.len() as u8;
        id[1..=cid.len()].copy_from_slice(&cid);
        id
    }

"""


def native_path_bridge(root: Path):
    path = root / "src/endpoint/connection.rs"
    text = path.read_text(encoding="utf-8")
    if "pub async fn ensure_native_path(" in text:
        raise ValueError("unexpected existing native path bridge")
    text = replace(text, "impl Connection<HandshakeCompleted> {\n",
                   "impl Connection<HandshakeCompleted> {\n" + NATIVE_PATH_API)
    text = replace(text, "impl Incoming {\n", "impl Incoming {\n" + ATTEMPT_ID_API)
    remote_path = root / "src/socket/remote_map/remote_state.rs"
    remote = replace(remote_path.read_text(encoding="utf-8"),
                     "NoqPathEvent::RemoteStatus { .. } | NoqPathEvent::ObservedAddr { .. } => {",
                     "NoqPathEvent::RemoteStatus { .. } | NoqPathEvent::ObservedAddr { .. } | NoqPathEvent::RemoteCidsAvailable { .. } => {")
    path.write_text(text, encoding="utf-8", newline="\n")
    remote_path.write_text(remote, encoding="utf-8", newline="\n")


NATIVE_RETENTION_PROTO_API = """    /// Ensures a path and retains its ID against automatic application pruning.
    /// Retention does not prevent explicit close, remote abandonment, or timeouts.
    pub fn open_path_ensure_retained(
        &mut self,
        network_path: FourTuple,
        initial_status: PathStatus,
        now: Instant,
    ) -> Result<(PathId, bool), PathError> {
        let (id, existed) = self.open_path_ensure(network_path, initial_status, now)?;
        self.paths.get_mut(&id).expect("an ensured path exists").retained_by_application = true;
        Ok((id, existed))
    }

    /// Atomically skips retained paths during automatic application pruning.
    /// Returns true only when the ordinary close operation was performed.
    pub fn close_path_if_unretained(
        &mut self,
        now: Instant,
        path_id: PathId,
        error_code: VarInt,
    ) -> Result<bool, ClosePathError> {
        if !self.abandoned_paths.contains(&path_id)
            && self.paths.get(&path_id).is_some_and(|path| path.retained_by_application)
        {
            return Ok(false);
        }
        self.close_path(now, path_id, error_code).map(|()| true)
    }

"""
NATIVE_RETENTION_FIELD = "    pub(super) retained_by_application: bool,\n"
NATIVE_RETENTION_INITIAL = "                    retained_by_application: false,\n"


def native_path_retention(root: Path):
    paths_path = root / "src/connection/paths.rs"
    connection_path = root / "src/connection/mod.rs"
    paths = paths_path.read_text(encoding="utf-8")
    connection = connection_path.read_text(encoding="utf-8")
    if "retained_by_application" in paths or "open_path_ensure_retained" in connection:
        raise ValueError("unexpected existing native path retention")
    paths = replace(paths, "pub(super) struct PathState {\n",
                    "pub(super) struct PathState {\n" + NATIVE_RETENTION_FIELD)
    connection = replace(connection, "                    prev: None,\n                },",
                         "                    prev: None,\n" + NATIVE_RETENTION_INITIAL + "                },")
    connection = replace(connection, "PathState { data, prev: None }",
                         "PathState { data, prev: None, retained_by_application: false }")
    anchor = "    /// Opens a new path only if no path on the same network path currently exists.\n"
    connection = replace(connection, anchor, NATIVE_RETENTION_PROTO_API + anchor)
    paths_path.write_text(paths, encoding="utf-8", newline="\n")
    connection_path.write_text(connection, encoding="utf-8", newline="\n")


def strip_native_path_retention(connection):
    connection = replace(connection, NATIVE_RETENTION_PROTO_API, "")
    connection = replace(connection, NATIVE_RETENTION_INITIAL, "")
    return replace(connection, "PathState { data, prev: None, retained_by_application: false }",
                   "PathState { data, prev: None }")


NATIVE_PRUNE_SURVIVOR = """            let native_survivor = conn_state.paths.iter()
                .filter(|(id, tuple)| tuple.is_ip() && conn.path(**id).is_some())
                .min_by_key(|(id, tuple)| (*tuple != &selected, **id))
                .map(|(id, _)| *id);

"""
NATIVE_PRUNE_SWAPS = (
    ("            for (path_id, path_fourtuple) in conn_state.paths.iter() {",
     NATIVE_PRUNE_SURVIVOR + "            for (path_id, path_fourtuple) in conn_state.paths.iter() {"),
    ("// Closes redundant IP paths so that at most one remains per connection.",
     "// Keep a live IP survivor and every explicitly retained path."),
    ("conn_state.paths.values().filter(|a| a.is_ip()).count() > 1",
     "Some(*path_id) != native_survivor"),
    ("match path.close() {", "match path.close_if_unretained() {"),
    ("                        Ok(()) => {}\n                    }\n                    continue;",
     "                        Ok(false) => self.state.set_path_status(*conn_id, &path, path_fourtuple),\n"
     "                        Ok(true) => {}\n                    }\n                    continue;"),
)


def native_path_retention_bridge(root: Path):
    path = root / "src/socket/remote_map/remote_state.rs"
    text = path.read_text(encoding="utf-8")
    if "native_survivor" in text or "close_if_unretained" in text:
        raise ValueError("unexpected existing native path pruning retention")
    for old, new in NATIVE_PRUNE_SWAPS:
        text = replace(text, old, new)
    path.write_text(text, encoding="utf-8", newline="\n")
