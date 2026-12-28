use std::{error::Error, fmt, io, time::Duration};

use tokio::time::Instant;

use super::observe;

/// Sha'ar-owned, backend-independent classification of a transport failure.
/// It is mapped at the boundary from the underlying transport reports; no
/// transport error value is ever retained or exposed. Unknown causes fall
/// back to [`FailureKind::Other`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureKind {
    /// The peer refused the connection.
    Refused,
    /// The operation exceeded its deadline.
    TimedOut,
    /// No usable route or address was available.
    Unreachable,
    /// The connection, the endpoint or the stream was closed.
    Closed,
    /// The request was rejected before any transport was established.
    Rejected,
    /// The local address or port is already in use.
    AddressInUse,
    /// A local operation was not permitted.
    PermissionDenied,
    /// An input or a negotiated protocol was invalid.
    Protocol,
    /// Any other failure; the underlying cause is withheld.
    Other,
}

impl From<io::ErrorKind> for FailureKind {
    fn from(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::ConnectionRefused => Self::Refused,
            io::ErrorKind::TimedOut => Self::TimedOut,
            io::ErrorKind::NotConnected
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::NetworkUnreachable => Self::Unreachable,
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => Self::Closed,
            io::ErrorKind::AddrInUse => Self::AddressInUse,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            io::ErrorKind::InvalidInput
            | io::ErrorKind::InvalidData
            | io::ErrorKind::Unsupported => Self::Protocol,
            _ => Self::Other,
        }
    }
}

/// Classifies a QUIC-level connection close by the reported kind only.
fn connection_kind(reason: &iroh::endpoint::ConnectionError) -> FailureKind {
    use iroh::endpoint::ConnectionError;
    match reason {
        ConnectionError::TimedOut => FailureKind::TimedOut,
        ConnectionError::LocallyClosed | ConnectionError::ApplicationClosed(_) => {
            FailureKind::Closed
        }
        _ => FailureKind::Other,
    }
}

/// Test-only trail of the raw connect errors that become a redacted `Connect` kind, so a flaky
/// test can print what the withheld cause was. Bounded; never compiled into a product build.
#[cfg(test)]
pub(crate) mod raw_connect_trail {
    use std::sync::Mutex;

    const KEPT: usize = 16;
    static TRAIL: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub(super) fn record(error: &iroh::endpoint::ConnectError) {
        let mut trail = TRAIL.lock().expect("raw connect trail");
        if trail.len() == KEPT {
            trail.remove(0);
        }
        trail.push(format!("{error:?}"));
    }

    /// Takes the recorded raw errors, oldest first.
    pub(crate) fn take() -> Vec<String> {
        std::mem::take(&mut *TRAIL.lock().expect("raw connect trail"))
    }
}

/// Classifies a handshake-stage failure; unlisted shapes stay unclassified.
fn connecting_kind(error: &iroh::endpoint::ConnectingError) -> FailureKind {
    match error {
        iroh::endpoint::ConnectingError::ConnectionError { source, .. } => connection_kind(source),
        _ => FailureKind::Other,
    }
}

/// Classifies a connect failure by the reported cause only; unlisted shapes
/// (including unknown future transport reports) stay unclassified.
fn connect_kind(error: &iroh::endpoint::ConnectError) -> FailureKind {
    use iroh::endpoint::{ConnectError, ConnectWithOptsError};
    match error {
        ConnectError::Connection { source, .. } => connection_kind(source),
        ConnectError::Connecting { source, .. } => connecting_kind(source),
        ConnectError::Connect {
            source: ConnectWithOptsError::NoAddress { .. },
            ..
        } => FailureKind::Unreachable,
        ConnectError::Connect {
            source: ConnectWithOptsError::LocallyRejected { .. },
            ..
        } => FailureKind::Rejected,
        ConnectError::Connect {
            source: ConnectWithOptsError::EndpointClosed { .. },
            ..
        } => FailureKind::Closed,
        ConnectError::Connect {
            source: ConnectWithOptsError::InvalidAlpn { .. },
            ..
        } => FailureKind::Protocol,
        _ => FailureKind::Other,
    }
}

impl FailureKind {
    /// Classifies an iroh bind failure by walking its reported source chain:
    /// only a standard I/O cause is interpreted by kind, everything else
    /// stays [`FailureKind::Other`].
    pub(crate) fn from_bind(error: &iroh::endpoint::BindError) -> Self {
        let mut source = error.source();
        while let Some(error) = source {
            if let Some(io) = error.downcast_ref::<io::Error>() {
                return Self::from(io.kind());
            }
            source = error.source();
        }
        Self::Other
    }

    /// The kind reported by a handshaking failure.
    pub(crate) fn from_connecting(error: &iroh::endpoint::ConnectingError) -> Self {
        connecting_kind(error)
    }
}

/// Admission and transport failures; remote reason strings are never parsed as types.
/// Foreign transport failures are carried only as the Sha'ar-owned [`FailureKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkError {
    InvalidLimits,
    AllowlistTooLarge,
    InvalidAddress,
    InvalidConnectionSetting { field: &'static str },
    Capacity,
    Closed,
    Deadline,
    AccessDenied,
    PeerMismatch,
    Protocol,
    Bind { kind: FailureKind },
    Connect { kind: FailureKind },
    Handshake { kind: FailureKind },
    Signaling { kind: FailureKind },
    SignalingOperation { kind: FailureKind },
    NativePath { kind: FailureKind },
}

impl NetworkError {
    pub(super) fn from_connect(error: iroh::endpoint::ConnectError) -> Self {
        use iroh::endpoint::{
            ConnectError, ConnectWithOptsError, ConnectingError, ConnectionError, QuicConnectError,
            VarInt,
        };
        if matches!(&error,
            ConnectError::Connection { source: ConnectionError::ApplicationClosed(close), .. }
            | ConnectError::Connecting { source: ConnectingError::ConnectionError { source: ConnectionError::ApplicationClosed(close), .. }, .. }
            if close.error_code == VarInt::from_u32(super::session::ACCESS_DENIED))
        {
            return Self::AccessDenied;
        }
        if matches!(
            &error,
            ConnectError::Connect {
                source: ConnectWithOptsError::Noq {
                    source: QuicConnectError::TooManyConnections,
                    ..
                },
                ..
            }
        ) {
            return Self::Capacity;
        }
        if matches!(
            &error,
            ConnectError::Connection {
                source: ConnectionError::TimedOut,
                ..
            } | ConnectError::Connecting {
                source: ConnectingError::ConnectionError {
                    source: ConnectionError::TimedOut,
                    ..
                },
                ..
            }
        ) {
            return Self::Deadline;
        }
        #[cfg(test)]
        raw_connect_trail::record(&error);
        Self::Connect {
            kind: connect_kind(&error),
        }
    }

    pub(super) fn from_handshake(error: iroh::endpoint::ConnectingError) -> Self {
        if matches!(
            &error,
            iroh::endpoint::ConnectingError::ConnectionError {
                source: iroh::endpoint::ConnectionError::TimedOut,
                ..
            }
        ) {
            Self::Deadline
        } else {
            Self::Handshake {
                kind: connecting_kind(&error),
            }
        }
    }

    /// Maps a signaling-carrier failure; only the kind is retained.
    pub(crate) fn signaling(error: io::Error) -> Self {
        Self::Signaling {
            kind: FailureKind::from(error.kind()),
        }
    }

    /// Maps a signaling-operation failure; only the kind is retained.
    pub(crate) fn signaling_operation(error: io::Error) -> Self {
        Self::SignalingOperation {
            kind: FailureKind::from(error.kind()),
        }
    }

    /// Maps a native-path failure; only the kind is retained.
    pub(crate) fn native_path(error: io::Error) -> Self {
        Self::NativePath {
            kind: FailureKind::from(error.kind()),
        }
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLimits => "session limit must be between 1 and 32",
            Self::AllowlistTooLarge => "allowlist exceeds 256 entries",
            Self::InvalidAddress => "a usable native unicast address is required",
            Self::InvalidConnectionSetting { field } => {
                write!(f, "invalid connection setting: {field}")?;
                return Ok(());
            }
            Self::Capacity => "session admission limit reached",
            Self::Closed => "endpoint or session is closed",
            Self::Deadline => "handshake deadline exceeded",
            Self::AccessDenied => "peer is not allowed",
            Self::PeerMismatch => "authenticated peer does not match the pinned key",
            Self::Protocol => "unexpected application protocol",
            Self::Bind { .. } => "native endpoint bind failed",
            Self::Connect { .. } => "native peer connection failed",
            Self::Handshake { .. } => "peer handshake failed",
            Self::Signaling { .. } => "signaling carrier initialization failed",
            Self::SignalingOperation { .. } => "signaling operation failed",
            Self::NativePath { .. } => "native QUIC path establishment failed",
        };
        f.write_str(message)
    }
}

impl NetworkError {
    /// The operator line for a refused or failed session; the reason is a fixed text, never an address or a key.
    pub(crate) fn rejected_line(&self) -> String {
        format!("shaar: rejected/failed session: {self}")
    }
}

/// Most refused-session lines one accept loop prints per [`REFUSAL_WINDOW`].
const REFUSAL_LINES: u32 = 8;
/// The window of that bound; it opens at the first refusal after the previous one ended.
const REFUSAL_WINDOW: Duration = Duration::from_secs(10);

/// The bounded printer of the lines that a remote peer can drive, so that it cannot flood
/// the operator output. Suppressed lines are counted and the count is printed with the next
/// line after the window, by [`Self::flush`] or, at the latest, on drop. Public only for the
/// Server's command line.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct RefusalLines {
    /// What the count names; `None` is the refused sessions.
    what: Option<&'static str>,
    window: Option<Instant>,
    printed: u32,
    suppressed: u64,
}

impl RefusalLines {
    /// A bound of its own whose count is named `what`.
    pub(crate) fn of(what: &'static str) -> Self {
        Self {
            what: Some(what),
            ..Self::default()
        }
    }

    /// Prints `line`, or counts it when the window is full.
    pub fn refused(&mut self, line: &str) {
        self.note(Instant::now(), line, &mut observe::emit_str);
    }

    /// When the count of suppressed lines is due; `None` while nothing is suppressed.
    pub fn deadline(&self) -> Option<Instant> {
        let start = self.window.filter(|_| self.suppressed > 0)?;
        Some(start + REFUSAL_WINDOW)
    }

    /// Waits for [`Self::deadline`]; pends forever without one. cancel-safe: YES.
    pub async fn wait(deadline: Option<Instant>) {
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }

    /// Prints the count of suppressed lines, if any.
    pub fn flush(&mut self) {
        self.summarize(&mut observe::emit_str);
    }

    /// Counts one line without printing: the count that is due, and whether the line may be
    /// printed. For a shared bound, which prints after releasing its lock.
    pub(crate) fn admit(&mut self, now: Instant) -> (Option<String>, bool) {
        let mut due = None;
        if self
            .window
            .is_none_or(|start| now.duration_since(start) >= REFUSAL_WINDOW)
        {
            due = self.take_count();
            self.window = Some(now);
            self.printed = 0;
        }
        let print = self.printed < REFUSAL_LINES;
        if print {
            self.printed += 1;
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
        }
        (due, print)
    }

    /// Takes the count of suppressed lines as its line, if any.
    pub(crate) fn take_count(&mut self) -> Option<String> {
        let count = std::mem::take(&mut self.suppressed);
        let what = self.what.unwrap_or("refused-session");
        (count > 0).then(|| format!("shaar: {what} lines suppressed={count}"))
    }

    /// The lines counted and not yet reported.
    pub fn suppressed(&self) -> u64 {
        self.suppressed
    }

    fn note(&mut self, now: Instant, line: &str, out: &mut impl FnMut(&str)) {
        let (due, print) = self.admit(now);
        if let Some(due) = due {
            out(&due);
        }
        if print {
            out(line);
        }
    }

    fn summarize(&mut self, out: &mut impl FnMut(&str)) {
        if let Some(count) = self.take_count() {
            out(&count);
        }
    }
}

impl Drop for RefusalLines {
    fn drop(&mut self) {
        self.flush();
    }
}

impl Error for NetworkError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        // Every variant renders fixed text only; no underlying transport
        // error is retained, so there is never a source to expose.
        None
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::{
        FailureKind, NetworkError, REFUSAL_LINES, REFUSAL_WINDOW, RefusalLines, connect_kind,
        connecting_kind, connection_kind,
    };
    use std::time::Duration;
    use tokio::time::Instant;

    #[test]
    fn refused_session_lines_are_bounded_per_window_and_the_rest_counted() {
        let mut lines = RefusalLines::default();
        let mut out = Vec::new();
        let start = Instant::now();
        let tick = Duration::from_millis(1);
        lines.note(start, "first", &mut |line| out.push(line.to_owned()));
        assert_eq!(out, ["first"], "the first refusal is printed at once");
        assert_eq!(lines.deadline(), None);
        for _ in 0..1000 {
            lines.note(start + tick, "more", &mut |line| out.push(line.to_owned()));
        }
        assert_eq!(out.len(), REFUSAL_LINES as usize);
        assert_eq!(lines.deadline(), Some(start + REFUSAL_WINDOW));

        // The next window reports the count first, then prints at once.
        out.clear();
        let next = start + REFUSAL_WINDOW;
        lines.note(next, "next", &mut |line| out.push(line.to_owned()));
        let count = 1001 - u64::from(REFUSAL_LINES);
        let summary = format!("shaar: refused-session lines suppressed={count}");
        assert_eq!(out, [summary.as_str(), "next"]);

        // A flood that stops is still reported, once.
        for _ in 0..REFUSAL_LINES {
            lines.note(next + tick, "more", &mut |line| out.push(line.to_owned()));
        }
        out.clear();
        lines.summarize(&mut |line| out.push(line.to_owned()));
        lines.summarize(&mut |line| out.push(line.to_owned()));
        assert_eq!(out, ["shaar: refused-session lines suppressed=1"]);
        assert_eq!(lines.deadline(), None);
    }

    #[test]
    fn a_named_bound_reports_its_count_under_its_name() {
        let mut lines = RefusalLines::of("ygg accept parked");
        let mut out = Vec::new();
        let start = Instant::now();
        for _ in 0..=REFUSAL_LINES {
            lines.note(start, "parked", &mut |line| out.push(line.to_owned()));
        }
        assert_eq!(lines.suppressed(), 1);
        out.clear();
        lines.summarize(&mut |line| out.push(line.to_owned()));
        assert_eq!(out, ["shaar: ygg accept parked lines suppressed=1"]);
    }

    #[test]
    fn the_rejected_line_names_the_fixed_reason_of_each_kind() {
        for (error, reason) in [
            (NetworkError::Deadline, "handshake deadline exceeded"),
            (NetworkError::AccessDenied, "peer is not allowed"),
            (
                NetworkError::PeerMismatch,
                "authenticated peer does not match the pinned key",
            ),
            (NetworkError::Capacity, "session admission limit reached"),
            (NetworkError::Closed, "endpoint or session is closed"),
            (NetworkError::Protocol, "unexpected application protocol"),
        ] {
            assert_eq!(
                error.rejected_line(),
                format!("shaar: rejected/failed session: {reason}")
            );
        }
    }

    const SENTINEL: &str = "sentinel-secret-7f3a";

    #[test]
    fn the_io_kind_mapping_covers_the_reported_table_and_falls_back_to_other() {
        use std::io::ErrorKind as K;
        let cases = [
            (K::ConnectionRefused, FailureKind::Refused),
            (K::TimedOut, FailureKind::TimedOut),
            (K::NotConnected, FailureKind::Unreachable),
            (K::AddrNotAvailable, FailureKind::Unreachable),
            (K::ConnectionReset, FailureKind::Closed),
            (K::BrokenPipe, FailureKind::Closed),
            (K::UnexpectedEof, FailureKind::Closed),
            (K::AddrInUse, FailureKind::AddressInUse),
            (K::PermissionDenied, FailureKind::PermissionDenied),
            (K::InvalidInput, FailureKind::Protocol),
            (K::InvalidData, FailureKind::Protocol),
            (K::Unsupported, FailureKind::Protocol),
            (K::WouldBlock, FailureKind::Other),
            (K::Other, FailureKind::Other),
            (K::StorageFull, FailureKind::Other),
        ];
        for (io_kind, expected) in cases {
            assert_eq!(FailureKind::from(io_kind), expected, "io kind {io_kind:?}");
        }
    }

    #[test]
    fn every_variant_renders_fixed_text_without_any_source_or_upstream_details() {
        let cases = [
            (
                NetworkError::Bind {
                    kind: FailureKind::AddressInUse,
                },
                "native endpoint bind failed",
            ),
            (
                NetworkError::Connect {
                    kind: FailureKind::TimedOut,
                },
                "native peer connection failed",
            ),
            (
                NetworkError::Handshake {
                    kind: FailureKind::Closed,
                },
                "peer handshake failed",
            ),
            (
                NetworkError::Signaling {
                    kind: FailureKind::Other,
                },
                "signaling carrier initialization failed",
            ),
            (
                NetworkError::SignalingOperation {
                    kind: FailureKind::Protocol,
                },
                "signaling operation failed",
            ),
            (
                NetworkError::NativePath {
                    kind: FailureKind::Unreachable,
                },
                "native QUIC path establishment failed",
            ),
        ];
        for (error, message) in cases {
            assert_eq!(error.to_string(), message);
            assert!(error.source().is_none());
            let rendered = format!("{error:?}");
            assert!(!rendered.contains(SENTINEL));
        }
    }

    #[test]
    fn a_sentinel_io_error_is_reduced_to_its_kind_only() {
        let error = NetworkError::signaling(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            SENTINEL,
        ));
        assert_eq!(
            error,
            NetworkError::Signaling {
                kind: FailureKind::Refused
            }
        );
        assert_eq!(error.to_string(), "signaling carrier initialization failed");
        assert!(error.source().is_none());
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(SENTINEL));
    }

    #[test]
    fn a_sentinel_io_error_is_reduced_to_its_kind_by_signaling_operation() {
        let error = NetworkError::signaling_operation(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            SENTINEL,
        ));
        assert_eq!(
            error,
            NetworkError::SignalingOperation {
                kind: FailureKind::PermissionDenied
            }
        );
        assert_eq!(error.to_string(), "signaling operation failed");
        assert!(error.source().is_none());
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(SENTINEL));
    }

    #[test]
    fn a_sentinel_io_error_is_reduced_to_its_kind_by_native_path() {
        let error = NetworkError::native_path(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            SENTINEL,
        ));
        assert_eq!(
            error,
            NetworkError::NativePath {
                kind: FailureKind::Unreachable
            }
        );
        assert_eq!(error.to_string(), "native QUIC path establishment failed");
        assert!(error.source().is_none());
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(SENTINEL));
    }

    #[test]
    fn the_connection_close_mapping_covers_representatives_and_falls_back_to_other() {
        use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};
        let closed = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(7),
            reason: SENTINEL.into(),
        });
        let cases = [
            (ConnectionError::TimedOut, FailureKind::TimedOut),
            (closed, FailureKind::Closed),
            (ConnectionError::LocallyClosed, FailureKind::Closed),
            (ConnectionError::Reset, FailureKind::Other),
            (ConnectionError::CidsExhausted, FailureKind::Other),
        ];
        for (reason, expected) in &cases {
            assert_eq!(connection_kind(reason), *expected, "reason {reason:?}");
        }
    }

    #[test]
    fn the_handshake_mapping_covers_a_representative_and_falls_back_to_other() {
        use iroh::endpoint::{ConnectingError, ConnectionError};
        let representative = ConnectingError::from(ConnectionError::TimedOut);
        assert_eq!(connecting_kind(&representative), FailureKind::TimedOut);
        assert_eq!(
            FailureKind::from_connecting(&representative),
            FailureKind::TimedOut
        );
        // An unlisted close reason stays unclassified, never guessed.
        assert_eq!(
            connecting_kind(&ConnectingError::from(ConnectionError::Reset)),
            FailureKind::Other
        );
    }

    #[test]
    fn a_foreign_application_close_reason_never_reaches_the_handshake_error() {
        use iroh::endpoint::{ApplicationClose, ConnectingError, ConnectionError, VarInt};
        let reason = ConnectionError::ApplicationClosed(ApplicationClose {
            error_code: VarInt::from_u32(9),
            reason: SENTINEL.into(),
        });
        let error = NetworkError::from_handshake(ConnectingError::from(reason));
        assert_eq!(
            error,
            NetworkError::Handshake {
                kind: FailureKind::Closed
            }
        );
        assert_eq!(error.to_string(), "peer handshake failed");
        assert!(error.source().is_none());
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(SENTINEL), "close reason leaked");
    }

    #[test]
    fn the_connect_mapping_covers_representatives_and_falls_back_to_other() {
        use iroh::endpoint::{ConnectError, ConnectingError, ConnectionError};
        // Only values that carry a cause can be built outside iroh; its unit
        // shapes (no address, rejected, closed endpoint, bad ALPN) cannot.
        let cases = [
            (
                ConnectError::from(ConnectionError::TimedOut),
                FailureKind::TimedOut,
            ),
            (
                ConnectError::from(ConnectionError::LocallyClosed),
                FailureKind::Closed,
            ),
            (
                ConnectError::from(ConnectingError::from(ConnectionError::TimedOut)),
                FailureKind::TimedOut,
            ),
            (
                ConnectError::from(ConnectionError::Reset),
                FailureKind::Other,
            ),
        ];
        for (error, expected) in &cases {
            assert_eq!(connect_kind(error), *expected, "error {error:?}");
        }
    }
}
