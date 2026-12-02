use std::{error::Error, fmt};

/// Admission and transport failures; remote reason strings are never parsed as types.
#[derive(Debug)]
pub enum NetworkError {
    InvalidLimits,
    AllowlistTooLarge,
    InvalidAddress,
    Capacity,
    Closed,
    Deadline,
    AccessDenied,
    PeerMismatch,
    Protocol,
    Bind(Box<iroh::endpoint::BindError>),
    Connect(Box<iroh::endpoint::ConnectError>),
    Handshake(Box<iroh::endpoint::ConnectingError>),
    Signaling(std::io::Error),
    SignalingOperation(std::io::Error),
    NativePath(std::io::Error),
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
        Self::Connect(Box::new(error))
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
            Self::Handshake(Box::new(error))
        }
    }
}

impl fmt::Display for NetworkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLimits => "session limit must be between 1 and 32",
            Self::AllowlistTooLarge => "allowlist exceeds 256 entries",
            Self::InvalidAddress => "a usable native unicast address is required",
            Self::Capacity => "session admission limit reached",
            Self::Closed => "endpoint or session is closed",
            Self::Deadline => "handshake deadline exceeded",
            Self::AccessDenied => "peer is not allowed",
            Self::PeerMismatch => "authenticated peer does not match the pinned key",
            Self::Protocol => "unexpected application protocol",
            Self::Bind(_) => "native endpoint bind failed",
            Self::Connect(_) => "native peer connection failed",
            Self::Handshake(_) => "peer handshake failed",
            Self::Signaling(_) => "signaling carrier initialization failed",
            Self::SignalingOperation(_) => "signaling operation failed",
            Self::NativePath(_) => "native QUIC path establishment failed",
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

impl Error for NetworkError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Bind(source) => Some(source.as_ref()),
            Self::Connect(source) => Some(source.as_ref()),
            Self::Handshake(source) => Some(source.as_ref()),
            Self::Signaling(source)
            | Self::SignalingOperation(source)
            | Self::NativePath(source) => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NetworkError;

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
}
