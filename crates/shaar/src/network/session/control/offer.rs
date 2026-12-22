//! What an endpoint offers one inbound handshake. The ALPN is known only once the
//! handshake runs, so a full data pool cannot refuse the attempt outright while control is
//! free. It offers the control ALPN alone instead: a data client then fails inside its own
//! handshake, as with an outright refusal, and never sees a session that closes at once.

use std::sync::Arc;

use iroh::endpoint::{
    ConnectingError, Connection, ConnectionError, Incoming, ServerConfig, TransportErrorCode,
};

use super::ControlContext;
use crate::network::{AdmissionSlots, CONTROL_ALPN};

/// The TLS alert `no_application_protocol` (RFC 7301).
const NO_APPLICATION_PROTOCOL: u8 = 120;

/// The control channel attached to one endpoint: the shared context and the prepared
/// configuration of this endpoint that offers the control ALPN alone.
pub(crate) struct ControlPort {
    context: ControlContext,
    control_only: Arc<ServerConfig>,
}

impl ControlPort {
    pub(crate) fn new(endpoint: &iroh::Endpoint, context: ControlContext) -> Self {
        let control_only = endpoint
            .create_server_config_builder(vec![CONTROL_ALPN.to_vec()])
            .build();
        Self {
            context,
            control_only: Arc::new(control_only),
        }
    }

    pub(crate) fn context(&self) -> &ControlContext {
        &self.context
    }
}

/// The ALPNs offered to one inbound attempt.
pub(crate) enum Offer {
    /// Everything the endpoint advertises.
    All,
    /// No data slot is free: control only.
    ControlOnly(Arc<ServerConfig>),
}

/// Why an offered handshake did not complete.
pub(crate) enum OfferFailure {
    /// The peer asked for data while only control was offered.
    NoDataSlot,
    Handshake(ConnectingError),
}

impl Offer {
    /// Read-only: takes no permit. `None` means that nothing is free and the attempt is
    /// refused before any handshake work.
    pub(crate) fn of(slots: &AdmissionSlots, control: Option<&ControlPort>) -> Option<Self> {
        if slots.available_permits() > 0 {
            return Some(Self::All);
        }
        control
            .filter(|port| port.context.has_capacity())
            .map(|port| Self::ControlOnly(Arc::clone(&port.control_only)))
    }

    /// Runs the handshake under this offer.
    /// cancel-safe: NO — dropping the future abandons this one handshake.
    pub(crate) async fn handshake(self, incoming: Incoming) -> Result<Connection, OfferFailure> {
        match self {
            Self::All => incoming.await.map_err(OfferFailure::Handshake),
            Self::ControlOnly(config) => {
                // A short client hello is refused right in `accept_with`, a long one later.
                let result = match incoming.accept_with(config) {
                    Ok(accepting) => accepting.await,
                    Err(error) => Err(ConnectingError::from(error)),
                };
                result.map_err(|error| {
                    if no_common_alpn(&error) {
                        OfferFailure::NoDataSlot
                    } else {
                        OfferFailure::Handshake(error)
                    }
                })
            }
        }
    }
}

fn no_common_alpn(error: &ConnectingError) -> bool {
    matches!(
        error,
        ConnectingError::ConnectionError {
            source: ConnectionError::TransportError(error),
            ..
        } if error.code == TransportErrorCode::crypto(NO_APPLICATION_PROTOCOL)
    )
}
