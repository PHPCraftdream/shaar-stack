//! The one stream-serving implementation both Server shapes dispatch through:
//! it selects exactly the configured Target or Handler and serves the session
//! with or without the shared budget gate.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::network::{ForwardError, ServeReport, Session, StreamGate};
use crate::startup::role::StreamHandler;

/// What the Server does with an admitted stream: exactly one fixed loopback
/// TCP target, or exactly one application handler.
#[derive(Clone)]
pub(in crate::startup) enum ServicePlan {
    Target(SocketAddr),
    Handler(StreamHandler),
}

impl ServicePlan {
    /// The fixed-target plan of a configured Server.
    pub(in crate::startup) fn of_target(target: SocketAddr) -> Self {
        Self::Target(target)
    }

    /// The handler plan of a configured Server.
    pub(in crate::startup) fn of_handler(handler: StreamHandler) -> Self {
        Self::Handler(handler)
    }

    /// The plan of a facade Server service: the fixed target as it is, and
    /// the Handler trait object wrapped as the shared StreamHandler.
    pub(in crate::startup) fn of_facade(service: &crate::startup::facade::Service) -> Self {
        match service {
            crate::startup::facade::Service::Target(target) => Self::of_target(*target),
            crate::startup::facade::Service::Handler(handler) => {
                let handler = Arc::clone(handler);
                Self::of_handler(Arc::new(move |peer, stream| handler.handle(peer, stream)))
            }
        }
    }
}

/// Serves one admitted session against the configured plan under the optional
/// gate. A panicking handler — in the factory call or while the future is
/// polled — fails that one stream only: the serving worker catches the panic,
/// counts the stream as failed and keeps serving the session.
pub(in crate::startup) async fn serve_streams_of(
    session: &mut Session,
    plan: &ServicePlan,
    gate: Option<StreamGate>,
    stop: impl Future<Output = ()>,
) -> Result<ServeReport, ForwardError> {
    let result = match (plan, gate) {
        (ServicePlan::Handler(handler), Some(gate)) => {
            let handler = Arc::clone(handler);
            session
                .serve_streams_gated(gate, move |peer, stream| handler(peer, stream), stop)
                .await
        }
        (ServicePlan::Handler(handler), None) => {
            let handler = Arc::clone(handler);
            session
                .serve_streams(move |peer, stream| handler(peer, stream), stop)
                .await
        }
        (ServicePlan::Target(target), Some(gate)) => session.serve_gated(gate, *target, stop).await,
        (ServicePlan::Target(target), None) => session.serve(*target, stop).await,
    };
    if session.is_revoked() {
        return Err(ForwardError::AccessDenied);
    }
    result
}
