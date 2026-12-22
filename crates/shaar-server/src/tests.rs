#![forbid(unsafe_code)]

use shaar::network::{Endpoint, ForwardError, ServeReport};
use tokio::task::JoinSet;

#[path = "tests/admission.rs"]
mod admission;
#[path = "tests/allowlist.rs"]
mod allowlist;
#[path = "tests/capacity.rs"]
mod capacity;
#[path = "tests/composed.rs"]
mod composed;
#[path = "tests/production_join.rs"]
mod production_join;
#[path = "tests/runtime.rs"]
mod runtime;
#[path = "tests/shutdown.rs"]
mod shutdown;

/// The gated loop with a task set of its own.
async fn server_loop(
    endpoint: &mut Endpoint,
    target: std::net::SocketAddr,
    session_limit: usize,
    shutdown: &mut std::pin::Pin<Box<impl std::future::Future<Output = std::io::Result<()>>>>,
    program: &'static str,
) -> Result<(), String> {
    server_loop_with_sessions(
        endpoint,
        target,
        session_limit,
        shutdown,
        JoinSet::new(),
        program,
    )
    .await
}

/// The gated loop over the caller's task set.
async fn server_loop_with_sessions(
    endpoint: &mut Endpoint,
    target: std::net::SocketAddr,
    session_limit: usize,
    shutdown: &mut std::pin::Pin<Box<impl std::future::Future<Output = std::io::Result<()>>>>,
    mut sessions: JoinSet<Result<ServeReport, ForwardError>>,
    program: &'static str,
) -> Result<(), String> {
    super::server_loop_with_gate(
        endpoint,
        target,
        session_limit,
        shutdown,
        &mut sessions,
        || std::future::ready(()),
        program,
    )
    .await
}
