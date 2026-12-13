//! Bounded native QUIC admission and separately owned signaling carrier construction.
//!
//! A session authenticates the TLS peer, not a target TCP connection. Forwarding
//! is a separate layer. No raw endpoint/connection handle or early-data API is exposed.

mod admission;
mod error;
mod forwarding;
mod session;
pub(crate) mod signaling;

pub use admission::{Allowlist, Endpoint, Limits};
// Narrow crate-private re-export: the composed startup builds the custom-only
// payload endpoint from the admitted bridge (a production consumer exists).
pub(crate) use admission::ygg::YggEndpoint;
// The slotless punch probe capability the server-side responders drive.
pub(crate) use admission::ProbeHandle;
// The encapsulated shared admission-pool handle, flowed across every
// endpoint/accessor/hand-over/provenance boundary (ADAPTER-B4).
pub(crate) use admission::AdmissionSlots;
// The handover of a birthday-trial hit into a session (leaf BDAY-2c), used by both roles.
pub(crate) use admission::budget::{
    Activation, Budget as RegistryBudget, BudgetError as RegistryBudgetError, Registration,
};
pub(crate) use admission::hit::HitResume;
pub(crate) use admission::hit::handover::{
    Direction as HitDirection, Handover, HitSink, RESUME_WINDOW, ResumeReport, keep_resume,
    may_resume, resume_window,
};
pub use error::{FailureKind, NetworkError};
pub(crate) use forwarding::LocalForward;
pub(crate) use forwarding::StreamGate;
pub use forwarding::{ForwardError, ForwardStats, ServeReport, ServiceStream, observe};
pub use session::Session;
// The local provenance of one session, read by the Server ingress.
pub(crate) use session::Origin;
// Crate-visible re-export of the private session cleanup facility for runtime consumers.
pub(crate) use session::cleanup;
pub(crate) use signaling::SignaledEndpoint;
pub use signaling::ports;

/// Exact protocol identifier; no compatibility with historical draft protocols.
/// `/2` adds the stream-budget refusal status 3 of the forwarding exchange.
pub const ALPN: &[u8] = b"shaar/tcp/2";

const STREAM_LIMIT: u8 = 16;

/// QUIC-level concurrent bidi stream window advertised to the peer. quinn
/// queues `MAX_STREAMS` credit only once the unannounced share exceeds
/// `window / 8` (`queue_max_stream_id`), so the peer's announced budget can
/// trail freed streams by up to `window / 8`. Advertising the bare
/// `STREAM_LIMIT` therefore denied a peer its promised 16 concurrent streams
/// after drain history (P14 finding 12); this window keeps
/// `window - window / 8 >= STREAM_LIMIT`, so 16 concurrent opens always fit.
const STREAM_TRANSPORT_LIMIT: u8 = STREAM_LIMIT + 2;

// Re-exported only for the cfg(test)-only startup resources regression suite
// (chunk 2b).
#[cfg(test)]
pub(crate) use admission::negotiation_frames::RoleFrames;
#[cfg(test)]
pub(crate) use signaling::RelayFixture;
