#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::print_stderr))]
//! Identity, startup configuration and bounded native endpoints for Sha'ar Stack.

// The guide example is compiled as part of the crate and names it `shaar`, as a user would.
extern crate self as shaar;

pub mod config;
pub mod identity;
mod native_discovery;
pub mod network;
mod path;
pub mod startup;

pub use identity::Identity;
pub use network::{
    ConnectionActionError, ConnectionObserver, ConnectionSnapshot, ConnectionState,
    DEFAULT_MAX_FRAME, FrameError, FrameReader, FrameWriter, Framed, SendStart, ServiceStream,
};
pub use startup::facade::{
    AccessError, AddressError, AddressId, AddressInfo, AddressRegistry, AllowList, AllowListError,
    BudgetError, Client, ClientBuilder, ClientStatus, ConnectionSettings, Contact, ContactProgress,
    ContactRetry, ContactState, ControlError, DEFAULT_LIVE_LIMIT, Domain, GroupFailure,
    GroupStatus, Grouping, HARD_LIVE_LIMIT, HARD_PEER_LIMIT, Handler, JournalSeal, KeyAccess,
    KeyError, KeyRotationProof, ListenerState, LogSink, MAX_PEERS, Network, NetworkSpec,
    NodeStatus, OpenedStream, Peer, PeerError, PeerKey, PeerTarget, PlanError, ProgramBudget,
    ProgramTotals, PublicationFailure, PublicationOutcome, RelayHandle, RelayLimits, RelayService,
    RelayStatus, RotationBounds, RotationConfirm, RotationError, RotationFailure, RotationGroup,
    RotationHost, RotationNotice, RotationOffer, RotationOfferError, RotationPhase, RotationPlan,
    RotationRequest, RotationStage, RotationStatus, RotationTarget, RotationView, Rotator,
    RotatorError, RunningClient, RunningServer, SdkError, Server, ServerBudget, ServerBuilder,
    ServerControl, ServerEvent, Service, ServingState, SessionClose, ShareCodeError, Signature,
    StreamPath, TargetFailure, TargetRequest, TargetServer, VerifiedRotation, plan_rotation,
};
#[doc(hidden)]
pub use startup::facade::{AllowAction, allowlist_command};
