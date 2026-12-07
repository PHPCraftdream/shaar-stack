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

pub use network::ServiceStream;
#[doc(hidden)]
pub use startup::facade::{AllowAction, allowlist_command};
pub use startup::facade::{
    AllowList, AllowListError, Client, ClientBuilder, Handler, KeyError, LogSink, Network,
    NetworkSpec, OpenedStream, PeerKey, RunningClient, RunningServer, SdkError, Server,
    ServerBuilder, Service, StreamPath,
};
