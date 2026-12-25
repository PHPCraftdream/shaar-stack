//! Measurements of what the NAT in front of this machine does with UDP sessions: how many one
//! socket may hold ([`fanout`]) and how long an idle one is kept ([`lifetime`]).

mod fanout;
mod lifetime;

pub use fanout::{DEFAULT_DESTINATIONS, DEFAULT_RATE, MAX_DESTINATIONS, MAX_RATE, nat_fanout};
pub use lifetime::{DEFAULT_SILENCES, MAX_SILENCE_SECONDS, MAX_SILENCES, nat_lifetime};
