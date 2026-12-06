//! Which side of the trial a device plays, told from the process-wide Mainline/NAT observation.
//! Each queried Mainline operation remains independent; this shared signal describes the host's egress.
//! This is neither key ownership nor admission.

use super::Role;
use crate::network::observe::{MIN_VOTES, VOTES};

/// The role that a pair of vote counts shows: `voted` nodes told the device its address, under
/// `ports` different ports. One port for every vote is a NAT that keeps its mapping (the easy
/// side); at least half as many ports as votes is a NAT that picks a port per destination (the
/// hard side). Everything else (too few votes, a few distinct ports, counts that contradict each
/// other) shows neither, and the device takes no part.
pub(crate) fn classify(voted: u32, ports: u32) -> Option<Role> {
    if voted < MIN_VOTES || ports == 0 || ports > voted {
        return None;
    }
    if ports == 1 {
        return Some(Role::Easy);
    }
    (u64::from(ports) * 2 >= u64::from(voted)).then_some(Role::Hard)
}

/// The role of this device now, from the process-global Mainline/NAT observation; `None` before a
/// qualifying query has finished. This reports host egress characteristics, not key ownership.
pub(crate) fn local_role() -> Option<Role> {
    VOTES
        .latest()
        .and_then(|(voted, ports)| classify(voted, ports))
}
