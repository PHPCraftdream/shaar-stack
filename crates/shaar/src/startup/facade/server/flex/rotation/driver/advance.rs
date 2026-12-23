//! One advance of a rotation: the targets, the publish gate of each, then the one
//! commit and the offers on the source.

use std::collections::HashSet;
use std::time::Duration;

use futures::future::join_all;
use tokio::time::timeout;

use super::super::run::{RotationId, Status, target_label};
use super::{GroupFailure, Rotator, RotatorError, TargetFailure, TargetRequest, TargetServer};
use crate::identity::PeerKey;
use crate::native_discovery::runtime::owner::PUBLISH_BOUND;
use crate::network::Allowlist;

/// The longest wait for the host's Server of one group.
pub(super) const TARGET_BOUND: Duration = Duration::from_secs(60);
/// The longest wait for the publication of one target's record: longer than the
/// publisher's own bound, with room for a withdrawal that is still running.
pub(super) const GATE_BOUND: Duration = PUBLISH_BOUND.saturating_add(Duration::from_secs(15));

/// What one group's target has to do.
struct Wanted {
    group: usize,
    expected: Option<PeerKey>,
    /// The contacts it has to serve.
    contacts: Vec<PeerKey>,
    /// Those that still have to accept: the SDK admits them on it.
    admit: Vec<PeerKey>,
}

fn of(members: &[(PeerKey, Status)], wanted: &[Status]) -> Vec<PeerKey> {
    members
        .iter()
        .filter(|(_, status)| wanted.contains(status))
        .map(|&(contact, _)| contact)
        .collect()
}

impl Rotator {
    /// Drives the rotation `id` as far as it can go now.
    ///
    /// Before anything was offered: asks the host for the target of every group,
    /// admits the group's contacts on it and passes the publish gate, which
    /// resumes the Server and waits, at most 60 s, until its record is published.
    /// The gate opens a Server that was only started paused, and not one that a
    /// call of [`ServerControl::pause`](crate::ServerControl::pause) holds, also
    /// when that call came after the host's answer: its group fails with
    /// `GroupFailure::Gate(ControlError::State(ServingState::Paused))` until the
    /// program resumes it. Only when every group passed, all offers are recorded in one write and then
    /// given to the source. Otherwise nothing is offered, the view names the failed
    /// groups and the call is `Targets`: repeat it, or cancel their contacts.
    ///
    /// Afterwards: sees that the targets of offered and moved contacts, also of
    /// those cut after they moved, are served with the recorded keys, and offers the
    /// open offers again. A target that now has another key is a failure and never
    /// replaces the recorded one. A window that closed while the targets were
    /// prepared is `Window`, and nothing is offered.
    ///
    /// A source that does not run gets its offers from [`Rotator::attach`]. A
    /// second advance of the same id at the same time is `Busy`.
    /// cancel-safe: NO — the offers may be recorded; repeat the call.
    pub async fn advance(&self, id: [u8; 16]) -> Result<(), RotatorError> {
        let _claim = self.board.claim(id).ok_or(RotatorError::Busy)?;
        // Read before the journal: what the program removes from here on stays out.
        let since = Allowlist::removal_mark();
        let journal = self.handle.snapshot().await?;
        let outline = journal.outline(id).ok_or(RotatorError::UnknownRotation)?;
        let now = (self.board.clock)();
        let mut members = vec![Vec::new(); outline.groups.len()];
        for (group, contact, status) in journal.statuses(id, now) {
            members[group].push((contact, status));
        }
        let planned = members
            .iter()
            .flatten()
            .any(|&(_, status)| status == Status::Planned);
        let wanted: Vec<Wanted> = if planned {
            if now >= outline.not_after {
                return Err(RotatorError::Window);
            }
            members
                .iter()
                .zip(&outline.groups)
                .enumerate()
                .filter_map(|(group, (members, keys))| {
                    let chosen = of(members, &[Status::Planned]);
                    (!chosen.is_empty()).then(|| Wanted {
                        group,
                        expected: keys.expected,
                        contacts: chosen.clone(),
                        admit: chosen,
                    })
                })
                .collect()
        } else {
            journal
                .served(now)
                .into_iter()
                .filter(|served| served.rotation_id == id)
                .map(|served| Wanted {
                    group: served.group,
                    expected: Some(served.target),
                    contacts: of(
                        &members[served.group],
                        &[Status::Offered, Status::Moved, Status::MovedCut],
                    ),
                    admit: of(&members[served.group], &[Status::Offered]),
                })
                .collect()
        };
        // Keys that no target may have.
        let mut taken: HashSet<PeerKey> = members
            .iter()
            .flatten()
            .map(|&(contact, _)| contact)
            .collect();
        taken.insert(outline.source);
        let serving = wanted
            .iter()
            .map(|wanted| self.serve(id, wanted, &taken, since));
        let served = join_all(serving).await;

        let mut targets: Vec<Option<PeerKey>> =
            outline.groups.iter().map(|group| group.target).collect();
        let mut keys = HashSet::new();
        let mut failed = false;
        let outcomes: Vec<_> = wanted
            .iter()
            .zip(served)
            .map(|(wanted, served)| {
                let served = served.and_then(|server| {
                    // Two groups may not share a key.
                    if !keys.insert(server.key) {
                        return Err(GroupFailure::WrongKey);
                    }
                    targets[wanted.group] = Some(server.key);
                    Ok(server.control)
                });
                failed |= served.is_err();
                (wanted.group, served)
            })
            .collect();
        self.board.learned(id, outcomes.into_iter());
        if failed {
            return Err(RotatorError::Targets);
        }
        if !wanted.is_empty() {
            self.handle.offer_all(id, targets).await?;
        }
        Ok(())
    }

    /// The target of one group, admitting its contacts and published.
    async fn serve(
        &self,
        id: RotationId,
        wanted: &Wanted,
        taken: &HashSet<PeerKey>,
        since: u64,
    ) -> Result<TargetServer, GroupFailure> {
        let request = TargetRequest {
            label: target_label(&id, wanted.group),
            expected: wanted.expected,
            contacts: wanted.contacts.clone(),
        };
        let server = timeout(TARGET_BOUND, self.board.host.target(request))
            .await
            .map_err(|_| GroupFailure::Timeout)?
            .map_err(|TargetFailure| GroupFailure::Host)?;
        let table = server.control.cell.allowlist();
        if wanted
            .expected
            .is_some_and(|expected| expected != server.key)
            || taken.contains(&server.key)
            || table.own_key() != Some(server.key)
        {
            return Err(GroupFailure::WrongKey);
        }
        for &contact in &wanted.admit {
            let admitted = server
                .control
                .allow_key_unless_removed(contact, since)
                .map_err(GroupFailure::Access)?;
            // Admitting a key that the program refused does not reopen it.
            if !admitted || !table.contains(&contact) {
                return Err(GroupFailure::Refused);
            }
        }
        timeout(GATE_BOUND, server.control.resume_unheld())
            .await
            .map_err(|_| GroupFailure::Timeout)?
            .map_err(GroupFailure::Gate)?;
        Ok(server)
    }
}
