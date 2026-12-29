//! Keeping a granted NAT chain alive (leaf PORT-CHAIN C2): the keeper owns the first gateway and
//! the granted chain, renews each hop at half its granted lifetime with the same rule as the
//! single-gateway keeper, and publishes the chain state on a watch. The chain is live only while
//! every hop is live; the published endpoint is the LAST grant's external address and port.
//! Losing any hop (a refusal, a failed renewal, or a lease that ends without a renewed grant)
//! publishes `Lost` before a late renewal answer is awaited, and the stop releases the hops
//! outer-first, each best-effort once; a gateway that does not answer still expires the mapping.
//! No address is ever printed: the state carries no reason and no address but the published one.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep_until},
};

use super::ChainGrant;
use crate::network::observe::SinkContext;
use crate::network::signaling::ports::mapping::{
    Gateway, MapError, Mapping, Timing, discard_relocation, release, renew_into,
};

/// One hop of the chain: the gateway to ask, the client the mapping was claimed
/// from, and the granted mapping.
struct Hop {
    address: SocketAddr,
    client: IpAddr,
    mapping: Mapping,
}

/// What the chain keeper holds now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChainState {
    /// The chain is not known to be live: nothing is published before every hop
    /// is granted, or the chain was lost.
    Pending,
    /// Every hop of the chain is live; `outer` is the last grant's external
    /// address and port.
    Mapped { outer: SocketAddr },
    /// The chain is not live and will not be kept.
    Lost,
}

/// The task that keeps a granted chain alive.
pub(crate) struct ChainKeeper {
    state: watch::Receiver<ChainState>,
    stop: Option<oneshot::Sender<()>>,
    /// The router that took the home router's place, told before the stop.
    spare: Option<oneshot::Sender<SocketAddr>>,
    task: Option<JoinHandle<()>>,
}

impl ChainKeeper {
    /// Starts keeping `grants` (ordered inside-out) alive. The inner hop is renewed against the
    /// owned `first` gateway; its client comes from the grant.
    #[must_use]
    pub(crate) fn start(first: Gateway, grants: Vec<ChainGrant>, timing: Timing) -> Self {
        let (sender, state) = watch::channel(ChainState::Pending);
        let (stop, stopped) = oneshot::channel();
        let (spare, spared) = oneshot::channel();
        let hops: Vec<Hop> = grants
            .into_iter()
            .enumerate()
            .map(|(index, grant)| Hop {
                address: if index == 0 {
                    first.address
                } else {
                    grant.gateway
                },
                client: grant.client,
                mapping: grant.mapping,
            })
            .collect();
        let task = keep(timing, hops, sender, stopped, spared);
        let task = tokio::spawn(SinkContext::capture().wrap(task));
        Self {
            state,
            stop: Some(stop),
            spare: Some(spare),
            task: Some(task),
        }
    }

    /// What the keeper holds now.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn state(&self) -> ChainState {
        self.state.borrow().clone()
    }

    /// A receiver that wakes at every change of the state.
    #[must_use]
    pub(crate) fn watch(&self) -> watch::Receiver<ChainState> {
        self.state.clone()
    }

    /// Stops the task, which releases the hops outer-first, each once, and ends. A release that
    /// gets no answer does not hold the task: the gateway expires the mapping.
    pub(crate) async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    /// Stops like [`Self::stop`] after the home network changed to the router at `router`: no
    /// release is sent to that address for an old hop, and none at all when the first gateway
    /// had it, because every old hop may then be another network's router.
    pub(crate) async fn abandon(mut self, router: SocketAddr) {
        if let Some(spare) = self.spare.take() {
            let _ = spare.send(router);
        }
        self.stop().await;
    }
}

impl Drop for ChainKeeper {
    /// A keeper whose handle is dropped without `stop` is stopped the same way: the stop signal
    /// alone makes the task release the chain and end. The task is not aborted, so the handle can
    /// be dropped at once; the task outlives it only by the bounded releases.
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Whether the grant of `mapping` is still live at its gateway.
fn is_live(mapping: &Mapping) -> bool {
    match mapping.details.lease_deadline {
        None => true,
        Some(deadline) => Instant::now() < deadline,
    }
}

/// The earliest lease deadline of the chain.
fn earliest_deadline(hops: &[Hop]) -> Option<Instant> {
    hops.iter()
        .filter_map(|hop| hop.mapping.details.lease_deadline)
        .min()
}

/// The outermost endpoint of the chain: the last grant's external address and
/// port. A grant without a named external address names no endpoint.
fn outer_of(hops: &[Hop]) -> Option<SocketAddr> {
    let last = hops.last()?;
    Some(SocketAddr::new(
        last.mapping.external_ip?,
        last.mapping.external_port,
    ))
}

/// Publishes `Mapped` with the outer grant's endpoint when every hop is live,
/// or `Lost` when the chain names no endpoint. Returns whether `Mapped` was
/// published.
fn publish_mapped(hops: &[Hop], state: &watch::Sender<ChainState>) -> bool {
    match outer_of(hops) {
        Some(outer) => {
            state.send_replace(ChainState::Mapped { outer });
            true
        }
        None => {
            state.send_replace(ChainState::Lost);
            false
        }
    }
}

fn publish_lost(state: &watch::Sender<ChainState>) {
    state.send_replace(ChainState::Lost);
}

/// When the next renewal of `mapping` is due: the same rule as the single keeper,
/// half the granted lifetime but never below the minimum.
fn renewal_due(mapping: &Mapping, min_renew: Duration) -> Instant {
    Instant::now() + (mapping.lifetime / 2).max(min_renew)
}

/// Releases every live hop once, best-effort, outer first: the grants are
/// inside-out, so the release walks them in reverse. An expired grant is gone
/// already. `spared` is the router of a changed network (see [`ChainKeeper::abandon`]).
async fn release_chain(hops: &[Hop], spared: Option<SocketAddr>) {
    if spared.is_some() && hops.first().map(|hop| hop.address) == spared {
        return;
    }
    for hop in hops.iter().rev() {
        if Some(hop.address) != spared && is_live(&hop.mapping) {
            let _ = release(hop.address, hop.client, &hop.mapping).await;
        }
    }
}

async fn keep(
    timing: Timing,
    mut hops: Vec<Hop>,
    state: watch::Sender<ChainState>,
    mut stopped: oneshot::Receiver<()>,
    mut spared: oneshot::Receiver<SocketAddr>,
) {
    let mut lost: Option<&'static str> = None;
    if hops.is_empty() {
        publish_lost(&state);
        return;
    }
    let mut due: Vec<Instant> = hops
        .iter()
        .map(|hop| renewal_due(&hop.mapping, timing.min_renew))
        .collect();
    // Nothing is published before every hop is live; an already expired grant
    // ends the chain at once.
    if !hops.iter().all(|hop| is_live(&hop.mapping)) {
        publish_lost(&state);
        release_chain(&hops, None).await;
        return;
    }
    if !publish_mapped(&hops, &state) {
        release_chain(&hops, None).await;
        return;
    }
    // The hop of the renewal in flight and a port that it was newly granted.
    let (mut renewing, mut made) = (0, None);
    'keeping: loop {
        // Wake at the earliest of the renewal dues and the lease deadlines.
        let wake = due
            .iter()
            .copied()
            .chain(
                hops.iter()
                    .filter_map(|hop| hop.mapping.details.lease_deadline),
            )
            .min()
            .expect("the chain holds at least one hop");
        tokio::select! {
            biased;
            _ = &mut stopped => break 'keeping,
            () = sleep_until(wake) => {}
        }
        // A lease that ended without a renewed grant ends the chain.
        if hops.iter().any(|hop| !is_live(&hop.mapping)) {
            lost = Some("lease");
            break 'keeping;
        }
        // The earliest-due hop is renewed first; at a tie the inner hop wins.
        let Some(index) = due.iter().position(|due| *due <= Instant::now()) else {
            continue;
        };
        (renewing, made) = (index, None);
        let result = {
            let hop = &hops[index];
            let request = renew_into(
                hop.address,
                hop.client,
                &hop.mapping,
                timing.lifetime,
                timing.request_budget,
                &mut made,
            );
            tokio::pin!(request);
            // The lease deadline is selected before the renewal answer, so `Lost`
            // is published before a late answer is awaited — `Mapped` never
            // outlives a lease.
            match earliest_deadline(&hops) {
                Some(deadline) => tokio::select! {
                    biased;
                    _ = &mut stopped => break 'keeping,
                    () = sleep_until(deadline) => {
                        publish_lost(&state);
                        lost.get_or_insert("lease");
                        tokio::select! {
                            biased;
                            _ = &mut stopped => break 'keeping,
                            result = &mut request => result,
                        }
                    }
                    result = &mut request => result,
                },
                None => tokio::select! {
                    biased;
                    _ = &mut stopped => break 'keeping,
                    result = &mut request => result,
                },
            }
        };
        // A renewed grant keeps the chain only when it is live and every other
        // hop is still live; anything else — a refusal, a silence, a failure, a
        // grant that arrived dead — ends the chain.
        // The next hop's claim was built from the previous grant of this hop, and
        // that router keeps renewing the old tuple: a changed endpoint must end
        // the chain instead of keeping a dead outer address published. An omitted
        // address (a lost informational answer, an unspecified PCP address) does
        // not: only a stated address or a changed port proves a different tuple.
        let claim_holds = match (hops.get(index + 1), &result) {
            (_, Err(_)) | (None, _) => true,
            (Some(next), Ok(mapping)) => {
                mapping.external_ip.is_none_or(|ip| ip == next.client)
                    && mapping.external_port == next.mapping.internal_port
            }
        };
        if let Ok(mapping) = &result
            && is_live(mapping)
            && claim_holds
            && hops
                .iter()
                .enumerate()
                .all(|(position, hop)| position == index || is_live(&hop.mapping))
        {
            due[index] = renewal_due(mapping, timing.min_renew);
            hops[index].mapping = result.expect("the renewal was granted");
            lost = None;
            // The outer router may have got another public address meanwhile.
            if let Some(outer) = outer_of(&hops) {
                let now = ChainState::Mapped { outer };
                state.send_if_modified(|state| std::mem::replace(state, now.clone()) != now);
            }
        } else {
            let reason = lost.unwrap_or_else(|| match &result {
                Err(MapError::Refused(_)) => "refused",
                // Any other mapping error is reported as silence: the hop gave no usable answer.
                Err(_) => "silent",
                Ok(mapping) if !is_live(mapping) => "lease",
                Ok(_) if !claim_holds => "moved",
                Ok(_) => "lease",
            });
            lost = Some(reason);
            break 'keeping;
        }
    }
    publish_lost(&state);
    if let Some(reason) = lost {
        crate::network::observe::emit(format!("shaar: chain outcome=lost reason={reason}"));
    }
    let spared = spared.try_recv().ok();
    let hop = &hops[renewing];
    if Some(hop.address) != spared && hops.first().map(|first| first.address) != spared {
        discard_relocation(hop.address, hop.client, &hop.mapping, made).await;
    }
    release_chain(&hops, spared).await;
}
