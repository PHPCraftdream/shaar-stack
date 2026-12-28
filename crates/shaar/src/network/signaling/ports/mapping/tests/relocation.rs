//! The router or the local address changes while a mapping is held. The grant is made in real
//! time; the clock is paused only to pass the recheck interval.

use super::super::tests::{INTERNAL, LOCAL, fake, pcp_answer};
use super::super::upnp::fake as igd;
use super::tests::{controlled_gateway, gateway, grant, mapped_state};
use super::*;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

const DELETION: [u8; 4] = [0; 4];

/// A running keeper whose home-router lookup answers what `router` holds.
struct Kept {
    router: Arc<Mutex<Option<Gateway>>>,
    lookups: Arc<AtomicUsize>,
    state: watch::Receiver<State>,
    seen: watch::Receiver<Option<Gateway>>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

fn kept(source: Source, first: Gateway) -> Kept {
    kept_with_lookup(source, first, false)
}

fn kept_with_lookup(source: Source, first: Gateway, stall: bool) -> Kept {
    let router = Arc::new(Mutex::new(Some(first)));
    let lookups = Arc::new(AtomicUsize::new(0));
    let (current, counted) = (Arc::clone(&router), Arc::clone(&lookups));
    let (sender, state) = watch::channel(State::Pending);
    let (cell, seen) = watch::channel(None);
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(keep(
        (source, INTERNAL, Transport::Udp, DEFAULT_TIMING),
        sender,
        cell,
        stopped,
        move || {
            let initial = counted.fetch_add(1, Ordering::SeqCst) == 0;
            let found = *current.lock().unwrap();
            async move {
                if stall && !initial {
                    std::future::pending::<()>().await;
                }
                found
            }
        },
    ));
    Kept {
        router,
        lookups,
        state,
        seen,
        stop,
        task,
    }
}

impl Kept {
    fn move_to(&self, found: Option<Gateway>) {
        *self.router.lock().unwrap() = found;
    }

    /// Passes one recheck interval and waits until `count` lookups were made in all.
    async fn recheck(&self, count: usize) {
        tokio::time::pause();
        tokio::time::advance(DEFAULT_TIMING.recheck + Duration::from_secs(1)).await;
        for _ in 0..1000 {
            if self.lookups.load(Ordering::SeqCst) >= count {
                break;
            }
            tokio::task::yield_now().await;
        }
        tokio::time::resume();
        assert_eq!(self.lookups.load(Ordering::SeqCst), count);
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(8), self.task)
            .await
            .expect("stops in time")
            .expect("keeper task joins");
    }
}

fn deletions(requests: &[Vec<u8>]) -> Vec<&Vec<u8>> {
    requests
        .iter()
        .filter(|request| request[4..8] == DELETION)
        .collect()
}

/// Whether any request asked to renew the grant of `external`.
fn renews(requests: &[Vec<u8>], external: u16) -> bool {
    requests
        .iter()
        .any(|request| request[4..8] != DELETION && request[42..44] == external.to_be_bytes())
}

#[tokio::test]
async fn a_moved_router_is_asked_anew_without_waiting_for_the_lease() {
    let old = fake(|_, request| vec![grant(request, 51_111, 7200)]).await;
    let mut new = controlled_gateway().await;
    let mut kept = kept(Source::Home, gateway(old.address));
    mapped_state(&mut kept.state, 51_111).await;

    kept.move_to(Some(gateway(new.address)));
    kept.recheck(2).await;
    let (request, answer, _) = new.request().await;
    assert_eq!(*kept.state.borrow(), State::Pending, "no longer published");
    assert_eq!(*kept.seen.borrow(), Some(gateway(new.address)));
    assert_eq!(request[40..42], INTERNAL.to_be_bytes());
    assert_eq!(request[42..44], INTERNAL.to_be_bytes(), "a new mapping");
    let before = old.requests();
    assert_ne!(request[24..36], before[0][24..36], "a new nonce");
    assert!(!renews(&before, 51_111), "the old mapping is not renewed");
    assert_eq!(deletions(&before).len(), 1, "released at the old router");
    assert_eq!(deletions(&before)[0][24..36], before[0][24..36]);
    answer.send(grant(&request, 52_222, 7200)).unwrap();
    mapped_state(&mut kept.state, 52_222).await;
    assert!(new.releases.lock().unwrap().is_empty());

    kept.stop().await;
    let released = new.releases.lock().unwrap().clone();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0][24..36], request[24..36], "only the new grant");
    assert_eq!(deletions(&old.requests()).len(), 1);
}

#[tokio::test]
async fn a_changed_local_address_maps_anew_and_sends_no_old_deletion() {
    // The client address of the request names which local address asked.
    let router = fake(|_, request| {
        let port = if request[23] == 2 { 52_222 } else { 51_111 };
        vec![grant(request, port, 7200)]
    })
    .await;
    let first = gateway(router.address);
    let moved = Gateway {
        local: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ..first
    };
    let mut kept = kept(Source::Home, first);
    mapped_state(&mut kept.state, 51_111).await;

    kept.move_to(Some(moved));
    kept.recheck(2).await;
    mapped_state(&mut kept.state, 52_222).await;
    let requests = router.requests();
    assert!(!renews(&requests, 51_111));
    assert!(
        deletions(&requests).is_empty(),
        "the same router address gets no deletion of the old grant"
    );

    kept.stop().await;
    let requests = router.requests();
    assert_eq!(deletions(&requests).len(), 1);
    assert_eq!(deletions(&requests)[0][23], 2);
}

#[tokio::test]
async fn a_lookup_gap_and_an_unchanged_network_renew_the_same_mapping() {
    let router = fake(|_, request| {
        let suggested = u16::from_be_bytes([request[42], request[43]]);
        let step = suggested.saturating_sub(50_999);
        let mut answer = grant(request, 51_000 + step, 7200);
        let epoch = 1000 + u32::from(step) * 181;
        answer[8..12].copy_from_slice(&epoch.to_be_bytes());
        vec![answer]
    })
    .await;
    let first = gateway(router.address);
    let mut kept = kept(Source::Home, first);
    let initial = mapped_state(&mut kept.state, 51_000).await;
    for step in 1_u16..=3 {
        kept.move_to((step != 1).then_some(first));
        kept.recheck(usize::from(step) + 1).await;
        let renewed = mapped_state(&mut kept.state, 51_000 + step).await;
        assert_eq!(renewed.details.nonce, initial.details.nonce);
        assert!(renews(&router.requests(), 50_999 + step));
    }
    kept.stop().await;
    let requests = router.requests();
    assert!(!deletions(&requests).is_empty());
    assert_eq!(deletions(&requests)[0][24..36], requests[0][24..36]);
}

#[tokio::test]
async fn a_pending_lookup_does_not_delay_udp_renewal() {
    let router = fake(|_, request| {
        let renewal = request[42..44] == 51_111_u16.to_be_bytes();
        let port = if renewal { 52_222 } else { 51_111 };
        let epoch = if renewal { 1181_u32 } else { 1000 };
        let mut answer = grant(request, port, 7200);
        answer[8..12].copy_from_slice(&epoch.to_be_bytes());
        vec![answer]
    })
    .await;
    let mut kept = kept_with_lookup(Source::Home, gateway(router.address), true);
    let initial = mapped_state(&mut kept.state, 51_111).await;
    kept.recheck(2).await;
    let renewed = mapped_state(&mut kept.state, 52_222).await;
    assert_eq!(renewed.details.nonce, initial.details.nonce);
    assert!(renews(&router.requests(), 51_111));
    assert_eq!(kept.lookups.load(Ordering::SeqCst), 2);
    kept.stop().await;
}

async fn restart_within_one_recheck(nat_pmp: bool, refuse: bool) {
    let mut restarted = false;
    let router = fake(move |_, request| {
        if nat_pmp && request[0] == 2 {
            return vec![vec![0, 129, 0, 1, 0, 0, 0, 0]];
        }
        if nat_pmp && request[1] == 0 {
            return vec![vec![0, 128, 0, 0, 0, 0, 0, 0, 203, 0, 113, 7]];
        }
        let offset = if nat_pmp { 6 } else { 42 };
        let renewal = request[offset..offset + 2] == 51_111_u16.to_be_bytes();
        restarted |= renewal;
        let epoch = if restarted { 5_u32 } else { 9000 };
        let port = if restarted && !renewal {
            52_222_u16
        } else {
            51_111
        };
        let mut answer = if nat_pmp {
            let mut reply = vec![0; 16];
            reply[1] = 129;
            reply[8..10].copy_from_slice(&request[4..6]);
            reply[10..12].copy_from_slice(&port.to_be_bytes());
            reply[12..16].copy_from_slice(&7200_u32.to_be_bytes());
            reply
        } else {
            grant(request, port, 7200)
        };
        if renewal && refuse {
            answer[3] = 2;
        }
        let offset = if nat_pmp { 4 } else { 8 };
        answer[offset..offset + 4].copy_from_slice(&epoch.to_be_bytes());
        vec![answer]
    })
    .await;
    let mut kept = kept(Source::Home, gateway(router.address));
    mapped_state(&mut kept.state, 51_111).await;
    kept.recheck(2).await;
    let restored = mapped_state(&mut kept.state, 52_222).await;
    let protocol = if nat_pmp {
        Protocol::NatPmp
    } else {
        Protocol::Pcp
    };
    assert_eq!(restored.protocol, protocol);
    assert_eq!(kept.lookups.load(Ordering::SeqCst), 2);
    let requests = router.requests();
    let version = if nat_pmp { 0 } else { 2 };
    let offset = if nat_pmp { 6 } else { 42 };
    let mut suggestions = requests
        .iter()
        .filter(|r| r[0] == version && r[1] == 1)
        .map(|r| u16::from_be_bytes([r[offset], r[offset + 1]]));
    assert_eq!(suggestions.next(), Some(INTERNAL));
    assert!(suggestions.any(|port| port == 51_111));
    assert!(suggestions.any(|port| port == INTERNAL));
    kept.stop().await;
}

#[tokio::test]
async fn pcp_restart_maps_anew_within_one_recheck() {
    restart_within_one_recheck(false, false).await;
}

#[tokio::test]
async fn nat_pmp_restart_maps_anew_within_one_recheck() {
    restart_within_one_recheck(true, false).await;
}

#[tokio::test]
async fn pcp_refused_renewal_with_reset_epoch_maps_anew() {
    restart_within_one_recheck(false, true).await;
}

#[tokio::test]
async fn nat_pmp_refused_renewal_with_reset_epoch_maps_anew() {
    restart_within_one_recheck(true, true).await;
}

#[tokio::test]
async fn a_named_gateway_is_not_rechecked() {
    let router = fake(|_, request| vec![pcp_answer(request, 0, INTERNAL)]).await;
    let named = gateway(router.address);
    let mut kept = kept(Source::Fixed(named), named);
    mapped_state(&mut kept.state, INTERNAL).await;
    kept.recheck(0).await;
    kept.recheck(0).await;
    kept.stop().await;
}

#[tokio::test]
async fn a_stop_during_the_change_sends_no_deletion_to_the_new_router() {
    let old = fake(|_, request| vec![grant(request, 51_111, 7200)]).await;
    let mut new = controlled_gateway().await;
    let mut kept = kept(Source::Home, gateway(old.address));
    mapped_state(&mut kept.state, 51_111).await;

    kept.move_to(Some(gateway(new.address)));
    kept.recheck(2).await;
    // The new router holds its answer while the keeper is stopped.
    let (_request, _answer, _) = new.request().await;
    let state = kept.state.clone();
    kept.stop().await;
    assert_eq!(*state.borrow(), State::Pending);
    assert!(new.releases.lock().unwrap().is_empty());
    assert_eq!(deletions(&old.requests()).len(), 1);
}

/// A UPnP gateway at the fake's address; PCP and NAT-PMP get no answer there.
fn upnp_gateway(address: SocketAddr) -> Gateway {
    Gateway {
        address,
        upnp: address,
        local: LOCAL,
    }
}

#[tokio::test]
async fn a_permanent_upnp_lease_does_not_hold_the_keeper_to_the_old_router() {
    let permanent = igd::Script {
        soap: Box::new(|name, body| match name {
            "AddPortMapping" if !body.contains("<NewLeaseDuration>0<") => igd::fault(725),
            _ => (igd::Script::standard().soap)(name, body),
        }),
        ..igd::Script::standard()
    };
    let old = igd::start(permanent).await;
    let new = igd::start(igd::Script::standard()).await;
    let mut kept = kept(Source::Home, upnp_gateway(old.ssdp));
    let timeout = Duration::from_secs(20);
    tokio::time::timeout(
        timeout,
        kept.state.wait_for(|now| {
            matches!(now, State::Mapped(mapping) if mapping.protocol == Protocol::Upnp
                && mapping.details.lease_deadline.is_none())
        }),
    )
    .await
    .expect("permanent mapping in time")
    .expect("keeper alive");

    kept.move_to(Some(upnp_gateway(new.ssdp)));
    kept.recheck(2).await;
    tokio::time::timeout(
        timeout,
        kept.state.wait_for(
            |now| matches!(now, State::Mapped(mapping) if mapping.details.lease_deadline.is_some()),
        ),
    )
    .await
    .expect("the new router grants in time")
    .expect("keeper alive");
    assert_eq!(
        old.actions(),
        [
            "AddPortMapping",
            "AddPortMapping",
            "GetExternalIPAddress",
            "DeletePortMapping"
        ]
    );
    assert_eq!(new.actions(), ["AddPortMapping", "GetExternalIPAddress"]);
    kept.stop().await;
    assert_eq!(new.actions().last().unwrap(), "DeletePortMapping");
    assert_eq!(old.actions().len(), 4, "nothing more for the old router");
}
