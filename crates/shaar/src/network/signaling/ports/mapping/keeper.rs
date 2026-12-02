//! Keeping one mapping alive for the life of a socket (leaf PORT-1, step 3): the keeper asks the
//! gateway for the mapping, renews it at half its granted lifetime with the same nonce, tries
//! again when the gateway failed or was silent, and deletes the mapping when it is stopped. A
//! change of the outcome class is reported on stderr in one line without any address or port.

use std::{future::Future, net::SocketAddr, time::Duration};

use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
    time::sleep,
};

use super::{Gateway, MapError, Mapping, Protocol, home_gateway, map_any, release, renew};

/// How the keeper paces itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// The lifetime asked for at every request.
    pub lifetime: Duration,
    /// The bound of one request.
    pub request_budget: Duration,
    /// The shortest wait before a renewal, however short the granted lifetime.
    pub min_renew: Duration,
    /// The wait before trying again after a refusal or a socket error.
    pub retry: Duration,
    /// The wait before trying again when the gateway did not answer at all.
    pub silent_retry: Duration,
}

/// The pace of the products: two hours asked and renewed at their half, three seconds per
/// request, and a new try after half a minute, or after ten minutes from a gateway that is silent.
pub const DEFAULT_TIMING: Timing = Timing {
    lifetime: Duration::from_secs(7200),
    request_budget: Duration::from_secs(3),
    min_renew: Duration::from_secs(30),
    retry: Duration::from_secs(30),
    silent_retry: Duration::from_secs(600),
};

/// What the keeper holds now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// No mapping is known to be live: the first request is not answered yet, or the granted
    /// lease ended before the renewal was due.
    Pending,
    /// The gateway granted this mapping (its external port may differ from the one asked for).
    Mapped(Mapping),
    /// The last request failed; the keeper tries again.
    Unavailable(MapError),
}

/// The class of a request result: a line is printed only when it changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Granted(Protocol),
    Failed(MapError),
}

impl Outcome {
    pub(super) fn of(result: &Result<Mapping, MapError>) -> Self {
        match result {
            Ok(mapping) => Self::Granted(mapping.protocol),
            Err(error) => Self::Failed(*error),
        }
    }
}

/// The line for `result` when its class differs from `previous`, else nothing. A grant names the
/// protocol and the granted lifetime, a failure its reason; never an address or a port.
pub(super) fn outcome_line(
    previous: Option<Outcome>,
    result: &Result<Mapping, MapError>,
) -> Option<String> {
    if previous == Some(Outcome::of(result)) {
        return None;
    }
    Some(match result {
        Ok(mapping) => format!(
            "shaar: router mapping outcome=granted protocol={} lifetime_s={}",
            mapping.protocol.token(),
            mapping.lifetime.as_secs()
        ),
        Err(error) => format!("shaar: router mapping outcome=unavailable reason={error}"),
    })
}

fn announce(reported: &mut Option<Outcome>, result: &Result<Mapping, MapError>) {
    if let Some(line) = outcome_line(*reported, result) {
        eprintln!("{line}");
    }
    *reported = Some(Outcome::of(result));
}

/// Which gateway the keeper asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// This one.
    Fixed(Gateway),
    /// The home router the system names, looked up by the task and again after a failure.
    Home,
}

/// Whether a role asks its router for a mapping of the port its endpoint is bound to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouterMapping {
    /// No mapping is asked for.
    #[default]
    Off,
    /// The home router the system names is asked; the products use this.
    HomeRouter,
    /// This gateway is asked, at this pace: for tests and measurements.
    Gateway(Gateway, Timing),
}

impl RouterMapping {
    /// Starts keeping a mapping of the port of `bound` when this setting asks for one. An
    /// endpoint bound to loopback or to port zero has nothing to map. The gateway is looked up
    /// by the keeper's task, so this does not wait.
    #[must_use]
    pub fn start(self, bound: SocketAddr) -> Option<Keeper> {
        if bound.port() == 0 {
            return None;
        }
        match self {
            Self::Off => None,
            Self::HomeRouter if bound.ip().is_loopback() => None,
            Self::HomeRouter => Some(Keeper::spawn(Source::Home, bound.port(), DEFAULT_TIMING)),
            Self::Gateway(gateway, timing) => {
                Some(Keeper::spawn(Source::Fixed(gateway), bound.port(), timing))
            }
        }
    }
}

/// The task that keeps the mapping of one UDP port.
pub struct Keeper {
    state: watch::Receiver<State>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Keeper {
    /// Starts keeping a mapping of `port` to the same external port at `gateway`.
    #[must_use]
    pub fn start(gateway: Gateway, port: u16, timing: Timing) -> Self {
        Self::spawn(Source::Fixed(gateway), port, timing)
    }

    fn spawn(source: Source, port: u16, timing: Timing) -> Self {
        let (sender, state) = watch::channel(State::Pending);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(keep(source, port, timing, sender, stopped, home_gateway));
        Self {
            state,
            stop: Some(stop),
            task: Some(task),
        }
    }

    /// What the keeper holds now.
    #[must_use]
    pub fn state(&self) -> State {
        self.state.borrow().clone()
    }

    /// A receiver that wakes at every change of the state.
    #[must_use]
    pub fn watch(&self) -> watch::Receiver<State> {
        self.state.clone()
    }

    /// Stops the task and deletes the mapping at the gateway, within a short bound.
    /// cancel-safe: yes — a cancelled stop leaves the task stopped and the mapping to expire.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Keeper {
    /// A keeper that is dropped without `stop` ends its task; the gateway expires the mapping.
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// The task of a keeper; `lookup` names the home router (a parameter so that a test can move the
/// router between two lookups).
async fn keep<F, Fut>(
    source: Source,
    port: u16,
    timing: Timing,
    state: watch::Sender<State>,
    mut stopped: oneshot::Receiver<()>,
    mut lookup: F,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<Gateway>>,
{
    let mut held: Option<Mapping> = None;
    let mut known: Option<Gateway> = None;
    let mut reported: Option<Outcome> = None;
    loop {
        // A home router is looked up until one is named; the mapping starts after that.
        let gateway = if let Some(found) = known {
            found
        } else {
            let found = match source {
                Source::Fixed(fixed) => Some(fixed),
                Source::Home => tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    found = lookup() => found,
                },
            };
            let Some(found) = found else {
                announce(&mut reported, &Err(MapError::NoGateway));
                state.send_replace(State::Unavailable(MapError::NoGateway));
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    () = sleep(timing.silent_retry) => {}
                }
                continue;
            };
            known = Some(found);
            found
        };
        let attempt = async {
            match &held {
                None => map_any(gateway, port, timing.lifetime, timing.request_budget).await,
                Some(mapping) => {
                    renew(
                        gateway.address,
                        gateway.local,
                        mapping,
                        timing.lifetime,
                        timing.request_budget,
                    )
                    .await
                }
            }
        };
        let result = tokio::select! {
            biased;
            _ = &mut stopped => break,
            result = attempt => result,
        };
        announce(&mut reported, &result);
        let (mut wait, lease) = match result {
            Ok(mapping) => {
                let wait = (mapping.lifetime / 2).max(timing.min_renew);
                let lease = mapping.lifetime;
                state.send_replace(State::Mapped(mapping.clone()));
                held = Some(mapping);
                (wait, Some(lease))
            }
            Err(error) => {
                held = None;
                // Silence or a socket error may mean that the home router or the local address
                // changed; the next try looks the router up again. A named gateway stays.
                if matches!(source, Source::Home)
                    && matches!(error, MapError::Silent | MapError::Io)
                {
                    known = None;
                }
                state.send_replace(State::Unavailable(error));
                let wait = if matches!(
                    error,
                    MapError::Silent | MapError::Unsupported | MapError::NoGateway
                ) {
                    timing.silent_retry
                } else {
                    timing.retry
                };
                (wait, None)
            }
        };
        // The rate limit of renewals may outlast a short lease: the state leaves `Mapped` when
        // the lease ends, and the renewal still waits for its own time.
        if let Some(lease) = lease.filter(|lease| *lease < wait) {
            tokio::select! {
                biased;
                _ = &mut stopped => break,
                () = sleep(lease) => {}
            }
            state.send_replace(State::Pending);
            wait -= lease;
        }
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            () = sleep(wait) => {}
        }
    }
    if let (Some(mapping), Some(gateway)) = (held, known) {
        let _ = release(gateway.address, gateway.local, &mapping).await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{INTERNAL, LOCAL, fake, pcp_answer};
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    /// Seconds are the unit of a lease on the wire, so the leases are one or two seconds long.
    const FAST: Timing = Timing {
        lifetime: Duration::from_secs(2),
        request_budget: Duration::from_millis(300),
        min_renew: Duration::from_millis(50),
        retry: Duration::from_millis(100),
        silent_retry: Duration::from_millis(100),
    };

    fn gateway(address: SocketAddr) -> Gateway {
        Gateway {
            address,
            upnp: SocketAddr::new(LOCAL, 9),
            local: LOCAL,
        }
    }

    fn grant(request: &[u8], external_port: u16, seconds: u32) -> Vec<u8> {
        let mut answer = pcp_answer(request, 0, external_port);
        answer[4..8].copy_from_slice(&seconds.to_be_bytes());
        answer
    }

    async fn reaches(state: &mut watch::Receiver<State>, external_port: u16) {
        tokio::time::timeout(
            Duration::from_secs(8),
            state.wait_for(
                |now| matches!(now, State::Mapped(mapping) if mapping.external_port == external_port),
            ),
        )
        .await
        .expect("mapped in time")
        .expect("keeper alive");
    }

    #[tokio::test]
    async fn a_silent_home_gateway_is_looked_up_again() {
        let first_answers = Arc::new(AtomicBool::new(true));
        let answering = Arc::clone(&first_answers);
        let first = fake(move |_, request| {
            if answering.load(Ordering::SeqCst) {
                vec![grant(request, 51_111, 2)]
            } else {
                Vec::new()
            }
        })
        .await;
        let second = fake(|_, request| vec![grant(request, 52_222, 2)]).await;
        let (first_gateway, second_gateway) = (gateway(first.address), gateway(second.address));
        let lookups = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&lookups);
        let (sender, mut state) = watch::channel(State::Pending);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(keep(
            Source::Home,
            INTERNAL,
            FAST,
            sender,
            stopped,
            move || {
                let found = if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                    first_gateway
                } else {
                    second_gateway
                };
                async move { Some(found) }
            },
        ));
        reaches(&mut state, 51_111).await;
        first_answers.store(false, Ordering::SeqCst);
        reaches(&mut state, 52_222).await;
        assert_eq!(lookups.load(Ordering::SeqCst), 2, "one lookup per router");
        let _ = stop.send(());
        task.await.expect("keeper task joins");
    }

    #[tokio::test]
    async fn a_named_gateway_is_never_looked_up() {
        let answers = Arc::new(AtomicBool::new(true));
        let answering = Arc::clone(&answers);
        let named = fake(move |_, request| {
            if answering.load(Ordering::SeqCst) {
                vec![grant(request, INTERNAL, 2)]
            } else {
                Vec::new()
            }
        })
        .await;
        let lookups = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&lookups);
        let (sender, mut state) = watch::channel(State::Pending);
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(keep(
            Source::Fixed(gateway(named.address)),
            INTERNAL,
            FAST,
            sender,
            stopped,
            move || {
                counted.fetch_add(1, Ordering::SeqCst);
                async { None }
            },
        ));
        reaches(&mut state, INTERNAL).await;
        answers.store(false, Ordering::SeqCst);
        tokio::time::timeout(
            Duration::from_secs(8),
            state.wait_for(|now| matches!(now, State::Unavailable(_))),
        )
        .await
        .expect("the silence is noticed")
        .expect("keeper alive");
        assert_eq!(lookups.load(Ordering::SeqCst), 0);
        let _ = stop.send(());
        task.await.expect("keeper task joins");
    }

    #[tokio::test]
    async fn a_lease_shorter_than_the_renewal_pace_leaves_mapped_when_it_ends() {
        let gateway_fake = fake(|_, request| vec![grant(request, INTERNAL, 1)]).await;
        let pace = Timing {
            min_renew: Duration::from_millis(4000),
            ..FAST
        };
        let keeper = Keeper::start(gateway(gateway_fake.address), INTERNAL, pace);
        let mut state = keeper.watch();
        reaches(&mut state, INTERNAL).await;
        // The lease ends after one second and the renewal is due at four: three seconds of margin.
        tokio::time::timeout(
            Duration::from_secs(3),
            state.wait_for(|now| *now == State::Pending),
        )
        .await
        .expect("the state leaves Mapped when the lease ends")
        .expect("keeper alive");
        assert_eq!(
            gateway_fake.requests().len(),
            1,
            "the renewal keeps its pace"
        );
        reaches(&mut state, INTERNAL).await;
        assert!(gateway_fake.requests().len() >= 2, "the lease was renewed");
        keeper.stop().await;
    }
}
