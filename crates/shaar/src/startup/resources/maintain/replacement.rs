//! Replacement of a runtime owner after its terminal clock fault, with growing pauses.

use std::future::Future;
use std::net::{IpAddr, SocketAddrV4};
use std::pin::Pin;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::identity::Identity;
use crate::identity::address_key::AddressKey;
use crate::native_discovery::runtime::owner::RuntimeOwner;
use crate::native_discovery::runtime::publisher::relay::RelayUrl;

use super::Maintenance;

type StartFuture = Pin<Box<dyn Future<Output = std::io::Result<RuntimeOwner>> + Send>>;
/// Starts a new owner with the same inputs as the first one.
pub(crate) type OwnerStart = Box<dyn Fn() -> StartFuture + Send>;
/// Holds the owner lease; yields it back with whether it now holds a new owner.
pub(super) type ReplaceFuture<'a> =
    Pin<Box<dyn Future<Output = (&'a mut RuntimeOwner, bool)> + Send + 'a>>;

/// The pause before a replacement doubles from `first` up to `longest`; an owner that lived
/// for `calm` without a fault starts again from `first`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pauses {
    pub(crate) first: Duration,
    pub(crate) longest: Duration,
    pub(crate) calm: Duration,
}

impl Pauses {
    pub(crate) const PRODUCT: Self = Self {
        first: Duration::from_secs(5),
        longest: Duration::from_secs(300),
        calm: Duration::from_secs(600),
    };
}

pub(crate) struct Backoff {
    pauses: Pauses,
    next: Duration,
}

impl Backoff {
    pub(crate) fn new(pauses: Pauses) -> Self {
        Self {
            pauses,
            next: pauses.first,
        }
    }

    /// The next pause; `lived` is how long the faulted owner ran (zero for a failed start).
    pub(crate) fn take(&mut self, lived: Duration) -> Duration {
        if lived >= self.pauses.calm {
            self.next = self.pauses.first;
        }
        let pause = self.next;
        self.next = pause.saturating_mul(2).min(self.pauses.longest);
        pause
    }
}

/// The vote and hint watches of a replacement owner.
pub(crate) struct Reflexive {
    votes: watch::Receiver<Option<IpAddr>>,
    hint: watch::Receiver<Option<IpAddr>>,
}

pub(crate) struct Restart {
    pub(crate) start: OwnerStart,
    pub(crate) pauses: Pauses,
}

pub(super) enum Step {
    Faulted,
    Due,
}

pub(super) struct Replacement {
    restart: Option<(OwnerStart, Backoff)>,
    renewed: watch::Sender<Option<Reflexive>>,
    fault: watch::Receiver<bool>,
    due: Option<Instant>,
    born: Instant,
}

impl Replacement {
    pub(super) fn new(
        restart: Option<Restart>,
        renewed: watch::Sender<Option<Reflexive>>,
        owner: &RuntimeOwner,
    ) -> Self {
        Self {
            restart: restart.map(|restart| (restart.start, Backoff::new(restart.pauses))),
            renewed,
            fault: owner.clock_fault_watch(),
            due: None,
            born: Instant::now(),
        }
    }

    pub(super) fn faulted(&self) -> bool {
        *self.fault.borrow()
    }

    /// Whether a pause runs or has ended, so that the owner lease is needed next.
    pub(super) fn waiting(&self) -> bool {
        self.due.is_some()
    }

    /// The next fault of the current owner, or the end of the pause; never ready without a
    /// restart. cancel-safe: yes.
    pub(super) async fn step(&mut self) -> Step {
        if self.restart.is_none() {
            return std::future::pending().await;
        }
        if let Some(due) = self.due {
            tokio::time::sleep_until(due).await;
            return Step::Due;
        }
        while !*self.fault.borrow_and_update() {
            if self.fault.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        Step::Faulted
    }

    /// Starts the pause after a fault of the current owner.
    pub(super) fn pause_after_fault(&mut self) {
        self.pause(self.born.elapsed());
    }

    /// Starts a longer pause after a replacement that did not produce an owner.
    pub(super) fn pause_after_failure(&mut self) {
        self.pause(Duration::ZERO);
    }

    fn pause(&mut self, lived: Duration) {
        if let Some((_, backoff)) = self.restart.as_mut() {
            self.due = Some(Instant::now() + backoff.take(lived));
        }
    }

    /// Joins the faulted owner and starts its successor in its place. Dropping the future
    /// leaves an owner behind whose close can be repeated.
    pub(super) fn begin<'a>(&mut self, owner: &'a mut RuntimeOwner) -> ReplaceFuture<'a> {
        self.due = None;
        let start = self.restart.as_ref().map(|(start, _)| start());
        Box::pin(async move {
            let Some(start) = start else {
                return (owner, false);
            };
            // A close error without pending cleanup is final and does not block the successor.
            if owner.close().await.is_err() && owner.has_pending_cleanup() {
                return (owner, false);
            }
            match start.await {
                Ok(successor) => {
                    *owner = successor;
                    (owner, true)
                }
                Err(_) => (owner, false),
            }
        })
    }

    pub(super) fn adopt(&mut self, owner: &RuntimeOwner) {
        self.fault = owner.clock_fault_watch();
        self.born = Instant::now();
        self.renewed.send_replace(Some(Reflexive {
            votes: owner.public_address_watch(),
            hint: owner.punch_hint_watch(),
        }));
    }
}

pub(super) async fn finished<'a>(
    replacing: &mut Option<ReplaceFuture<'a>>,
) -> (&'a mut RuntimeOwner, bool) {
    match replacing.as_mut() {
        Some(future) => future.as_mut().await,
        None => std::future::pending().await,
    }
}

/// The product restart: the same identity, sockets, bootstrap nodes, key and relays.
pub(crate) fn restart(
    identity: &Identity,
    bind: SocketAddrV4,
    bootstrap: &[SocketAddrV4],
    address_key: Option<&AddressKey>,
    relays: &[RelayUrl],
) -> Restart {
    let identity = identity.clone();
    let bootstrap = bootstrap.to_vec();
    let address_key = address_key.map(AddressKey::duplicate);
    let relays = relays.to_vec();
    Restart {
        start: Box::new(move || {
            let (identity, bootstrap, relays) =
                (identity.clone(), bootstrap.clone(), relays.clone());
            let address_key = address_key.as_ref().map(AddressKey::duplicate);
            Box::pin(async move {
                RuntimeOwner::start_mirrored(identity, bind, &bootstrap, address_key, &relays, None)
                    .await
            })
        }),
        pauses: Pauses::PRODUCT,
    }
}

impl Maintenance {
    /// The voted public address of the current owner.
    pub(crate) fn public_address(&self) -> Option<IpAddr> {
        match self.renewed.borrow().as_ref() {
            Some(current) => *current.votes.borrow(),
            None => *self.votes.borrow(),
        }
    }

    /// The single-source reflexive hint of the current owner.
    pub(crate) fn punch_hint(&self) -> Option<IpAddr> {
        match self.renewed.borrow().as_ref() {
            Some(current) => *current.hint.borrow(),
            None => *self.hint.borrow(),
        }
    }
}
