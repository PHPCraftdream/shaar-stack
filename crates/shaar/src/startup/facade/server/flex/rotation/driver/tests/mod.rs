//! FLEX-L8c: the rotation driver over a scripted host whose Servers are control
//! handles without a socket, and on loopback over real Servers.
//!
//! Identities of these files start with the bytes `l8cD`; the tests over real
//! Servers use tags from 0x100, so that parallel tests never share a live Server
//! key.

mod advance;
mod composed;
mod journey;
mod loopback;
mod restore;
mod seal;

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{Semaphore, mpsc};

use super::super::desk::{Clock, unix_now};
use super::{
    ContactProgress, RotationHost, RotationStatus, Rotator, TargetFailure, TargetRequest,
    TargetServer,
};
use crate::identity::{Identity, PeerKey};
use crate::network::{Allowlist, RotationOffer};
use crate::startup::facade::server::flex::control::ControlCell;
use crate::startup::role::server::dispatch::AdmissionGate;
use crate::{
    Contact, ContactState, Grouping, RotationBounds, RotationPlan, RotationRequest, RotationTarget,
    ServerControl, plan_rotation,
};

const SOURCE: u16 = 1;
const A: u16 = 2;
const B: u16 = 3;
const C: u16 = 4;
const T0: u16 = 10;
const T1: u16 = 11;
const T2: u16 = 12;

fn identity(tag: u16) -> Identity {
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(b"l8cD");
    seed[4..6].copy_from_slice(&tag.to_be_bytes());
    Identity::from_seed(seed)
}

fn key(tag: u16) -> PeerKey {
    PeerKey::of(&identity(tag))
}

/// A new directory of one test, removed at its end.
struct Scratch(PathBuf);

impl Scratch {
    fn create() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "shaar-rotator-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).expect("scratch directory");
        Self(path)
    }

    fn journal(&self) -> PathBuf {
        self.0.join("rotations.ktav")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A serving Server that binds nothing: a control handle over its own live table.
struct Fake {
    key: PeerKey,
    table: Allowlist,
    cell: Arc<ControlCell>,
    control: ServerControl,
}

impl Fake {
    fn new(tag: u16, allowed: &[u16]) -> Self {
        let allowed: Vec<PeerKey> = allowed.iter().map(|&tag| key(tag)).collect();
        let table = Allowlist::live(&allowed, 64, key(tag), None).expect("table builds");
        let cell = ControlCell::new(AdmissionGate::new(), table.clone()).with_confirmation(true);
        let cell = Arc::new(cell);
        cell.serving();
        Self {
            key: key(tag),
            table,
            control: ServerControl::from_cell(Arc::clone(&cell)),
            cell,
        }
    }

    fn server(&self) -> TargetServer {
        TargetServer {
            key: self.key,
            control: self.control.clone(),
        }
    }

    /// The offer of this Server to the contact `tag`.
    fn offer_to(&self, tag: u16) -> Option<RotationOffer> {
        self.control.rotation(&key(tag)).map(|(offer, _)| offer)
    }
}

/// The one held call of the host: it reports and waits for a permit.
type Held = (mpsc::UnboundedSender<()>, Arc<Semaphore>);

/// A host that answers as told, by the group number of the label.
#[derive(Default)]
struct Script {
    running: Mutex<HashMap<PeerKey, ServerControl>>,
    targets: Mutex<HashMap<usize, TargetServer>>,
    requests: Mutex<Vec<(usize, TargetRequest)>>,
    held: Mutex<Option<Held>>,
}

impl Script {
    fn run(&self, server: TargetServer) {
        self.running
            .lock()
            .expect("running")
            .insert(server.key, server.control);
    }

    fn stop(&self, key: PeerKey) {
        self.running.lock().expect("running").remove(&key);
    }

    fn answer(&self, group: usize, server: TargetServer) {
        self.targets.lock().expect("targets").insert(group, server);
    }

    /// The requests of `group`, oldest first.
    fn requests(&self, group: usize) -> Vec<TargetRequest> {
        let requests = self.requests.lock().expect("requests");
        requests
            .iter()
            .filter(|(held, _)| *held == group)
            .map(|(_, request)| request.clone())
            .collect()
    }
}

impl RotationHost for Arc<Script> {
    fn source(&self, key: PeerKey) -> Option<ServerControl> {
        self.running.lock().expect("running").get(&key).cloned()
    }

    fn target(
        &self,
        request: TargetRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TargetServer, TargetFailure>> + Send>> {
        let group: usize = request
            .label
            .rsplit_once('-')
            .and_then(|(_, group)| group.parse().ok())
            .expect("a label ends in its group");
        self.requests
            .lock()
            .expect("requests")
            .push((group, request));
        let answer = self.targets.lock().expect("targets").get(&group).cloned();
        let held = self.held.lock().expect("held").take();
        Box::pin(async move {
            if let Some((entered, release)) = held {
                let _ = entered.send(());
                let _permit = release.acquire().await;
            }
            answer.ok_or(TargetFailure)
        })
    }
}

/// One source with the contacts A, B and C, its journal and its clock.
struct Bench {
    scratch: Scratch,
    script: Arc<Script>,
    source: Fake,
    now: Arc<AtomicU64>,
}

impl Bench {
    fn new() -> Self {
        let source = Fake::new(SOURCE, &[A, B, C]);
        let script = Arc::new(Script::default());
        script.run(source.server());
        Self {
            scratch: Scratch::create(),
            script,
            source,
            // The Servers judge a window by the real clock.
            now: Arc::new(AtomicU64::new(unix_now())),
        }
    }

    fn clock(&self) -> Clock {
        let now = Arc::clone(&self.now);
        Arc::new(move || now.load(Ordering::SeqCst))
    }

    async fn open(&self) -> Rotator {
        let host = Arc::new(Arc::clone(&self.script));
        Rotator::with_clock(self.scratch.journal(), host, self.clock())
            .await
            .expect("the rotator opens")
    }
}

/// Every contact of `chosen` gets a group of its own, with these targets.
fn plan(chosen: &[u16], targets: &[RotationTarget]) -> RotationPlan {
    let chosen: Vec<PeerKey> = chosen.iter().map(|&tag| key(tag)).collect();
    let contacts: Vec<Contact> = chosen
        .iter()
        .map(|&key| Contact {
            key,
            state: ContactState::Active,
        })
        .collect();
    plan_rotation(&RotationRequest {
        source: key(SOURCE),
        contacts: &contacts,
        chosen: &chosen,
        grouping: Grouping::PerContact,
        targets,
        bounds: RotationBounds::DEFAULT,
    })
    .expect("fixture plan")
}

fn fresh(chosen: &[u16]) -> RotationPlan {
    plan(chosen, &vec![RotationTarget::Fresh; chosen.len()])
}

fn status(rotator: &Rotator, id: [u8; 16]) -> RotationStatus {
    let view = rotator.watch().borrow().clone();
    view.rotations
        .iter()
        .find(|rotation| rotation.id == id)
        .cloned()
        .expect("the view lists the rotation")
}

/// Where the contacts stand, group by group.
fn progress(rotator: &Rotator, id: [u8; 16]) -> Vec<ContactProgress> {
    status(rotator, id)
        .groups
        .iter()
        .flat_map(|group| group.contacts.iter().map(|&(_, progress)| progress))
        .collect()
}
