//! Runs the messenger core over the SDK: one owner task, one task per live session, and
//! bounded text channels to the window.
//!
//! The window sees bridge texts and the pictures of [`Pictures`] only. Commands go in through
//! [`RuntimeHandle::submit`], events come out of [`RuntimeHandle::recv`] one at a time; a
//! window that stops reading makes the owner stop reading too.

pub mod data;
mod errors;
mod link;
pub mod net;
mod owner;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;

use shaar::PeerKey;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use self::data::{Clock, Journal, KeyStore, PicturePicker, Revision};
use self::net::Net;
use crate::bridge;
use crate::core::share::to_picture;
use crate::core::state::AddressId;

/// Most command texts waiting for the owner.
pub const INPUT_QUEUE: usize = 32;
/// Most event texts waiting for the window.
pub const OUTPUT_QUEUE: usize = 32;
/// Answers that wait, queued or owed, at which the owner stops reading commands.
const MAX_QUEUED_REPLIES: usize = 16;
/// Most different error codes that wait to be pushed.
const MAX_QUEUED_ERRORS: usize = 8;
/// Effects waiting for the journal at which the owner takes on nothing new.
const MAX_GATED_EFFECTS: usize = 64;
/// Revisions not yet durable at which the owner takes on nothing new.
const MAX_UNSAVED: Revision = 64;
/// Most admitted streams waiting for the owner.
const INBOUND_QUEUE: usize = 64;
/// Most session notes waiting for the owner.
const NOTES_QUEUE: usize = 256;

/// The public key of every address, for the pictures.
type QrKeys = BTreeMap<AddressId, PeerKey>;

/// The messenger core as a running task.
pub struct Runtime;

impl Runtime {
    /// Starts the owner on the current tokio runtime, which needs its time driver and, for
    /// the SDK network, its I/O driver.
    ///
    /// # Panics
    ///
    /// Panics outside a tokio runtime.
    pub fn start<N: Net, K: KeyStore, J: Journal, P: PicturePicker, C: Clock>(
        net: N,
        keys: K,
        journal: J,
        picker: P,
        clock: C,
    ) -> RuntimeHandle {
        let (input, commands) = mpsc::channel(INPUT_QUEUE);
        let (events, output) = mpsc::channel(OUTPUT_QUEUE);
        let (qr, qr_keys) = watch::channel(QrKeys::new());
        let seams = (net, keys, journal, picker, clock);
        RuntimeHandle {
            input: CommandSender(input),
            output,
            pictures: Pictures(qr_keys),
            owner: tokio::spawn(owner::run(seams, commands, events, qr)),
        }
    }
}

/// The input queue takes no more: it is full, or the runtime has ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Full;

impl fmt::Display for Full {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the runtime takes no more commands")
    }
}

impl std::error::Error for Full {}

/// Where the window puts the command texts of the page.
#[derive(Clone, Debug)]
pub struct CommandSender(mpsc::Sender<String>);

impl CommandSender {
    /// Hands one command text of the page to the owner without waiting.
    pub fn submit(&self, command: String) -> Result<(), Full> {
        self.0.try_send(command).map_err(|_| Full)
    }
}

/// The pictures of the addresses, readable from any thread.
#[derive(Clone, Debug)]
pub struct Pictures(watch::Receiver<QrKeys>);

impl Pictures {
    /// The picture of the address a path `qr/<address id>.png` names.
    pub fn png(&self, path: &str) -> Option<Vec<u8>> {
        let id = path.strip_prefix("qr/")?.strip_suffix(".png")?;
        let id = AddressId::try_from(&bridge::AddressId::new(id).ok()?).ok()?;
        let key = self.0.borrow().get(&id).copied()?;
        to_picture(key).ok()
    }
}

/// The window's side of a runtime. Dropping it shuts the runtime down without waiting.
pub struct RuntimeHandle {
    input: CommandSender,
    output: mpsc::Receiver<String>,
    pictures: Pictures,
    owner: JoinHandle<()>,
}

impl RuntimeHandle {
    /// Hands one command text of the page to the owner without waiting.
    pub fn submit(&self, command: String) -> Result<(), Full> {
        self.input.submit(command)
    }

    /// A sender of commands for another thread. It does not keep the runtime alive past
    /// [`RuntimeHandle::shutdown`].
    pub fn commands(&self) -> CommandSender {
        self.input.clone()
    }

    /// The pictures for another thread.
    pub fn pictures(&self) -> Pictures {
        self.pictures.clone()
    }

    /// The next event text, escaped for a script context; `None` when the owner is gone.
    ///
    /// cancel-safe: YES.
    pub async fn recv(&mut self) -> Option<String> {
        self.output.recv().await
    }

    /// The picture of the address a path `qr/<address id>.png` names.
    pub fn qr_png(&self, path: &str) -> Option<Vec<u8>> {
        self.pictures.png(path)
    }

    /// Stops reading commands, lets the calls in flight end and waits until everything is
    /// saved.
    ///
    /// cancel-safe: YES: the shutdown goes on without the waiter.
    pub async fn shutdown(self) {
        let Self {
            input,
            output,
            owner,
            ..
        } = self;
        drop(output);
        drop(input);
        // A failed join means the owner panicked: nothing is left to wait for.
        let _ = owner.await;
    }
}

impl fmt::Debug for RuntimeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeHandle").finish_non_exhaustive()
    }
}
