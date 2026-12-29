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
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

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
/// The part of [`MAX_UNSAVED`] that sessions leave to the user's own commands.
const OWN_UNSAVED: Revision = 16;
/// Most texts of one contact passed on and not yet durable.
const CONTACT_UNSAVED: usize = 8;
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
        // One export or import at a time: the owner refuses a second one.
        let (keys_sender, keys_requests) = mpsc::channel(1);
        let (requests, recipient) = mpsc::channel(INPUT_QUEUE);
        let seams = (net, keys, journal, picker, clock);
        RuntimeHandle {
            input: CommandSender(input),
            output,
            pictures: Pictures(qr_keys),
            keys: KeysSender(keys_sender),
            requests: Requests(requests),
            owner: tokio::spawn(owner::run(
                seams,
                commands,
                events,
                qr,
                keys_requests,
                recipient,
            )),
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

/// What an import added, and how much of the file a conflict kept out.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ImportReport {
    pub addresses: usize,
    pub contacts: usize,
    pub skipped: usize,
}

/// Why keys were not exported or imported; nothing changed then, except for the two outcomes
/// that name an unknown one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeysError {
    /// The user closed the file dialog.
    Cancelled,
    /// Another dialog, export or import is under way.
    Busy,
    EmptyPassword,
    /// A wrong password, or a damaged or foreign file.
    WrongOrDamaged,
    /// A newer version of the program wrote the file.
    Newer,
    TooLarge,
    /// The import would pass a bound of addresses, contacts or admitted keys.
    Limit,
    /// There is no file dialog here, or the runtime has ended.
    Unavailable,
    /// The import was applied in memory, but durable storage did not confirm it.
    /// Keep the stored keys: the journal may have committed before its acknowledgement was lost.
    SaveUnconfirmed,
    /// An export was already writing when cancellation took effect; the outcome is unknown.
    SaveUnknown,
    /// An acceptance is waiting for its save, or its save was never
    /// confirmed; the keys file could name a contact the saved state does
    /// not. Try again once it is settled.
    AcceptancePending,
    Failed,
}

impl fmt::Display for KeysError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Cancelled => "cancelled",
            Self::Busy => "another dialog is open",
            Self::EmptyPassword => "the password is empty",
            Self::WrongOrDamaged => "wrong password or damaged keys file",
            Self::Newer => "the keys file is from a newer version",
            Self::TooLarge => "the keys file is too large",
            Self::Limit => "the import is above a bound",
            Self::Unavailable => "keys cannot be exported or imported here",
            Self::SaveUnconfirmed => {
                "the import may or may not have been saved; reopen the messenger to check"
            }
            Self::SaveUnknown => "the export may or may not have been saved; check the chosen file",
            Self::AcceptancePending => "an acceptance is not saved yet; try again",
            Self::Failed => "the keys were not exported or imported",
        })
    }
}

impl std::error::Error for KeysError {}

/// Where the answer to a keys request goes.
type KeysReply<T> = oneshot::Sender<Result<T, KeysError>>;

/// One request to the owner.
enum KeysRequest {
    Export(Zeroizing<String>, KeysReply<()>),
    Import(Zeroizing<String>, KeysReply<ImportReport>),
}

/// Asks the runtime to export or import the keys. It does not keep the runtime alive.
#[derive(Clone, Debug)]
pub struct KeysSender(mpsc::Sender<KeysRequest>);

impl KeysSender {
    /// Seals every own key and contact under `password` and lets the user choose where to
    /// save the file.
    ///
    /// cancel-safe: NO: the export goes on and its outcome is lost.
    pub async fn export(&self, password: Zeroizing<String>) -> Result<(), KeysError> {
        let (reply, answer) = oneshot::channel();
        self.ask(KeysRequest::Export(password, reply), answer).await
    }

    /// Lets the user choose a keys file and adds what it holds. Nothing that is there is
    /// changed; the new addresses are stopped. All of it is saved, or nothing.
    ///
    /// cancel-safe: NO: the import goes on and its outcome is lost.
    pub async fn import(&self, password: Zeroizing<String>) -> Result<ImportReport, KeysError> {
        let (reply, answer) = oneshot::channel();
        self.ask(KeysRequest::Import(password, reply), answer).await
    }

    async fn ask<T>(
        &self,
        request: KeysRequest,
        answer: oneshot::Receiver<Result<T, KeysError>>,
    ) -> Result<T, KeysError> {
        let sent = self.0.send(request).await;
        sent.map_err(|_| KeysError::Unavailable)?;
        answer.await.unwrap_or(Err(KeysError::Unavailable))
    }
}

/// The window's side of a runtime. Dropping it shuts the runtime down without waiting.
pub struct RuntimeHandle {
    input: CommandSender,
    output: mpsc::Receiver<String>,
    pictures: Pictures,
    keys: KeysSender,
    requests: Requests,
    owner: JoinHandle<()>,
}

/// Recipient-only operations: the window's road into the request inbox. The
/// page's `requests_*` bridge commands ride the same owner path, but no
/// request data reaches the page bridge beyond the typed inbox snapshot.
#[derive(Clone)]
pub struct Requests(mpsc::Sender<Recipient>);

#[derive(Clone, Default)]
pub struct RequestView {
    pub on: bool,
    pub rows: Vec<crate::core::state::RequestRow>,
    pub full: u64,
    pub overflow: u64,
    /// True while the acceptance of this address waits for a durable save.
    pub accepting: bool,
    /// The keys of this address whose acceptance failed to save: a failed save does not
    /// prove the frame was lost, so each may be an accepted contact after a restart.
    pub may_be_accepted_on_restart: Vec<PeerKey>,
}

pub enum RequestAction {
    Read,
    Switch(bool),
    Refuse(PeerKey),
    Accept(PeerKey, crate::core::DisplayName),
}

type RequestReply = Result<RequestView, bridge::ErrorCode>;
type Recipient = (AddressId, RequestAction, oneshot::Sender<RequestReply>);

impl Requests {
    /// Dropping the waiter does not cancel a submitted change.
    /// Ok returns the current inbox, not proof of acceptance. If the requested
    /// key is in may_be_accepted_on_restart, it is NOT admitted here but may
    /// be recovered as accepted after restart. Check again after reopening.
    pub async fn apply(&self, address: AddressId, action: RequestAction) -> RequestReply {
        let (reply, answer) = oneshot::channel();
        self.0
            .try_send((address, action, reply))
            .map_err(|_| bridge::ErrorCode::LimitExceeded)?;
        answer.await.unwrap_or(Err(bridge::ErrorCode::Internal))
    }
}

impl RuntimeHandle {
    pub fn requests(&self) -> Requests {
        self.requests.clone()
    }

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

    /// Exports and imports the keys, for another thread. The passwords go this way and
    /// never through a command text.
    pub fn keys(&self) -> KeysSender {
        self.keys.clone()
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
