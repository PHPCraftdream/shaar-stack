//! The password gate: opens the stores before the runtime starts. Its messages are not
//! commands of the typed bridge: `vault:<verb>`, then a newline and the argument. The argument
//! is never copied out of the message, which its owner wipes.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use shaar::identity::KeyCost;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use super::SystemClock;
use crate::runtime::data::Clock;
use crate::runtime::net::SdkNet;
use crate::store::Store;
use crate::store::disk::{Disk, RealDisk};
use crate::store::journal::FileJournal;
use crate::store::keys::FileKeys;
use crate::store::vault::{OpenError, State, inspect};

/// What every message of the gate starts with.
pub const PREFIX: &str = "vault:";
/// The message that asks which screen to show.
pub const STATUS: &str = "vault:status";
/// What the user types to start over.
pub const RESET_WORD: &str = "START OVER";
/// Longest wait after a wrong password.
pub const MAX_DELAY: Duration = Duration::from_secs(30);
/// Most folders set aside within one second.
const MAX_ASIDE: u32 = 100;

/// The screen the page shows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Screen {
    Create,
    Unlock,
    Opened,
    /// Nothing can be entered; the page may ask again.
    Stopped,
}

/// Why the last request did not open the store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    Wrong,
    Empty,
    Unconfirmed,
    /// A password was given for a store that turned out to have none.
    Unprotected,
    InUse,
    Damaged,
    Newer,
    Insecure,
    Unreadable,
    Unwritable,
    Failed,
}

impl From<OpenError> for Problem {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::WrongPassword => Self::Wrong,
            OpenError::EmptyPassword => Self::Empty,
            OpenError::InUse => Self::InUse,
            OpenError::Damaged => Self::Damaged,
            OpenError::Newer => Self::Newer,
            OpenError::Insecure => Self::Insecure,
            OpenError::Unreadable => Self::Unreadable,
            OpenError::Unwritable => Self::Unwritable,
            _ => Self::Failed,
        }
    }
}

/// What the page is told; it carries nothing of the user.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reply {
    pub screen: Screen,
    pub problem: Option<Problem>,
}

impl Reply {
    /// The store is open and the runtime takes commands.
    pub const OPENED: Self = Self::screen(Screen::Opened);

    const fn screen(screen: Screen) -> Self {
        Self {
            screen,
            problem: None,
        }
    }

    /// The script that hands the reply to the page.
    pub fn script(self) -> String {
        let screen = match self.screen {
            Screen::Create => "create",
            Screen::Unlock => "unlock",
            Screen::Opened => "open",
            Screen::Stopped => "stopped",
        };
        let error = self.problem.map_or("", |problem| match problem {
            Problem::Wrong => "wrong",
            Problem::Empty => "empty",
            Problem::Unconfirmed => "unconfirmed",
            Problem::Unprotected => "unprotected",
            Problem::InUse => "in_use",
            Problem::Damaged => "damaged",
            Problem::Newer => "newer",
            Problem::Insecure => "insecure",
            Problem::Unreadable => "unreadable",
            Problem::Unwritable => "unwritable",
            Problem::Failed => "failed",
        });
        format!(
            r#"window.shaarVault&&window.shaarVault.receive({{"screen":"{screen}","error":"{error}"}})"#
        )
    }
}

/// What the runtime is started over.
pub struct Parts {
    pub keys: FileKeys<RealDisk>,
    pub journal: FileJournal,
    pub net: SdkNet,
}

/// The outcome of one message.
pub struct Step {
    pub reply: Reply,
    /// How long the reply, and with it the next attempt, is held back.
    pub delay: Duration,
    /// There when the store is open.
    pub parts: Option<Parts>,
}

impl Step {
    fn show(screen: Screen, problem: Option<Problem>) -> Self {
        Self {
            reply: Reply { screen, problem },
            delay: Duration::ZERO,
            parts: None,
        }
    }
}

/// The store of one state folder, not yet open.
pub struct Gate {
    root: PathBuf,
    cost: KeyCost,
    /// Wrong passwords of this run.
    wrong: u32,
}

impl Gate {
    /// The gate of the state folder `root`; a new store takes `cost`.
    pub fn new(root: PathBuf, cost: KeyCost) -> Self {
        Self {
            root,
            cost,
            wrong: 0,
        }
    }

    /// Answers one message of the page. Blocks: it reads files and derives the key.
    pub fn handle(&mut self, message: &str) -> Step {
        let request = message.strip_prefix(PREFIX).unwrap_or_default();
        let (verb, argument) = request.split_once('\n').unwrap_or((request, ""));
        match verb {
            "create" => self.create(Some(argument)),
            // A start without a password is only ever asked for by its own verb.
            "create_open" => self.create(None),
            "unlock" => self.unlock(argument),
            "reset" => self.reset(argument),
            _ => self.status(),
        }
    }

    fn disk(&self) -> RealDisk {
        RealDisk::new(&self.root)
    }

    /// The screen of the folder as it is; a store without a password is opened at once.
    fn status(&self) -> Step {
        match inspect(&self.disk()) {
            Ok(State::Absent) => Step::show(Screen::Create, None),
            Ok(State::NeedsPassword) => Step::show(Screen::Unlock, None),
            Ok(State::Open) => opened(Store::unlock(self.disk(), None), Screen::Stopped),
            Err(error) => Step::show(Screen::Stopped, Some(error.into())),
        }
    }

    fn create(&self, password: Option<&str>) -> Step {
        match Store::create(self.disk(), password, self.cost) {
            // The store is there, only not confirmed on disk: it is opened as one.
            Err(OpenError::Unconfirmed) => {
                opened(Store::unlock(self.disk(), password), Screen::Stopped)
            }
            // Another instance made the store meanwhile: one without the password that was
            // just chosen is not opened unasked.
            Err(OpenError::Exists)
                if password.is_some() && matches!(inspect(&self.disk()), Ok(State::Open)) =>
            {
                Step::show(Screen::Stopped, Some(Problem::Unprotected))
            }
            Err(OpenError::Exists) => self.status(),
            made => opened(made, Screen::Create),
        }
    }

    fn unlock(&mut self, password: &str) -> Step {
        if password.is_empty() {
            return Step::show(Screen::Unlock, Some(Problem::Empty));
        }
        match Store::unlock(self.disk(), Some(password)) {
            Err(OpenError::Absent) => self.status(),
            Err(OpenError::NoPassword) => Step::show(Screen::Stopped, Some(Problem::Unprotected)),
            Err(OpenError::WrongPassword) => {
                let doubled = 1_u64 << self.wrong.min(5);
                self.wrong = self.wrong.saturating_add(1);
                let mut step = Step::show(Screen::Unlock, Some(Problem::Wrong));
                step.delay = Duration::from_secs(doubled).min(MAX_DELAY);
                step
            }
            found => opened(found, Screen::Unlock),
        }
    }

    /// For a forgotten password or damaged data: the old files are set aside, never deleted.
    fn reset(&mut self, typed: &str) -> Step {
        let back = match inspect(&self.disk()) {
            Ok(State::NeedsPassword) => Screen::Unlock,
            Err(OpenError::Damaged) => Screen::Stopped,
            // Without a password only a store that does not open for damage is given up.
            Ok(State::Open) => {
                let step = self.status();
                if step.reply.problem != Some(Problem::Damaged) {
                    return step;
                }
                Screen::Stopped
            }
            _ => return self.status(),
        };
        if typed != RESET_WORD {
            return Step::show(back, Some(Problem::Unconfirmed));
        }
        match self.set_aside() {
            Ok(()) => {
                self.wrong = 0;
                Step::show(Screen::Create, None)
            }
            Err(error) => Step::show(back, Some(error.into())),
        }
    }

    /// Renames the whole state folder beside itself, in one step.
    fn set_aside(&self) -> Result<(), OpenError> {
        // Refused while another holds the store. Windows also refuses to rename a folder
        // with an open file, so a holder that comes now keeps it in place.
        drop(self.disk().lock()?);
        let name = self.root.file_name().ok_or(OpenError::Io)?;
        let stamp = SystemClock.unix_seconds();
        for number in 0..MAX_ASIDE {
            let mut aside = name.to_os_string();
            aside.push(format!(".aside-{stamp}-{number}"));
            let target = self.root.with_file_name(aside);
            match fs::symlink_metadata(&target) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Ok(fs::rename(&self.root, &target)?);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(OpenError::Io)
    }
}

/// The parts of an opened store, or `back` with the reason. A journal that is refused leaves
/// its files as they are, and the store is let go.
fn opened(store: Result<Store<RealDisk>, OpenError>, back: Screen) -> Step {
    let parts = store.and_then(|store| {
        let journal = store.journal()?;
        let (path, seal) = store.rotation_journal()?;
        Ok(Parts {
            keys: store.keys(),
            journal,
            net: SdkNet::public().with_rotations(path, seal),
        })
    });
    match parts {
        Ok(parts) => Step {
            reply: Reply::OPENED,
            delay: Duration::ZERO,
            parts: Some(parts),
        },
        Err(error) => Step::show(back, Some(error.into())),
    }
}

/// Answers the page until the store is open; `None` when `stop` is sent or dropped, or the
/// page can be neither heard nor told. [`Reply::OPENED`] is left to the caller, which starts
/// the runtime first.
///
/// The key is derived on the calling thread: give it one that runs nothing else yet.
///
/// cancel-safe: NO: a taken message is lost.
pub async fn open(
    mut gate: Gate,
    requests: &mut mpsc::Receiver<Zeroizing<String>>,
    stop: &mut oneshot::Receiver<()>,
    mut send: impl FnMut(Reply) -> bool,
) -> Option<Parts> {
    loop {
        let message = tokio::select! {
            biased;
            _ = &mut *stop => return None,
            message = requests.recv() => message?,
        };
        let Step {
            reply,
            delay,
            parts,
        } = gate.handle(&message);
        // Wiped before any wait.
        drop(message);
        if parts.is_some() {
            return parts;
        }
        if !delay.is_zero() {
            tokio::select! {
                biased;
                _ = &mut *stop => return None,
                () = tokio::time::sleep(delay) => {}
            }
        }
        if !send(reply) {
            return None;
        }
    }
}
