//! The password screens: the gate that opens the stores before the runtime starts, and the
//! change of the password of the open store. Their messages are not commands of the typed
//! bridge: `vault:<verb>`, then a newline and the argument. A password is never copied out of
//! the message, which its owner wipes.

pub mod keys;

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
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
/// What a change of the password starts with: the number of the request, the current password
/// (empty for a store without) and the new one follow, a newline between them.
pub const CHANGE: &str = "vault:change\n";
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
    /// The answer to the change of the password with this number; without a problem it is
    /// made.
    Changed(u32),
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
    /// The password is changed, but the disk did not confirm it.
    Unsynced,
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
            Screen::Changed(_) => "changed",
        };
        let request = match self.screen {
            Screen::Changed(request) => format!(r#","request":{request}"#),
            _ => String::new(),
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
            Problem::Unsynced => "unsynced",
            Problem::Failed => "failed",
        });
        format!(
            r#"window.shaarVault&&window.shaarVault.receive({{"screen":"{screen}","error":"{error}"{request}}})"#
        )
    }
}

/// What the runtime is started over.
pub struct Parts {
    pub keys: FileKeys<RealDisk>,
    pub journal: FileJournal,
    pub net: SdkNet,
    pub vault: Vault,
}

/// The open store, for a change of its password.
pub struct Vault {
    store: Store<RealDisk>,
    /// What a new password is derived at.
    cost: KeyCost,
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

    /// The parts of an opened store, or `back` with the reason. A journal that is refused
    /// leaves its files as they are, and the store is let go.
    fn opened(&self, store: Result<Store<RealDisk>, OpenError>, back: Screen) -> Step {
        let cost = self.cost;
        let parts = store.and_then(|store| {
            let journal = store.journal()?;
            let (path, seal) = store.rotation_journal()?;
            Ok(Parts {
                keys: store.keys(),
                journal,
                net: SdkNet::public().with_rotations(path, seal),
                vault: Vault { store, cost },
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

    /// The screen of the folder as it is; a store without a password is opened at once.
    fn status(&self) -> Step {
        match inspect(&self.disk()) {
            Ok(State::Absent) => Step::show(Screen::Create, None),
            Ok(State::NeedsPassword) => Step::show(Screen::Unlock, None),
            Ok(State::Open) => self.opened(Store::unlock(self.disk(), None), Screen::Stopped),
            Err(error) => Step::show(Screen::Stopped, Some(error.into())),
        }
    }

    fn create(&self, password: Option<&str>) -> Step {
        match Store::create(self.disk(), password, self.cost) {
            // The store is there, only not confirmed on disk: it is opened as one.
            Err(OpenError::Unconfirmed) => {
                self.opened(Store::unlock(self.disk(), password), Screen::Stopped)
            }
            // Another instance made the store meanwhile: one without the password that was
            // just chosen is not opened unasked.
            Err(OpenError::Exists)
                if password.is_some() && matches!(inspect(&self.disk()), Ok(State::Open)) =>
            {
                Step::show(Screen::Stopped, Some(Problem::Unprotected))
            }
            Err(OpenError::Exists) => self.status(),
            made => self.opened(made, Screen::Create),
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
                let mut step = Step::show(Screen::Unlock, Some(Problem::Wrong));
                step.delay = backoff(&mut self.wrong);
                step
            }
            found => self.opened(found, Screen::Unlock),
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

/// The wait after one more wrong password.
fn backoff(wrong: &mut u32) -> Duration {
    let doubled = 1_u64 << (*wrong).min(5);
    *wrong = wrong.saturating_add(1);
    Duration::from_secs(doubled).min(MAX_DELAY)
}

/// The number of a change, which its answer repeats, and the rest of the message.
fn parse_change(message: &str) -> Option<(u32, &str)> {
    let (request, passwords) = message.strip_prefix(CHANGE)?.split_once('\n')?;
    Some((request.parse().ok()?, passwords))
}

/// The number of the change that `message` asks for.
pub fn change_id(message: &str) -> Option<u32> {
    parse_change(message).map(|(request, _)| request)
}

/// Changes the password of the open store as `message` asks; `None` once it is made. A stop
/// in the middle leaves the old password or the new one (see [`crate::store::vault`]).
/// Blocks: it derives two keys.
fn change(vault: &Vault, message: &str) -> Option<Problem> {
    let passwords = parse_change(message).map_or("", |(_, passwords)| passwords);
    let Some((old, new)) = passwords.split_once('\n') else {
        return Some(Problem::Failed);
    };
    if new.contains('\n') {
        return Some(Problem::Failed);
    }
    // The store takes `None` as "remove the password": never asked for here.
    if new.is_empty() {
        return Some(Problem::Empty);
    }
    let old = (!old.is_empty()).then_some(old);
    problem_of(vault.store.change_password(old, Some(new), vault.cost))
}

/// What the page is told of the store's answer to a change.
fn problem_of(changed: Result<(), OpenError>) -> Option<Problem> {
    match changed {
        Ok(()) => None,
        Err(OpenError::NoPassword) => Some(Problem::Unprotected),
        Err(OpenError::PasswordNeeded) => Some(Problem::Empty),
        Err(OpenError::Unconfirmed) => Some(Problem::Unsynced),
        Err(error) => Some(error.into()),
    }
}

/// Answers the changes of the password of the open window, one at a time, until `closing` is
/// sent or dropped or the page cannot be told. A change that runs then is finished first.
/// The key is derived on a blocking thread.
///
/// cancel-safe: NO: a change runs on, but its answer is lost.
pub async fn changes(
    vault: Vault,
    mut requests: mpsc::Receiver<Zeroizing<String>>,
    mut closing: oneshot::Receiver<()>,
    mut send: impl FnMut(Reply) -> bool,
) {
    let vault = Arc::new(vault);
    let mut wrong = 0;
    loop {
        let message = tokio::select! {
            biased;
            _ = &mut closing => return,
            message = requests.recv() => match message {
                Some(message) => message,
                None => return,
            },
        };
        // Without a number there is nobody to answer.
        let Some(request) = change_id(&message) else {
            continue;
        };
        let held = Arc::clone(&vault);
        // The message goes with the work and is wiped when that ends.
        let problem = tokio::task::spawn_blocking(move || change(&held, &message))
            .await
            .unwrap_or(Some(Problem::Failed));
        if problem == Some(Problem::Wrong) {
            tokio::select! {
                biased;
                _ = &mut closing => return,
                () = tokio::time::sleep(backoff(&mut wrong)) => {}
            }
        } else if problem.is_none() {
            wrong = 0;
        }
        let reply = Reply {
            screen: Screen::Changed(request),
            problem,
        };
        if !send(reply) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const CHEAP: KeyCost = KeyCost {
        memory_kib: 8,
        passes: 1,
        lanes: 1,
    };

    /// A folder of its own, removed on drop.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let name = format!("shaar-change-{}-{number}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::create_dir(&path).expect("a new folder");
            Self(path)
        }

        fn gate(&self) -> Gate {
            Gate::new(self.0.join("state"), CHEAP)
        }

        /// A store made by `message`, left open.
        fn made(&self, message: &str) -> Parts {
            self.gate().handle(message).parts.expect("opened")
        }

        fn problem(&self, message: &str) -> Option<Problem> {
            let step = self.gate().handle(message);
            if let Some(parts) = step.parts {
                close(parts);
            }
            step.reply.problem
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn close(parts: Parts) {
        let Parts {
            keys,
            journal,
            net,
            vault,
        } = parts;
        drop((keys, net, vault));
        journal.close().expect("closed");
    }

    #[test]
    fn a_change_wants_the_current_password_and_a_new_one() {
        let folder = Folder::new();
        let parts = folder.made("vault:create\nold");
        for (message, problem) in [
            ("vault:change\n7\nbad\nnew", Problem::Wrong),
            ("vault:change\n7\n\nnew", Problem::Empty),
            ("vault:change\n7\nold\n", Problem::Empty),
            ("vault:change\n7\nold", Problem::Failed),
            ("vault:change\n7\nold\nnew\nmore", Problem::Failed),
        ] {
            assert_eq!(change(&parts.vault, message), Some(problem), "{message:?}");
        }
        assert_eq!(change(&parts.vault, "vault:change\n7\nold\nnew"), None);
        close(parts);
        assert_eq!(folder.problem("vault:unlock\nold"), Some(Problem::Wrong));
        assert_eq!(folder.problem("vault:unlock\nnew"), None);
    }

    #[test]
    fn a_store_without_a_password_gets_one() {
        let folder = Folder::new();
        let parts = folder.made("vault:create_open");
        assert_eq!(
            change(&parts.vault, "vault:change\n7\nguess\nnew"),
            Some(Problem::Unprotected)
        );
        assert_eq!(change(&parts.vault, "vault:change\n7\n\nnew"), None);
        close(parts);
        let step = folder.gate().handle(STATUS);
        assert_eq!(step.reply.screen, Screen::Unlock);
        assert_eq!(folder.problem("vault:unlock\nnew"), None);
    }

    #[test]
    fn a_change_the_disk_did_not_confirm_is_told_as_such() {
        let unconfirmed = problem_of(Err(OpenError::Unconfirmed));
        assert_eq!(unconfirmed, Some(Problem::Unsynced));
        let reply = Reply {
            screen: Screen::Changed(7),
            problem: unconfirmed,
        };
        assert!(
            reply
                .script()
                .contains(r#"{"screen":"changed","error":"unsynced","request":7}"#)
        );
    }

    fn message(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_owned())
    }

    #[tokio::test(start_paused = true)]
    async fn a_wrong_current_password_is_answered_late() {
        let folder = Folder::new();
        let Parts {
            keys,
            journal,
            net,
            vault,
        } = folder.made("vault:create\nold");
        let (ask, asked) = mpsc::channel(1);
        let (closing, closed) = oneshot::channel();
        let (replies, mut told) = mpsc::unbounded_channel();
        let send = move |reply| replies.send(reply).is_ok();
        let task = tokio::spawn(changes(vault, asked, closed, send));
        // Not a change: no answer.
        ask.send(message(STATUS)).await.expect("taken");
        for (text, problem, least) in [
            ("vault:change\n7\nbad\nnew", Some(Problem::Wrong), 1),
            ("vault:change\n7\nbad\nnew", Some(Problem::Wrong), 2),
            ("vault:change\n7\nold\nnew", None, 0),
            // The success starts the delay over: one second, not four.
            ("vault:change\n7\nbad\nnext", Some(Problem::Wrong), 1),
        ] {
            let began = tokio::time::Instant::now();
            ask.send(message(text)).await.expect("taken");
            let reply = told.recv().await.expect("a reply");
            assert_eq!(reply.screen, Screen::Changed(7));
            assert_eq!(reply.problem, problem);
            let waited = began.elapsed();
            assert!(waited >= Duration::from_secs(least), "{waited:?}");
            assert!(waited < Duration::from_secs(least + 1), "{waited:?}");
        }
        drop(closing);
        task.await.expect("ended");
        drop((keys, net));
        journal.close().expect("closed");
    }

    #[tokio::test]
    async fn a_change_that_runs_at_the_close_is_finished() {
        let folder = Folder::new();
        let Parts {
            keys,
            journal,
            net,
            vault,
        } = folder.made("vault:create\nold");
        let (ask, asked) = mpsc::channel(1);
        let (closing, closed) = oneshot::channel();
        let (replies, mut told) = mpsc::unbounded_channel();
        let send = move |reply| replies.send(reply).is_ok();
        let task = tokio::spawn(changes(vault, asked, closed, send));
        ask.send(message("vault:change\n7\nold\nnew"))
            .await
            .expect("taken");
        // Room again: the task took the message and, on this one thread, now waits for it.
        drop(ask.reserve().await.expect("taken"));
        drop(closing);
        task.await.expect("ended");
        assert_eq!(told.recv().await.expect("a reply").problem, None);
        drop((keys, net));
        journal.close().expect("closed");
        assert_eq!(folder.problem("vault:unlock\nnew"), None);
    }
}
