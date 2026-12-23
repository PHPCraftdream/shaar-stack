mod keys;

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use shaar::identity::KeyCost;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use super::assets::{CONTENT_SECURITY_POLICY, HEADERS, respond};
use super::guard::{
    MAX_VAULT_BYTES, Route, START_URL, accepts_message, accepts_vault_message, is_page, route,
};
use super::pump::{Ended, RuntimeThread, SHUTDOWN_BOUND, pump};
use super::unlock::{
    self, Gate, MAX_DELAY, Parts, Problem, RESET_WORD, Reply as VaultReply, Screen, Step,
};
use super::{NoPicker, SystemClock, picked, state_folder, web_profile};
use crate::bridge::MAX_MESSAGE_BYTES;
use crate::runtime::data::{
    Journal, MemoryJournal, MemoryKeys, Record, Revision, Saved, StoreError,
};
use crate::runtime::net::SdkNet;
use crate::runtime::{Runtime, RuntimeHandle};

const PAGE_READY: &str = r#"{"id":"r1","cmd":"page_ready"}"#;
const UNKNOWN_START: &str = r#"{"id":"r2","cmd":"address_start","address_id":"a1"}"#;

fn no_picture(path: &str) -> Option<Vec<u8>> {
    panic!("no picture is asked for {path}")
}

/// Every file under `folder`, as a URL path below the assets.
fn files(folder: &Path, prefix: &str, found: &mut Vec<String>) {
    for entry in fs::read_dir(folder).expect("assets folder") {
        let entry = entry.expect("assets entry");
        let name = format!("{prefix}/{}", entry.file_name().to_string_lossy());
        if entry.path().is_dir() {
            files(&entry.path(), &name, found);
        } else {
            found.push(name);
        }
    }
}

#[test]
fn every_file_of_the_page_is_served_with_its_type() {
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets");
    let mut found = Vec::new();
    files(&assets, "", &mut found);
    assert!(!found.is_empty());
    for path in found {
        let reply = respond("GET", &path, no_picture);
        assert_eq!(reply.status, 200, "{path}");
        let kind = match path.rsplit_once('.').map(|(_, extension)| extension) {
            Some("html") => "text/html",
            Some("css") => "text/css",
            Some("js") => "text/javascript",
            _ => panic!("an asset of an unknown kind: {path}"),
        };
        assert!(reply.content_type.starts_with(kind), "{path}");
        let file = fs::read(assets.join(&path[1..])).expect("asset");
        assert_eq!(reply.body.as_ref(), file, "{path}");
    }
}

#[test]
fn other_paths_and_methods_are_refused() {
    for path in [
        "",
        "/",
        "index.html",
        "//index.html",
        "/scripts",
        "/scripts/../index.html",
        "/%2e%2e/Cargo.toml",
        "/../Cargo.toml",
        "/Cargo.toml",
        "/INDEX.HTML",
    ] {
        let reply = respond("GET", path, no_picture);
        assert_eq!(reply.status, 404, "{path}");
        assert!(reply.body.is_empty(), "{path}");
    }
    for method in ["POST", "HEAD", "PUT", "get"] {
        assert_eq!(respond(method, "/index.html", no_picture).status, 405);
    }
}

#[test]
fn pictures_come_from_the_runtime_alone() {
    let mut asked = None;
    let reply = respond("GET", "/qr/a1.png", |path| {
        asked = Some(path.to_owned());
        Some(vec![1, 2, 3])
    });
    assert_eq!(asked.as_deref(), Some("qr/a1.png"));
    assert_eq!((reply.status, reply.content_type), (200, "image/png"));
    assert_eq!(reply.body.as_ref(), [1, 2, 3]);
    assert_eq!(respond("GET", "/qr/a2.png", |_| None).status, 404);
}

#[test]
fn the_content_policy_is_no_weaker_than_the_page_states() {
    let page = respond("GET", "/index.html", no_picture);
    let page = std::str::from_utf8(&page.body).expect("page text");
    let (_, rest) = page
        .split_once(r#"http-equiv="Content-Security-Policy" content=""#)
        .expect("the page states a policy");
    let (stated, _) = rest.split_once('"').expect("closed attribute");
    assert!(CONTENT_SECURITY_POLICY.starts_with(stated));
    assert!(CONTENT_SECURITY_POLICY.starts_with("default-src 'none';"));
    assert!(CONTENT_SECURITY_POLICY.contains("frame-ancestors 'none'"));
    for loose in ["unsafe-", "http:", "https:", "data:", "*"] {
        assert!(!CONTENT_SECURITY_POLICY.contains(loose), "{loose}");
    }
    assert!(HEADERS.contains(&("content-security-policy", CONTENT_SECURITY_POLICY)));
    assert!(HEADERS.contains(&("x-content-type-options", "nosniff")));
}

#[test]
fn only_the_embedded_page_may_be_navigated_to() {
    assert!(is_page(START_URL));
    assert!(is_page("http://shaar.localhost/index.html"));
    assert!(is_page("http://shaar.localhost/index.html#main"));
    for url in [
        "https://example.org/",
        "http://shaar.localhost/",
        "http://shaar.localhost/index.html.evil",
        "http://shaar.localhost/index.html?next=1",
        "http://shaar.localhost.example.org/index.html",
        "http://user@shaar.localhost/index.html",
        "http://localhost/index.html",
        "file:///index.html",
        "data:text/html,x",
        "javascript:alert(1)",
        "about:blank",
        "",
    ] {
        assert!(!is_page(url), "{url}");
    }
}

#[test]
fn a_message_is_bounded_and_comes_from_the_page() {
    assert!(accepts_message(START_URL, PAGE_READY));
    assert!(!accepts_message("https://example.org/", PAGE_READY));
    for text in ["", "[]", "\"x\"", " {}"] {
        assert!(!accepts_message(START_URL, text), "{text:?}");
    }
    let mut longest = "{".repeat(MAX_MESSAGE_BYTES);
    assert!(accepts_message(START_URL, &longest));
    longest.push('}');
    assert!(!accepts_message(START_URL, &longest));
}

/// A journal that records that the runtime let it go.
struct Finished {
    inner: MemoryJournal,
    finished: Arc<AtomicBool>,
    /// The journal never lets go, as a host that does not stop.
    stuck: bool,
}

impl Journal for Finished {
    async fn load(&self) -> Result<Saved, StoreError> {
        self.inner.load().await
    }

    fn append(&self, records: Vec<Record>) -> Revision {
        self.inner.append(records)
    }

    fn durable(&self) -> watch::Receiver<Revision> {
        self.inner.durable()
    }

    async fn finish(self) {
        if self.stuck {
            std::future::pending::<()>().await;
        }
        self.finished.store(true, Ordering::Release);
    }
}

/// A runtime with no address, so nothing of it touches a network.
fn runtime() -> (RuntimeHandle, Arc<AtomicBool>) {
    runtime_with(false)
}

fn runtime_with(stuck: bool) -> (RuntimeHandle, Arc<AtomicBool>) {
    let finished = Arc::new(AtomicBool::new(false));
    let journal = Finished {
        inner: MemoryJournal::default(),
        finished: Arc::clone(&finished),
        stuck,
    };
    let handle = Runtime::start(
        SdkNet::public(),
        MemoryKeys::default(),
        journal,
        NoPicker,
        SystemClock,
    );
    (handle, finished)
}

#[tokio::test(start_paused = true)]
async fn one_event_at_a_time_and_a_stop_shuts_the_runtime_down() {
    let (handle, finished) = runtime();
    let commands = handle.commands();
    commands.submit(PAGE_READY.to_owned()).expect("room");
    commands.submit(UNKNOWN_START.to_owned()).expect("room");
    let (events, mut seen) = mpsc::unbounded_channel();
    let (done, delivered) = mpsc::channel(1);
    let (stop, stopped) = oneshot::channel();
    let pumping = tokio::spawn(pump(
        handle,
        move |text| events.send(text).is_ok(),
        delivered,
        stopped,
    ));

    let first = seen.recv().await.expect("an answer");
    assert!(first.contains(r#""id":"r1""#), "{first}");
    // The paused clock moves only when every task is idle.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(seen.try_recv().is_err(), "the first is not yet delivered");
    done.send(()).await.expect("pump");
    let second = seen.recv().await.expect("the next answer");
    assert!(second.contains(r#""id":"r2""#), "{second}");
    assert!(!finished.load(Ordering::Acquire));

    // The second is never reported delivered: a closing window does not wait for it.
    drop(stop);
    assert_eq!(pumping.await.expect("pump"), Ended::Window);
    assert!(finished.load(Ordering::Acquire));
    assert!(commands.submit(PAGE_READY.to_owned()).is_err());
}

#[tokio::test(start_paused = true)]
async fn a_window_that_takes_no_event_ends_the_runtime() {
    let (handle, finished) = runtime();
    handle
        .commands()
        .submit(PAGE_READY.to_owned())
        .expect("room");
    let (_done, delivered) = mpsc::channel(1);
    let (_stop, stopped) = oneshot::channel();
    let ended = pump(handle, |_| false, delivered, stopped).await;
    assert_eq!(ended, Ended::Window);
    assert!(finished.load(Ordering::Acquire));
}

#[tokio::test(start_paused = true)]
async fn a_shutdown_that_hangs_is_given_up_at_the_bound() {
    let (handle, finished) = runtime_with(true);
    let (_done, delivered) = mpsc::channel(1);
    let (stop, stopped) = oneshot::channel();
    drop(stop);
    let began = tokio::time::Instant::now();
    let ended = pump(handle, |_| true, delivered, stopped).await;
    assert_eq!(ended, Ended::Window);
    let waited = began.elapsed();
    assert!(waited >= SHUTDOWN_BOUND, "{waited:?}");
    assert!(
        waited < SHUTDOWN_BOUND + Duration::from_secs(1),
        "{waited:?}"
    );
    assert!(!finished.load(Ordering::Acquire));
}

#[test]
fn the_web_profile_is_under_the_local_data_folder_or_nowhere() {
    let local = std::env::temp_dir();
    let profile = web_profile(Some(local.clone().into_os_string())).expect("a profile");
    assert!(profile.starts_with(&local));
    assert_ne!(profile, local);
    for missing in [None, Some("".into()), Some("relative".into())] {
        assert_eq!(web_profile(missing), None);
    }
}

#[test]
fn dropping_the_runtime_thread_stops_it_and_waits() {
    let ended = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&ended);
    let thread = RuntimeThread::spawn(move |stop| {
        // Resolves when the sender is dropped.
        let _ = stop.blocking_recv();
        seen.store(true, Ordering::Release);
    })
    .expect("thread");
    drop(thread);
    assert!(ended.load(Ordering::Acquire));
}

#[test]
fn a_dialog_answer_is_nothing_the_file_or_a_reader_that_fails() {
    let read = |choice| {
        let mut bytes = Vec::new();
        picked(choice).map(|mut file| file.read_to_end(&mut bytes).map(|_| bytes))
    };
    assert!(read(Ok(None)).is_none());

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let bytes = read(Ok(Some(manifest.clone())))
        .expect("a choice")
        .expect("read");
    assert_eq!(bytes, fs::read(&manifest).expect("manifest"));

    let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let failures = [
        Ok(Some(folder.join("no-such-picture.png"))),
        Ok(Some(folder)),
        Err(io::ErrorKind::InvalidData.into()),
    ];
    for choice in failures {
        assert!(read(choice).expect("not a cancel").is_err());
    }
}

#[cfg(windows)]
#[test]
fn a_device_or_a_pipe_is_refused_before_it_is_opened() {
    let devices = [
        r"\\.\NUL",
        "NUL",
        "//./COM1",
        r"\\.\pipe\shaar",
        r"\\?\pipe\shaar",
        r"\\localhost\pipe\shaar",
    ];
    for name in devices {
        assert!(
            super::names_a_device(Path::new(name)).expect(name),
            "{name}"
        );
        let mut file = picked(Ok(Some(PathBuf::from(name)))).expect("not a cancel");
        assert!(file.read(&mut [0]).is_err(), "{name}");
    }
    let guid = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\a.png";
    for name in [
        r"C:\a.png",
        r"\\?\C:\a.png",
        guid,
        r"\\host\share\a.png",
        "a.png",
    ] {
        assert!(
            !super::names_a_device(Path::new(name)).expect(name),
            "{name}"
        );
    }
}

/// The lowest cost the bounds allow.
const CHEAP: KeyCost = KeyCost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};
const UNLOCK: &str = "vault:unlock\nright";

/// A folder of its own, removed on drop; `state` in it does not exist yet.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("shaar-gate-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).expect("a new folder");
        Self(path)
    }

    fn gate(&self) -> Gate {
        Gate::new(self.0.join("state"), CHEAP)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join("state").join(name)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Lets the store go: the journal thread is waited for.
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

fn shows(step: &Step, screen: Screen, problem: Option<Problem>) {
    assert_eq!(step.reply, VaultReply { screen, problem });
    assert_eq!(step.parts.is_some(), screen == Screen::Opened);
}

/// A store behind the password `right`, closed again.
fn protected() -> Folder {
    let folder = Folder::new();
    let step = folder.gate().handle("vault:create\nright");
    close(step.parts.expect("opened"));
    folder
}

#[test]
fn a_new_store_is_made_behind_its_password_and_opens_again() {
    let folder = Folder::new();
    let mut gate = folder.gate();
    shows(&gate.handle(unlock::STATUS), Screen::Create, None);
    let empty = gate.handle("vault:create\n");
    shows(&empty, Screen::Create, Some(Problem::Empty));
    let step = gate.handle("vault:create\nright");
    shows(&step, Screen::Opened, None);
    close(step.parts.expect("opened"));

    let mut gate = folder.gate();
    shows(&gate.handle(unlock::STATUS), Screen::Unlock, None);
    let empty = gate.handle("vault:unlock\n");
    shows(&empty, Screen::Unlock, Some(Problem::Empty));
    let step = gate.handle(UNLOCK);
    shows(&step, Screen::Opened, None);
    close(step.parts.expect("opened"));
}

#[test]
fn a_store_without_a_password_opens_at_once() {
    let folder = Folder::new();
    let step = folder.gate().handle("vault:create_open");
    close(step.parts.expect("opened"));
    let step = folder.gate().handle(unlock::STATUS);
    shows(&step, Screen::Opened, None);
    close(step.parts.expect("opened"));
}

#[test]
fn each_wrong_password_waits_longer_up_to_a_bound() {
    let folder = protected();
    let mut gate = folder.gate();
    for seconds in [1, 2, 4, 8, 16, 30, 30] {
        let step = gate.handle("vault:unlock\nwrong");
        shows(&step, Screen::Unlock, Some(Problem::Wrong));
        assert_eq!(step.delay, Duration::from_secs(seconds));
    }
    assert_eq!(MAX_DELAY, Duration::from_secs(30));
}

#[test]
fn a_second_holder_is_refused_and_moves_nothing() {
    let folder = protected();
    let parts = folder.gate().handle(UNLOCK).parts.expect("opened");
    let mut second = folder.gate();
    let step = second.handle(UNLOCK);
    shows(&step, Screen::Unlock, Some(Problem::InUse));
    let step = second.handle(&format!("vault:reset\n{RESET_WORD}"));
    shows(&step, Screen::Unlock, Some(Problem::InUse));
    assert!(folder.file("vault").exists());
    close(parts);
}

#[test]
fn starting_over_sets_the_old_files_aside() {
    let folder = protected();
    let vault = fs::read(folder.file("vault")).expect("vault");
    let mut gate = folder.gate();
    let step = gate.handle("vault:reset\nstart over");
    shows(&step, Screen::Unlock, Some(Problem::Unconfirmed));
    assert_eq!(fs::read_dir(&folder.0).expect("folder").count(), 1);

    let step = gate.handle(&format!("vault:reset\n{RESET_WORD}"));
    shows(&step, Screen::Create, None);
    assert!(!folder.file("vault").exists());
    let aside: Vec<PathBuf> = fs::read_dir(&folder.0)
        .expect("folder")
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert_eq!(aside.len(), 1);
    assert_eq!(fs::read(aside[0].join("vault")).expect("kept"), vault);
    // With no store there is nothing to set aside.
    let step = gate.handle(&format!("vault:reset\n{RESET_WORD}"));
    shows(&step, Screen::Create, None);
}

#[test]
fn a_damaged_journal_is_refused_and_left_as_it_is() {
    let folder = protected();
    fs::write(folder.file("journal.a"), b"not a journal").expect("write");
    fs::write(folder.file("journal.b"), b"").expect("write");
    let step = folder.gate().handle(UNLOCK);
    shows(&step, Screen::Unlock, Some(Problem::Damaged));
    assert_eq!(
        fs::read(folder.file("journal.a")).expect("read"),
        b"not a journal"
    );
    assert_eq!(fs::read(folder.file("journal.b")).expect("read"), b"");
}

/// The damaged store is set aside only for the typed word, and its `file` is kept.
fn given_up(folder: &Folder, file: &str) {
    let kept = fs::read(folder.file(file)).expect("read");
    let mut gate = folder.gate();
    let step = gate.handle("vault:reset\nyes");
    shows(&step, Screen::Stopped, Some(Problem::Unconfirmed));
    assert!(folder.file(file).exists());

    let step = gate.handle(&format!("vault:reset\n{RESET_WORD}"));
    shows(&step, Screen::Create, None);
    let aside = fs::read_dir(&folder.0)
        .expect("folder")
        .next()
        .expect("set aside")
        .expect("entry")
        .path();
    assert_ne!(aside, folder.0.join("state"));
    assert_eq!(fs::read(aside.join(file)).expect("kept"), kept);
}

#[test]
fn a_damaged_vault_stops_the_gate_and_can_be_set_aside() {
    let folder = protected();
    fs::write(folder.file("vault"), b"not a vault").expect("write");
    let step = folder.gate().handle(unlock::STATUS);
    shows(&step, Screen::Stopped, Some(Problem::Damaged));
    given_up(&folder, "vault");
}

#[test]
fn a_damaged_store_without_a_password_can_be_set_aside() {
    let folder = Folder::new();
    let step = folder.gate().handle("vault:create_open");
    close(step.parts.expect("opened"));
    // A healthy one is not given up: it just opens.
    let step = folder.gate().handle(&format!("vault:reset\n{RESET_WORD}"));
    shows(&step, Screen::Opened, None);
    close(step.parts.expect("opened"));

    fs::write(folder.file("journal.a"), b"not a journal").expect("write");
    fs::write(folder.file("journal.b"), b"").expect("write");
    let step = folder.gate().handle(unlock::STATUS);
    shows(&step, Screen::Stopped, Some(Problem::Damaged));
    given_up(&folder, "journal.a");
}

#[tokio::test(start_paused = true)]
async fn a_wrong_password_is_answered_late_and_a_stop_ends_the_gate() {
    let folder = protected();
    let gate = folder.gate();
    let (ask, mut asked) = mpsc::channel(1);
    let (stop, mut stopped) = oneshot::channel();
    let (replies, mut told) = mpsc::unbounded_channel();
    let waiting = tokio::spawn(async move {
        let send = move |reply| replies.send(reply).is_ok();
        unlock::open(gate, &mut asked, &mut stopped, send)
            .await
            .is_some()
    });
    let began = tokio::time::Instant::now();
    let wrong = Zeroizing::new("vault:unlock\nwrong".to_owned());
    ask.send(wrong).await.expect("gate");
    let reply = told.recv().await.expect("a reply");
    assert_eq!(reply.problem, Some(Problem::Wrong));
    assert!(began.elapsed() >= Duration::from_secs(1));
    drop(stop);
    assert!(!waiting.await.expect("gate"));
}

#[tokio::test(start_paused = true)]
async fn a_stop_during_the_delay_ends_the_gate_without_a_reply() {
    let folder = protected();
    let gate = folder.gate();
    let (ask, mut asked) = mpsc::channel(1);
    let (stop, mut stopped) = oneshot::channel();
    let (replies, mut told) = mpsc::unbounded_channel();
    let waiting = tokio::spawn(async move {
        let send = move |reply| replies.send(reply).is_ok();
        unlock::open(gate, &mut asked, &mut stopped, send)
            .await
            .is_some()
    });
    let began = tokio::time::Instant::now();
    let wrong = Zeroizing::new("vault:unlock\nwrong".to_owned());
    ask.send(wrong).await.expect("gate");
    // Room again: the gate took the message and, on this one thread, now waits out the delay.
    drop(ask.reserve().await.expect("gate"));
    drop(stop);
    assert!(!waiting.await.expect("gate"));
    assert_eq!(told.recv().await, None);
    assert!(began.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_password_is_not_answered_by_a_store_without_one() {
    let folder = Folder::new();
    // Another instance made it while this one still showed the creation or the password.
    let step = folder.gate().handle("vault:create_open");
    close(step.parts.expect("opened"));
    for message in ["vault:create\nright", UNLOCK] {
        let step = folder.gate().handle(message);
        shows(&step, Screen::Stopped, Some(Problem::Unprotected));
    }
    // Asked again, it opens as what it is.
    let step = folder.gate().handle(unlock::STATUS);
    shows(&step, Screen::Opened, None);
    close(step.parts.expect("opened"));
}

#[test]
fn a_message_goes_to_the_gate_until_the_store_is_open_and_then_to_the_runtime() {
    let elsewhere = "https://example.org/";
    for (text, before, after) in [
        (unlock::STATUS, Route::Gate, Route::Reopened),
        (UNLOCK, Route::Gate, Route::Ignored),
        ("vault:change\n1\na\nb", Route::Ignored, Route::Change),
        (PAGE_READY, Route::Refused, Route::Command),
        ("x", Route::Refused, Route::Refused),
    ] {
        assert_eq!(route(START_URL, text, false), before, "{before:?}");
        assert_eq!(route(START_URL, text, true), after, "{after:?}");
        for open in [false, true] {
            assert_eq!(route(elsewhere, text, open), Route::Refused);
        }
    }
    let long = format!("{:x<1$}", unlock::PREFIX, MAX_VAULT_BYTES + 1);
    assert_eq!(route(START_URL, &long, false), Route::Refused);
    assert_eq!(route(START_URL, &long, true), Route::Refused);
}

#[test]
fn a_reply_is_a_script_of_fixed_words() {
    let reply = VaultReply {
        screen: Screen::Unlock,
        problem: Some(Problem::InUse),
    };
    assert_eq!(
        reply.script(),
        r#"window.shaarVault&&window.shaarVault.receive({"screen":"unlock","error":"in_use"})"#
    );
    let opened = VaultReply::OPENED.script();
    assert!(opened.contains(r#""screen":"open","error":"""#));
}

#[test]
fn a_gate_message_is_bounded_and_comes_from_the_page() {
    assert!(accepts_vault_message(START_URL, UNLOCK));
    assert!(!accepts_vault_message("https://example.org/", UNLOCK));
    assert!(!accepts_vault_message(START_URL, PAGE_READY));
    let mut longest = format!("{:x<MAX_VAULT_BYTES$}", unlock::PREFIX);
    assert!(accepts_vault_message(START_URL, &longest));
    longest.push('x');
    assert!(!accepts_vault_message(START_URL, &longest));
}

#[test]
fn the_state_folder_is_beside_the_web_profile_or_nowhere() {
    let local = std::env::temp_dir().into_os_string();
    let state = state_folder(Some(local.clone())).expect("a folder");
    let profile = web_profile(Some(local)).expect("a profile");
    assert_eq!(state.parent(), profile.parent());
    assert_ne!(state, profile);
    assert_eq!(state_folder(Some("relative".into())), None);
}
