//! The journal file: what opening refuses and leaves alone, the staged file, a
//! failure of each write step and the rights.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use super::super::file::{Disk, FileError, JournalFile, Step, SystemDisk};
use super::super::record::MAX_DOCUMENT_BYTES;
use super::*;

/// A new directory of one test, removed at its end.
pub(super) struct Scratch(PathBuf);

impl Scratch {
    pub(super) fn create() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "shaar-journal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("scratch directory");
        Self(path)
    }

    pub(super) fn journal(&self) -> PathBuf {
        self.0.join("rotations.ktav")
    }

    pub(super) fn staged(&self) -> PathBuf {
        self.0.join("rotations.ktav.new")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Fails each armed step once, without performing it.
#[derive(Default)]
pub(super) struct Failing(Mutex<Vec<Step>>);

impl Failing {
    pub(super) fn arm(&self, steps: &[Step]) {
        self.0.lock().expect("steps").extend_from_slice(steps);
    }

    fn check(&self, step: Step) -> io::Result<()> {
        let mut armed = self.0.lock().expect("steps");
        let Some(at) = armed.iter().position(|&held| held == step) else {
            return Ok(());
        };
        armed.remove(at);
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

impl Disk for Failing {
    fn create(&self, path: &Path) -> io::Result<fs::File> {
        self.check(Step::Create)?;
        SystemDisk.create(path)
    }

    fn write(&self, file: &mut fs::File, bytes: &[u8]) -> io::Result<()> {
        self.check(Step::Write)?;
        SystemDisk.write(file, bytes)
    }

    fn sync(&self, file: &fs::File) -> io::Result<()> {
        self.check(Step::Sync)?;
        SystemDisk.sync(file)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.check(Step::Rename)?;
        SystemDisk.rename(from, to)
    }

    fn sync_directory(&self, directory: &Path, target: &Path) -> io::Result<()> {
        self.check(Step::SyncDirectory)?;
        SystemDisk.sync_directory(directory, target)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.check(Step::Remove)?;
        SystemDisk.remove(path)
    }
}

fn denied(step: Step) -> FileError {
    FileError::Io(step, io::ErrorKind::PermissionDenied)
}

fn open(scratch: &Scratch, disk: Arc<dyn Disk>) -> (JournalFile, Journal) {
    JournalFile::open(scratch.journal(), disk).expect("journal opens")
}

/// The error of opening `bytes`, which must stay as they are.
fn refused(bytes: &[u8]) -> FileError {
    let scratch = Scratch::create();
    fs::write(scratch.journal(), bytes).expect("fixture file");
    let error = JournalFile::open(scratch.journal(), Arc::new(SystemDisk))
        .err()
        .expect("refused");
    assert!(fs::read(scratch.journal()).expect("file stays") == bytes);
    assert!(!scratch.staged().exists());
    error
}

#[test]
fn a_missing_file_is_the_empty_journal_and_opening_creates_nothing() {
    let scratch = Scratch::create();
    let (_, journal) = open(&scratch, Arc::new(SystemDisk));
    assert_eq!(journal, Journal::default());
    assert!(!scratch.journal().exists());
    assert!(!scratch.staged().exists());
}

#[test]
fn a_replaced_journal_reads_back_and_leaves_no_staged_file() {
    let scratch = Scratch::create();
    let (file, _) = open(&scratch, Arc::new(SystemDisk));
    for journal in [Journal::default(), sample()] {
        file.replace(&journal).expect("replaced");
        assert!(!scratch.staged().exists());
        assert_eq!(open(&scratch, Arc::new(SystemDisk)).1, journal);
    }
    let text = fs::read_to_string(scratch.journal()).expect("file");
    assert_eq!(text, SAMPLE_TEXT);
}

#[test]
fn an_invalid_file_is_a_typed_error_and_keeps_its_bytes() {
    let version = SAMPLE_TEXT.replace("version: 1", "version: 2");
    let cases: [(&[u8], JournalError); 3] = [
        (b"version: [", JournalError::Malformed),
        (&[0xFF, 0xFE], JournalError::Malformed),
        (version.as_bytes(), JournalError::Version),
    ];
    for (bytes, error) in cases {
        assert_eq!(refused(bytes), FileError::Content(error));
    }
}

#[test]
fn a_file_of_the_cap_reads_and_one_byte_more_does_not() {
    let mut text = "version: 1\nrotations: []\n##".to_owned();
    let fill = MAX_DOCUMENT_BYTES - text.len() - 1;
    text.push_str(&"x".repeat(fill));
    text.push('\n');
    let scratch = Scratch::create();
    fs::write(scratch.journal(), &text).expect("fixture file");
    assert_eq!(open(&scratch, Arc::new(SystemDisk)).1, Journal::default());
    assert!(fs::read(scratch.journal()).expect("file stays") == text.as_bytes());
    text.push('\n');
    assert_eq!(
        refused(text.as_bytes()),
        FileError::Content(JournalError::TooLarge)
    );
}

#[test]
fn a_path_that_cannot_be_read_is_an_error() {
    let scratch = Scratch::create();
    fs::create_dir(scratch.journal()).expect("a directory in the way");
    let error = JournalFile::open(scratch.journal(), Arc::new(SystemDisk))
        .err()
        .expect("refused");
    assert_eq!(
        error,
        FileError::Io(Step::Read, io::ErrorKind::InvalidInput)
    );
    assert!(scratch.journal().is_dir());
}

/// A FIFO without a writer would hang an open, so the wait is bounded.
#[cfg(unix)]
#[test]
fn a_fifo_is_refused_before_it_is_opened() {
    let scratch = Scratch::create();
    let fifo = scratch.journal();
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|status| status.success());
    if !made {
        // No `mkfifo` here: the directory case covers the kind check.
        return;
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(JournalFile::open(fifo, Arc::new(SystemDisk)).err());
    });
    let error = receiver
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("the open must not block");
    let refused = FileError::Io(Step::Read, io::ErrorKind::InvalidInput);
    assert_eq!(error, Some(refused));
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_is_followed_once_and_stays() {
    use std::os::unix::fs::symlink;

    let scratch = Scratch::create();
    let held = Scratch::create();
    fs::write(held.journal(), SAMPLE_TEXT).expect("fixture file");
    fs::write(held.staged(), "half a doc").expect("leftover");
    symlink(held.journal(), scratch.journal()).expect("link");
    let (file, journal) = open(&scratch, Arc::new(SystemDisk));
    assert_eq!(journal, sample());
    assert!(!held.staged().exists());
    file.replace(&Journal::default()).expect("replaced");
    let link = fs::symlink_metadata(scratch.journal()).expect("link");
    assert!(link.file_type().is_symlink());
    assert_eq!(open(&held, Arc::new(SystemDisk)).1, Journal::default());
    assert!(!held.staged().exists());
    assert!(!scratch.staged().exists());
}

#[cfg(unix)]
#[test]
fn a_dangling_link_is_refused_and_stays() {
    use std::os::unix::fs::symlink;

    let scratch = Scratch::create();
    symlink(scratch.staged(), scratch.journal()).expect("link");
    let error = JournalFile::open(scratch.journal(), Arc::new(SystemDisk)).err();
    let missing = FileError::Io(Step::Read, io::ErrorKind::NotFound);
    assert_eq!(error, Some(missing));
    let link = fs::symlink_metadata(scratch.journal()).expect("link");
    assert!(link.file_type().is_symlink());
}

/// Windows flushes the renamed file itself, so it has to open it.
#[cfg(windows)]
#[test]
fn the_sync_after_the_rename_opens_the_renamed_file() {
    let scratch = Scratch::create();
    let directory = scratch.journal();
    let directory = directory.parent().expect("scratch directory");
    let missing = SystemDisk.sync_directory(directory, &scratch.journal());
    assert_eq!(
        missing.map_err(|error| error.kind()),
        Err(io::ErrorKind::NotFound)
    );
    fs::write(scratch.journal(), SAMPLE_TEXT).expect("fixture file");
    SystemDisk
        .sync_directory(directory, &scratch.journal())
        .expect("flushed");
    let text = fs::read_to_string(scratch.journal()).expect("file");
    assert_eq!(text, SAMPLE_TEXT);
}

#[test]
fn a_leftover_staged_file_is_removed_at_open_and_never_read() {
    let scratch = Scratch::create();
    fs::write(scratch.staged(), SAMPLE_TEXT).expect("leftover");
    assert_eq!(open(&scratch, Arc::new(SystemDisk)).1, Journal::default());
    assert!(!scratch.staged().exists());

    fs::write(scratch.journal(), SAMPLE_TEXT).expect("fixture file");
    fs::write(scratch.staged(), "half a doc").expect("leftover");
    assert_eq!(open(&scratch, Arc::new(SystemDisk)).1, sample());
    assert!(!scratch.staged().exists());
}

#[test]
fn an_open_that_cannot_remove_or_sync_is_an_error() {
    for step in [Step::Remove, Step::SyncDirectory] {
        let scratch = Scratch::create();
        fs::write(scratch.journal(), SAMPLE_TEXT).expect("fixture file");
        let disk = Arc::new(Failing::default());
        disk.arm(&[step]);
        let error = JournalFile::open(scratch.journal(), disk).err();
        assert_eq!(error, Some(denied(step)));
        let text = fs::read_to_string(scratch.journal()).expect("file stays");
        assert_eq!(text, SAMPLE_TEXT);
    }
}

#[test]
fn a_failed_step_before_the_rename_keeps_the_old_content() {
    for step in [Step::Create, Step::Write, Step::Sync, Step::Rename] {
        let scratch = Scratch::create();
        fs::write(scratch.journal(), SAMPLE_TEXT).expect("fixture file");
        let disk = Arc::new(Failing::default());
        let (file, _) = open(&scratch, disk.clone());
        disk.arm(&[step]);
        assert_eq!(file.replace(&Journal::default()), Err(denied(step)));
        let text = fs::read_to_string(scratch.journal()).expect("file");
        assert_eq!(text, SAMPLE_TEXT, "{step:?}");
        assert!(!scratch.staged().exists(), "{step:?}");
        file.replace(&Journal::default()).expect("the next one");
        assert_eq!(open(&scratch, Arc::new(SystemDisk)).1, Journal::default());
    }
}

#[test]
fn a_failed_directory_sync_is_reported_after_the_rename() {
    let scratch = Scratch::create();
    let disk = Arc::new(Failing::default());
    let (file, _) = open(&scratch, disk.clone());
    disk.arm(&[Step::SyncDirectory]);
    assert_eq!(file.replace(&sample()), Err(denied(Step::SyncDirectory)));
    assert!(!scratch.staged().exists());
    assert_eq!(open(&scratch, Arc::new(SystemDisk)).1, sample());
}

#[test]
fn a_staged_file_that_could_not_be_removed_goes_before_the_next_write() {
    let scratch = Scratch::create();
    let disk = Arc::new(Failing::default());
    let (file, _) = open(&scratch, disk.clone());
    disk.arm(&[Step::Write, Step::Remove]);
    assert_eq!(file.replace(&sample()), Err(denied(Step::Write)));
    assert!(scratch.staged().exists());
    file.replace(&sample()).expect("the leftover is gone first");
    assert!(!scratch.staged().exists());
    assert_eq!(open(&scratch, Arc::new(SystemDisk)).1, sample());
}

#[test]
fn a_staged_file_of_somebody_else_is_left_alone() {
    let scratch = Scratch::create();
    fs::write(scratch.journal(), SAMPLE_TEXT).expect("fixture file");
    let (file, _) = open(&scratch, Arc::new(SystemDisk));
    fs::write(scratch.staged(), "another writer").expect("in the way");
    assert_eq!(
        file.replace(&Journal::default()),
        Err(FileError::Io(Step::Create, io::ErrorKind::AlreadyExists))
    );
    let staged = fs::read_to_string(scratch.staged()).expect("staged");
    assert_eq!(staged, "another writer");
    let text = fs::read_to_string(scratch.journal()).expect("file");
    assert_eq!(text, SAMPLE_TEXT);
}

#[test]
fn file_errors_print_no_key_id_or_path() {
    let scratch = Scratch::create();
    let disk = Arc::new(Failing::default());
    let (file, _) = open(&scratch, disk.clone());
    let mut printed = String::new();
    for step in [Step::Create, Step::Write, Step::Sync, Step::Rename] {
        disk.arm(&[step]);
        let error = file.replace(&sample()).expect_err("armed");
        printed.push_str(&format!(" {error} {error:?}"));
    }
    let content = refused(SAMPLE_TEXT.replace(KEY_C, KEY_D).as_bytes());
    printed.push_str(&format!(" {content} {content:?}"));
    let id = "abababababababababababababababab";
    let secrets = [KEY_A, KEY_B, KEY_C, KEY_D, KEY_E, id];
    for secret in secrets
        .into_iter()
        .chain(["shaar-journal", "rotations.ktav"])
    {
        assert!(!printed.contains(secret), "{printed}");
    }
}

#[cfg(unix)]
#[test]
fn the_journal_file_is_for_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::create();
    fs::write(scratch.journal(), SAMPLE_TEXT).expect("fixture file");
    fs::set_permissions(scratch.journal(), fs::Permissions::from_mode(0o644)).expect("open rights");
    let (file, _) = open(&scratch, Arc::new(SystemDisk));
    file.replace(&sample()).expect("replaced");
    let mode = fs::metadata(scratch.journal())
        .expect("file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[cfg(windows)]
#[test]
fn the_journal_file_is_for_its_owner_only() {
    let scratch = Scratch::create();
    let (file, _) = open(&scratch, Arc::new(SystemDisk));
    file.replace(&sample()).expect("replaced");
    let written = fs::File::open(scratch.journal()).expect("file");
    shaar_platform::winfile::validate_owner_only(&written).expect("owner only");
}
