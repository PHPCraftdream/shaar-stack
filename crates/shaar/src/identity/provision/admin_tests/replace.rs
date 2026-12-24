//! The replacement of a file: what a failure leaves behind, and the Unix permission bits.

use super::*;

/// The names in `dir`, sorted.
fn names(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn a_failed_replacement_leaves_the_target_and_no_temporary_file() {
    let dir = fixture("replace-failed");
    // A directory cannot be replaced by a file, so the rename fails after the write.
    let path = dir.join("taken");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("inside"), "kept").unwrap();
    write_replacing(&path, "new\n".to_owned(), false)
        .await
        .unwrap_err();
    assert_eq!(
        std::fs::read_to_string(path.join("inside")).unwrap(),
        "kept"
    );
    assert_eq!(names(&dir), ["taken"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_replacement_leaves_the_temporary_file_of_another_writer_alone() {
    let dir = fixture("replace-foreign");
    let path = dir.join("server.ktav");
    std::fs::write(dir.join("server.ktav.tmp"), "theirs").unwrap();
    for text in ["one\n", "two\n"] {
        write_replacing(&path, text.to_owned(), false)
            .await
            .unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
    assert_eq!(
        std::fs::read_to_string(dir.join("server.ktav.tmp")).unwrap(),
        "theirs"
    );
    assert_eq!(names(&dir), ["server.ktav", "server.ktav.tmp"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Unix only: Windows may refuse one of two renames onto the same file at once.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacements_at_once_all_succeed_and_leave_one_whole_file() {
    let dir = fixture("replace-at-once");
    let path = dir.join("server.ktav");
    let texts: Vec<String> = (0..16).map(|n| format!("{n}\n").repeat(512)).collect();
    let mut writers = tokio::task::JoinSet::new();
    for text in texts.clone() {
        let path = path.clone();
        writers.spawn(async move { write_replacing(&path, text, false).await });
    }
    while let Some(written) = writers.join_next().await {
        written.unwrap().unwrap();
    }
    assert!(texts.contains(&std::fs::read_to_string(&path).unwrap()));
    assert_eq!(names(&dir), ["server.ktav"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_bare_file_name_is_flushed_into_the_current_directory() {
    use std::path::Path;

    use crate::identity::store::parent_of;

    assert_eq!(parent_of(Path::new("server.ktav")), Path::new("."));
    assert_eq!(parent_of(Path::new("conf/server.ktav")), Path::new("conf"));
}

#[cfg(unix)]
mod modes {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::*;

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Replaces a file of mode `original`, with a world-readable backup left over from
    /// before: the new file and the backup both end with `original`.
    async fn keeps(name: &str, original: u32) {
        let dir = fixture(name);
        let path = dir.join("server.ktav");
        let backup = dir.join("server.ktav.bak");
        std::fs::write(&path, "one\n").unwrap();
        set_mode(&path, original);
        std::fs::write(&backup, "stale\n").unwrap();
        set_mode(&backup, 0o666);
        write_replacing(&path, "two\n".to_owned(), true)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert_eq!(mode(&path), original);
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "one\n");
        assert_eq!(mode(&backup), original, "the backup is not more open");
        assert_eq!(names(&dir), ["server.ktav", "server.ktav.bak"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_owner_only_file_stays_owner_only() {
        keeps("mode-0600", 0o600).await;
    }

    #[tokio::test]
    async fn a_group_readable_file_stays_group_readable() {
        keeps("mode-0640", 0o640).await;
    }

    #[tokio::test]
    async fn a_read_only_file_stays_read_only() {
        keeps("mode-0400", 0o400).await;
    }
}
