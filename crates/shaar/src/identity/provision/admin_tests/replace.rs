//! The replacement of a file: what a failure leaves behind, and the Unix permission bits.

use super::*;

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
    assert!(!dir.join("taken.tmp").exists());
    let _ = std::fs::remove_dir_all(&dir);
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

    /// Replaces a file of mode `original`, with a world-readable backup and temporary file
    /// left over from before: the new file and the backup both end with `original`.
    async fn keeps(name: &str, original: u32) {
        let dir = fixture(name);
        let path = dir.join("server.ktav");
        let backup = dir.join("server.ktav.bak");
        let temporary = dir.join("server.ktav.tmp");
        std::fs::write(&path, "one\n").unwrap();
        set_mode(&path, original);
        for leftover in [&backup, &temporary] {
            std::fs::write(leftover, "stale\n").unwrap();
            set_mode(leftover, 0o666);
        }
        write_replacing(&path, "two\n".to_owned(), true)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two\n");
        assert_eq!(mode(&path), original);
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "one\n");
        assert_eq!(mode(&backup), original, "the backup is not more open");
        assert!(!temporary.exists());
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
