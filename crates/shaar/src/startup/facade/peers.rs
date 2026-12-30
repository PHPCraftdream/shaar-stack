//! `AllowList` (the client keys a Server admits, with the allowlist file format).
//!
//! Allowlist file format: one client public key per line, 64 hexadecimal characters
//! (either case); blank lines and lines whose trimmed text starts with `#` are ignored.

use std::fmt;
use std::path::Path;
use tokio::io::AsyncReadExt;

use libp2p_identity::PeerId;

use crate::identity::PeerKey;
use crate::network::{Allowlist, NetworkError};

/// Most entries a list may be built from, counted before deduplication.
pub const MAX_ENTRIES: usize = 256;
/// Most bytes an allowlist file or text may have.
pub const MAX_BYTES: usize = MAX_ENTRIES * 66;

/// Why an allowlist could not be built; messages never print key text.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AllowListError {
    /// The file could not be opened or read.
    Read,
    /// The file or text exceeds [`MAX_BYTES`].
    TooLarge,
    /// More than [`AllowList::MAX_ENTRIES`] entries.
    TooMany,
    /// The entry on this 1-based line (comments and blank lines count) is not a key.
    InvalidLine(usize),
}

impl fmt::Display for AllowListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read => f.write_str("could not read allowlist"),
            Self::TooLarge => write!(f, "allowlist file exceeds {MAX_BYTES} bytes"),
            Self::TooMany => write!(f, "allowlist exceeds {MAX_ENTRIES} entries"),
            Self::InvalidLine(line) => write!(f, "invalid allowlist key on line {line}"),
        }
    }
}

impl std::error::Error for AllowListError {}

/// Distinct client keys, sorted. An empty list admits nobody.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowList {
    keys: Vec<PeerKey>,
}

impl AllowList {
    /// Most entries a list may be built from, counted before deduplication.
    pub const MAX_ENTRIES: usize = self::MAX_ENTRIES;

    /// The empty list.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds a list from keys; duplicates are merged. At most [`MAX_ENTRIES`]
    /// items may be supplied, duplicates included.
    pub fn new(keys: impl IntoIterator<Item = PeerKey>) -> Result<Self, AllowListError> {
        let mut collected = Vec::new();
        for key in keys {
            if collected.len() == MAX_ENTRIES {
                return Err(AllowListError::TooMany);
            }
            collected.push(key);
        }
        Ok(Self::from_raw(collected))
    }

    /// Parses allowlist text.
    pub fn parse(text: &str) -> Result<Self, AllowListError> {
        if text.len() > MAX_BYTES {
            return Err(AllowListError::TooLarge);
        }
        let mut keys = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let value = line.trim();
            if value.is_empty() || value.starts_with('#') {
                continue;
            }
            if keys.len() == MAX_ENTRIES {
                return Err(AllowListError::TooMany);
            }
            keys.push(PeerKey::parse_hex_key(value).ok_or(AllowListError::InvalidLine(index + 1))?);
        }
        Ok(Self::from_raw(keys))
    }

    /// Reads and parses an allowlist file with a bounded read.
    /// cancel-safe: YES — nothing is retained when the future is dropped.
    pub async fn read(path: impl AsRef<Path>) -> Result<Self, AllowListError> {
        let file = tokio::fs::File::open(path)
            .await
            .map_err(|_| AllowListError::Read)?;
        let mut text = String::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_string(&mut text)
            .await
            .map_err(|_| AllowListError::Read)?;
        Self::parse(&text)
    }

    /// The allowlist text with `key` appended as its own line (comments and other lines are
    /// kept); `None` when the key is already listed. The result must still be a valid list.
    pub fn text_with(text: &str, key: &PeerKey) -> Result<Option<String>, AllowListError> {
        if Self::parse(text)?.contains(key) {
            return Ok(None);
        }
        let mut out = text.to_owned();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("{key}\n"));
        Self::parse(&out)?;
        Ok(Some(out))
    }

    /// The allowlist text without the lines that list `key`; `None` when it is not listed.
    pub fn text_without(text: &str, key: &PeerKey) -> Result<Option<String>, AllowListError> {
        Self::parse(text)?;
        let mut out = String::with_capacity(text.len());
        let mut removed = false;
        for line in text.split_inclusive('\n') {
            let value = line.trim();
            if !value.starts_with('#') && PeerKey::parse_hex_key(value) == Some(*key) {
                removed = true;
            } else {
                out.push_str(line);
            }
        }
        Ok(removed.then_some(out))
    }

    fn from_raw(mut keys: Vec<PeerKey>) -> Self {
        keys.sort_unstable();
        keys.dedup();
        Self { keys }
    }

    /// The distinct keys in ascending order.
    pub fn keys(&self) -> &[PeerKey] {
        &self.keys
    }

    /// Number of distinct keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether nobody is admitted.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Whether `key` is admitted.
    pub fn contains(&self, key: &PeerKey) -> bool {
        self.keys.binary_search(key).is_ok()
    }

    /// The live network table this list starts: the same distinct sorted keys,
    /// within `capacity` entries, with the Server's `own` key and the optional
    /// pinned relay peer identity `reserved` refused by later mutations.
    pub(crate) fn to_network(
        &self,
        capacity: usize,
        own: PeerKey,
        reserved: Option<PeerId>,
    ) -> Result<Allowlist, NetworkError> {
        Allowlist::live(&self.keys, capacity, own, reserved)
    }
}

/// One `allow` subcommand of the Server binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowAction {
    /// List the admitted keys.
    List,
    /// Admit these keys.
    Add(Vec<PeerKey>),
    /// Stop admitting these keys.
    Remove(Vec<PeerKey>),
}

/// Runs one `allow` subcommand on the allowlist file at `path` and returns the lines to
/// print; the file is rewritten once, keeping its comments and the previous content as
/// `<path>.bak`. A running Server reads the file only at startup.
/// cancel-safe: NO — a write that already started completes after cancellation.
pub async fn allowlist_command(path: &Path, action: AllowAction) -> Result<Vec<String>, String> {
    let mut text = tokio::fs::read_to_string(path)
        .await
        .map_err(|_| AllowListError::Read.to_string())?;
    let (keys, adding) = match action {
        AllowAction::List => {
            let list = AllowList::parse(&text).map_err(|error| error.to_string())?;
            let mut lines: Vec<String> = list.keys().iter().map(ToString::to_string).collect();
            lines.push(format!("clients={}", list.len()));
            return Ok(lines);
        }
        AllowAction::Add(keys) => (keys, true),
        AllowAction::Remove(keys) => (keys, false),
    };
    let mut lines = Vec::new();
    let mut changed = false;
    for key in &keys {
        let edited = if adding {
            AllowList::text_with(&text, key)
        } else {
            AllowList::text_without(&text, key)
        }
        .map_err(|error| error.to_string())?;
        let verb = match (&edited, adding) {
            (Some(_), true) => "added",
            (Some(_), false) => "removed",
            (None, true) => "already listed",
            (None, false) => "not listed",
        };
        lines.push(format!("{verb}: {key}"));
        if let Some(edited) = edited {
            text = edited;
            changed = true;
        }
    }
    if changed {
        crate::identity::write_replacing(path, text, true)
            .await
            .map_err(|error| format!("could not write the allowlist: {:?}", error.kind()))?;
        lines.push(format!(
            "note: restart the server to apply; previous content kept as {}.bak",
            path.display()
        ));
    }
    Ok(lines)
}

#[cfg(test)]
mod write_failure_tests {
    use super::{AllowAction, PeerKey, allowlist_command};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn allowlist_command_reports_the_safe_kind_when_replacement_fails() {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "shaar-allowlist-write-failure-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("allowed.txt");
        let backup = dir.join("allowed.txt.bak");
        let original = "# clients\n";
        std::fs::write(&path, original).unwrap();
        std::fs::create_dir(&backup).unwrap();
        let kind = crate::identity::write_replacing(&path, original.to_owned(), true)
            .await
            .unwrap_err()
            .kind();
        let key = PeerKey::of(&crate::identity::Identity::generate());
        let error = allowlist_command(&path, AllowAction::Add(vec![key]))
            .await
            .unwrap_err();
        assert_eq!(error, format!("could not write the allowlist: {kind:?}"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
