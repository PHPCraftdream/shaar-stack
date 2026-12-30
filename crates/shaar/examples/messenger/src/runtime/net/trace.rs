//! What the owners of one case did about their sessions and key changes, told only when the
//! case fails. A case that begins no [`Report`] keeps nothing.
//!
//! It is kept per thread: a case and its owners share the one of its tokio runtime. Times are
//! real ones. No key is told, only what it is to the contact.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

/// Most lines kept of one case; the later ones are counted.
const MAX_LINES: usize = 512;

struct Seen {
    started: Instant,
    owners: usize,
    lines: Vec<(Duration, usize, String)>,
    lost: usize,
}

thread_local! {
    static SEEN: RefCell<Option<Seen>> = const { RefCell::new(None) };
}

/// One owner of a case, numbered from 1 in the order of their starts.
pub(in crate::runtime) struct Side(usize);

impl Side {
    pub(in crate::runtime) fn next() -> Self {
        SEEN.with_borrow_mut(|seen| {
            Self(seen.as_mut().map_or(0, |seen| {
                seen.owners += 1;
                seen.owners
            }))
        })
    }

    pub(in crate::runtime) fn note(&self, what: impl FnOnce() -> String) {
        if SEEN.with_borrow(Option::is_none) {
            return;
        }
        let what = what();
        SEEN.with_borrow_mut(|seen| {
            let Some(seen) = seen else { return };
            if seen.lines.len() < MAX_LINES {
                seen.lines.push((seen.started.elapsed(), self.0, what));
            } else {
                seen.lost += 1;
            }
        });
    }
}

/// The report of the case that holds it: printed when the case panics.
pub(in crate::runtime) struct Report;

impl Report {
    pub(in crate::runtime) fn begin() -> Self {
        SEEN.set(Some(Seen {
            started: Instant::now(),
            owners: 0,
            lines: Vec::new(),
            lost: 0,
        }));
        Self
    }

    /// What was noted so far, one line each.
    pub(in crate::runtime) fn text(&self) -> String {
        SEEN.with_borrow(|seen| {
            let Some(seen) = seen else {
                return String::new();
            };
            let elapsed = seen.started.elapsed().as_millis();
            let mut text = format!("FLAKE959 elapsed={elapsed}ms lost_lines={}\n", seen.lost);
            for (at, owner, what) in &seen.lines {
                let _ = writeln!(
                    text,
                    "FLAKE959 {:>6}ms owner {owner}: {what}",
                    at.as_millis()
                );
            }
            text
        })
    }
}

impl Drop for Report {
    fn drop(&mut self) {
        if std::thread::panicking() {
            use std::io::Write as _;
            let _ = std::io::stderr().lock().write_all(self.text().as_bytes());
        }
        SEEN.set(None);
    }
}
