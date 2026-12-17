// Copyright 2026 PHPCraftdream
// SPDX-License-Identifier: MIT OR Apache-2.0
#![forbid(unsafe_code)]

//! The persisted ktav document shape and its validation (version 1).
//!
//! The document is ktav-serialized through the real `ktav` serde bridge
//! (`ktav::to_string` / `ktav::from_str`); no parser is hand-rolled here.
//! The approved field set is EXACTLY: `version`, and per entry the
//! `address` in standard "a.b.c.d:port" presentation and
//! `verified_at_secs` (Unix seconds). Everything else is deliberately
//! excluded from the schema. Unknown fields, duplicate keys, and
//! wrong-shaped values fail the whole deserialization — the same ktav
//! serde bridge the DNS cache uses — and surface as `DecodeStatus::Corrupt`
//! before validation runs.
//!
//! ```ktav
//! version: 1
//! entries: [{address: "93.184.216.5:6881", verified_at_secs: 1}]
//! ```

use std::collections::HashSet;
use std::net::SocketAddrV4;

use serde::{Deserialize, Serialize};

use super::MAX_ENTRIES;
use super::policy::AddressPolicy;

/// Document format version; only version 1 is accepted.
#[allow(dead_code)] // wired by leaf B2
pub(crate) const VERSION: u32 = 1;

/// One persisted endpoint: address text and last verification time in
/// whole Unix seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    /// IPv4 endpoint in standard "a.b.c.d:port" presentation.
    pub(crate) address: String,
    /// Last verification time in whole Unix seconds.
    pub(crate) verified_at_secs: u64,
}

/// The whole persisted document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Document {
    /// Format version; a mismatch rejects the whole document.
    pub(crate) version: u32,
    /// Persisted endpoints, at most [`MAX_ENTRIES`], newest-first.
    pub(crate) entries: Vec<Entry>,
}

/// Fixed classification of a decode/validation failure; redacted.
#[allow(dead_code)] // wired by leaf B2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeStatus {
    /// The document declares a format version other than 1.
    WrongVersion,
    /// The document is structurally invalid (oversized entry list,
    /// malformed address, port 0, duplicate address, future stamp).
    Corrupt,
}

impl Document {
    /// Build a document carrying the FIRST [`MAX_ENTRIES`] entries (the
    /// caller passes newest-first); no reordering, no age eviction — the
    /// policy/merge layers own that.
    #[allow(dead_code)] // wired by leaf B2
    pub(crate) fn new(entries: &[super::Stored]) -> Document {
        let entries: Vec<Entry> = entries
            .iter()
            .take(MAX_ENTRIES)
            .map(|stored| Entry {
                address: stored.address.to_string(),
                verified_at_secs: stored.verified_at_secs,
            })
            .collect();
        Document {
            version: VERSION,
            entries,
        }
    }

    /// Validate the document against `now_secs` and the address policy.
    /// Structural rules (checked in order, whole-document refusal):
    /// version mismatch, more than [`MAX_ENTRIES`] entries, an address
    /// that does not parse as `SocketAddrV4`, port 0, a duplicate address,
    /// or a `verified_at_secs` in the future (inclusive at `now_secs`).
    /// THEN the policy is applied per entry: policy-rejected entries are
    /// NOT refusals — they are silently dropped and counted (untrusted but
    /// well-formed entries, droppable). Returns the surviving entries
    /// newest-first AS READ (file order preserved) plus the drop count.
    #[allow(dead_code)] // wired by leaf B2
    pub(crate) fn validated(
        self,
        now_secs: u64,
        policy: AddressPolicy,
    ) -> Result<(Vec<super::Stored>, usize), DecodeStatus> {
        if self.version != VERSION {
            return Err(DecodeStatus::WrongVersion);
        }
        if self.entries.len() > MAX_ENTRIES {
            return Err(DecodeStatus::Corrupt);
        }
        let mut seen = HashSet::new();
        for entry in &self.entries {
            let Ok(address) = entry.address.parse::<SocketAddrV4>() else {
                return Err(DecodeStatus::Corrupt);
            };
            if address.port() == 0 {
                return Err(DecodeStatus::Corrupt);
            }
            if !seen.insert(address) {
                return Err(DecodeStatus::Corrupt);
            }
            // A future stamp cannot come from this process: the whole
            // document is refused (a skewed writer is hostile).
            if entry.verified_at_secs > now_secs {
                return Err(DecodeStatus::Corrupt);
            }
        }
        let mut dropped = 0usize;
        let entries: Vec<super::Stored> = self
            .entries
            .iter()
            .filter_map(|entry| {
                let address = entry.address.parse::<SocketAddrV4>().ok()?;
                if !policy.accepts(address) {
                    dropped += 1;
                    return None;
                }
                Some(super::Stored {
                    address,
                    verified_at_secs: entry.verified_at_secs,
                })
            })
            .collect();
        Ok((entries, dropped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const NOW: u64 = 2_000_000_000;

    fn socket(octets: [u8; 4], port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::from(octets), port)
    }

    fn stored(address: SocketAddrV4, verified_at_secs: u64) -> super::super::Stored {
        super::super::Stored {
            address,
            verified_at_secs,
        }
    }

    fn round_trip(
        entries: &[super::super::Stored],
    ) -> Result<(Vec<super::super::Stored>, usize), DecodeStatus> {
        let document = Document::new(entries);
        let text = ktav::to_string(&document).expect("ktav render");
        let parsed: Document = ktav::from_str(&text).expect("ktav parse");
        parsed.validated(NOW, AddressPolicy::PublicOnly)
    }

    /// (f1) 3 newest-first entries survive the full round trip unchanged.
    #[test]
    fn round_trip_preserves_newest_first_entries() {
        let entries = vec![
            stored(socket([93, 184, 216, 1], 6881), NOW),
            stored(socket([93, 184, 216, 2], 6882), 1_999_999_999),
            stored(socket([93, 184, 216, 3], 6883), 1_999_999_998),
        ];
        let (loaded, dropped) = round_trip(&entries).expect("valid document");
        assert_eq!(dropped, 0);
        assert_eq!(loaded, entries);
    }

    /// (f2) A version other than 1 is refused as WrongVersion.
    #[test]
    fn wrong_version_is_refused() {
        let entries = vec![stored(socket([203, 0, 113, 1], 6881), 1)];
        let document = Document::new(&entries);
        let stale = Document {
            version: VERSION + 1,
            entries: document.entries,
        };
        assert_eq!(
            stale.validated(NOW, AddressPolicy::PublicOnly),
            Err(DecodeStatus::WrongVersion)
        );
    }

    /// (f3) Seventeen entries exceed the bound: whole-document Corrupt.
    #[test]
    fn seventeen_entries_are_corrupt() {
        // Built directly: `Document::new` would truncate to the bound.
        let document = Document {
            version: VERSION,
            entries: (0..=MAX_ENTRIES)
                .map(|index| Entry {
                    address: socket([93, 184, 216, index as u8 + 1], 6881).to_string(),
                    verified_at_secs: 1,
                })
                .collect(),
        };
        let text = ktav::to_string(&document).expect("ktav render");
        let parsed: Document = ktav::from_str(&text).expect("ktav parse");
        assert_eq!(
            parsed.validated(NOW, AddressPolicy::PublicOnly),
            Err(DecodeStatus::Corrupt)
        );
    }

    /// (f4) A duplicate address is whole-document Corrupt.
    #[test]
    fn duplicate_address_is_corrupt() {
        let document = Document {
            version: VERSION,
            entries: vec![
                Entry {
                    address: "203.0.113.1:6881".to_owned(),
                    verified_at_secs: 2,
                },
                Entry {
                    address: "203.0.113.1:6881".to_owned(),
                    verified_at_secs: 1,
                },
            ],
        };
        assert_eq!(
            document.validated(NOW, AddressPolicy::PublicOnly),
            Err(DecodeStatus::Corrupt)
        );
    }

    /// (f5) Port 0 is whole-document Corrupt.
    #[test]
    fn port_zero_is_corrupt() {
        let document = Document {
            version: VERSION,
            entries: vec![Entry {
                address: "203.0.113.1:0".to_owned(),
                verified_at_secs: 1,
            }],
        };
        assert_eq!(
            document.validated(NOW, AddressPolicy::PublicOnly),
            Err(DecodeStatus::Corrupt)
        );
    }

    /// (f6) Unparseable IPv4 text and IPv6 text are Corrupt.
    #[test]
    fn malformed_and_ipv6_addresses_are_corrupt() {
        let document = |address: &str| Document {
            version: VERSION,
            entries: vec![Entry {
                address: address.to_owned(),
                verified_at_secs: 1,
            }],
        };
        assert_eq!(
            document("999.1.2.3:1").validated(NOW, AddressPolicy::PublicOnly),
            Err(DecodeStatus::Corrupt)
        );
        assert_eq!(
            document("::1:6881").validated(NOW, AddressPolicy::PublicOnly),
            Err(DecodeStatus::Corrupt)
        );
    }

    /// (f7) A future stamp refuses the document; exactly `now_secs` is
    /// accepted (inclusive boundary).
    #[test]
    fn future_stamp_is_corrupt_and_now_is_inclusive() {
        let entries = vec![stored(socket([93, 184, 216, 1], 6881), NOW + 1)];
        assert_eq!(round_trip(&entries), Err(DecodeStatus::Corrupt));
        let entries = vec![stored(socket([93, 184, 216, 1], 6881), NOW)];
        assert_eq!(round_trip(&entries).expect("inclusive boundary").1, 0);
    }

    /// A well-formed document naming a private address is NOT corrupt:
    /// the entry is dropped and counted on load.
    #[test]
    fn policy_rejected_entries_are_dropped_and_counted() {
        let entries = vec![
            stored(socket([10, 0, 0, 1], 6881), 5),
            stored(socket([93, 184, 216, 2], 6882), 4),
        ];
        let (loaded, dropped) = round_trip(&entries).expect("valid document");
        assert_eq!(dropped, 1);
        assert_eq!(loaded, vec![entries[1]]);
    }
}
