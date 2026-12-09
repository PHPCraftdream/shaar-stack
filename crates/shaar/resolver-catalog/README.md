# Offline DNS resolver catalog — CATALOG-1 stage 1

This directory defines a bounded, fact-only catalog format and an offline compiler. It does not
include populated resolver entries. Upstream source material is untrusted; only extracted technical
facts may be emitted. Do not copy source prose, comments, raw rows, or list text into catalog
output. `snapshots/` is a placeholder only; frozen source copies remain outside the repository.

## Layout

- `schema.json`: version 1 JSON schema, admission limits, and reviewed offline IPv4 deny prefixes.
- `sources.json`: source identities, licensing status, relative input names, and offline fetch
  ceilings.
- `entries/`: generated catalog and stable provider shards; no real profiles are included in
  stage 1.
- `receipts/`: generated deterministic build receipt; no real build receipt is included in stage 1.
- `snapshots/README.md`: snapshots are external and never checked in.
- `tools/`: stdlib-only validator, adapters, minisign verifier, compiler, and synthetic tests.

## Commands

Run from the repository root. The input root must contain exactly the four source directories
(`dnscrypt/`, `curlwiki/`, `adguard/`, `dnsprivacy/`) with exactly the listed source-relative paths
inside, including the detached DNSCrypt `.minisig` signature, plus at most the two fixed provenance
metadata files `RECORD.md` and `SHA256SUMS.txt` at the root (bounded regular non-symlink files;
their content is never read or emitted). No other root items are accepted. The builder never fetches
data. Use an explicit date; the same frozen inputs, baseline, and date produce byte-identical output
files. `--baseline` is optional. Changed baseline facts are held with the prior profile preserved;
absence from one input never revokes a baseline profile. Sudden eligible-provider growth is held
rather than applied.

```text
python -I crates/shaar/resolver-catalog/tools/catalog.py \
  --input-root .rush/downloads/dns-lists-2026-12-09 \
  --output-root crates/shaar/resolver-catalog \
  --as-of 2026-12-09
python -I crates/shaar/resolver-catalog/tools/catalog.py \
  --input-root INPUT_ROOT \
  --output-root OUTPUT_ROOT \
  --as-of YYYY-MM-DD \
  --baseline BASELINE/entries/catalog.json
python -I -m unittest discover -s .github/ci
python -I -m unittest discover -s crates/shaar/resolver-catalog/tools/tests -p 'test_*.py'
```

| Route | What it contains |
|---|---|
| `entries/candidates.json` | Canonical complete candidate catalog, including ineligible and held
  profiles. |
| `entries/eligible.json` | Canonical selection containing only profiles whose state is
  `eligible`. |
| `entries/catalog.json` | Compatibility alias of `candidates.json`. |
| `entries/providers/<bit-prefix>/dns-<stable-id>.json` | One deterministic shard per provider,
  placed under binary-prefix directories derived from the provider's stable id (at most four
  providers per leaf); stale shards and empty prefix directories are pruned on rebuild. |
| `receipts/latest.json` | Canonical receipt, including provider, operator, eligible, ineligible,
  and held counts. |

The same frozen inputs, baseline, and date produce byte-identical output files. The eligible
selection requires matching endpoint name and protocol evidence from two independent lineages, known
unfiltered metadata, and no filtering conflict. IPv4 values are validated as public when emitted,
but need not be independently repeated by every lineage.

## Safety and formats

The compiler uses only the Python standard library, performs no network or subprocess calls, and
validates byte, row, field, path, and nesting bounds before processing. DNSCrypt input is verified
offline against the pinned public key in `tools/minisign.py` before its stamps are parsed. Output
JSON is UTF-8, sorted-key, two-space canonical JSON with LF line endings and a final newline.
Endpoint paths reject authority-like forms, credentials, fragments, and query parameters.

The source registry documents license status. For sources without an explicit license recorded in
the reviewed source note, preserve technical facts only; no source text is stored in profiles or
receipts.
