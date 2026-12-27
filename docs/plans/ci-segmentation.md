# Fine-grained diff CI and explicit sprint acceptance

## Execution contract

Ordinary CI selects project test cases automatically from changed module ownership,
not from commit suite labels and not from a transitive all-P2P/all-SDK rule.
The fixed map lives in `.github/ci/policy.py`. A module selects its own test
prefixes; shared constructor/dispatcher changes add a small Carrier contract set.
Unmodified dependency proof campaigns and unrelated packages remain skipped.
A public crate entry point or a binary crate can require that crate's whole test
target, but never automatically the entire workspace.

For example, discovery protocol changes select `carrier::driver::protocols::`
and the owned `infrastructure::tests::identification::` cases. Shared Carrier
wiring adds its core/boundary cases; infrastructure lifecycle changes add that
lifecycle's tests. They do not automatically rerun relay archive counterfactuals,
resolver matrices, Kademlia archive fixtures, SDK suites or application packages.

Feature revisions compare integration merge-base to head cumulatively; pull
requests use their base/head merge base; a push to `main` uses before/after.
Both sides of renames and deleted paths participate. Missing history or unmapped
source ownership fails with an actionable error, not a broad/full fallback.
Documentation-only cumulative changes run lightweight CI policy/structural checks.

## Jobs of one run

Each job runs on both systems with `fail-fast: false` and waits for `plan` only, so the
project's own tests do not wait for the proofs of third-party packages.

| Job | Content | Starts when the plan selects |
|---|---|---|
| `checks` | formatting, lint, `cargo test` or targeted cases, actor abort, page and window tests, SEC-KEY-02, structural limits and guard tests, the protocol-close negative control, the license gate | always |
| `proofs_wire` (`.github/actions/wire-proofs`) | real-carrier observer contracts and frames, relay operations, Carrier protocol barrier | `relay`, `carrier` or `carrier_frames` |
| `proofs_archive` (`.github/actions/archive-proofs`) | publication and mainline archives, detached SDK consumer, resolver, DNS, discovery, Kademlia, ingress, Noq driver, native retention, the manual P08 graph | `publication`, `mainline`, `sdk`, `resolver`, `dns`, `discovery`, `kad` or `backend` |

`lifecycle`, `native_graph`, `backend_gate` and `advisories` stay separate jobs. A proof job
prepares its own sources, so a preparation may run once per job; artifact names stay unique.
A new proof goes into one of the two actions and into `.github/ci/ci_tests/maps/test_proofs.py`.

## Gates beside the selected cases

- `backend` (and a full run) calls the backend job of `iroh-gate.yml`: payload
  policy cases and the upstream library suite of the patched QUIC engine.
- A targeted run with a library target also runs
  `cargo clippy --workspace --lib --bins`, so dependents still compile.
- A full run skips each isolated case in the parallel runs and runs it alone.
- A test command that succeeds without running a test fails.
- Every advisory entry is annotated. An entry without a live acceptance in
  `.github/actions/dependency-advisories/accepted.toml` fails a full run.

## Exactly two full-run triggers

A full run is requested only by either:

1. The exact standalone line `[ci:full]` in the **current candidate commit message**.
2. **Actions → CI → Run workflow → scope: full**.

Use these explicit triggers at the end of a sprint. The marker is case-sensitive,
may be in the subject or body as its own line, and is not inherited from earlier
commits. Inline references such as `docs: explain [ci:full]` and quoted/indented
examples do not trigger full scope. Pull requests read the real head commit,
not a synthetic merge message. Commit text is data, never shell source.

Example commit message:

```text
chore: end-of-sprint acceptance

[ci:full]
```

Normal manual runs remain available with `scope: targeted`; no comparison SHA is
required for the ordinary branch comparison. An optional `base` SHA selects an
explicit comparison. A full marker in the current commit still requests full
scope, even when the manual input is targeted.

```sh
gh workflow run ci.yml --ref feature-branch -f scope=targeted
gh workflow run ci.yml --ref sprint-candidate -f scope=full
```

Install one finite `gh run watch RUN_ID --exit-status`
watcher after dispatch. Candidate CI runs on the feature branch first.

## Inventory and failure handling

The selected-target runner builds only selected Cargo targets, obtains their
actual binary inventories, excludes explicitly ignored cases from runnable
coverage, and computes the union of mapped selectors. Overlapping selectors do
not execute a case twice. Every selector must match runnable cases.

Execution uses bounded batches of exact test names through Cargo. Executed events
and summaries are compared with the exact selected inventory; unexpected,
duplicate, missing, failed or unexpectedly ignored cases fail CI. Build, listing,
execution and identity-scanner errors are propagated. Ignored cases are listed
as not executed and never claimed as coverage. Special ignored permission probes
have a separate explicit rule; full CI preserves them.

`ci-plan.json` records the comparison SHA, trigger, owners and exact selectors;
`target/ci-selected/receipt.json` records executed case names. Inspect both OS
conclusions and receipts. A targeted green check is not full-sprint acceptance.
A later code change invalidates a previous full run's final acceptance SHA.

## Preparation is not a proof campaign

The workspace's fixed Cargo patches still require reviewed source preparation
and graph/hash verification before a Rust build. Those steps do not execute
unrelated dependency tests. Dependency self-tests and isolated fixtures run only
when their owning patch/proof changes, or during an explicit full campaign.
Compilation may still compile shared dependencies and a whole unit-test binary:
Rust does not compile individual test functions independently. Only the selected
case inventory is executed.

Mandatory structural limits, CI selector tests, formatting and selected-target
lint are not hidden workspace test campaigns. The CI-policy suite additionally
runs a tiny stdlib libtest fixture on both operating systems to prove exact
multi-case filtering while an unselected and an ignored failing case stay unrun.

## Full campaign and unchanged gates

Full scope preserves the existing workspace lint/tests, archive/product proofs,
negative controls and repeated Windows lifecycle checks. It does not also execute
the targeted runner, avoiding duplicate case execution through that path.
The reviewed optional P08 graph requires explicit full scope and its manual
checkbox. Other public-network/NAT probes, Yggdrasil, TUN/root and release gates
are not granted by either full trigger and remain separately controlled.

## Comparison: native dependency proof checks (audit-only, 2026-12-27)

Read-only comparison of the native-graph proof system against the other locked
dependency checks. Only files and git history were read.

### Two execution modes: manual resolution is not verification

`ci.py` has two distinct entry modes (`ci.py:503`). Manual resolution
(`resolve_candidate`, `ci.py:115-181`) resolves the candidate but is not
acceptance: at `ci.py:147-163` it writes a
`candidate-resolution-not-acceptance` receipt with `accepted: false` and
`verification_status: "deferred-to-verify-locked"`, rewrites the precise root
delta, and runs only three candidate-side audits — `audit_product_metadata`,
`audit_candidate_metadata` and `audit_lock_delta` (`ci.py:161-163`). Ordinary
verification (`verify_locked`, `ci.py:439-495`) is the only path that sets
`accepted: true` (`ci.py:491`); it runs the product workspace audit, a
`--locked` SDK build and product metadata audit, three unittest discovery
suites (`ci.py:445-451`), the witness cases, the isolated normal consumer with
feature receipt, future-dev and the three-role comparison, and on any failure
saves a `locked-verification-failed` receipt with `accepted: false`
(`ci.py:495`). Both modes check the workspace manifest
(`ci.py:121`, `ci.py:442`) and product metadata (`ci.py:161`, `ci.py:454`);
`audit_product_metadata` (`graph.py:176-193`) requires exactly one
`iroh-mainline-address-lookup` adapter at version 0.6.1, sourced by path at
the expected generated manifest path and not a workspace member.

The fixture re-checks this wiring: `fixture/verify_once.py:585-635` blocks
candidate resolution during verification (mocking `resolve_candidate` to
raise), requires an accepted locked run, an unchanged future-dev source
inventory, exactly one locked future-dev metadata/lib/doc invocation each,
equality between the returned and persisted comparison receipts, two base
archive materializations with two base resolutions, and three unique proof
roles each carrying exactly one successful metadata/tree/build record at the
right cwd and manifest path with verified stdout/stderr SHA-256. The unittest
suites at `ci.py:448-450` and `.github/actions/native-graph-proof/action.yml:54-63`
are regression suites over recorded fixtures; they do not exercise live
candidate deltas.

### Checks and their concrete failure conditions

Keyed checks (keys reused in the crosswalk below):

- `projection` — receipt-validated metadata, `graph.py:14-76`
  (`build_projection_context`): fails when a retained command record's exit
  code, argv, resolved cwd or stdout SHA-256 (`graph.py:18-29`) disagrees with
  the expected metadata invocation for that role (only the product uses `--locked` during projection), when metadata JSON or
  resolve nodes are malformed/duplicated (`graph.py:31-46`), or the product
  root manifest is missing, symlinked, malformed or contradicts
  `workspace_root` (`graph.py:53-71`). The projection context is wired only
  into locked verification: `ci.py:467` calls `normal_projection_lock`
  (`ci.py:205-237`), which reuses the locked product metadata but first
  resolves the consumer in the disposable copy *without* `--locked`; the
  locked consumer metadata/tree/build run afterwards at `ci.py:468-477`.
  Missing or duplicate product/consumer metadata command records fail
  (`ci.py:223-224`).
- `delta` — lock delta audit, `graph.py:275-436` (`audit_lock_delta`): fails on
  any before/after `Cargo.lock` identity add/remove outside the permitted sets
  (`graph.py:351-356`), on an unchanged identity whose fields changed outside
  the reviewed shaar-platform libc edge (`graph.py:376-393`), and on reviewed
  transitive lock records differing from the hard-coded checksums in
  `REVIEWED_TRANSITIVES` (`graph.py:357-363`, table `:96-110`: crc 3.4.0,
  crc-catalog 2.5.0, dyn-clone 1.0.20, each with a pinned registry checksum).
  Also binds the reviewed iroh-dns / n0-future / multibase source replacements
  and the shaar dev-edge delta (`graph.py:283-341,394-435`). U1/U2/U3 routing
  is delegated to `precise/lock_audit.py` via `graph.py:262-282,313-327`. New
  reviewed routes must be hand-coded; the coverage gap is deliberate so a
  genuinely new dependency fails closed in this check.
- reviewed normal edges — `graph.py:137-173`
  (`audit_reviewed_normal_edges`, called at `graph.py:193` from the product
  audit `audit_product_metadata` and `:562` from `audit_normal_metadata`): once any reviewed transitive
  is present in the metadata, the complete `REVIEWED_TRANSITIVES` set must be
  present (`graph.py:145-148`); crc 3.4.0, crc-catalog 2.5.0 and dyn-clone 1.0.20 must each resolve
  uniquely at their pinned registry version with the package id present as a
  resolve node (`graph.py:150-157`); the route requires path n0-mainline 0.7.0
  (`graph.py:158-161`) with normal edges to crc and dyn-clone
  (`graph.py:163-172`); each reviewed package's own dependency edges must match
  exactly (`graph.py:167-170`: crc→crc-catalog, crc-catalog and dyn-clone with
  no dependencies); and every incoming normal edge to a reviewed package must
  be in the allowlist keyed by owner (`graph.py:171-173`) — any other owner
  reaching a reviewed package fails.
- `u2` — candidate root lock, `graph.py:481-507` (`audit_u2_product_lock`,
  called at `ci.py:236` from `normal_projection_lock`, i.e. ordinary
  verification only): must carry exactly the reviewed U2 added identities with
  byte-exact records and no lingering removed identity.
- `candidate` — normal-route identities, `graph.py:196-245`: each of the 16
  `REQUIRED_NORMAL` packages (`graph.py:111-116`) resolves uniquely at its
  pinned version (tokio must come from the crates.io registry,
  `graph.py:213-214`), path packages at exact generated manifest paths, and
  the `iroh -> n0-future -> tokio` normal edges exist (`graph.py:242-244`).
  It also fails on malformed or duplicate package or resolve node IDs,
  unknown resolve node packages, unknown dependency targets and required
  packages missing a resolved node (`graph.py:213-241`). The
  generated-path table `GENERATED_PATHS` (`graph.py:79-87`) holds seven
  entries including the adapter `iroh-mainline-address-lookup`; only six of
  them are `[patch.crates-io]` entries in the root manifest — the adapter is a
  generated path dependency, not a patched crate.
- `consumer` — product-to-consumer projection, `graph.py:510-551`
  (`audit_consumer_lock`, called at `ci.py:237`): the consumer lock may add
  only its exact root, may add no edges, and every removed direct edge needs
  projection evidence from `fixture/baseline/projection.py`
  (`graph.py:475-478`); failures name the owner and target.
- `normal` — isolated normal graph, `graph.py:554-667`
  (`audit_normal_metadata`): sole-member consumer root with a normal shaar
  edge, reachability closure, unique pins, generated path sources, required
  direct SDK edges, required feature sets for tokio/iroh/iroh-base and
  rejection of `test-util` / `shaar-native-gate` leaks (`graph.py:630-645`),
  plus the n0-future native Tokio declarations (`graph.py:652-666`). It also
  re-runs the reviewed-normal-edge audit (`graph.py:562`). Feature deltas
  are additionally checked in `fixture/features.py:412-438`.
- `pq` — PQ route audit, `graph.py:443-472` (`audit_pq_route`): unique registry
  pins rustls 0.23.46 / aws-lc-rs 1.18.2 / aws-lc-sys 0.46.0, the normal
  `shaar -> rustls -> aws-lc-rs -> aws-lc-sys` route, and rustls features
  `aws_lc_rs` + `ring` (`graph.py:470-472`).
- `tree` — feature receipt, `graph.py:670-677`
  (`normal_feature_receipt`): re-runs `audit_normal_metadata`, rejects empty
  `cargo tree --locked --edges normal,features` output (`ci.py:472-475`), then
  hashes both the sorted per-package feature sets and the tree output; it
  hashes them, it does not compare the tree against resolve nodes.
- `prepare` — preparation provenance, `prepare.py:174-232`
  (`verify_bencode_provenance`, `verify_future_provenance`) and
  `prepare.py:99-151` (`_archive_files`): fails on archive SHA-256/size
  mismatch, unsafe/duplicate/colliding members, size-bound expansion, or a
  prepared-tree inventory/hash difference from the receipt. Overlaps with
  `.github/actions/prepare-sources`, used by both proof jobs; the probe
  re-verifies independently.
- `workspace` — containment, `graph.py:123-134`: the adapter path must not
  appear in `workspace.members` (`graph.py:127-129`, a list check over explicit
  members), and `workspace.exclude` must be exactly the adapter path, plus
  optionally the two Yggdrasil paths (`graph.py:119-120`).
- `future_dev` — prepared n0-future dev graph, `ci.py:242-436`
  (`verify_future_dev`, ordinary verification only): a disposable copy keeps
  its exact manifest, archived lock and file inventory through locked
  metadata, locked lib/doc tests and back (`ci.py:275-292,402-421`); tokio
  1.48.0 checksum pinned (`ci.py:304-308`); metadata resolve edges are
  cross-checked against the archived lock (`ci.py:360-382`).
- `witness` — `fixture/witness.rs` as `shaar --test native_graph_witness`;
  ordinary verification only: `ci.py:455-466` lists the cases, runs each alone
  with `--exact`, requires `ok` per case and hashes each log. In-source:
  `timestamp_surface_accepts_boundaries_and_rejects_out_of_range`
  (`witness.rs:34-49`) proves pkarr signed-packet timestamps accept
  0/`i64::MAX` and reject out-of-range and foreign-key values;
  `normal_dependency_type_witnesses` (`witness.rs:51-56`) type-checks the
  normal iroh address-lookup and put surfaces against the SDK identity.
- `evidence` — three-role comparison, `fixture/features.py:371`
  (`compare_proofs`): materializes baseline/approved_route/candidate consumer
  proofs and enforces the baseline-replacement and candidate/control
  commitments at `fixture/features.py:393-438` — approved-route control
  commitments (`base_manifest_sha256`, `route_recipe_id`) must match the
  expected control and be present (`:398-399`); only registry iroh-dns 1.3.0
  and registry n0-future 0.3.2 may be removed from the baseline, each removal
  must have exactly one prepared replacement whose control
  `archive_sha256` equals the pinned archive, and n0-future features must not
  drift (`:401-416`); when the baseline contains n0-future, the shared tokio
  1.54.1 feature set must lose only `test-util` (`:417-420`); additions must come only from `_ADDED` or
  reviewed-registry identities, prepared additions pinned to the archive
  (`:425-435`); the control's `approved_feature_deltas` must equal the
  computed baseline/control feature delta (`:436-437`); and the candidate must
  match the control units (`_candidate_matches_control`, `:438`). Wrapper
  stream artifacts are digest-checked per stream with snapshot/output receipt
  checks (`features.py:640-686`, `graph.py:686-697`). Negative matrices live
  in `fixture/verify_once.py:16-171` and `ci.py:507-628`.
- `projection_baseline` — `fixture/baseline/projection.py`: noq
  prepared-source provenance (`verify_noq_provenance`, `:31-70`) fails on
  source identity drift, linked/missing prepared paths, manifest or tree
  mismatch, invalid receipt, or version/archive/native-gate/patch provenance
  mismatch; dev-projection proofs (`prove_dev_projection`, `:142-342`) fail on
  non-dev or retained edges, ambiguous identity/alias, feature-gated
  projection without evidence (`_prove_feature_gated`, `:110-138`),
  declaration/manifest condition or version mismatch, forbidden
  git/workspace projections, and a patched target resolving to the plain
  registry package (`:341`).
- `backend_sources` — `fixture/baseline/backend_sources.py`: bindings carry
  archive/tree/manifest/recipe SHA-256 per side (`backend_binding` `:137-142`,
  kad `:167-175`); `backend_mapping` (`:144-166`) fails on unapproved source
  transitions or bindings and on a native test gate enabled in the normal
  comparison; `_u3_mapping` (`:268-286`) and `_dns_mapping` (`:294-327`)
  reject unapproved U3 registry transitions, DNS metadata/bindings/units and
  missing or unexpected compiler owners (`_check_sources`, `:330-345`).
- `ygg_closure` — `fixture/baseline/ygg_closure.py`: the Yggdrasil closure is
  all-or-nothing — `reduce_metadata` (`:325-338`) fails when candidate closure
  identities differ from the declaration, already exist in the control, or
  carry an unapproved source (`_source_ok`, `:267`); `check_edges` (`:379`)
  allows normal-edge growth only through the declared closure; base45 appears
  only in the root lock (`:20-21`, multibase dependency) and never in the
  nested closure.
- `precise_u1`/`precise_u2` — `precise/updates.py`: `audit_u2_lock_delta`
  (`:409-448`) requires the U2 variant's before/after delta to remove and add
  exactly the reviewed sets, byte-exact added fields, unchanged removed
  identities, and retained changes confined to the reviewed edge set;
  `parse_precise_updates` (`:527-555`) admits at most 8 exact-SemVer
  `<manifest>|<name>@<old>|<new>` entries on allowed relative paths, no
  duplicates; `apply` (`:661-698`) fails the run when the candidate `cargo
  update` capture or application fails.
- `precise_u3` — `precise/lock_audit.py`: `audit_u3_root` (`:55-110`) fails on
  historical root-lock mismatch, any identity delta or retained change outside
  the reviewed route, historical/normalized edge mismatch, or PQ-S1 record
  mismatch (`pq_s1_lock_records`, `:128`); `audit_reviewed_updates`
  (`:152-199`) fails on ktav transition checksum, dependency-array or field
  mismatch, and on a reviewed retained identity missing from the lock.
- `action` — wiring, `.github/actions/native-graph-proof/action.yml`:
  prepare-sources `:22-26`; the control archives are staged independently of
  prepare-sources by curling the five historical crates (iroh 1.3.0, noq 1.3.0,
  noq-proto 1.3.0, simple-dns 0.12.0, iroh-dns 1.3.0) from static.crates.io
  with per-crate `--max-filesize` caps (2 MiB, 16 MiB for iroh-dns)
  `:27-42`; preparation diagnostics uploaded `always()` `:43-49`;
  `verify_once.py` `:50-53`; baseline fixture unittest suite `:54-57`; pinned
  U3 suite with `PRECISE_U3_ONLY=1` `:58-63`; the verification/evidence
  receipts are uploaded detached from the step outcomes (`always()`,
  `:64-84`) with `if-no-files-found: error`, covering the probe target tree,
  evidence captures/commands, consumer provenance manifests and locks
  (`:69-83`). Job `native_graph` at
  `.github/workflows/ci.yml:142-162`; standalone resolve dispatch at
  `ci.yml:83-102`.

### Crosswalk: the 14 reviewed patch keys vs the other locked checks

The reviewed set is exactly the 14 `[patch.crates-io]` entries
(`Cargo.toml:21-35`), defined here independently of any candidate:

| key | version | prepared path |
|---|---|---|
| iroh | 1.7.0 | target/backend/iroh/iroh-1.7.0 |
| noq | 1.7.0 | target/backend/noq/noq-1.7.0 |
| noq-proto | 1.7.0 | target/backend/noq-proto/noq-proto-1.7.0 |
| iroh-dns | 1.7.0 | target/native-graph/iroh-dns-1.7.0 |
| n0-mainline | 0.7.0 | target/native-graph/n0-mainline-0.7.0 |
| n0-future | 0.3.2 | target/native-graph/n0-future-0.3.2 |
| serde_bencode | 0.2.4 | target/native-graph/serde_bencode-0.2.4 |
| multibase | 0.9.3 | target/native-graph/multibase-0.9.3 |
| libp2p-relay | 0.22.0 | target/p2p/relay/libp2p-relay-0.22.0 |
| libp2p-swarm | 0.48.0 | target/p2p/swarm/libp2p-swarm-0.48.0 |
| libp2p-kad | 0.49.0 | target/p2p/kad/libp2p-kad-0.49.0 |
| libp2p-dns | 0.45.0 | target/p2p/dns/libp2p-dns-0.45.0 |
| hickory-resolver | 0.26.3 | target/p2p/resolver/hickory-resolver-0.26.3 |
| simple-dns | 0.13.1 | target/p2p/simple-dns/simple-dns-0.13.1 |

### Which failures other checks catch

For **each inventory check**, the default is no equivalent predicate identified in the following controls. Partial matches follow. Paths like `graph.py` above are relative to `.github/probes/native-graph/` unless qualified.

- **Lock and checksums.** A resolution that needs to rewrite the lock fails under `--locked` (`ci.py:446-447,468-477`). An internally consistent manifest and lock change need not. A registry checksum binds the selected archive bytes (`Cargo.lock:277-280`), not the decision to select that version, local patch contents or enabled features. `delta`, `u2` and `precise_u1`–`precise_u3` additionally compare against independent reviewed records, not just the submitted lock.
- **Licences and advisories.** The locked all-features list and licence policy (`.github/actions/dependency-license/action.yml:15-31,59-62`, `.github/deny.toml:24-52`) address licence failures, not exact normal features. Multiple versions are allowed by that policy. The separate RustSec action (`.github/actions/dependency-advisories/action.yml:20-38`) scans both locks for advisory findings, not arbitrary changes to the approved route. Neither a licence violation nor an advisory is necessary for any graph failure above.
- **`candidate`, `normal`, `delta`.** `.github/actions/dependency-license/list_probe.py:12-26,71-79` rejects `base256emoji` (not the other three drops via that list). It requires one matching version and prepared path suffix for nine root patches: iroh, noq, noq-proto, hickory-resolver, libp2p-dns, libp2p-kad, libp2p-relay, libp2p-swarm and multibase. This does not exclude another version. Its ironwood and yggdrasil entries are not root patches. The native generated-path checks cover n0-mainline, serde_bencode, iroh-dns, n0-future, multibase and noq plus the non-patch adapter (`graph.py:79-87,597-608`).
- **Uniqueness and location.** Unless `resolve_only`, `.github/actions/prepare-sources/action.yml:138-140` invokes `.github/scripts/p2p/graph.py:164-185`: one pinned lock and resolved identity per `FAMILY` name, exact prepared manifests for relay, swarm, kad, dns and resolver, plus a separate unique resolved simple-dns 0.13.1 path and preparation check. This catches P2P substitutions, not a second iroh via those predicates.
- **`prepare`, `projection_baseline`, `backend_sources`, `witness`, `consumer`.** When selected, `.github/actions/archive-proofs/action.yml:25-46,66-69` independently exercises the supplied timestamp encoder, Mainline lifecycle against the planned revision with n0-mainline and serde_bencode archives, and a detached SDK consumer. These can expose encoder, archive or consumer breakage. They do not establish that this witness ran, that these exact prepared trees and transition receipts were used, or that each removed consumer edge was justified.
- **Internal overlap.** Product and normal audits both check reviewed normal edges (`graph.py:193,562`); `tree` repeats `normal` before hashing. `evidence` compares feature changes beyond the `normal` and `pq` minima. These are not independent replacements if the proof is removed. For `workspace`, `projection`, `future_dev`, `ygg_closure` and `action`, no matching containment, receipt, isolated dev, closure or execution guarantee was identified in the controls above.

### Recorded failures, not necessarily security incidents

- `evidence`: `f98ff9a8` records real verification rejecting the unregistered candidate shaar source-tree transition. Review found only the intended multibase switch and emoji-chain removal in the package differences; the tree was registered.
- `evidence` / `ygg_closure`: `d1125656` records a control comparison failing on per-commit workspace identities and the undeclared Yggdrasil closure. The repair changed workspace identity handling and declared the closure.
- `backend_sources` / `evidence`: `122bc049` records two failures of CI 42905449848 prompting exact two-sided prepared backend transition checks, including the shared noq/noq-proto recipe. This does not prove the later checks already ran then.
- `precise_u3` / lock fixtures: `4ab35021` records a Windows-only edge on Linux and uniform CRLF snapshot handling among four full-run failures. The other two fixes concerned carrier/dial behaviour.
- For each remaining predicate, **nothing found** in the reviewed history: `projection`, `delta`, reviewed normal edges, `u2`, `candidate`, `consumer`, `normal`, `pq`, `tree`, `prepare`, `workspace`, `future_dev`, `witness`, `projection_baseline`, `precise_u1`, `precise_u2`, `action`, independent archive/SDK checks and the other fixture, feature and capture assertions. A regression fixture is not evidence of a real rejection.

### Proposed short list — each mutation must fail

1. Require exactly the reviewed patch map above and path-only resolution at each canonical `<prepared path>/Cargo.toml`; substitute a different local tree path for noq.
2. Require exactly one package per table name in each of the root lock and resolved product metadata, at the listed version; add a second reachable iroh version.
3. Require reachable normal tokio {fs, io-util, rt, sync, time, net, macros}, iroh {tls-ring, unstable-custom-transports}, iroh-base {key, relay}, rustls {aws_lc_rs, ring} as minima and forbid `test-util` and `shaar-native-gate` on every reachable normal node (`graph.py:470-472,630-645`); remove iroh `tls-ring`.
4. Forbid base256emoji, const-str, match-lookup and base45 at any version in the root lock and resolved product graph; restore base45 3.2.0. This generalizes the reviewed transition (`graph.py:294-300,423-430`) into a standing ban.

### What stays beyond those four predicates

Retain the following until equivalent coverage is demonstrated. The names refer to the exact predicates and source lines in the inventory; the four proposed predicates themselves are not counted again.

- `workspace`, product adapter identity and exclusion, reviewed transitive identities and incoming/outgoing edges, non-patch pins, isolated consumer membership and reachability, SDK direct edges, iroh → n0-future → tokio, native Tokio declarations and the registry PQ chain. Product pins alone do not prove isolated consumer resolution.
- `delta`, `u2` and precise routes: historical input, allowed add/remove sets, checksums, retained fields, edge rewrites, source transitions, request constraints and evidence beyond simple final-state bans or pins.
- `projection`, `consumer`, `projection_baseline`, `prepare`, `backend_sources`: command binding, removal justifications, safe extraction, exact transformed inventories and two-sided recipe/source bindings beyond matching a path.
- `tree`, `evidence`, `ygg_closure`: nonempty tree receipt, three-role commitments, exact permitted feature changes, closure, unit and owner comparisons, compiler capture and output integrity. Minimum features do not rule out unrelated feature growth.
- `future_dev`, `witness`, `action`: unchanged isolated development inputs and locked runs, native API and signed timestamp cases, execution counts, mutation suites and evidence retention distinct from independent archive jobs.

### Limits

This is a source and commit-history comparison, not a replay of CI. Raw historical captures, exhaustive incident attribution and equivalence of the proposed mutations across platforms were not established. No removal is justified by this comparison alone.

### Open gaps of this comparison (third review, 2026-12-27)

The comparison is not complete. No check, probe or action may be removed or
replaced on its strength. The review named these gaps:

1. Manual resolution: the standalone-only precise updates skip the root
   workspace, metadata and lock-delta audits (`.github/probes/native-graph/ci.py:119-137`);
   the text above says both modes check them. Root resolution, standalone-only
   resolution, locked verification and fixture tests must be told apart.
2. Missing predicates: the independently pinned control-lock revision and
   SHA-256 (`fixture/baseline/__init__.py:54-65`); the reviewed registry
   checksums, prepared archive and exact edges at verification
   (`fixture/features.py:39-68,387-389`); the package removals, prepared
   identity, feature preservation and forbidden compiled units
   (`fixture/features.py:285-337`).
3. The detached-consumer overlap is larger than stated:
   `.github/actions/prepare-sources/sdk-consumer/render_consumer_manifest.py:50-95`
   and `.github/scripts/tests/notice_tests/sdk_consumer_lock.py:40-73`.
4. History: `projection_baseline` did record failures (CI runs 49221635037 and
   41797750366), so "nothing found" is wrong for it.
5. Therefore the list of what only the old proof catches is not exact.
