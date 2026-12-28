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

`ci.py` has two entry modes (`ci.py:503`): manual resolution
(`resolve_candidate`, `:115-179`) and locked verification (`verify_locked`,
`:439-496`). Resolution has root-including and standalone-only branches.
`updates.includes_root` returns true for an empty request (`updates.py:499-506`),
so the legacy root-only route runs the root workspace audit (`ci.py:119-123`),
product metadata, candidate metadata and lock-delta audits (`ci.py:138-163`).
A nonempty standalone-only request skips those root audits (`ci.py:126-137`,
explicit comment at `:127`) and emits a `standalone-precise` non-acceptance
receipt with unchanged lock hashes (`ci.py:128-136`). Both resolution branches
are non-acceptance paths; the root-including one emits
`candidate-resolution-not-acceptance` and `verification_status:
"deferred-to-verify-locked"` (`ci.py:147-158`). Locked verification checks the
workspace manifest (`ci.py:442`), locked product build/metadata (`:445-454`),
then witness, consumer, future-dev and three-role evidence (`:455-490`); only
it records `accepted: true` (`:491`). Fixture unittest discovery is also only
in locked verification (`ci.py:448-450`); those suites exercise recorded or
synthetic fixtures, not live candidate deltas (`fixture/verify_once.py`).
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
  called at `ci.py:236` from `normal_projection_lock`, ordinary verification
  only): requires exactly reviewed added identities and no lingering removed
  identity, comparing parsed package keys and record dictionaries rather than
  raw lock bytes/formatting. Separately, live root U1/U2 delta validation
  delegates at `graph.py:313-316` to `precise/lock_audit.py:187-293` when the
  corresponding identity changes are active. `updates.audit_u2_lock_delta`
  (`updates.py:409-448`) is not called by the pipeline (`:409-412`); synthetic
  callers in `precise/test_u2_updates.py:267-323` exercise its parsed exact
  sets, added/removed fields and retained dependencies.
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
- `consumer` — verify (`ci.py:467`, `graph.py:510-551`) compares product and
  projected consumer locks: only the exact consumer root may be added
  (`:513-519`); for each retained non-root consumer owner it checks identity
  fields and resolves changed lock-edge strings against each lock (`:527-541`).
  Removed resolved targets from retained owners require `projection_context`
  and `_prove_dev_projection` (`:542-548`); new resolved targets are rejected
  (`:540-541`), and the exact consumer root dependency list is `[
  "shaar"]` (`:517-519`). Omitted product packages are collected at
  `:520,549`, but this is not a blanket check of every removed product edge.
  The live verification projection is followed by the locked consumer audits
  (`ci.py:467-475,479`). Three-role fixture evidence separately builds
  contexts and audits baseline, approved-route and candidate
  (`fixture/evidence.py:281-298`). `fixture/baseline/projection.py:110-139,169-186`
  allows either exclusively dev edges or optional non-dev edges proven
  feature-gated: the consumer must not activate the alias, while a product-only
  feature activates it. This conditional permission is not a dev-only-only rule.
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
- `control_lock` — independently pinned approved-route control lock,
  `fixture/baseline/__init__.py`: revision `b2f1d5f8…` and SHA-256 pinned as
  constants (`:16-18`); `projection_lock` (`:54-65`) supplies the approved
  route's lock bytes only through `git show` of that revision and fails unless
  the SHA-256 matches (`:62-64`). The baseline and candidate keep their own
  raw locks (`:56-59`); no control lock is synthesized or copied.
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
  checks (`features.py:640-686`, `graph.py:686-697`). At comparison time the
  approved-route and candidate proofs additionally run
  `_validate_reviewed_graph` (`features.py:39-68`, invoked at `:387-389`).
  Trigger nuance: it returns early only when no reviewed registry **name** is
  present (`:41-44`); if triggered, it requires the complete set and exact
  identities/checksums for crc 3.4.0, crc-catalog 2.5.0 and dyn-clone 1.0.20,
  plus prepared n0-mainline 0.7.0 (`:45-57`). Normal edges incident to any of
  those three registry IDs must be exactly n0-mainline→crc,
  n0-mainline→dyn-clone, and crc→crc-catalog: these three edges are required,
  and every other incoming/outgoing normal edge incident to those IDs is
  rejected (`:58-68`). This is not a complete graph-edge inventory. `_candidate_matches_control` (`features.py:285-337`)
  has a no-transition branch requiring package/features equality (`:304-305`),
  then either closure `check_units` (`:306-307`) or exact compiler-unit
  equality (`:308-310`); on the transition branch, it requires exactly the
  pinned registry multibase identity and the four pinned helper removals
  (`:298-316`; helper identities come from `_EMOJI_DROPS`), exactly one
  prepared multibase addition with its archive pin and preserved features
  (`:317-331`), and prohibits compilation/dependency on those helper names
  (`:332-337`). Compiler-unit comparison normalizes units by dropping recursive
  `sha256`/dependency fields, then rebuilds sorted dependency forms retaining
  owner fields and aliases, omitting helper units and normalizing multibase
  transition identity; forms must match or go through closure `check_units`
  (`:339-368`). The helper-name ban is not a ban on arbitrary removed package
  identities. Negative matrices live in `fixture/verify_once.py:16-171` and
  `ci.py:507-628`.
- `projection_baseline` — `fixture/baseline/projection.py` has two roles.
  `verify_noq_provenance` (`:31-70`) checks the prepared noq 1.7.0 manifest/tree,
  receipt, archive, native-gate declaration and recipe/patch digests. Its
  dev-projection proof (`:110-205`) validates edge grounds and identities,
  including optional feature-gated non-dev edges. The projection implementation is delegated to by live `graph.py:475-478,546` from `audit_consumer_lock`
  during normal verify (`ci.py:467-475,479`); fixture evidence also creates
  contexts and audits all three roles (`fixture/evidence.py:281-298`). Synthetic
  cases are tests, not the only execution of this predicate. The reviewed
  normal-edge evidence also binds n0-mainline to the pinned prepared archive
  (`features.py:55-56).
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
- `precise_u1`/`precise_u2` — live root before/after audit is conditional on
  the actual identity delta (`graph.py:313-316`), delegating to
  `precise/lock_audit.py:187-293`; separate standalone U2 function
  `updates.audit_u2_lock_delta` explicitly has no pipeline caller
  (`updates.py:409-412`) and is synthetic/fixture coverage. Manual request
  parsing/application is separate (`updates.py:527-555,661-698`).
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
- **`prepare`, `projection_baseline`, `backend_sources`, `witness`, `consumer`.** When selected, `.github/actions/archive-proofs/action.yml:25-46,66-69` independently exercises the supplied timestamp encoder, Mainline lifecycle against the planned revision with n0-mainline and serde_bencode archives, and a detached SDK consumer. The detached-consumer overlap is larger than the archive job alone: `.github/actions/prepare-sources/sdk-consumer/render_consumer_manifest.py:50-96` fails when the product root manifest has no non-empty `[patch.crates-io]` table (`:52-58`) or any other patch source (`:59-64`), when a patch entry is not path-only (`:81-88`), or when a prepared source tree is missing (`:89-94`), and renders the consumer with the shaar path and a pinned tokio feature set (`:103-128`); `.github/scripts/tests/notice_tests/sdk_consumer_lock.py:40-77` requires exactly one fixture root depending on shaar (`:41-48`) and every other consumer package to be present in the product lock with the same source and checksum (`:50-73`). These still do not establish that the native witness ran, that the exact prepared trees and transition receipts were used, or that each removed consumer edge was justified by dev-only or feature-gated proof.
- **Internal overlap.** Product and normal audits both check reviewed normal edges (`graph.py:193,562`); `tree` repeats `normal` before hashing. `evidence` compares feature changes beyond the `normal` and `pq` minima. These are not independent replacements if the proof is removed. For `workspace`, `projection`, `future_dev`, `ygg_closure` and `action`, no matching containment, receipt, isolated dev, closure or execution guarantee was identified in the controls above.

### Recorded failures, not necessarily security incidents

- `evidence`: `f98ff9a8` records real verification rejecting the unregistered candidate shaar source-tree transition. Review found only the intended multibase switch and emoji-chain removal in the package differences; the tree was registered.
- `projection_baseline`: repository records name two real failures. `docs/checkpoints/now-2026-12-14-120315.md:9` records CI run 49221635037 failing at `fixture/baseline/projection.py:89` because PQ-S1 (`886ad78b`) added the dev dependency `noq` (a patched path package) and `aws_lc_rs` on rustls; it was latent because the native_graph job runs only on lock/manifest changes. `.github/probes/native-graph/precise/README.md:25-29` records CI run 41797750366 failing at locked product metadata: the approved route used the candidate lock, including its new SDK dev-codec edge, against the unchanged control SDK manifest, and `--locked` rejected it. That run says baseline and normal projection fixtures had passed before the failure; it is not evidence of a projection-fixture failure. The independent control-lock repair is pinned at `fixture/baseline/__init__.py:16-18,54-65`.
- `evidence` / `ygg_closure`: `d1125656` records a control comparison failing on per-commit workspace identities and the undeclared Yggdrasil closure. The repair changed workspace identity handling and declared the closure.
- `backend_sources` / `evidence`: `122bc049` records two failures of CI 42905449848 prompting exact two-sided prepared backend transition checks, including the shared noq/noq-proto recipe. This does not prove the later checks already ran then.
- `precise_u3` / lock fixtures: `4ab35021` records a Windows-only edge on Linux and uniform CRLF snapshot handling among four full-run failures. The other two fixes concerned carrier/dial behaviour.
- For each remaining predicate, **nothing found** in the reviewed history: `projection`, `delta`, reviewed normal edges, `u2`, `candidate`, `consumer`, `normal`, `pq`, `tree`, `prepare`, `workspace`, `future_dev`, `witness`, `precise_u1`, `precise_u2`, `action`, independent archive/SDK checks and the other fixture, feature and capture assertions. A regression fixture is not evidence of a real rejection.

### Proposed short list — each mutation must fail

1. Require exactly the reviewed patch map above and path-only resolution at each canonical `<prepared path>/Cargo.toml`; substitute a different local tree path for noq.
2. Require exactly one package per table name in each of the root lock and resolved product metadata, at the listed version; add a second reachable iroh version.
3. Require reachable normal tokio {fs, io-util, rt, sync, time, net, macros}, iroh {tls-ring, unstable-custom-transports}, iroh-base {key, relay}, rustls {aws_lc_rs, ring} as minima and forbid `test-util` and `shaar-native-gate` on every reachable normal node (`graph.py:470-472,630-645`); remove iroh `tls-ring`.
4. Forbid base256emoji, const-str, match-lookup and base45 at any version in the root lock and resolved product graph; restore base45 3.2.0. This generalizes the reviewed transition (`graph.py:294-300,423-430`) into a standing ban.

### What remains beyond the proposed short list and other controls

The four proposed extras above are not the same as the crosswalk's ordinary
lock/checksum, licence, advisory, or uniqueness controls. Lock checks and
registry checksums constrain submitted resolution/bytes but do not independently
approve local patch contents or enabled feature sets (`:396-399`). The proposed
patch-map/path, uniqueness, feature-minimum/forbidden-feature, and package-ban
predicates would add standing final-state constraints; they do not replace
before/after records, role-bound evidence, source receipts, or proofs over
separately materialized inputs.

- `workspace`, product adapter identity/exclusion, reviewed transitive
  identities and incoming/outgoing edges, non-patch pins, isolated-consumer
  membership/reachability, SDK direct edges, iroh → n0-future → tokio, native
  Tokio declarations, and the registry PQ chain. A product-level patch map or
  pin does not establish the separate normal-consumer result.
- `delta`, `u2`, `precise_u1`–`precise_u3`, and `control_lock`: historical
  inputs, exact allowed add/remove sets, reviewed checksums, retained fields,
  edge rewrites, source transitions, request constraints and the independent
  control lock remain distinct from a final-state ban or package pin. Root
  U1/U2/U3 audit dispatch is conditional on identity deltas (`graph.py:275-316`);
  U3 is routed to `audit_u3_root` (`:281-282`), while U1/U2 reviewed details
  use `audit_reviewed_updates` (`:313-316`, `precise/lock_audit.py:187-293`).
  The standalone U2 helper is not a live caller (`updates.py:409-412`).
- `projection`, `consumer`, `projection_baseline`, `prepare`, `backend_sources`:
  command binding, direct-edge removal grounds, safe extraction, prepared
  inventories and two-sided recipe/source bindings. The detached consumer
  renderer/lock test overlaps on patch paths and lock identity, but its lock
  helper does not establish no new resolved targets or exact root dependencies;
  native projection-context grounds allow evidence-backed optional feature-
  gated non-dev removals and bind the compared prepared trees.
- `tree`, `evidence`, `ygg_closure`: nonempty tree receipt, three-role
  commitments, exact permitted feature changes, closure, unit and owner
  comparisons, compiler capture and output integrity. `evidence`'s reviewed
  graph sub-check overlaps partly with product/normal audits, but it compares
  approved-route and candidate inputs; those predicates are not identical to
  product metadata checks.
- `future_dev`, `witness`, `action`: isolated n0-future inputs/locked
  metadata-tests, witness execution, and action wiring/receipt retention.
  Product and archive jobs provide related builds/proofs, not an equivalent
  guarantee of these exact native-graph invocations and receipts.
- `reviewed normal edges`: `audit_product_metadata` and
  `audit_normal_metadata` both call the reviewed-edge predicate
  (`graph.py:193,562`), but on product and isolated-consumer metadata
  respectively. Identical predicate code over different inputs is not a
  duplicate check; both contexts must stay represented.

### Open gaps and limits

This comparison uses repository source and recorded repository history only;
no external run artifacts were inspected and CI was not replayed. Historical
capture contents, exhaustive incident attribution, and proposed-mutation
equivalence across platforms remain unestablished. The mode mapping is
source-derived and does not establish successful live runs for every predicate.
U1/U2/U3 delta routing is conditional on matched identity transitions; the
standalone U2 helper has no pipeline caller, and the U3 root audit is
resolution-only while verification has fixture coverage. The detached-consumer
overlap proves lock/path constraints, not projection-context edge grounds or
prepared-tree receipt binding. No check is shown removable; verdicts remain
provisional until these gaps are closed.

Two statements below are known to be inexact (last review, 2026-12-28) and are
not yet repaired:

- The verdict ledger calls the three-role projection and consumer-lock audits
  fixture evidence. They also run in live locked verification
  (`.github/probes/native-graph/ci.py` calls `feature_comparison`, which runs
  `fixture/evidence.py` for the three actual roles).
- The inventory says that retained-identity field changes outside the reviewed
  `shaar-platform` libc edge fail. `graph.py` also exempts the active U1 and U2
  edge changes, which `precise/lock_audit.py` validates separately.

### Verdict per check and execution mode

Verdicts concern each inventory predicate, not a whole action. The proposed
four extras are recommendations, not existing checks; the short list is not a
license to drop exact evidence checks. `resolve` means manual resolution;
`verify` means live locked verification; `fixture` means regression/unittest
assertions, not a live candidate comparison.

- `projection`: verify only (`ci.py:467-475`); fixture regressions. **Must
  stay** — live command-bound projection evidence has no equivalent.
- `delta` — root-including resolution; U1/U2/U3 dispatch is conditional on
  identity changes (`graph.py:275-316`); standalone helper calls are fixture
  coverage. **Must stay** — delta policy is not request parsing.
- `u2` product lock — verify. **Must stay** — parsed exact package identities
  and records, not raw bytes.
- `precise_u1` — live root delta, when active, in root-including resolution
  (`graph.py:313-316`, `precise/lock_audit.py:187-293`). **Must stay** — exact
  composed intermediate U1/U2 state and retained/add/remove/record constraints.
- `precise_u2` — live root delta, when active, in root-including resolution
  (`graph.py:313-316`, `precise/lock_audit.py:187-293`). **Must stay** — exact
  composed intermediate U1/U2 state and retained/add/remove/record constraints.
- Manual precise request parser/application — manual resolution
  (`updates.py:527-555,661-698`). **Must stay** — constrained update inputs and
  captured application are distinct from delta validation.
- `standalone audit_u2_lock_delta`: no pipeline caller (`updates.py:409-412`);
  synthetic callers in `precise/test_u2_updates.py:267-323`. **Undecided** —
  fixture usefulness is evidenced, but no live standalone route invokes it.
- `reviewed normal edges`: resolve product audit and verify product plus
  isolated consumer; fixture regressions. **Must stay** in both contexts:
  same predicate on different metadata is not redundant.
- `candidate`: root-including resolve only (`ci.py:161-163`); fixture
  regressions. **Must stay** — no product-candidate metadata audit runs in
  locked verification; resolution identities/edges exceed proposed extras.
- `consumer`: verify and three-role fixture/evidence audits
  (`fixture/evidence.py:281-298`). **Must stay** — it requires no new resolved
  targets from retained owners and exact root dependencies `['shaar']`; removed
  retained-owner edges need grounds. Evidence-backed feature-gated optional
  non-dev removals are admissible; this is not a dev-only-only rule.
- `normal`, `pq`: verify; fixture regressions. **Must stay** — live isolated
  normal graph and PQ route checks.
- `tree`: verify; fixture regressions. **Must stay** — nonempty tree and receipt
  hash are not established by feature minima.
- `control_lock`: verify's three-role comparison; fixture regressions.
  **Must stay** — pinned control revision and digest are independent of
  candidate lock checksums.
- `prepare`: resolve and verify source preparation/verification; fixtures.
  **Must stay** — archive/receipt/tree provenance is not replaced by registry
  lock checksums.
- `workspace`: root-including resolve and verify (`ci.py:121-123,442`;
  `graph.py:123-134`); fixture coverage. **Must stay** — exact exclude list
  and explicit-member rejection are distinct from adapter identity.
- `product adapter`: root-including resolve and verify product metadata audit
  (`ci.py:161,453-454`; `graph.py:176-193`). **Must stay** — exact identity,
  generated path and product workspace non-membership.
- `future_dev`: verify; fixture assertions. **Must stay** — its archived dev
  graph and locked tests are a distinct graph.
- `witness`: verify; fixture coverage. **Must stay** as a named invocation;
  product/archive checks are related but not an identical proof. No claim that
  no other job exercises related behavior.
- `evidence`: verify; fixture assertions. **Must stay** overall. Its
  reviewed-graph subpredicate could be re-evaluated only after the four
  proposed extras are implemented and demonstrated; that subpredicate is
  **undecided**.
- `projection_baseline`: live normal verify through `graph.py:475-478,546`
  and `ci.py:467-475,479`; all three roles in fixture evidence
  (`fixture/evidence.py:281-298`). **Must stay** — live edge grounds and
  three-role proof bind different inputs.
- `noq provenance`: `projection.py:31-70` in the evidence path and fixtures.
  **Must stay** — archive/tree/receipt/recipe provenance is not established by
  lock projection.
- `n0-mainline prepared archive`: `features.py:55-56`, in reviewed-graph
  evidence. **Must stay** — the registry checksum checks do not bind the local
  prepared archive.

- `precise_u3`: U3 root delta is conditionally dispatched during root-including
  resolution (`graph.py:281-282`); verify runs U3 fixture tests, not that live
  delta. **Must stay** — historical root lock and route validation.
- `backend_sources`, `ygg_closure`: verify three-role comparison and fixture
  regressions. **Must stay** — two-sided source bindings and declared closure.
- `action`: verify workflow; fixture shape/tests. **Must stay** — wiring and
  receipt retention are not a dependency graph predicate.


