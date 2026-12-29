# Sha'ar Stack — Development Plan

Status: the current scope is the goal and the decision log of [north star](north-star.md); the work in force is items 125 to 128 of [v1 focus](v1-focus.md). The early status text of this plan (acceptance of P01 to P07 and D1 on the first dates, with their receipts) is archived verbatim in [the development plan records](history/plan-records/development.md); the verification documents named there hold the receipts.

## 1. Goal and scope of the first version

A single repository `shaar-stack`, a Cargo workspace with an SDK, a Server, a Client,
and two transport adapters, including P07/Yggdrasil in v1. One Ed25519 identity
serves native iroh/QUIC, Mainline signed discovery, libp2p signaling, and Yggdrasil.
The client derives the server's Yggdrasil address from its known key without DHT lookup.
The Client provides a local TCP port; the Server connects the stream to a specified
internal TCP service after checking the client key against an allowlist.

Acceptance criterion: an allowed client reaches the service through the local
port; a disallowed client causes no connections to the target. The connection
is established without TUN, root, route configuration, or router port forwarding.
n0 infrastructure is not used, neither explicitly nor via defaults.

Decision history of the 2026-10-31 deferral of P07 and its 2026-11-04 restoration is archived in [the development plan records](history/plan-records/development.md). Where a line of this plan conflicts with a later decision of the [north star](north-star.md) decision log (router port mapping, the backup relay path, the one role-selectable executable, the SDK service target), the decision log wins. Scope restoration is not implementation acceptance or permission to integrate third-party code or to contact public peers; Server and Client startup configs use ktav 0.8.*.

Not included: UDP forwarding, multiple published services on the server, a GUI,
a single CLI replacing separate Server and Client, DHT record encryption
(except the opt-in encrypted reflexive address of the 2026-11-15 decision in
`north-star.md`), system packages, and automated release publication.
Torrent-style file exchange is future work over the completed channel, not a v1
requirement. New modes, parameters and dependencies require agreed acceptance
criteria. An in-house
Yggdrasil implementation is not permitted; P07 requires a reviewed external Rust core.

## 2. Normative rules and source materials

- `../../CLAUDE.md` — mandatory development rules.
- `../architecture/keypipe.md` — the original architectural draft.
- API sketches and claims about external infrastructure are not considered verified.
- Information about name availability on crates.io is not a permission
  to reserve names or publish packages.
- Implementation and tests are not run as part of producing this plan.

The 700-line limit applies to code, not to documentation. The 7-element limit
applies to directly nested files and directories of the project.
Unsafe is allowed only inside an isolated FFI boundary with a safe wrapper.
Tests and builds run in GitHub CI by default; local execution requires
an explicit user request. Commits, pushes, sub-agents, and publication are not
permitted by the mere existence of this plan.

## 3. Workspace structure

The proposed workspace tree and the pre-workspace move are archived in [the development plan records](history/plan-records/development.md); the dependency direction, the SDK boundary and the platform FFI rules below stay.

Dependencies: Server and Client use `shaar`; the SDK wires in `shaar-p2p` and,
after its gates and acceptance, the P07 `shaar-ygg` adapter for v1. The adapters do
not depend on the SDK, Server or Client, so no cycle forms. External iroh types are localized in
the SDK networking layer; the public SDK surface must not needlessly cement unstable
upstream APIs. The small `shaar-platform` leaf supplies atomic Windows private-file
creation; the SDK uses it only on Windows. Its isolated native FFI keeps the SDK's
forbid policy intact. No generic shared crate is added.

## 4. Decisions to be proven before main implementation

### 4.1. Compatibility and contracts

The initial research of this section (the first dependency pins and the contract checks of that time) and its old "not yet proven" status are archived in [the development plan records](history/plan-records/development.md). Principles that stay: versions and syntax are taken from sources and documentation, not from pseudocode, and configuration syntax is never invented; the target systems are confirmed by our CI, and a system the stack cannot support is escalated as a specific blocker, never silently dropped (below).

Determine the first-version target OSes from the native direct/signaling stack and
Rust linker, confirmed by our CI. Windows is a mandatory verification environment;
Linux is for server deployment. If the applicable first-version stack does not
support either OS, escalate the specific blocker rather than silently dropping it.
### 4.2. Blocking iroh experiment

Two endpoints with n0 infrastructure disabled connect over a controlled
custom transport. Observations must show an authenticated connection,
candidate exchange over that path, and the transition to a direct UDP path.

Separately, prove that application STREAM data never travels over the signaling-only
path: before the direct path appears, after it fails, and during re-punching.
Merely stopping packet transmission after the switch to the direct path is insufficient.
Filtering encrypted QUIC packets based on assumptions about their contents
is not an acceptable solution.

An in-memory experiment verifies API capabilities and path migration, but by itself
does not prove traversal of a real NAT. A separate controlled
NAT scenario in CI/a testbed is required; real home and mobile networks are verified later.

Stop conditions: if the iroh version in use does not provide the required negotiation,
migration, or data prohibition, subsequent stages of dependent components are blocked.
Document the confirmed limitation and the minimal alternatives for negotiation.
Silently replacing signaling-only with carrying user traffic is not allowed.

### 4.3. Remaining mandatory checks

- Ed25519 seed, iroh public key, and libp2p PeerId: fixed conversion vectors;
  the PeerId is not equal to the raw key bytes. Yggdrasil address conversion
  remains an unaccepted P07 obligation for v1.
- **Required P07 check for v1, after permission:** verify that the Yggdrasil
  core carries datagrams by public key without TUN: actual asynchronous
  `read_from`/`write_to` exchange by 32-byte key (`Addr` = peer key; the 1-byte
  session type is stripped/prepended by the core, so payload maximum is
  `buf.len() − 1`), MTU boundaries (`mtu()` = inner − 1, capped at 65535),
  cancellation and `close()` semantics (no leaked tasks), and interoperability
  with the deployed Yggdrasil network. Upstream README claims are not our proof.
- Public Amino relays really permit reservation and the needed protocol;
  advertising a relay protocol by itself does not guarantee a free slot.
- Real relay limitations and opening streams on limited connections are verified.
- A signed pkarr record fits the needed addresses accounting for the entire serialization;
  unknown, stale, and oversized records are handled safely.

## 5. Stages and completion criteria

The labels P01–P16 are also used in session task descriptions.
Each stage includes its own tests; their existence does not mean they were run.

The stage briefs P01 to P12 (the original assignments, acceptance criteria and run receipts of the stages that are finished) are archived verbatim in [the development plan records](history/plan-records/development.md); P13 and P16 stay below. The stage of the Yggdrasil adapter is cited from other documents: [P07](history/plan-records/development.md#p07-implement-the-yggdrasil-transport-as-an-isolated-adapter-over-the-native-rust-core).

- [P01. Verify external contracts and formalize architectural decisions](history/plan-records/development.md#p01-verify-external-contracts-and-formalize-architectural-decisions)
- [P02. Create the workspace skeleton and GitHub CI](history/plan-records/development.md#p02-create-the-workspace-skeleton-and-github-ci)
- [P03. Prove the feasibility of the custom transport and the signaling policy](history/plan-records/development.md#p03-prove-the-feasibility-of-the-custom-transport-and-the-signaling-policy)
- [P04. Implement identity and secure key storage](history/plan-records/development.md#p04-implement-identity-and-secure-key-storage)
- [P05. Implement ktav 0.8.* startup configs](history/plan-records/development.md#p05-implement-ktav-08-startup-configs)
- [P06. Implement the SDK core and direct TCP-over-QUIC](history/plan-records/development.md#p06-implement-the-sdk-core-and-direct-tcp-over-quic)
- [P07. Implement the Yggdrasil transport as an isolated adapter over the native Rust core](history/plan-records/development.md#p07-implement-the-yggdrasil-transport-as-an-isolated-adapter-over-the-native-rust-core)
- [P08. Implement the libp2p signaling transport](history/plan-records/development.md#p08-implement-the-libp2p-signaling-transport)
- [P09. Implement Mainline discovery and address records](history/plan-records/development.md#p09-implement-mainline-discovery-and-address-records)
- [P10. Implement first-version path selection and recovery](history/plan-records/development.md#p10-implement-first-version-path-selection-and-recovery)
- [P11. Implement the Server](history/plan-records/development.md#p11-implement-the-server)
- [P12. Implement the Client](history/plan-records/development.md#p12-implement-the-client)

### P13. Perform integration and fault-tolerance verification

Dependencies: accepted P07/P10, P11 and P12.

A deterministic first-version matrix covers `signal` and `standby`: direct
IPv4/IPv6, controlled NATs, blocked native UDP, unavailable DHT, unavailable or
exhausted relay, unavailable Yggdrasil, network changes and process restarts.
Also test LAN and absence of n0. In `standby`, verify Yggdrasil fallback when
native connectivity is blocked; in `signal`, verify no Yggdrasil application data.
Libp2p carries no application data in either mode. Public Yggdrasil interoperability
and the required controlled blockade scenarios need their separately authorized runs.
The testbed controls network conditions and does not rely on public-network luck.

Acceptance: a report records every applicable v1 scenario, its data route and
denial to unauthorized keys. Yggdrasil and both modes are v1 obligations. A skipped
or permission-blocked applicable item does not count as passed. Investigate and fix
failures or flakes in the same pass. Real home/mobile/café scenarios require
separate user permission and device access; make no unconfirmed NAT claims.

P14 (resource measurement) and P15 (SDK and operations documentation) are archived in [the development plan records](history/plan-records/development.md). What stays true of them: a measurement needs agreed budgets and permission; examples and claims need executed evidence; acceptance on an old SHA is not acceptance of new code.

### P16. Verify first-version readiness without publication

Dependencies: accepted P07/P10/P13, P14 and P15, including applicable human gates.

Cross-check the first-version goal, the development rules, and the verification matrix.
Check dependencies, licenses, secrets in artifacts, and build reproducibility
on the pinned stack. Record CI results and open risks.
Acceptance: all mandatory first-version scenarios are confirmed; no blocking questions
remain. This includes Yggdrasil implementation, interoperability and the composed
fallback matrix; a native-only green is not v1 acceptance. Include controlled
blockade resilience as required by the user on 2026-11-04. The public live smoke
runs only through its recorded contract (two bounded runs executed by
2026-11-15, see [v1-focus.md](v1-focus.md)); its result is a bounded observation,
and real devices, legal clearance and release stay explicit gates, never an
assumed pass.
Publishing crates, a GitHub release, a version change, commit, and push — only
on a separate explicit user request.

## 6. Delivery order and feedback

The D1 evidence of the first weeks and the then-remaining stage sequence (the former sections 6.1 and 6.2) are archived in [the development plan records](history/plan-records/development.md); the work in force is in [v1 focus](v1-focus.md).

### 6.3. GitHub CI feedback and evidence

Use a focused Linux/Windows GitHub CI lane for the changed product packages and their
relevant regressions. Run source/structure checks, formatting and Clippy early, before
long unrelated dependency counterfactual suites. Reuse the reviewed dependency
preparation and immutable lock; never substitute stock sources or a different feature
graph merely to shorten the run. A focused lane is feedback, not whole-project acceptance.

Full existing Linux/Windows checks, security regressions, required counterfactuals and
receipt/source-graph verification remain mandatory before integrating executable
changes. Do not remove assertions, loosen resource limits, or count unrun/skipped
scenarios as passing. Every push or rerun is followed by one finite background CI watch;
recover watcher API failures without treating them as test outcomes. The single
recurring task heartbeat is recovery infrastructure, not a substitute for that watch.

Record decisions, new evidence and remaining limitations once; avoid duplicate
research reports and status-only product commits. Prefer a testable delivery slice to
new abstractions or infrastructure polishing without an observable acceptance need.
Each stage closes only after its own acceptance and integration/cleanup obligations
are met. External blockers are explicit; no unconfirmed assumption is promoted to fact.

#### Local pre-push checks (shared prepared sources)

Before a clippy round or a build in any tree, run step 1 below from that tree. Only that step compares
the prepared sources with the recipes of the checked-out commit; a tree with a real `target/` folder
of its own keeps old sources otherwise (on 2026-12-28 a phone series measured a DHT source without the
walk without rounds).

The root `Cargo.toml` `[patch]` entries point at `target/...` sources, and offline resolution
needs every locked crates.io package. Both are prepared once in the primary checkout's ignored
`target/` from archives that are already on the machine, without any download:

1. `python -I .github/actions/prepare-sources/local_prepare.py --archives <dir>` finds each pinned
   source archive by its SHA-256, runs only the existing prepare-only recipes and refuses on a
   missing archive or digest mismatch (one status line per recipe).
2. `python -I .github/actions/prepare-sources/local_vendor.py --search <cargo registry cache> --search <dir>`
   extracts every locked crates.io package whose archive matches its `Cargo.lock` checksum into
   `target/vendor/` and writes `target/local-vendor.toml`, a cargo config that replaces crates.io
   by that directory. Nothing is written outside the repository.
3. Each new worktree under `worktrees/` links the store from its root: `cmd /c mklink /J target
   <primary checkout>\target` (Windows) or `ln -s <primary checkout>/target target`;
   `local_prepare.py` creates the link itself when `target` is missing.
4. Before `git worktree remove`, delete the link itself: `cmd /c rmdir target` in the worktree root
   (`rm target` for a symlink), then check that the primary `target/` still lists its content.
   Removing a worktree whose `target` is a Windows junction follows the link and empties the
   primary `target/` (it happened on 2026-11-16 and was repaired offline by running steps 1 and 2
   again from the downloaded archives; only the build cache had to be rebuilt).

Pre-push rule for every leaf, repeated in every worker prompt: `cargo fmt` for the owned packages
and, for each affected crate, `cargo clippy --config target/local-vendor.toml -p <crate>
--all-targets --locked --offline -- -D warnings` with the CI features. The `--config` argument
must stand AFTER `clippy`: the clippy driver starts its own cargo and forwards only what follows
the subcommand. The local toolchain may be older than CI's, so a clean local run is a strong
pre-check, not proof; CI stays the acceptance.

Two local checks follow from the move to QUIC 1.7 (2026-12-27), where three compile errors of engine
test modules and one start failure were first seen in CI or on the phone:

1. After a change of an engine recipe or probe, run `cargo clippy --lib --tests` on the prepared engine
   test trees (the backend one with the retention cases, the gate one of `gate/prepare.py`): the
   workspace clippy does not compile them, and they have no standard prelude.
2. Before a live series, start each built executable on the computer and see it pass startup.

#### Lane pipeline (process review of 2026-12-21)

Measured in the FLEX sprint of 2026-12-21 (FLEX-L1, the room move, L2a, L2b): a lane writes code it
cannot compile, so the local clippy round is the first compiler it meets; L2a needed three rounds of
about 35 minutes each, and two of them ran nightly clippy on code that stable had already refused.
The Windows CI job takes about an hour per push. Rules carried forward:

1. The lint round stops after a failed stable pass (nightly is skipped and the first errors are
   printed into the round log); nightly runs only on code that stable accepts.
2. Every lane prompt gets one shared footer of standing rules (no shell, a 660-line margin under the
   700-line cap because rustfmt grows hand-written code, the error and test patterns that earlier
   reviews found), and the launcher counts the shell calls of the lane.
3. Leaves are stacked: the next leaf starts on its predecessor's branch as soon as that branch is
   lint-clean, without waiting for its CI, and each branch is fast-forwarded into `main` in order.
   A documentation change rides on the next code branch instead of its own push, so `main` never
   moves under an open code branch for documentation alone.
4. Right after the engineer commits a lane's output, the independent review lane and the lint round
   start together; review findings and lint errors are fixed in one commit before the next round.

#### Lane pipeline, second review (2026-12-22)

Measured on 2026-12-22: a leaf is written in 10 to 16 minutes, one lint round took 25 to 35 minutes and
one CI round 60 to 95 minutes, so six written branches waited for one lint tree. A red CI round named one
cause only, because the runner stopped at the first failed batch: the second round of the flex train hid a
real defect (a full Server that a client dialed without end) behind a wrong test. Independent reviews that
ran after the push found defects that a new round then had to carry. These rules replace items 1, 3 and 4
of the review above:

0. **No CPU cap inside a CPU cap.** The session itself runs under `wnice -c 10`, and nested caps multiply: the
   compiler of the lint got 0.2 % of the machine, 40 CPU seconds in 23 minutes. The lint sets no cap of its own; the
   whole session stays inside the owner's 10 %. Check the real share of a slow command before anything else.
1. **One lint pass with the toolchain of CI.** The older local stable and the newer nightly are not run
   anymore. The pass checks the library first, so a broken library fails in a few minutes, and then all
   targets with `--keep-going`, all packages of a train in one call.
2. **Formatting does not wait for the lint tree.** `rustfmt` of the CI toolchain runs directly on the
   changed files of a branch, before each commit.
3. **A red CI round runs every batch and every target** and then fails, so it names all failing cases. The
   same holds between the steps of the job: on 2026-12-23 the full run 51275925757 stopped on Windows after
   10 minutes at one step and left every later step, `cargo test` included, without a verdict. A step that
   does not need the result of a failed one still runs.
4. **Compiler first, reader second, push last.** A leaf goes write, commit, lint, independent review and the
   engineer's reading, repair, and only then into a train. On 2026-12-23 the lint found an error that two
   readers had called absent, so a reader is asked about behaviour, and about compilation only for code
   that the lint cannot reach.
5. **A train, not a queue.** At most two trains are open: one in CI and one that collects finished leaves.
   A leaf is not pushed alone. It is linted alone, because a warm pass took 1 to 9 minutes on 2026-12-23,
   and once more together with its train. New write lanes start only while fewer than six written leaves
   wait for their first compiler; until then lanes review or design.
6. **CI time is work time for the goals.** While a train is in CI, the machine is free for the builds and
   the preparation that goals 1 and 2 of the north star need.
7. **The task list shows leaves, not umbrellas.** A leaf is in progress only while someone works on it;
   a written leaf waits for its train and is completed by the merge. Completed tasks are deleted at the
   next review.
8. **A question to the owner blocks only if its default cannot be undone** (licences, deletion, the
   phone, money). Every other question gets the recommended default, is recorded, and stays open to
   correction.
9. **A full run after every third merged train**, or at once after a train that changes `Cargo.lock` or a
   test seam shared by the process. Only the full scope runs all cases of a crate in one process and
   the lock guards. The sprint of 2026-12-22 asked for it after five trains and got two red runs in
   a row, neither cause visible to a targeted run. Item 3 holds for the full scope too: its
   `cargo test` step runs with `--no-fail-fast`.
10. **A cause is named after the evidence of both systems.** The first explanation of the red run
   51143573814 (a port that the system handed out again) was committed from the Linux log alone; the
   Windows log showed the same port number, which refuted it. Before a repair is committed, its
   explanation must account for every number in the failure output.
11. **A changed command, limit or name is searched for in every guard first.** On 2026-12-23 the lint of the
    nested core changed in the workflow and one test, and a second test that held the old text turned the
    `plan` job red. The search covers `.github`, the recipes and `docs`, by the exact old text.
12. **A repair that changes logic is read again by someone else.** The first look at a leaf does not cover
    the repair of its findings; one short reading of all repair commits of a train is enough.
13. **What can be tried without the phone is tried before the owner is asked for it.** The scripts of the
    series of 2026-12-23 had four defects of the computer's side (manifest reader, path conversion, random
    source, series summary), all found with the phone already connected.
14. **Decisions live in the repository, not in a task.** Before a task is rewritten or deleted, the
    decisions, limits and gaps in its text go to a document or to another task.

15. **The messenger is linted without its web view.** The sources of `wry` and `tao` are not on the
    development machine. In a scratch copy the manifest loses the two dependencies, `window/shell.rs` is
    removed and `main.rs` is emptied; everything else of the application and the dialog FFI are then
    linted. Only `window/shell.rs` and `main.rs` meet their first compiler in CI.
16. **A finding of a reader is checked in the code before it is repaired.** On 2026-12-23 one finding about
    the identity file of a Server started without `--config` was wrong, and an independent check saved a
    needless change.

#### Lane pipeline, third review (2026-12-25)

Measured on the two audit trains of 2026-12-24 (33 lanes, four full runs, one merge each): a full run took 74 to
120 minutes, the Windows job 101 to 116 of them, and `cargo test` started there only after about 85 minutes,
behind the proofs of third-party packages. The first full run of each train was red for wrong test expectations
and one real defect, which nothing had executed before. From 23:26 to 07:00 no work was done, although the only
thing that really needed the owner was the phone.

17. **A blocked train does not stop the work.** While a train waits for CI or the phone, the next leaf with a
    ready default starts (item 8 above). "Waiting for the owner" is written only next to the item that needs them:
    the phone, a change of who may connect, a new outside service, fewer checks, or a change of the owner's rules.
18. **Each review compares the list with the goals.** Goals 1 and 2 of the north star each have a live leaf or a
    recorded reason why not. On 2026-12-25 the list had none for goal 2, which is not met.
19. **A check is proved by a bad input.** `rustfmt --check` on standard input always ends with 0, so a day of
    formatting checks proved nothing. A new local check is first shown a file that must fail.
20. **A changed recipe meets the compiler before the push.** The patched QUIC engine is type-checked in the lint
    tree in seconds; without that a missing `mut` cost a gate run and a targeted run.
21. **The phone is asked for when the train enters its last full run**, with the builds and keys prepared
    meanwhile, so that its result and the phone meet. The rule for the merge is written before the series. A
    number that got worse is explained from the logs before the merge, also when that rule is met.

#### Lane pipeline, fourth review (2026-12-25, afternoon)

Measured on the day: twelve lanes were written, read and linted between 08:00 and 10:30, and none of them reached
`main`. The six that need no phone were stacked on the one that does (the record walk, item 153 of the focus),
and the phone was not there for two hours. Four full runs were red, each for a check that no reader and no
lint can see: a test that reads other sources as text, the proof of the dependency graph with the licence notices
(a removed feature of a dependency), key seeds that another test case of the same process already holds, and a
Windows step that died without output. A full run now takes 44 minutes, and two can run at once in the fork.

22. **A lane that needs the phone does not carry lanes that do not.** Lanes are sorted when they are written:
    what changes the direct path, the lookup or the order of the start goes to the phone train, everything else to
    a train that is merged on a green full run alone. Nothing is stacked on the phone train. A lane with a measured
    gate is the last one of its train, so that it leaves by itself.
23. **A train goes to CI the moment its lint is green.** It waits for no other merge. A later merge
    of `main` brings a new run, which costs less than an hour of waiting. The fork has machines for about eight
    jobs at once, less than one full run asks for, so a train that can be merged goes first and a train that
    waits for the phone gives way (on 2026-12-25 two runs side by side held each other up).
24. **A manifest line of a dependency or a feature is a lane of its own**, with its own run before it joins a
    train: the graph proof and the notices pin the set of the product build, and reading cannot predict them.
25. **Before the first run, the checks that read the changed files are listed** (scratch `guards_of.py`; its first version was a shell script that found nothing, item 19 above): tests
    that embed a changed file with `include_str!`, scripts of `.github` that name it, changed manifest lines and
    new key seeds. Each listed check is opened and read. An agent's statement that no guard is affected is
    not evidence.
26. **A new test case with a Yggdrasil or identity key takes a seed of two bytes** (`Wide` of the startup
    fixtures). Keys are claimed for the whole test process, and every one-byte seed is in use.
27. **A written leaf is `pending` and blocked by the task of its train.** The trains and the phone series are
    tasks, because their work (the run, the comparison of the counts, the merge, the removal) is real; `in
    progress` is only what has a live executor. This replaces the second sentence of item 7.

#### Lane pipeline, fifth review (2026-12-27)

Measured that day: four merges, and four full runs lost, two of them to rules that a local reader can check, two to
tests that depended on the speed of a loaded runner. One change was merged and had to be reverted.

1. **The controlled network is part of the acceptance, not an archive.** All eight groups run on the green SHA of every
   train that changes `network/`, `startup/` or the fixture (about ten minutes, in parallel). Three groups had been
   broken for five to six weeks because nobody ran them.
2. **A change whose proof is a privileged run is merged after that run, not beside it.** `7cea4fe4` was merged on its
   green CI while its group was still running; the group then failed.
3. **A claim about traffic is a measurement.** It names the router counters of a case where the peer can be reached and
   of one where it cannot. "One more datagram" was a whole flight, because iroh dials every address it knows.
4. **A failed case is first made to show its packets or timings, then repaired.** Reading alone left two of the three
   groups unexplained; the capture explained each in one run.
5. **After two failed reviews of one leaf the next round is a design, not a patch.** The lost close of a punched
   session took three implementations that failed for the same reason, the ownership of the socket.
6. A lane prompt says that the owner's order covers the lane's internal workers; one lane found the cause and refused
   to write the repair without it.
7. Before a push run the local reader of limits, first lines and new test binaries on the branch.

#### Lane pipeline, sixth review (2026-12-29)

1. **One CI run per stack of branches.** Leaves that build on each other are pushed as one train; an older run is
   cancelled once a newer one contains its commits.
2. **The watch reports the first failed job**, not the end of the run: a repair starts up to an hour earlier.
3. **After the first broken stream of a lane the engineer finishes the leaf.** Four streams broke in one night, and
   each restart cost more than the rest of the work.
4. A leaf that is written waits as pending, blocked by the task of its train; in progress means that somebody works.
5. The limits are read again after every rebase: two leaves that each fit into a directory did not fit together.
6. **A test that is made into two cases gets keys, ports and names of its own for each.** The cases of one binary run
   side by side; a copied fixed key cost a full run.

### 6.4. Bounded delivery commitment after the second process review

The immediate outcome and the D1 sequencing of the second process review (items 1 and 2) are archived in [the development plan records](history/plan-records/development.md). Rules carried forward: a new proof mechanism is justified only by a specific unmet case, and source integration and accepted process acceptance are separate milestones.

3. **Consolidate delivered work.** Remove worktrees and local branches only after
   their intended changes are reviewed, committed into the destination and checked
   for untransferred work. Preserve unfinished changes. Fold overlapping drafts into
   one implementation rather than creating successive integration branches. Review
   an eventual `develop` to `main` integration after the integrated checks and D1
   acceptance; no blanket merge, release or publication is implied.
Item 4 (the order of the first-version networking extensions) and the license-work paragraph are archived in [the development plan records](history/plan-records/development.md). Rules carried forward: the license gate keeps SPDX acceptance, notice evidence and distribution obligations separate, and a failure is fixed, not hidden by another green run or postponed as an unrelated backlog item.

For I5, preserve strict signaling-only. The threat model already distinguishes a
routing/metadata/resource-policy violation from decryption with intact QUIC/TLS.
A later concise clarification should document the policy's purpose, the maintenance
cost of the downstream noq/iroh patches, and the exact accepted evidence scope.
Do not downgrade the invariant or imply native Yggdrasil acceptance. Preparing an
upstream pre-packetization path-policy hook proposal is follow-up work, not a D1
prerequisite; posting an issue externally requires explicit authorization. An
upstream hook could reduce patch maintenance but would not automatically remove
all local patches or their verification obligations.

Track executable leaves and actual blockers in the session task list. Pending
extensions are held, not falsely reported as running. A ready implementation is
not complete until reviewed integration and cleanup; acceptance requires executed
results. Parallel work must shorten this delivery path, not enlarge its scope.

### 6.5. V1 focus and standing reminders

Follow the [v1 execution-control record](v1-focus.md) for current P09 acceptance
boundaries, the three-failure CI stop rule, single-owner checks, primary custody,
worktree disposition, human gates, checkpoint format, and the post-P09 main
integration sequence. These are ongoing operator reminders, not new product
leaves or permission to expand verification infrastructure.
