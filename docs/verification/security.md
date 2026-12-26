# Sha'ar Stack v1 Security Verification Plan

Status (2026-12-24, reference tree `b3fdd58d`): each control below has its own **Status** line.
**Shown** means that a named test or CI step checks the stated oracle. **Partly shown** means
that some of the steps or oracle are checked, and the line says what is missing. **Not
shown** means that no such test or step was found. The reference full run is CI 51632257884
(Linux and Windows) on the tree of `b3fdd58d`. Statuses were assigned by reading test names
and sources, not by reading every test body or the run's logs. This is not a claim of
complete acceptance.

Invariant references are I1…I10 from `docs/architecture/threat-model.md`. The oracle is
always external observation (a log with a failure code, a connection counter, inspection of
the network path, resource metrics); "tests that test their own constant" and mock-success
oracles are forbidden. Test paths are relative to `crates/shaar/` unless stated.

The Yggdrasil transport is a native Rust backend (pinned commit
c9a54f1587bb133a06072596484c972a336db0d2); Go/cgo is removed. The SEC-FFI section covers
the native adapter boundary.

A libp2p relay carries no application data today. The decision of 2026-11-26 allows it as a
backup path only. Such an adapter may ship only with its own oracle, next to SEC-PATH.

Stages: **CI-unit**, **CI-integration**, **P03** (blocking custom transport experiment),
**NAT rig**, **manual rig**.

## Authentication and access

**SEC-AUTH-01 — server impersonation** (I5 adjacent, known-key §5)
- Steps: the client connects to an endpoint impersonating the server, with a different key
  (valid self-signed, not pinned).
- Expected: a *known-key* verification error **before any application data is sent**.
- Oracle: a known-key failure code and zero STREAM on the decoded-frames oracle of the
  SEC-PATH section until failure. An encrypted capture is insufficient. Stage: CI-integration.
- **Status:** partly shown. A wrong pin is rejected with zero target connections (real processes, `tests/identity/process_smoke/rejection.rs`); `identity_mismatch_and_outbound_allowlist_are_rejected`. Missing: the decoded-frames check that no STREAM was sent before the failure.

**SEC-AUTH-02 — unauthorized client** (I1)
- Steps: an unknown key connects to the server.
- Expected: authentication failure; the target receives zero TCP connections and the
  in-process handler of an embedded Server is not called.
- Oracle: connection counter on the test target == 0 and handler call counter == 0; log
  with an allowlist failure code.
  Stage: CI-integration.
- **Status:** shown. `a_key_outside_the_allowlist_reaches_neither_the_handler_nor_the_target`, `a_denied_outbound_never_reaches_the_destination_handler`. The log code is not asserted by these two.

**SEC-AUTH-03 — authorized client** (I1, positive control)
- Steps: a key from the allowlist connects and transmits data.
- Expected: exactly one TCP connection to the target after key verification; data delivered.
- Oracle: target counter, echoed data. Stage: CI-integration.
- **Status:** shown. `two_allowlisted_pairs_exchange_exactly_and_stop_independently`, `a_handler_answers_an_admitted_client_with_the_authenticated_key`.

## DHT and untrusted frames

**SEC-DHT-01 — corrupted pkarr signature** (I6)
- Steps: a record in the test DHT with a broken signature.
- Expected: the record is discarded; no panic; no connection is opened to the record's address.
- Oracle: rejection counter; absence of outbound connections. Stage: CI-unit.
- **Status:** shown. CI mainline step, `verifier_rejects_mutated_key_signature_timestamp_dns_and_truncation`.

**SEC-DHT-02 — size limits and malformed frames; stream fragmentation** (I6, I8)
- Positive: (a) a frame/datagram of exactly the maximum permitted length of the
  corresponding layer passes fully and matches byte-for-byte (positive boundary control);
  (b) frames arriving via partial reads/writes (correct transport stream fragmentation)
  are valid and reassembled correctly.
- Negative: MTU+1 (above the permitted maximum), length overflow, a declared length larger
  than the number of bytes actually received, a truncation inside the header/before the
  length — rejected without desync and without unbounded memory allocation. Zero length —
  per the protocol's requirement (a QUIC packet cannot be empty), not as a universal
  "any zero buffer in any call is an error" without a contract. The datagram upper bound
  (MTU path) and the permitted application frame length do not have to be one number —
  the consistent limit of the corresponding layer is verified.
- pkarr: a record above budget (the limit is a contract confirmed by P01, applied per the
  actual structure/field budget and record overhead) is discarded.
- Expected: rejection on size/validity boundary; bounded buffers; a fragmented valid frame
  and a maximum-length frame are delivered whole, byte-for-byte.
- Oracle: memory peak metric; failure log; byte-for-byte match of delivered data at the
  boundary and of the fragmented frame. Stage: CI-unit.
- **Status:** partly shown. Record bounds and encodings (`src/native_discovery/tests/codec/`), Yggdrasil codec length and MTU bounds (`crates/shaar-ygg/`). An oversize inbound datagram leaves the endpoint open: `oversize_datagrams_of_one_peer_do_not_end_the_endpoint_for_another`, `oversize_datagrams_are_lost_and_never_end_the_signaling_endpoint`. Missing: a memory peak metric.

**SEC-DHT-03 — replay of a stale record** (I6)
- Steps: replay of a valid but stale signed record (old timestamp/seq).
- Expected: rejected as not fresh; a fresh record of the same key is accepted.
- Oracle: accepted/rejected counters. Stage: CI-unit.
- **Status:** shown. `stale_replicas_next_to_a_fresh_record_are_dropped_and_the_fresh_one_wins`, `a_batch_of_only_stale_replicas_is_too_old_and_keeps_the_winner`, `replayed_records_never_renew_a_cached_entry`. An old replica that does not decode next to a fresh one: `an_old_sealed_replica_does_not_fail_the_lookup_of_a_fresh_record`. After a backward step of the system clock: `each_clock_fault_gets_a_new_owner_that_publishes_the_same_list`.

**SEC-DHT-04 — DHT failure** (I7)
- Steps: the DHT is unavailable/returns garbage at startup and during operation.
- Expected: degradation (no address), not a panic; bounded retry with backoff.
- Oracle: a finite number of attempts in the log; process alive. Stage: CI-integration.
- **Status:** partly shown. Bounded retries and deadlines of the resolver and publisher are tested, and `a_relay_that_never_answers_ends_by_the_bound`. Missing: one integration case with an unavailable or garbage DHT at startup and during operation.

## Configuration and secrets

**SEC-CFG-01 — malformed ktav config** (I2)
- Steps: each class of incorrectness (unknown field, non-local target, external
  listen, missing allowlist).
- Expected: failure **before network startup** (not a single socket), the message names the field.
- Oracle: exit code/log before ports are opened (netstat/socket counter). Stage: CI-unit.
- **Status:** partly shown. `tests/config.rs` rejects unknown fields and non-loopback values and names the field. Missing: the socket counter.

**SEC-CFG-04 — valid ktav config: successful run up to end-to-end echo** (I2, positive
control)
- Steps: a CI-integration run — a valid ktav 0.9 config with test keys/
  allowlist (ktav 0.9.* syntax, no invented fields), a controlled endpoint and target;
  the client listener actually accepts a local TCP connection; an allowed client sends a
  known payload; the target receives it and returns a response; the client receives the exact
  bytes back.
- Expected: end-to-end payload echo; the parser unit test remains a separate, narrower
  control and does not replace this one — an open socket or a startup log alone is
  insufficient.
- Oracle: exact payload bytes on the target and on the client (echo); a real TCP connection
  on the listener. Stage: CI-integration.
- **Status:** shown on owned fixtures: the composed real-process cases (`tests/identity/process_smoke/composed/`, run by the process-feedback step).

**SEC-CFG-02 — secrets not in logs** (I4)
- Steps: negative runs (SEC-CFG-01, SEC-AUTH-01, SEC-FFI-04) with Debug logging at
  maximum.
- Expected: no seed, no private keys, no hex/base64 fragments of secrets.
- Oracle: grep of CI artifacts for known byte/hex representations of the secret.
  Stage: CI-unit + artifact control.
- **Status:** partly shown. Redaction tests (`redaction_sentinels_in_malformed_and_unknown_input`, `src/config/**`) and `scan_identity_output.py` over test logs. Missing: a run of all negative cases at maximum Debug logging with a search for every secret kind.

**SEC-KEY-01 — atomicity of create_new; loading existing** (I3)
- Steps: (a) create_new when the file exists; (b) two concurrent create_new calls;
  (c) a normal startup with an existing valid key.
- Expected: (a) failure without modifying the file; (b) exactly one success; (c) the key **is
  read and loaded**, the file is not modified — a repeated normal startup is not rejected. A
  failure is required only when attempting to create over an existing file and on concurrent
  creation.
- Oracle: file contents/inode unchanged in (a); result of (b) — one error;
  (c) successful load + no write to the file. Stage: CI-unit.
- **Status:** shown. `create_new_never_overwrites`, `concurrent_create_new_exactly_one_winner`, `two_process_create_new_race_same_fresh_key`.

**SEC-KEY-02 — key file permissions at creation** (I4)
- Steps: key file creation on Unix and Windows; in a test build — a controlled pause
  between open and the first write.
- Expected: Unix — mode 0600 set at creation (O_EXCL with mode / umask) without a
  create→write→chmod window; Windows — an ACL restricting access to the owner, set at creation;
  a read attempt by another unprivileged principal during the pause and after the write is
  denied. Explicitly: absolute protection against root/admin/OS compromise is not promised (§3
  threat-model, out of scope).
- Oracle: stat/ACL immediately after creation; the result of a negative read attempt by another
  principal in a test build. Stage: CI-unit (per-OS job).
- **Status:** shown on Ubuntu (CI step "SEC-KEY-02 unprivileged reader probe"). Partly shown on Windows: `private_dacl_is_installed_before_first_byte`, no read attempt by a second principal. Configuration files rewritten by `config` commands keep their mode on Unix: `an_owner_only_file_stays_owner_only`, `a_group_readable_file_stays_group_readable`.

**SEC-KEY-03 — no secret in Debug** (I4)
- Steps: `format!("{:?}", …)`/Display of all key types in a test.
- Expected: a redacted representation, not secret bytes/hex.
- Oracle: grep of the output for secret representations. Stage: CI-unit.
- **Status:** shown for the identity and address keys. `debug_output_never_contains_seed_hex`, `debug_hides_the_bytes_and_the_exported_text`.

## Concurrency, resources, life cycle

**SEC-CONC-01 — half-close in both directions** (I8)
- Steps: (a) the client sends a request and performs shutdown(write side) — the target receives
  an EOF and continues to send the response; the entire response up to EOF arrives back; (b) a separate
  scenario: the target sends the response/part of the data first and performs shutdown on its
  write side; the client sees EOF on read but **then continues writing** to its own
  TCP direction; the target continues reading and receives all subsequent bytes until the
  client's EOF. Purpose of (b): it catches premature closing of the remaining half of the
  connection upon receiving a FIN from the target side — "the server performed shutdown" by itself is
  insufficient. (c) the client disconnects mid-transfer; (d) server shutdown with active sessions.
- Expected: both directions (client→server half-close and server→client half-close) are
  verified by separate runs; the QUIC FIN is carried correctly in each direction;
  all tasks finish, descriptors are returned, shutdown without hangs.
- Oracle: task/fd counters before and after == baseline; the received EOF and the full
  response/continued writing on the opposite side; a timeout test for "no hangs". Stage: CI-integration.
- **Status:** partly shown. Both half-close directions (`tcp_request_eof_preserves_response_direction_and_exact_bytes`, `target_write_eof_keeps_the_application_write_direction_open`) and cancellation. Missing: task and descriptor counters against a baseline.

**SEC-CONC-02 — stream isolation under reset/timeout** (I8)
- Steps: one QUIC stream of a session receives reset/timeout.
- Expected: neighboring active streams of the same QUIC session keep working and are not
  closed; the failure is isolated to the stream.
- Oracle: data on neighboring streams is delivered after the failure; a log with a failure code
  only for the affected stream. Stage: CI-integration.
- **Status:** partly shown. `reset_one_stream_does_not_abort_the_next_stream`, `handler_panic_fails_one_stream_not_the_session`. Missing: neighbouring streams that are active during a timeout.

**SEC-RES-01 — slow client** (I8)
- Steps: a client reads with artificial delay / does not read at all, several such clients.
- Expected: bounded queues, stage deadline, connection rejection instead of memory growth.
- Oracle: RSS/buffers bounded; new connections receive an explicit rejection, not silence.
  Stage: CI-integration.
- **Status:** partly shown. `slow_reader_is_cut_at_the_read_bound` (control channel). Missing: several slow forwarding readers with an RSS bound.

**SEC-RES-02 — connection/stream storm** (I8)
- Steps: exceeding the connections/streams limit.
- Expected: rejection above the limit; existing sessions unaffected.
- Oracle: admission counters, limit errors in the log. Stage: CI-integration.
- **Status:** partly shown. `the_verdict_follows_the_places_and_the_proof_of_the_source` (total cap verdict), `one_key_holds_at_most_its_session_cap_and_every_release_frees_one_place`, the stream budget gate cases. The endpoint test `silent_initials_hold_half_of_the_places_and_an_allowed_client_connects` shows silent handshakes hold half the pending capacity while no session slots are taken and an allowed client still connects. Missing: descriptor and memory counters under load.

**SEC-RES-03 — slowloris against absolute deadlines** (I8)
- Steps: the client sends one byte before each idle timeout, keeping the
  handshake/frame phase alive.
- Expected: activity does not extend the **absolute** handshake/frame deadline — the connection
  is terminated by the absolute deadline regardless of traffic.
- Oracle: connection lifetime ≤ the absolute deadline; a log with a deadline failure code.
  Explicitly: SEC-RES-01 (a single slowly reading client) does not prove this.
  Stage: CI-integration.
- **Status:** partly shown. `public_native_handshake_deadline_needs_no_inbound_progress`, `setup_deadline_resets_stream_and_returns_client_slot`. Missing: a sender of one byte before each idle timeout.

**SEC-FAIL-01 — relay/Ygg path failure** (I7)
- Steps: injection of Ygg path and relay failure in every phase (before direct, during
  operation), including drops/delays/garbage from the relay.
- Expected: path degradation, bounded retry with backoff, no panic and no memory growth.
- Oracle: attempt log (finite number), resource metrics. Stage: CI-integration.
- **Status:** partly shown. `exhausted_native_budget_keeps_ygg_usable_then_total_outage_is_unavailable`; composed outage cases on owned fixtures (`tests/identity/process_smoke/composed/outage.rs`). Missing: injected delays and garbage from the relay with resource metrics.

## Data path (P03 — blocking experiment)

Common to SEC-PATH-01/02/03: the oracle is a *decoded-frames oracle*: decoded QUIC frames
with unambiguous attribution to the actual egress path/transport (a test-only hook before
encryption with path metadata, or a test-only keylog + capture + provable decoding). Observing
encrypted packets and the STREAM route does not distinguish from CRYPTO/ACK/negotiation and is
not an oracle by itself. Availability of the hook/keylog in the chosen iroh version is a
condition that P03 confirms; its existence is not asserted. Sensitivity calibration is
mandatory: a positive control — an explicitly permitted STREAM through a custom path must be
detected as a violation; a zero result without calibration is not
proof. Each control is run in all three phases (before direct, during direct failure,
after reconnect) and both modes (signal/standby); app-level data undelivery does not
prove absence of STREAM on the wire. With an insufficient oracle, P03 under I5 remains
**not passed** (gate).

**SEC-PATH-01 — relay before direct** (I5)
- Steps: the establishment phase before a direct path appears; pumping application data;
  runs in signal and standby modes.
- Expected: decoded frames on the signaling path — signaling only (candidates/
  negotiation), zero STREAM; a calibration STREAM on the custom path is detected.
- Oracle: decoded-frames oracle (see above), frames attributed to the egress path. Stage: P03.
- **Status:** partly shown. `signaling_paths_carry_zero_application_frames_during_native_promotion`, `pinned_relay_negotiation_carries_native_payload_with_zero_relay_payload`; calibration `role_frame_oracle_rejects_relay_stream_tx`.

**SEC-PATH-02 — relay during direct failure** (I5)
- Steps: breaking the direct path in an active session (fake injection); runs in signal/standby.
- Expected: the session switches to Ygg standby or tears down; zero STREAM through the relay.
- Oracle: decoded-frames oracle against the actual egress path. Stage: P03.
- **Status:** not shown with the frame oracle. Outage cases (`exhausted_native_budget_keeps_ygg_usable_then_total_outage_is_unavailable`, `a_total_outage_is_unavailable_and_a_recovering_fallback_ends_it`) check where the payload goes, not the frames.

**SEC-PATH-03 — relay after reconnect** (I5)
- Steps: recovery after the break; all reconnect sub-phases; runs in signal/standby.
- Expected: the signaling-only invariant holds in all reconnect sub-phases; Ygg in
  `signal` mode is also signaling only.
- Oracle: decoded-frames oracle. Stage: P03 + NAT rig.
- **Status:** not shown.

## Yggdrasil adapter boundary (native Rust core)

**SEC-FFI-01 — double start and partial startup failure** (I9)
- Steps: a repeated start of the adapter while the core is running (creating
  the core twice); starting several resources where one
  fails midway (adapter validation or supported startup failures;
  `Core::new` returns `Arc<Self>`, not an error result).
- Expected: an explicit error, state not corrupted; partial failure ends with full
  cleanup of already created resources (not a single leak/semi-alive resource).
- Oracle: error code, health afterwards, resource counters == baseline.
  Stage: CI-integration.
- **Status:** not shown for a double start of one adapter and for a partial startup failure.

**SEC-FFI-02 — stop without hangs and shutdown cycles** (I9)
- Steps: `close()` during in-flight async `read_from`/`write_to` (cancellation);
  repeated start/stop cycles; concurrent stop/send/recv; task join and drop
  semantics after cancellation. There is no blocking recv thread anymore, but
  cancellation and drop behavior must be proven, not assumed.
- Expected: cancellation completes, all spawned tasks join, resources are freed;
  cycles are resilient.
- Oracle: task/fd counters before/after; a timeout on join. Stage: CI-integration + adapter rig.
- **Status:** partly shown in `crates/shaar-ygg/`: `close_joins_the_task_releases_waiters_and_is_idempotent`, `cancelled_close_retains_the_join_and_releases_resources_with_live_handles`. Missing: repeated start/stop cycles with counters.

**SEC-FFI-03 — concurrent send/recv and boundary parameters** (I9)
- Steps: parallel send/recv from several tasks; calls with boundary lengths:
  MTU (a valid boundary — must pass), MTU+1 and values causing length
  overflow (negative); zero length — per the adapter/core contract, not universal;
  stale/unknown handle (an adapter handle observed after shutdown/unknown state).
- Expected: the safe API rejects invalid states/sizes **before** the core calls
  (validation at the wrapper level; the wrapper owns buffer range semantics —
  payload maximum is buffer length − 1 per the core contract); no UB/deadlocks.
- Oracle: failure codes at the boundary; a stress loop under debug-assertions with stable
  resource counters (counters/debug asserts do not prove absence of UB — see I9, verification
  levels). Stage: adapter rig.
- **Status:** partly shown. `custom_sender_rejects_invalid_source_segmentation_and_oversize_payload` covers sending, and `oversize_datagrams_of_one_peer_do_not_end_the_endpoint_for_another` receiving. Missing: a concurrent send/receive stress.

**SEC-FFI-04 — panic containment with limitations** (I9)
- Steps: an induced panic in the Rust adapter and wrapper — only where
  `catch_unwind` is actually used at the adapter boundary.
- Expected: the panic is converted into an error at the boundary where `catch_unwind`
  is configured; **abort is not caught magically**; the process may require fail-closed (a documented shutdown
  instead of "always survives") — "the process always survives" is not promised.
  Panics must not leak across spawned tasks silently.
- Oracle: a log with an error code in the `catch_unwind` configuration; abort behavior matches the
  documented fail-closed. Stage: adapter rig.
- **Status:** not shown. No `catch_unwind` case at the adapter boundary was found.

**SEC-FFI-05 — levels of boundary verification** (I9)
- Steps: (a) ownership review of the safe adapter (its crate root forbids
  all unsafe) and SAFETY review of unsafe sites in the separate
  isolated native OS FFI (e.g. the Windows key ACL);
  (b) Miri where it works without executing foreign code; (c) sanitizer runs in CI
  (ASan/UBSan/valgrind, where applicable).
- Expected: no level substitutes another; each one's limitations are recorded:
  (a) covers only reviewed code and is not executed; (b) native Rust core
  interaction is not inherently excluded from Miri: unsupported OS/runtime
  operations determine the runnable subset; (c) platform/tool limitations
  are documented.
- Oracle: each level's reports in CI/rig artifacts. Stage: P01/P07 review + CI.
- **Status:** partly shown. FFI unit tests in `crates/shaar-platform`: ACL (`private_dacl_is_installed_before_first_byte`), file dialog (`a_multithreaded_thread_is_refused_and_left_as_it_was`), trace (`parse_control_extracts_offender`). Not shown: a recorded ownership review, Miri, sanitizer runs.

## Supply chain and CI (P02+)

The Yggdrasil core is integrated with the registry `salsa20` crate; the upstream SIMD fork
is not used. A security review of that crate as resolved is not recorded. See
[the source record](rust-ygg.md).

**SEC-SUP-01 — dependencies: pinning/origin/licenses** (I10)
- Steps: independent verification of the lock file, sources (registry/git URL/rev), and licenses
  against the allowlist.
- Expected: everything pinned and compliant with the list; any divergence — build failure.
- Oracle: verification report in CI artifacts. Explicitly: pin ≠ security proof — pinning narrows
  the surface, it does not replace verification. Stage: CI (P02+).
- **Status:** partly shown. `--locked` builds, the advisory and licence actions (`.github/actions/dependency-advisories`, `.github/actions/dependency-license`), the notice guards. Missing: a provenance review of every dependency.

**SEC-SUP-02 — minimal workflow permissions** (I10)
- Steps: YAML verification of all workflow files: top-level `permissions: { contents: read }`,
  privilege elevation only where necessary; actions without excessive permissions.
- Expected: all files comply; otherwise — CI failure.
- Oracle: linter/verification result in CI. Stage: CI (P02+).
- **Status:** partly shown. Every workflow file declares `contents: read` and pins actions by commit (read from the files); `.github/ci/test_run.py` asserts it for the workflow it reads. Missing: one check over all workflow files.

**SEC-SUP-03 — secret/cache boundary and fork PRs** (I10)
- Steps: workflow inspection: no secret env in build/cache-producing steps;
  trust boundaries for fork PRs (secrets/environment unavailable to fork runs).
- Expected: no cache-producing step receives secret env; fork PRs have no access
  to secrets.
- Oracle: static verification of workflow files in CI; report in artifacts.
  Stage: CI (P02+).
- **Status:** partly shown. No workflow uses repository secrets (read from the files); the public-smoke contract test (`.github/probes/public-smoke/tests/test_contract.py`) forbids them in its workflow. Missing: one check over all workflow files.

## Loopback invariants

**SEC-LOOP-01 — non-local target** (I2, I1)
- Steps: a config with a target outside 127.0.0.1.
- Expected: validation failure before networking.
- Oracle: failure log before sockets. Stage: CI-unit.
- **Status:** shown for the validation error (`tests/config.rs`, `NotLoopback`). The socket oracle is not observed.

**SEC-LOOP-02 — non-local client listener** (I2)
- Steps: a config with a listen address not on loopback.
- Expected: validation failure before networking.
- Oracle: failure log before sockets. Stage: CI-unit.
- **Status:** shown for the validation message (`src/config/network/guide_examples_tests.rs`, `listen` `NotLoopback`). The socket oracle is not observed.

## Carrier destination-role integration (P08)

The carrier owns an `Admission`; its `Owner` is the authoritative destination-role ledger. Application identities come from the allowlist, infrastructure identities from discovery seeds, and explicit-relay endpoints are granted only through its policy API. A native-root witness vetoes unauthorized roots before publication. A child lease governs relay operations; incoming leases remain through terminal state and destroy. Gate's precharged 20-record budget is a separate bounded operation-record budget; the registry's eight-slot budget includes retained child charges. Weak captures and `Notify`-based joining bound task ownership. Private-DNS coverage uses an exact test-only fixture policy; it does not broaden production permission.

Core inventory executed on Linux and Windows in CI `40419550915` (`dc5119c`): `destination_roles_` selects 15 registry cases; `destination_guard_` selects 22 guard cases (including six root-pinning cases). `carrier_destination_` selects 33 cases: 12 in `carrier/driver/roles_gate_tests.rs`, seven in `carrier/driver/admission_tests.rs`, seven in `carrier/driver/roles_tests.rs`, three in `carrier/driver/relay_roles_tests.rs`, and four in `carrier/driver/relay_retention_tests.rs` (paths relative to `crates/shaar-p2p/src/`). The relay-role cases are reconstructed from the prior contract after being destructively overwritten; they are not verbatim originals and add no new proof claims. The new hostile-HOP case sends a real RESERVE request and actual HOP bytes; its valid control verifies lease installation and reservation permit. For hostile omission of expiry, it inspects the typed `InvalidReservationExpiration` on the terminal Swarm event, revokes the Reserve gate slot, then dispatches that event and checks the oneshot receives the typed error. This owning-layer forwarding case passed in that CI. Crucially, the typed terminal Swarm event is intercepted before gate revocation; the test does not demonstrate a typed error queued inside the listener across revocation. The separate established-deadline and listener-queued typed-error proofs are recorded below. The two retention additions are actual Swarm lifecycle regressions using production `Core::ReleaseRelay` and `Reserve`: same-generation veto and a successor generation with a different snapshot/control. They verify that the original pending reserve returns typed `io::ErrorKind::Interrupted` before teardown, then dispatch a held old accepted event after the successor. This does not prove preservation of a typed relay-protocol terminal error: local `Interrupted` stop is not a wire error. The retained cap keeps the joined release Pending until the final Drop. The expiry microtest captures the cap but exercises a Gate admission helper, not the library-private bind/live path. A supplemental source-authored Carrier protocol fixture now uses an identity-bound pre-inner-poll barrier in a copied relay and injects its scenario into a copied Carrier driver. Its protocol baseline and independently compiled protocol-guard counterfactual passed both OS in CI `40424692230` (`3d86e3a`); independent DATA inspection verified the 370-node Linux and 368-node Windows host closures, witnesses and receipts. The original `.github/scripts/p2p/relay/**` templates remain unchanged. Those core executions alone do not establish the deadline or listener-queue scenarios; their separate proofs below are required. Do not infer untested cases as proven. The existing private DNS/Noise test is migrated in `dns/tests/transport.rs`; its `owned_dns_` selector remains 30 and the prepared-DNS `retention_` selector remains 24. The 30 low-level relay operation units and three wire cases plus three counterfactuals do not substitute for those proofs. This inventory does not mark the carrier integration complete.

The supplemental `carrier-wire-proof` runner copies tracked workspace sources and prepared path packages without introducing a package or dependency. Absolute in-repository manifest paths are rebased into the copy and recorded; host-resolved identities, feature unions, non-dev edges and lock bytes must match the product. One selected Carrier scenario runs a real positive RESERVE control and a revoked operation held before its first protocol poll. Generation/control observations identify the actual captured capability, whose retained clone must keep release joining pending until final drop after terminal teardown. A separately compiled counterfactual removes only the protocol poll guard and must fail the named inner-poll assertion after the positive control and barrier entry. Fresh relay/Carrier compiler witnesses and source/lock/run receipts are mandatory. The protocol case and its guard counterfactual have the accepted result above. The current source additionally selects a deadline case that captures real Connect capabilities from HOP events, completes one end-to-end Noise/Swarm connection while withholding a second APP upgrade, and advances the actual Tokio clock past the original admission deadline. It checks the actual private capability liveness wrapper, not a constructed descriptor helper. A third fresh compilation removes only the Carrier admission callback's established-deadline exemption; its named liveness assertion must fail after both captures and the clock-crossing marker. The runner executes both baseline cases separately and preserves the protocol counterfactual. The deadline baseline, its isolated counterfactual and the 17 transformation contract checks passed on both OS in the complete workflow `40436460754` (`b39e1bc`). The negative endpoint completes actual STOP acceptance and reads the first source Noise byte through an owned raw relay client, without answering APP Noise. Independent DATA inspection verified that run's recipes, logs, lock bytes, fresh compiler witnesses, inventories and exact host dependency closures (370 Linux nodes, 368 Windows nodes).

CI `40442772937` (`ae7482f`) completed successfully on Linux and Windows with three independently selected baseline scenarios, three independently compiled counterfactuals and 21 transformation contract checks, including the separate queued-rejection scenario. A listener-only barrier precedes all listener queue/channel reads. A passive handler hook records only a successful send of the original typed reservation error, retaining the actual operation capability and its generation/control identity. The scenario sends HOP bytes with missing expiry, verifies cancellation and exact-generation withdrawal while the listener remains held, then requires concrete `InvalidReservationExpiration` through the real Swarm-to-Core reply path. No reservation or link may be published; terminal teardown and last-capability-drop joining precede socket reuse. A fourth fresh compilation restores premature untyped close before the listener drains its channel; the same scenario must fail at `CARRIER_QUEUED_TYPED_REJECTION_LOST` after the positive, queue-admission and revocation barriers. Protocol and deadline cases remain independently selected. Independent DATA inspection of both OS artifacts confirmed all baseline phase markers and each counterfactual's exact named assertion after its setup barriers. It also verified the 370/368-node host closures, recipe/log/lock hashes, four fresh relay/Carrier compilation witnesses and unchanged 15/22/33 core inventories. The executable hashes are CI witnesses; downloaded executables were not run locally. These bounded owned-fixture results do not establish public Amino reachability or completion of P08 as a whole.

### Accepted infrastructure-control foundation

The current candidate adds deliberate private native dialing of configured seed roots. Construction still does not start bootstrap, public APP commands still reject infrastructure, and Infrastructure identities cannot become Application or ExplicitRelay identities. Exact owner/attempt/root/control provenance governs pending and authenticated callbacks. Four infrastructure charges are separate from the shared eight-pending budget and 32-identity infrastructure partition. Charges survive native completion, connection close and permit destruction independently; final collection also requires the last ordinary context/numeric lease to drop. A single shared notification per authority provides register-before-recheck release joining; this adds one bounded allocation per owner, not per packet.

Core stores the exact key and permit before transport work, schedules absolute pending and closing deadlines, and dispatches infrastructure events before APP/relay route publication. Live controls do not expire at the original dial deadline. Joined shutdown closes authority, retains its owner outside Swarm destruction, joins the executor, reconciles actual native/connection finality, and waits for retained charge release. Foreign wake and destruction occur outside registry guards. The test-only DNS fixture pins one exact staged root to one loopback endpoint; production address scope is unchanged.

Complete Linux and Windows CI [40509392074](https://github.com/PHPCraftdream/shaar-stack/actions/runs/40509392074) at `7acd9b9` passed, including Clippy, ordinary tests and structural checks. Independently inspected job logs confirm 20 registry lifecycle cases, seven Admission callback cases and eight owned DNS/TCP/Noise cases on each OS. The network cases include positive authentication without APP authority, unstaged/unselected roots, wrong Noise identity, unsolicited inbound, timeout/cancellation, retained predecessor/reopen isolation, four live controls, and shutdown waiting for an ordinary Pending lease captured after actual TCP arrival and before Noise completion. Four distinct DNS names make the four-control wire-query assertion independent of same-name request sharing. Numeric infrastructure roots pin the complete selected socket; guard regressions reject alternate IP and port before inner dialing while DNS roots retain allowed public expansion.

Independent DATA validation also confirmed the unchanged 370/368-node host closures, seven recipe hashes, exact inventories, log/lock hashes, three Carrier baseline scenarios, three separately compiled expected failures and four fresh relay/Carrier compilation witnesses. No downloaded executable or project tests were run locally. This accepts the bounded infrastructure-control foundation, not Kademlia/Identify driving, automatic relay selection, SDK discovery configuration, public-network smoke or P08 as a whole.

## Surfaces without a control here

The threat model §3.1 to §3.10 lists router mapping, the birthday trial, name resolution,
pkarr relays and the trace, password-protected files, key rotation, the messenger window,
linkable addresses, Client publication and bounds before authentication. They have tests
beside their code, but no SEC control with an acceptance oracle yet. **Status:** not shown
as controls.

Open review item: whether signatures made with the one device key in the four networks are
separated from each other has NOT been reviewed. It waits for a human cryptography reviewer.

## What requires a real rig and is not covered by unit tests

- **SEC-PATH-01/02/03** — only P03/NAT rig with inspection of the actual network path.
- **SEC-FFI-02/03/04** (parts about real adapter lifecycle and cancellation) — adapter rig.
- **NAT traversal as such** — NAT rig; **real NATs and public infrastructure
  (Amino DHT, Mainline) are verified separately, success is not guaranteed** — connectivity
  is best-effort (§3 threat-model).
- A unit test on a loopback adapter does not prove behavior in a real network: network
  oracles are valid only when observing the real path.

**Forbidden:** an oracle of the form "the code returns success" without external observation; mock-success;
testing one's own constant (e.g., "the validator accepts a string that it itself
considers valid") without negative mutations. A control without a test or CI step stays
"not shown", not "passed".
