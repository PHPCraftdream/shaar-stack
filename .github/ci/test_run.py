"""CI runner contracts; subprocess execution is mocked except the explicit workflow self-test."""

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("selected_runner", Path(__file__).with_name("run.py"))
RUN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUN)


class RunnerTests(unittest.TestCase):
    def test_only_full_windows_receives_the_bounded_graph_capture_job_budget(self):
        workflow = (Path(__file__).resolve().parents[1] / "workflows/ci.yml").read_text(encoding="utf-8")
        job = workflow.split("  checks:\n", 1)[1].split("    steps:\n", 1)[0]
        timeouts = [line.strip() for line in job.splitlines() if line.strip().startswith("timeout-minutes:")]
        self.assertEqual(timeouts, ["timeout-minutes: ${{ fromJSON(needs.plan.outputs.selection).full && matrix.os == 'windows-latest' && 120 || 90 }}"])

    def test_nested_package_runs_by_manifest_path_and_workspace_members_by_name(self):
        nested = RUN.POLICY.target("shaar-ygg-core")
        self.assertEqual(RUN.package_arguments(nested), ["--manifest-path", "crates/shaar-ygg-core/Cargo.toml"])
        self.assertEqual(RUN.package_arguments(RUN.POLICY.target("shaar-p2p")), ["-p", "shaar-p2p"])
        with tempfile.TemporaryDirectory() as directory:
            seen = []
            def record(arguments, log):
                seen.append(arguments)
                log.write_text("ok\n", encoding="utf-8")
                return "ok\n", 0
            with patch.object(RUN, "ROOT", Path(directory)), patch.object(RUN, "capture", side_effect=record):
                RUN.lint([nested])
        self.assertEqual(seen, [["cargo", "clippy", "--locked", "--manifest-path",
                                 "crates/shaar-ygg-core/Cargo.toml", "--lib", "--", "-D", "warnings"]])

    def test_member_lint_covers_all_targets_once_per_package(self):
        with tempfile.TemporaryDirectory() as directory:
            seen = []
            def record(arguments, log):
                seen.append(arguments)
                return "ok\n", 0
            with patch.object(RUN, "ROOT", Path(directory)), patch.object(RUN, "capture", side_effect=record):
                RUN.lint([RUN.POLICY.target("shaar", ("network::",)), RUN.POLICY.target("shaar", ("startup::",))])
        self.assertEqual(seen, [["cargo", "clippy", "--locked", "-p", "shaar", "--all-targets",
                                 "--", "-D", "warnings"]])

    def test_a_broken_later_target_fails_before_any_case_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = []
            def build(arguments, log, stderr=None):
                calls.append(arguments)
                return ("", 101) if len(calls) == 2 else ("built", 0)
            first = RUN.POLICY.target("shaar-p2p")
            with patch.object(RUN, "ROOT", root), patch.object(RUN, "capture", side_effect=build), \
                 patch.object(RUN, "executable", return_value=root / "target/binary"):
                with self.assertRaisesRegex(ValueError, "compilation failed: shaar-ygg lib shaar_ygg: 101"):
                    RUN.tests([first, RUN.POLICY.target("shaar-ygg")])
            self.assertEqual(len(calls), 2)
            self.assertTrue(all("--no-run" in arguments for arguments in calls))

    def test_failed_lint_retains_an_artifact_without_running_test_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def failed(arguments, log):
                self.assertEqual(arguments[:2], ["cargo", "clippy"])
                log.write_text("selected lint failure\n", encoding="utf-8")
                return "selected lint failure\n", 1
            with patch.object(RUN, "ROOT", root), patch.object(RUN, "capture", side_effect=failed):
                with self.assertRaisesRegex(ValueError, "lint failed: 1"):
                    RUN.lint([RUN.POLICY.target("shaar-p2p")])
            self.assertEqual((root / "target/ci-selected/0.lint.log").read_text(), "selected lint failure\n")

    def test_failed_cases_preserve_cargo_status_without_parsing_failure_prose(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            outputs = [("build", 0), ("chosen: test\n", 0), ("", 0), ("failure prose", 101)]
            with patch.object(RUN, "ROOT", root), \
                 patch.object(RUN, "capture", side_effect=outputs), \
                 patch.object(RUN, "executable", return_value=root / "target/binary"), \
                 patch.object(RUN.VERIFY, "cargo_execution", side_effect=AssertionError("failed output parsed")):
                with self.assertRaisesRegex(ValueError, "Cargo exit code: 101"):
                    RUN.tests([RUN.POLICY.target("shaar-p2p")])
            receipt = json.loads((root / "target/ci-selected/receipt.json").read_text())
            self.assertEqual(receipt[0]["exit_code"], 101)
            self.assertEqual(receipt[0]["unverified_batch"], ["chosen"])
            self.assertEqual(receipt[0]["verified_passed"], [])

    def test_overlapping_filters_execute_each_selected_case_once(self):
        listing = "roles::a: test\nroles::b: test\nother::c: test\nroles::ignored: test\n"
        selected, ignored = RUN.selected_cases(listing, "roles::ignored: test\n", ["roles::", "roles::a"])
        self.assertEqual(selected, ["roles::a", "roles::b"])
        self.assertEqual(ignored, ["roles::ignored"])

    def test_no_matching_runnable_cases_is_not_success(self):
        for listing, ignored, filters in (("other: test\n", "", ["missing"]),
                                          ("ignored: test\n", "ignored: test\n", [""]),
                                          ("", "", [""])):
            with self.assertRaises(ValueError):
                RUN.selected_cases(listing, ignored, filters)

    def test_duplicate_malformed_or_inconsistent_inventory_fails(self):
        for listing, ignored in (("a: test\na: test\n", ""), ("broken", ""),
                                 ("a: test\n", "b: test\n")):
            with self.assertRaises(ValueError):
                RUN.selected_cases(listing, ignored, [""])

    def test_failed_unexpected_or_ignored_execution_is_rejected(self):
        expected = {"binary": "chosen: test\n"}
        for name, state, status in (("chosen", "FAILED", 1), ("other", "ok", 0), ("chosen", "ignored", 0)):
            output = f"running 1 test\ntest {name} ... {state}\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
            with self.assertRaises(ValueError):
                RUN.VERIFY.verify(expected, {"binary": (output, status)}, "")

    def test_slow_progress_requires_selected_unfinished_identity_and_terminal_success(self):
        listing = {"selected": "fast: test\nslow: test\n"}
        notice = "test slow has been running for over 60 seconds\n"
        prefix = "running 2 tests\ntest fast ... ok\n"
        terminal = "test slow ... ok\n"
        summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 134.06s\n"
        output = prefix + notice + terminal + summary
        for text in (output, output.replace("\n", "\r\n"),
                     output.replace("test slow ... ok", "test slow - should panic ... ok")):
            execution = RUN.VERIFY.cargo_execution(text)
            self.assertEqual(RUN.VERIFY.verify(listing, {"selected": (execution, 0)}, ""), 2)
        invalid = (
            prefix + notice + summary,
            prefix + notice.replace("test slow ", "test other ") + terminal + summary,
            prefix + notice + notice + terminal + summary,
            prefix + terminal + notice + summary,
            prefix + terminal + summary + notice,
            prefix + notice.replace("over 60", "over 61") + terminal + summary,
            prefix + notice.replace("has been", "has  been") + terminal + summary,
            prefix + notice + terminal.replace("... ok", "... FAILED") + summary,
            prefix + notice + terminal.replace("... ok", "... ignored") + summary,
            output.replace("2 passed", "1 passed"),
            output + summary,
        )
        for text in invalid:
            with self.subTest(output=text), self.assertRaises(ValueError):
                RUN.VERIFY.verify(listing, {"selected": (text, 0)}, "")
        with self.assertRaises(ValueError):
            RUN.VERIFY.verify(listing, {"selected": (output, 101)}, "")

    def test_verifier_accepts_exact_should_panic_events_and_rejects_near_misses(self):
        ordinary = "network::admission::negotiation_frames::role_frame_oracle_accepts_control_only_stats"
        datagram = "network::admission::negotiation_frames::role_frame_oracle_rejects_relay_datagram_rx"
        stream = "network::admission::negotiation_frames::role_frame_oracle_rejects_relay_stream_tx"
        names = (ordinary, datagram, stream)
        listing = "".join(name + ": test\n" for name in names)
        events = (f"test {ordinary} ... ok", f"test {datagram} - should panic ... ok",
                  f"test {stream} - should panic ... ok")

        def transcript(lines):
            return ("running 3 tests\n\n" + "\n".join(lines) + "\n\n"
                    "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; "
                    "0 filtered out; finished in 0.01s\n")

        def verify_output(output, status=0):
            execution = RUN.VERIFY.cargo_execution("   Compiling fixture\n" + output)
            return RUN.VERIFY.verify({"selected": listing}, {"selected": (execution, status)}, "")

        for newline in ("\n", "\r\n"):
            output = transcript(events).replace("\n", newline)
            with self.subTest(newline=repr(newline)):
                self.assertEqual(verify_output(output), 3)

        # The owned-DNS CLI selector remains the default; empty selection is explicit.
        owned = "dns::tests::owned_dns_alpha: test\n"
        self.assertEqual(RUN.VERIFY.parse_listing(owned), ("dns::tests::owned_dns_alpha",))
        with self.assertRaises(ValueError):
            RUN.VERIFY.parse_listing(ordinary + ": test\n")
        # The verifier's legacy contract permits a missing harness header.
        headerless = "\n".join(transcript(events).splitlines()[2:])
        self.assertEqual(RUN.VERIFY.verify({"selected": listing}, {"selected": (headerless, 0)}, ""), 3)

        datagram_event = events[1]
        malformed_events = (
            ("marked failed", (events[0], datagram_event.replace(" ... ok", " ... FAILED"), events[2])),
            ("ordinary failed", (events[0].replace(" ... ok", " ... FAILED"), events[1], events[2])),
            ("marked ignored", (events[0], datagram_event.replace(" ... ok", " ... ignored"), events[2])),
            ("ordinary ignored", (events[0].replace(" ... ok", " ... ignored"), events[1], events[2])),
            ("missing event", (events[0], events[2])),
            ("duplicate event", (*events, datagram_event)),
            ("unexpected event", (events[0], events[1], events[2].replace(stream, "network::admission::unexpected"))),
            ("mixed-marker duplicate", (*events, f"test {datagram} ... ok")),
            ("double space before marker", (events[0], datagram_event.replace(" - should", "  - should"), events[2])),
            ("double space after marker", (events[0], datagram_event.replace("should panic", "should  panic"), events[2])),
            ("missing marker separator", (events[0], datagram_event.replace("panic ...", "panic..."), events[2])),
            ("wrong marker text", (events[0], datagram_event.replace("should panic", "should fail"), events[2])),
            ("repeated marker", (events[0], datagram_event.replace(" ... ok", " - should panic ... ok"), events[2])),
            ("tab marker spacing", (events[0], datagram_event.replace(" - should", "\t- should"), events[2])),
            ("extra event suffix", (events[0], datagram_event + " extra", events[2])),
            ("extra output", events + ("unexpected output",)),
        )
        for label, bad_events in malformed_events:
            with self.subTest(case=label), self.assertRaises(ValueError):
                verify_output(transcript(bad_events))

        for label, output in (
            ("wrong header count", transcript(events).replace("running 3 tests", "running 4 tests")),
            ("wrong passed count", transcript(events).replace("3 passed", "2 passed")),
            ("wrong failed count", transcript(events).replace("0 failed", "1 failed")),
            ("wrong ignored count", transcript(events).replace("0 ignored", "1 ignored")),
            ("wrong measured count", transcript(events).replace("0 measured", "1 measured")),
            ("duplicate header", transcript(events).replace("running 3 tests\n", "running 3 tests\nrunning 3 tests\n")),
            ("extra result", transcript(events) + "test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"),
            ("suffix after result", transcript(events) + "extra output\n"),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                verify_output(output)
        with self.assertRaises(ValueError):
            verify_output(transcript(events), status=7)

    def test_command_batches_are_bounded_and_preserve_exact_inventory(self):
        names = [f"module::case_{index}" for index in range(20)]
        batches = list(RUN.batches(names, limit=50))
        self.assertEqual([name for batch in batches for name in batch], names)
        self.assertTrue(all(sum(len(name) + 1 for name in batch) <= 50 for batch in batches))
        with self.assertRaises(ValueError):
            list(RUN.batches(["x" * 51], limit=50))

    def test_isolated_cases_run_alone_after_the_ordinary_batches(self):
        alone = sorted(RUN.POLICY.ISOLATED_CASES)[0]
        names = ["a::one", alone, "b::two"]
        self.assertEqual(list(RUN.planned_batches(names)), [(["a::one", "b::two"], False), ([alone], True)])
        self.assertEqual(list(RUN.planned_batches(["a::one"])), [(["a::one"], False)])
        self.assertEqual(list(RUN.planned_batches([alone])), [([alone], True)])
        self.assertEqual(list(RUN.planned_batches([])), [])

    def test_every_isolated_case_names_a_real_test_function(self):
        root = Path(__file__).resolve().parents[2]
        for name in RUN.POLICY.ISOLATED_CASES:
            module, function = name.rsplit("::", 1)
            self.assertTrue(module.startswith("network::admission::"), name)
            source = (root / "crates/shaar/src/network/admission/tests/negotiation.rs").read_text(encoding="utf-8")
            self.assertIn("async fn " + function + "()", source)

    def test_only_fixed_package_target_and_filter_arguments_are_accepted(self):
        valid = RUN.POLICY.target("shaar-p2p", ("carrier::driver::protocols::",))
        RUN.validate([valid])
        for change in ({"package": "--help"}, {"name": "$(command)"},
                       {"filters": ["; command"]}, {"kind": "--all"}):
            with self.assertRaises(ValueError):
                RUN.validate([{**valid, **change}])
        with self.assertRaises(ValueError):
            RUN.validate([valid, valid])

    def test_identity_scanner_failure_redacts_artifact_before_reporting(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "run.log"
            log.write_text("unsafe fixture output", encoding="utf-8")
            with patch.object(RUN.SCANNER, "read_bounded", return_value=b"unsafe fixture output"), \
                 patch.object(RUN.SCANNER, "scan_bytes", return_value=True):
                with self.assertRaisesRegex(ValueError, "unsafe log redacted"):
                    RUN.safe_text(log)
            self.assertNotIn("unsafe fixture output", log.read_text(encoding="utf-8"))

    def test_external_native_witness_requires_exact_registered_source_and_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / "crates/shaar/../../.github/probes/native-graph/fixture/witness.rs"
            binary = root / "target/debug/deps/native_graph_witness-unit"
            spec = RUN.POLICY.target("shaar", kind="test", name="native_graph_witness")
            artifact = {"reason": "compiler-artifact", "profile": {"test": True},
                        "target": {"kind": ["test"], "name": spec["name"], "src_path": str(source)},
                        "executable": str(binary)}
            with patch.object(RUN, "ROOT", root):
                self.assertEqual(RUN.executable(json.dumps(artifact), spec), binary)
                for wrong_source in (root / ".github/probes/other/fixture/witness.rs",
                                     root / "crates/shaar/tests/witness.rs",
                                     root / "outside/witness.rs"):
                    wrong = {**artifact, "target": {**artifact["target"], "src_path": str(wrong_source)}}
                    with self.subTest(source=wrong_source), self.assertRaises(ValueError):
                        RUN.executable(json.dumps(wrong), spec)
                for change in ({"package": "shaar-p2p"}, {"kind": "lib"}, {"name": "other"}):
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        RUN.executable(json.dumps(artifact), {**spec, **change})
                outside = {**artifact, "executable": str(root / "outside/binary")}
                with self.assertRaisesRegex(ValueError, "escaped"):
                    RUN.executable(json.dumps(outside), spec)
                second = {**artifact, "executable": str(root / "target/debug/deps/other")}
                with self.assertRaisesRegex(ValueError, "exactly one"):
                    RUN.executable(json.dumps(artifact) + "\n" + json.dumps(second), spec)

    def test_build_artifact_is_from_exact_selected_target_and_workspace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "crates/shaar-p2p/src/lib.rs"
            binary = root / "target/debug/deps/shaar_p2p-unit"
            artifact = {"reason": "compiler-artifact", "profile": {"test": True},
                        "target": {"kind": ["lib"], "name": "shaar_p2p", "src_path": str(source)},
                        "executable": str(binary)}
            spec = RUN.POLICY.target("shaar-p2p")
            with patch.object(RUN, "ROOT", root):
                self.assertEqual(RUN.executable(json.dumps(artifact), spec), binary.resolve())
                artifact["executable"] = str(root / "outside/binary")
                with self.assertRaises(ValueError):
                    RUN.executable(json.dumps(artifact), spec)
                with self.assertRaises(ValueError):
                    RUN.executable("", spec)


class ProcessFeedbackTests(unittest.TestCase):
    def test_process_inventory_requires_exactly_the_reviewed_ignored_cases(self):
        listing = "".join(name + ": test\n" for name in RUN.PROCESS_CASES)
        self.assertEqual(len(RUN.PROCESS_CASES), 13)
        self.assertEqual(RUN.process_inventory(listing, listing), list(RUN.PROCESS_CASES))
        for ordinary, ignored in (("", ""), (listing, ""),
                                  (listing + "process_smoke::real_extra: test\n", listing),
                                  (listing + "process_smoke::composed::real_extra: test\n", listing),
                                  (listing, listing + "missing: test\n"),
                                  (listing + listing, listing)):
            with self.subTest(ordinary=ordinary, ignored=ignored), self.assertRaises(ValueError):
                RUN.process_inventory(ordinary, ignored)

    def test_product_binaries_require_exact_source_profile_and_target_directory(self):
        for name, source in (("shaar-server", "crates/shaar-server/src/main.rs"),
                             ("shaar", "crates/shaar-server/src/cli/shaar.rs")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                binary = root / ("target/debug/" + name)
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b"compiled fixture")
                artifact = {"reason": "compiler-artifact", "profile": {"test": False},
                            "target": {"kind": ["bin"], "name": name,
                                       "src_path": str(root / source)}, "executable": str(binary)}
                arguments = (("shaar-server", None) if name == "shaar-server" else ("shaar", "crates/shaar-server/src/cli/shaar.rs"))
                with patch.object(RUN, "ROOT", root):
                    self.assertEqual(RUN.product_executable(json.dumps(artifact), *arguments), binary)
                    for changed in ({"profile": {"test": True}}, {"executable": str(root / ("outside/" + name))},
                                    {"executable": str(root / "target/missing")},
                                    {"target": {**artifact["target"], "src_path": str(root / "other/main.rs")}}):
                        with self.subTest(changed=changed), self.assertRaises(ValueError):
                            RUN.product_executable(json.dumps({**artifact, **changed}), *arguments)
                    with self.assertRaises(ValueError):
                        RUN.product_executable("", "shaar-client" if name == "shaar-server" else name)
                    with self.assertRaises(ValueError):
                        RUN.product_executable(json.dumps(artifact), "unknown")
                    second = root / ("target/other-" + name)
                    second.write_bytes(b"second fixture")
                    with self.assertRaises(ValueError):
                        RUN.product_executable(json.dumps(artifact) + "\n" +
                                               json.dumps({**artifact, "executable": str(second)}), *arguments)

    def test_process_receipt_preserves_exact_success_or_first_failure(self):
        text = ("running 1 test\ntest {} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; "
                "0 measured; 0 filtered out; finished in 0.01s\n")
        for phase in ("legacy", "unified", "success"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                paths = {name: root / ("target/" + name) for name in ("shaar-server", "shaar-client", "shaar")}
                for path in paths.values():
                    path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(path.name.encode())
                environments = {"legacy": {"SHAAR_SERVER_EXE": str(paths["shaar-server"]),
                                           "SHAAR_CLIENT_EXE": str(paths["shaar-client"]),
                                           "SHAAR_SERVER_PREFIX": "", "SHAAR_CLIENT_PREFIX": ""},
                                "unified": {"SHAAR_SERVER_EXE": str(paths["shaar"]), "SHAAR_CLIENT_EXE": str(paths["shaar"]),
                                            "SHAAR_SERVER_PREFIX": "server", "SHAAR_CLIENT_PREFIX": "client"}}
                listing = "".join(name + ": test\n" for name in RUN.PROCESS_CASES)
                # captures: 0..3 builds/listings, 4..16 legacy cases, 17 unified product build, 18..30 unified cases.
                outputs = [("products", 0), ("tests", 0), (listing, 0), (listing, 0)]
                cases = [(label, case) for label in ("legacy", "unified") for case in RUN.PROCESS_CASES]
                for label, case in cases[:13] + [("unified", None)] + cases[13:]:
                    failing = label == phase and case == RUN.PROCESS_CASES[0]
                    outputs.append((("unified", 0) if case is None else
                                    ("failed batch" if failing else text.format(case), 101 if failing else 0)))
                seen = []
                def capture(arguments, log, *, stderr=None, extra_env=None):
                    seen.append((arguments, extra_env))
                    written, code = outputs[len(seen) - 1]
                    log.write_text(written, encoding="utf-8")
                    if stderr:
                        stderr.write_text("shaar-client: child diagnostic\n" if extra_env else "", encoding="utf-8")  # noqa: E501
                    self.assertFalse(extra_env and stderr is None, "child stderr must not enter the harness transcript")
                    return written, code
                with patch.object(RUN, "ROOT", root), \
                     patch.object(RUN, "capture", side_effect=capture), \
                     patch.object(RUN, "product_executable", side_effect=lambda _, name, source=None: paths[name]), \
                     patch.object(RUN, "executable", return_value=root / "target/identity"), \
                     patch.object(RUN.subprocess, "check_output", return_value="a" * 40):
                    if phase == "success":
                        RUN.process_feedback()
                    else:
                        with self.assertRaisesRegex(ValueError, phase + " process case failed; Cargo exit code: 101"): RUN.process_feedback()
                expected_calls = {"legacy": 5, "unified": 19, "success": 31}[phase]
                receipt = json.loads((root / "target/ci-process/receipt.json").read_text(encoding="utf-8"))
                self.assertEqual((receipt["head"], sorted(receipt["products"]), receipt["selected"]),
                                 ("a" * 40, ["shaar-client", "shaar-server"], list(RUN.PROCESS_CASES)))
                if phase == "success":
                    self.assertEqual((receipt["status"], "unverified_run" in receipt, sorted(receipt["runs"])), ("passed", False, ["legacy", "unified"]))
                    for completed in receipt["runs"].values():
                        self.assertEqual((completed["status"], completed["verified_passed"]), ("passed", list(RUN.PROCESS_CASES)))
                    self.assertEqual(receipt["unified_products"]["shaar"],
                                     {"executable": str(paths["shaar"]), "sha256": hashlib.sha256(b"shaar").hexdigest(),
                                      "bytes": len(b"shaar"), "source_path": "crates/shaar-server/src/cli/shaar.rs",
                                      "features": ["unified"], "profile_test": False})
                else:
                    failing_run = receipt["runs"][phase]
                    self.assertEqual((receipt["unverified_run"], failing_run["status"], failing_run["exit_code"], failing_run["unverified_case"],
                                      failing_run["verified_passed"], len(seen)), (phase, "failed", 101, RUN.PROCESS_CASES[0], [], expected_calls))
                    self.assertEqual(failing_run["prefixes"], {key: value for key, value in environments[phase].items() if "PREFIX" in key})
                    keys = ["head", "products", "runs", "scope", "selected", "unverified_run"]
                    self.assertEqual(sorted(receipt), sorted(keys + ([] if phase == "legacy" else ["unified_products"])))
                    if phase == "unified":
                        legacy = receipt["runs"]["legacy"]
                        self.assertEqual((legacy["prefixes"], legacy["verified_passed"], legacy["status"]),
                                         ({"SHAAR_SERVER_PREFIX": "", "SHAAR_CLIENT_PREFIX": ""}, list(RUN.PROCESS_CASES), "passed"))
                        self.assertEqual(receipt["unified_products"]["shaar"]["source_path"],
                                         "crates/shaar-server/src/cli/shaar.rs")
                for offset, (arguments, environment) in enumerate(seen[4:]):
                    if offset == 13:
                        self.assertEqual(arguments, ["cargo", "build", "--locked", "-p", "shaar-server", "--features", "unified", "--bin", "shaar", "--message-format=json"])
                        self.assertIsNone(environment)
                        continue
                    label, case = (("legacy", RUN.PROCESS_CASES[offset]) if offset < 13 else ("unified", RUN.PROCESS_CASES[offset - 14]))
                    self.assertEqual(arguments[:7], ["cargo", "test", "--locked", "-p", "shaar", "--test", "identity"]); self.assertEqual(arguments[-6:], ["--", "--ignored", "--exact", "--color", "never", case])
                    self.assertEqual(environment, environments[label])

    def test_child_stderr_is_preserved_separately_without_weakening_the_verifier(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stdout = root / "run.log"
            stderr = root / "run.stderr.log"
            case = RUN.PROCESS_CASES[0]
            transcript = (f"running 1 test\ntest {case} ... ok\n"
                          "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
                          "0 filtered out; finished in 0.01s\n")
            diagnostics = "shaar-client: child diagnostic\ntest forged ... FAILED\n"
            def command(arguments, **kwargs):
                self.assertIsNot(kwargs["stdout"], kwargs["stderr"])
                kwargs["stdout"].write(transcript.encode())
                kwargs["stderr"].write(diagnostics.encode())
                return RUN.subprocess.CompletedProcess(arguments, 0)
            with patch.object(RUN, "ROOT", root), patch.object(RUN.subprocess, "run", side_effect=command):
                text, status = RUN.capture(["fixture"], stdout, stderr=stderr)
            self.assertEqual(stderr.read_text(encoding="utf-8"), diagnostics)
            self.assertEqual(text, transcript)
            expected = {"process": case + ": test\n"}
            self.assertEqual(RUN.VERIFY.verify(expected, {"process": (RUN.VERIFY.cargo_execution(text), status)}, ""), 1)
            mixed = transcript.replace("running 1 test\n", "running 1 test\n" + diagnostics)
            with self.assertRaises(ValueError):
                RUN.VERIFY.verify(expected, {"process": (RUN.VERIFY.cargo_execution(mixed), 0)}, "")

    def test_nested_identity_fixture_changes_select_only_the_identity_integration_target(self):
        selected = RUN.POLICY.select(["crates/shaar/tests/identity/process_smoke/composed.rs"])
        self.assertEqual(selected["targets"], [RUN.POLICY.target("shaar", kind="test", name="identity")])
        self.assertFalse(selected["selection"]["full"])
        with self.assertRaises(ValueError):
            RUN.POLICY.select(["crates/shaar/tests/unknown/support.rs"])

    def test_role_library_and_wrapper_sources_select_the_lib_unit_test_target(self):
        lib_only = (("shaar-client", "shaar_client", "crates/shaar-client/src/cli/lib.rs"), ("shaar-server", "shaar_server", "crates/shaar-server/src/main.rs"), ("shaar-client", "shaar_client", "crates/shaar-client/src/main.rs"))
        for package, name, source in lib_only:
            with self.subTest(source=source):
                selected = RUN.POLICY.select([source])
                self.assertEqual(selected["targets"], [{"package": package, "kind": "lib", "name": name, "filters": [""]}])
                self.assertTrue(selected["selection"]["rust"])
                self.assertIn("package:" + package, selected["suites"])
        selected = RUN.POLICY.select(["crates/shaar-server/src/cli/lib.rs"])
        self.assertCountEqual(selected["targets"], [RUN.POLICY.target("shaar-server"), RUN.POLICY.target("shaar-server", kind="bin", name="shaar", features=("unified",))])
        self.assertIn("bin:shaar", selected["suites"])

    def test_guide_examples_select_only_the_tests_that_parse_them(self):
        cases = {
            "docs/guide/examples/server-direct.ktav": [RUN.POLICY.target("shaar", ("config::",))],
            "docs/guide/examples/client-composed.ktav": [RUN.POLICY.target("shaar", ("config::",))],
            "docs/guide/examples/allowlist.txt": [RUN.POLICY.target("shaar-server", ("tests::allowlist::",))],
            "docs/guide/examples/keygen.rs": [RUN.POLICY.target("shaar", kind="test", name="sdk_network")],
        }
        for path, targets in cases.items():
            with self.subTest(path=path):
                selected = RUN.POLICY.select([path])
                self.assertEqual(selected["targets"], targets)
                self.assertFalse(selected["selection"]["full"])
        with self.assertRaises(ValueError):
            RUN.POLICY.select(["docs/guide/examples/unowned.bin"])

    def test_existing_feedback_workflow_is_owned_narrow_and_never_resolves_locks(self):
        selected = RUN.POLICY.select([".github/workflows/sdk-lock.yml"])
        self.assertTrue(selected["selection"]["ci_policy"])
        self.assertFalse(selected["selection"]["rust"])
        workflow = (Path(__file__).resolve().parents[1] / "workflows/sdk-lock.yml").read_text(encoding="utf-8")
        resolve, rest = workflow.split("  direct-feedback:\n", 1)
        feedback, _ = rest.split("  controlled-network-tools:\n", 1)
        self.assertIn("if: ${{ !inputs.direct_feedback && !inputs.controlled_network_preflight && !inputs.controlled_network_matrix && !inputs.resource_measurement && !inputs.public_smoke }}", resolve)
        self.assertIn("cargo generate-lockfile", resolve)
        self.assertIn("if: ${{ inputs.direct_feedback && !inputs.controlled_network_preflight && !inputs.controlled_network_matrix && !inputs.public_smoke }}", feedback)
        self.assertIn("uses: ./.github/actions/prepare-sources", feedback)
        self.assertIn('resolve_only: "false"', feedback)
        self.assertIn("cargo fmt --manifest-path crates/shaar-ygg-core/Cargo.toml -- --check", feedback)
        self.assertIn("python -I .github/ci/run.py process-feedback", feedback)
        self.assertNotIn("cargo generate-lockfile", feedback)
        self.assertNotIn("cargo fmt --all", feedback)
        self.assertNotIn("cargo test -p", feedback)


class ResourceBudgetTests(unittest.TestCase):
    def test_report_requires_rows_and_every_budget_to_pass(self):
        good = json.dumps({"rows": [{"name": "a", "ok": True}, {"name": "b", "ok": True}]})
        self.assertEqual(RUN.check_resource_report(good), 2)
        for report in ({"rows": []}, {}, {"rows": [{"name": "a", "ok": True}, {"name": "b", "ok": False}]},
                       {"rows": [{"name": "a"}]}):
            with self.subTest(report=report), self.assertRaises(ValueError):
                RUN.check_resource_report(json.dumps(report))

    def test_measurement_cases_are_ignored_by_the_process_inventory(self):
        for case in RUN.RESOURCE_CASES:
            self.assertFalse(case.rsplit("::", 1)[-1].startswith("real_"))
            self.assertNotIn(case, RUN.PROCESS_CASES)

    def test_measurement_mode_is_default_off_exclusive_and_loopback_only(self):
        workflow = (Path(__file__).resolve().parents[1] / "workflows/sdk-lock.yml").read_text(encoding="utf-8")
        header = workflow.split("\njobs:\n", 1)[0]
        block = header.split("      resource_measurement:\n", 1)[1].split("\n\npermissions:", 1)[0]
        self.assertIn("        type: boolean\n", block + "\n")
        self.assertIn("        default: false", block)
        job = workflow.split("\n  resource-budget:\n", 1)[1]
        gate = next(line for line in job.splitlines() if line.startswith("    if:"))
        for term in ("inputs.resource_measurement", "!inputs.direct_feedback",
                     "!inputs.controlled_network_preflight", "!inputs.controlled_network_matrix"):
            self.assertIn(term, gate)
        self.assertIn("runs-on: ubuntu-latest", job)
        self.assertIn("ref: ${{ inputs.source_revision }}", job)
        self.assertIn("timeout-minutes: 16", job)
        self.assertIn("run.py resource-build", job)
        self.assertIn("run.py resource-run", job)
        for forbidden in ("sudo", "continue-on-error", "curl ", "ip netns"):
            self.assertNotIn(forbidden, job)


class PlatformBuildTests(unittest.TestCase):
    def test_unreviewed_or_missing_target_fails_before_any_cargo_invocation(self):
        seen = []

        def record(arguments, log, *, stderr=None, extra_env=None):
            seen.append(list(arguments))
            log.write_text("", encoding="utf-8")
            return "", 0

        with patch.object(RUN, "capture", side_effect=record):
            for target in ("x86_64-pc-linux-gnu", "aarch64-linux-android; rm -rf /", ""):
                with self.subTest(target=target), self.assertRaisesRegex(ValueError, "not reviewed"):
                    RUN.platform_build(target)
            self.assertEqual(seen, [])
        with patch.object(RUN.sys, "argv", ["run.py", "platform-build"]):
            with self.assertRaisesRegex(ValueError, "target argument"):
                RUN.main()

    def test_platform_build_stages_products_and_records_a_build_only_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            binaries = {}
            for name in ("shaar-server", "shaar-client"):
                binary = root / "target/x86_64-unknown-linux-gnu/release" / name
                binary.parent.mkdir(parents=True, exist_ok=True)
                binary.write_bytes(name.encode())
                binaries[name] = binary
            payload = [
                {"reason": "compiler-artifact", "features": ["default"],
                 "profile": {"test": False}, "target": {"kind": ["lib"], "name": "iroh"}},
                {"reason": "build-script-executed"},
                {"reason": "compiler-artifact", "profile": {"test": False},
                 "target": {"kind": ["bin"], "name": "shaar-server",
                            "src_path": str(root / "crates/shaar-server/src/main.rs")},
                 "executable": str(binaries["shaar-server"])},
                {"reason": "compiler-artifact", "profile": {"test": False},
                 "target": {"kind": ["bin"], "name": "shaar-client",
                            "src_path": str(root / "crates/shaar-client/src/main.rs")},
                 "executable": str(binaries["shaar-client"])},
            ]
            text = "\n".join(json.dumps(item) for item in payload) + "\n"
            seen, calls = [], []

            def record(arguments, log, *, stderr=None, extra_env=None):
                seen.append(list(arguments))
                log.write_text(text, encoding="utf-8")
                if stderr:
                    stderr.write_text("cargo stderr diagnostics\n", encoding="utf-8")
                return text, 0

            def command(arguments, **kwargs):
                calls.append(list(arguments))
                self.assertEqual(kwargs, {"cwd": root, "text": True})
                if arguments[0] == "rustc":
                    return "rustc 1.99.1 (fixture 2026-01-01)\nbinary: rustc\n"
                return "c" * 40 + "\n"

            with patch.object(RUN, "ROOT", root), \
                 patch.object(RUN, "capture", side_effect=record), \
                 patch.object(RUN.subprocess, "check_output", side_effect=command), \
                 patch.dict(RUN.os.environ, {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "clang-wrapper"}):
                RUN.platform_build("x86_64-unknown-linux-gnu")
            self.assertEqual(seen, [["cargo", "build", "--release", "--locked", "--target",
                                     "x86_64-unknown-linux-gnu", "-p", "shaar-server",
                                     "-p", "shaar-client", "--message-format=json"]])
            self.assertEqual(calls, [["rustc", "--version", "--verbose"], ["git", "rev-parse", "HEAD"]])
            staged = root / "target/platform-build/x86_64-unknown-linux-gnu"
            for name in ("shaar-server", "shaar-client"):
                self.assertEqual((staged / name).read_bytes(), name.encode())
            manifest = json.loads((staged / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(sorted(manifest), ["cargo_linker", "evidence", "products", "profile",
                                                "source_revision", "target", "toolchain"])
            self.assertEqual(manifest["source_revision"], "c" * 40)
            self.assertEqual(manifest["target"], "x86_64-unknown-linux-gnu")
            self.assertEqual(manifest["profile"], "release")
            self.assertTrue(manifest["toolchain"].startswith("rustc 1.99.1"))
            self.assertEqual(manifest["cargo_linker"], "clang-wrapper")
            self.assertEqual(manifest["evidence"], "build-only")
            self.assertEqual(sorted(manifest["products"]), ["shaar-client", "shaar-server"])
            for name in ("shaar-server", "shaar-client"):
                entry = manifest["products"][name]
                self.assertEqual(entry["executable"], name)
                self.assertEqual(entry["sha256"], hashlib.sha256(name.encode()).hexdigest())
                self.assertEqual(entry["bytes"], len(name))
            self.assertTrue((staged / "products.build.jsonl").is_file())
            self.assertTrue((staged / "products.build.stderr").is_file())

    def test_failed_cargo_native_gate_or_missing_iroh_artifact_fails_the_platform_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()

            def toolchain(arguments, **kwargs):
                return "rustc 1.99.1 (fixture)\n"

            def failed_build(arguments, log, *, stderr=None, extra_env=None):
                log.write_text("error: could not compile workspace\n", encoding="utf-8")
                return "error: could not compile workspace\n", 101

            with patch.object(RUN, "ROOT", root), \
                 patch.object(RUN, "capture", side_effect=failed_build), \
                 patch.object(RUN.subprocess, "check_output", side_effect=toolchain):
                with self.assertRaisesRegex(ValueError, "build failed for aarch64-apple-darwin: 101"):
                    RUN.platform_build("aarch64-apple-darwin")

            def payload_capture(lines):
                def record(arguments, log, *, stderr=None, extra_env=None):
                    text = "\n".join(json.dumps(item) for item in lines) + "\n"
                    log.write_text(text, encoding="utf-8")
                    return text, 0
                return record

            gate = payload_capture([{"reason": "compiler-artifact", "features": ["shaar-native-gate"],
                                     "target": {"name": "iroh"}}])
            without_iroh = payload_capture([{"reason": "compiler-artifact", "profile": {"test": False},
                                             "target": {"kind": ["bin"], "name": "shaar-server"}}])
            for label, fixture in (("gate", gate), ("iroh", without_iroh)):
                with self.subTest(case=label), \
                     patch.object(RUN, "ROOT", root), \
                     patch.object(RUN, "capture", side_effect=fixture), \
                     patch.object(RUN.subprocess, "check_output", side_effect=toolchain), \
                     self.assertRaisesRegex(ValueError, "native packet gate feature OFF"):
                    RUN.platform_build("x86_64-pc-windows-msvc")


class WorkflowStructureTests(unittest.TestCase):
    def test_platform_build_workflow_is_dispatch_only_and_binds_the_five_reviewed_targets(self):
        workflow = (Path(__file__).resolve().parents[1] / "workflows/platform-build.yml").read_text(encoding="utf-8")
        header = workflow.split("\npermissions:", 1)[0]
        self.assertIn("on:\n  workflow_dispatch:", header)
        for forbidden in ("push:", "pull_request:", "schedule:"):
            self.assertNotIn(forbidden, header)
        self.assertIn("permissions:\n  contents: read", workflow)
        self.assertIn("fail-fast: false", workflow)
        self.assertEqual(workflow.count("- target: "), 5)
        for target, runner in (("x86_64-unknown-linux-gnu", "ubuntu-latest"),
                               ("x86_64-pc-windows-msvc", "windows-latest"),
                               ("aarch64-apple-darwin", "macos-latest"),
                               ("x86_64-apple-darwin", "macos-latest"),
                               ("aarch64-linux-android", "ubuntu-latest")):
            self.assertIn("- target: " + target + "\n            os: " + runner, workflow)
        self.assertIn("RUSTUP_TOOLCHAIN: \"1.99.1\"", workflow)
        self.assertIn("uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5", workflow)
        self.assertIn("uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5", workflow)
        self.assertIn("uses: ./.github/actions/prepare-sources", workflow)
        self.assertIn("selection: '{\"relay\": false, \"dns\": false, \"resolver\": false, \"kad\": false}'", workflow)
        self.assertIn("resolve_only: \"false\"", workflow)
        self.assertIn("run: python -I .github/ci/run.py platform-build ${{ matrix.target }}", workflow)
        self.assertIn("uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2", workflow)
        self.assertIn("name: platform-build-${{ matrix.target }}", workflow)
        self.assertIn("retention-days: 7", workflow)
        self.assertIn("if-no-files-found: error", workflow)
        self.assertIn("Build-only evidence: the executables were compiled for this target; "
                      "they were not executed in CI, not packaged, and not verified on any device.", workflow)
        self.assertIn("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=", workflow)
        selected = RUN.POLICY.select([".github/workflows/platform-build.yml"])
        self.assertEqual(selected["suites"], ["ci_policy"])
        self.assertEqual(selected["targets"], [])
        self.assertFalse(selected["selection"]["rust"])
        self.assertFalse(selected["selection"]["product"])
        self.assertFalse(selected["selection"]["full"])

    def test_merged_gate_workflow_keeps_both_jobs_and_the_removed_file_selectable(self):
        workflows = Path(__file__).resolve().parents[1] / "workflows"
        merged = (workflows / "iroh-gate.yml").read_text(encoding="utf-8")
        self.assertIn("name: iroh and noq payload gates", merged)
        self.assertIn("  bridge:\n", merged)
        self.assertIn("  backend:\n", merged)
        self.assertEqual(merged.count("fail-fast: false"), 2)
        self.assertIn("group: iroh-gate-${{ github.ref }}", merged)
        self.assertIn("cargo test --manifest-path \"$manifest\" --locked --lib payload_policy -- --nocapture", merged)
        self.assertIn("cargo build --manifest-path \"$manifest\" --locked --bin nat-peer", merged)
        self.assertIn("name: noq-gate-evidence-${{ matrix.os }}", merged)
        self.assertIn("name: iroh-gate-${{ matrix.os }}", merged)
        self.assertFalse((workflows / "noq-gate.yml").exists())
        for path in (".github/workflows/iroh-gate.yml", ".github/workflows/noq-gate.yml"):
            with self.subTest(path=path):
                selected = RUN.POLICY.select([path])
                self.assertEqual(selected["suites"], ["ci_policy"])
                self.assertEqual(selected["targets"], [])


if __name__ == "__main__":
    unittest.main()
