"""CI-only selected-target runner with an actual binary inventory and exact case batches."""

from collections import Counter
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


POLICY = load("runner_policy", Path(__file__).with_name("policy.py"))
VERIFY = load("runner_verify", ROOT / ".github/scripts/p2p/discovery/owned_dns/verify.py")
SCANNER = load("runner_scanner", ROOT / ".github/scripts/scan_identity_output.py")


def safe_text(path):
    data = SCANNER.read_bounded(str(path))
    if SCANNER.scan_bytes(data):
        path.write_text("Output rejected by the identity scanner\n", encoding="utf-8")
        raise ValueError("identity material detected; unsafe log redacted")
    return data.decode("utf-8")


def capture(arguments, log, *, stderr=None, extra_env=None):
    # The workflow timeout owns the Cargo process tree; do not kill only its parent.
    environment = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target"))
    environment.update(extra_env or {})
    with log.open("wb") as output:
        if stderr:
            with stderr.open("wb") as errors:
                status = subprocess.run(arguments, cwd=ROOT, env=environment, stdout=output, stderr=errors, check=False).returncode
        else:
            status = subprocess.run(arguments, cwd=ROOT, env=environment, stdout=output, stderr=subprocess.STDOUT, check=False).returncode
    text = safe_text(log)
    if stderr:
        print(safe_text(stderr), end="", flush=True)
    print(text, end="", flush=True)
    return text, status


def validate(targets):
    if not isinstance(targets, list) or not 1 <= len(targets) <= 32:
        raise ValueError("selected Rust targets must be a nonempty bounded list")
    seen = set()
    allowed = {value for _, values in POLICY.SUITES.values() for value in values} | {""}
    for target in targets:
        keys = {"package", "kind", "name", "filters"}
        required_features = POLICY.REQUIRED_FEATURES.get((target.get("package"), target.get("kind"), target.get("name")))
        if required_features is not None:
            keys = keys | {"features"}
            if target.get("features") != list(required_features):
                raise ValueError("selected target features differ from the required features")
        elif "features" in target:
            raise ValueError("feature key is only allowed on a registered feature-bearing target")
        if set(target) != keys or target["package"] not in POLICY.PACKAGES:
            raise ValueError("unknown selected target")
        kind, name = target["kind"], target["name"]
        if kind not in {"lib", "bin", "test"} or not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,100}", name):
            raise ValueError("invalid Cargo target")
        key = (target["package"], kind, name)
        if key in seen:
            raise ValueError("duplicate Cargo target")
        seen.add(key)
        filters = target["filters"]
        if not isinstance(filters, list) or not filters or any(value not in allowed for value in filters):
            raise ValueError("unknown selected test filter")


NESTED = POLICY.NESTED
PACKAGE_ROOTS = {"shaar-messenger": "crates/shaar/examples/messenger"}  # Workspace members nested below crates/<package>.


def package_arguments(spec):
    manifest = NESTED.get(spec["package"])
    return ["--manifest-path", manifest] if manifest else ["-p", spec["package"]]


def cargo_target(spec):
    return ["--lib"] if spec["kind"] == "lib" else ["--" + spec["kind"] + "=" + spec["name"]]


def feature_arguments(spec):
    return ["--features", ",".join(spec["features"])] if "features" in spec else []


def executable(messages, spec):
    found = set()
    source_root = (ROOT / PACKAGE_ROOTS.get(spec["package"], "crates/" + spec["package"])).resolve()
    external_source = None
    if (spec["package"], spec["kind"], spec["name"]) == ("shaar", "test", "native_graph_witness"):
        external_source = (ROOT / ".github/probes/native-graph/fixture/witness.rs").resolve()
    for line in messages.splitlines():
        item = json.loads(line)
        if item.get("reason") != "compiler-artifact" or item.get("profile", {}).get("test") is not True:
            continue
        target = item.get("target", {})
        if target.get("kind") != [spec["kind"]] or target.get("name") != spec["name"]:
            continue
        source = Path(target["src_path"]).resolve()
        if external_source is None and not source.is_relative_to(source_root):
            continue
        if external_source is not None and source != external_source:
            continue
        binary = Path(item["executable"]).resolve()
        if not binary.is_relative_to((ROOT / "target").resolve()):
            raise ValueError("test executable escaped the selected target directory")
        found.add(binary)
    if len(found) != 1:
        raise ValueError("Cargo must report exactly one selected executable")
    return found.pop()


def selected_cases(listing, ignored_listing, filters):
    inventory = set(VERIFY.parse_listing(listing, ""))
    ignored = set(VERIFY.parse_listing(ignored_listing, ""))
    if not ignored <= inventory:
        raise ValueError("ignored inventory is not a subset of the binary inventory")
    runnable = inventory - ignored
    for selector in filters:
        if not any(selector in name for name in runnable):
            raise ValueError("test selector matched no runnable cases: " + repr(selector))
    chosen = sorted(name for name in runnable if any(selector in name for selector in filters))
    return chosen, sorted(name for name in ignored if any(selector in name for selector in filters))


def planned_batches(names):
    """Ordinary batches first, then every isolated case alone; each item is (names, runs_alone)."""
    ordinary = [name for name in names if name not in POLICY.ISOLATED_CASES]
    isolated = [name for name in names if name in POLICY.ISOLATED_CASES]
    for batch in batches(ordinary):
        yield batch, False
    for name in isolated:
        yield [name], True


def batches(names, limit=12000):
    batch, length = [], 0
    for name in names:
        if len(name) + 1 > limit:
            raise ValueError("test name exceeds the bounded command length")
        if batch and length + len(name) + 1 > limit:
            yield batch
            batch, length = [], 0
        batch.append(name)
        length += len(name) + 1
    if batch:
        yield batch


def process_feedback_required(targets):
    """Exactly the unified shaar bin selection owns the reviewed process passes."""
    features = POLICY.REQUIRED_FEATURES.get(("shaar-server", "bin", "shaar"))
    return any(spec.get("package") == "shaar-server" and spec.get("kind") == "bin"
               and spec.get("name") == "shaar" and spec.get("features") == list(features)
               for spec in targets)


def windows_only_skips(targets):
    if sys.platform == "win32":
        return []
    windows = {("shaar-platform", "test", "winfile"), ("shaar-server", "test", "stack"),
               ("shaar-client", "test", "stack")}
    skipped = [index for index, spec in enumerate(targets)
               if (spec["package"], spec["kind"], spec["name"]) in windows]
    return skipped if len(skipped) < len(targets) else []


def tests(targets):
    skips = set(windows_only_skips(targets))
    directory = ROOT / "target/ci-selected"
    directory.mkdir(parents=True, exist_ok=True)
    receipt = []
    # Every selected target compiles before any case runs: a broken last target
    # fails the run in minutes instead of after the earlier targets' cases.
    built = []
    for index, spec in enumerate(targets):
        if index in skips:
            continue
        prefix = directory / str(index)
        arguments = ["cargo", "test", "--locked", *package_arguments(spec), *cargo_target(spec), *feature_arguments(spec)]
        messages, status = capture(arguments + ["--no-run", "--message-format=json"],
                                   prefix.with_suffix(".build.jsonl"), stderr=prefix.with_suffix(".build.stderr"))
        if status:
            raise ValueError("selected target compilation failed: " + spec["package"] + " "
                             + spec["kind"] + " " + spec["name"] + ": " + str(status))
        built.append((index, spec, arguments, executable(messages, spec)))
    # A failed batch does not end the run: one red round names every failing case.
    failures = []
    for index, spec, arguments, binary in built:
        prefix = directory / str(index)
        listing, status = capture([str(binary), "--list", "--format=terse"], prefix.with_suffix(".list.log"))
        if status:
            raise ValueError("test binary listing failed")
        ignored, status = capture([str(binary), "--list", "--ignored", "--format=terse"], prefix.with_suffix(".ignored.log"))
        if status:
            raise ValueError("ignored test listing failed")
        cases, skipped = selected_cases(listing, ignored, spec["filters"])
        executed, unverified, first_failure = [], [], 0
        for batch_index, (batch, alone) in enumerate(planned_batches(cases)):
            output, status = capture(arguments + ["--", "--exact", "--color", "never", *["--test-threads=1"] * alone, *batch],
                                     directory / f"{index}-run-{batch_index}.log",
                                     stderr=directory / f"{index}-run-{batch_index}.stderr.log" if alone else None)
            if status:
                unverified.extend(batch)
                first_failure = first_failure or status
                continue
            expected = "".join(name + ": test\n" for name in batch)
            VERIFY.verify({"selected": expected}, {"selected": (VERIFY.cargo_execution(output), status)}, "")
            executed.extend(batch)
        if Counter(executed + unverified) != Counter(cases):
            raise ValueError("selected and executed test inventories differ")
        if unverified:
            failures.append(first_failure)
            receipt.append({**spec, "status": "failed", "exit_code": first_failure,
                            "selected_cases": cases, "verified_passed": executed,
                            "unverified_batch": unverified, "ignored_not_executed": skipped})
        else:
            receipt.append({**spec, "executed": executed, "ignored_not_executed": skipped})
        (directory / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    if failures:
        raise ValueError("selected test cases failed; Cargo exit code: " + str(failures[0]))
    if process_feedback_required(targets):
        # The selected unified bin target also runs the 13 ignored legacy+unified
        # process cases; without this the ordinary runner never executes them.
        process_feedback()
    print("Verified selected cases:", sum(len(item["executed"]) for item in receipt))


def self_test():
    global ROOT
    original = ROOT
    alone = sorted(POLICY.ISOLATED_CASES)
    if list(planned_batches(["a::one", *alone, "b::two"])) != [(["a::one", "b::two"], False)] + [([name], True) for name in alone]:
        raise ValueError("isolated cases must run alone after the ordinary batches")
    directory = original / "target/ci-selected/self-test"
    fixture = directory / "workspace"
    source = fixture / "crates/shaar-p2p/src/lib.rs"
    source.parent.mkdir(parents=True, exist_ok=True)
    (fixture / "Cargo.toml").write_text('[workspace]\nresolver = "3"\nmembers = ["crates/shaar-p2p"]\n', encoding="utf-8")
    (source.parents[1] / "Cargo.toml").write_text(
        '[package]\nname = "shaar-p2p"\nversion = "0.0.0"\nedition = "2024"\nlicense = "MIT OR Apache-2.0"\n', encoding="utf-8")
    source.write_text('''#![forbid(unsafe_code)]
pub mod carrier {
    pub mod driver {
        pub mod protocols {
            #[cfg(test)]
            mod tests {
                #[test]
                fn chosen_alpha() {}
                #[test]
                fn chosen_beta() {}
                #[test]
                #[ignore]
                fn ignored_failure() { panic!("IGNORED_CASE_RAN"); }
            }
        }
    }
}
#[test]
fn unselected_failure() { panic!("UNSELECTED_CASE_RAN"); }
''', encoding="utf-8")
    try:
        ROOT = fixture
        _, status = capture(["cargo", "generate-lockfile", "--offline"], directory / "lock.log")
        if status:
            raise ValueError("stdlib-only runner fixture lock failed")
        tests([POLICY.target("shaar-p2p", ("carrier::driver::protocols::",))])
        receipt = json.loads((fixture / "target/ci-selected/receipt.json").read_text(encoding="utf-8"))
        expected = ["carrier::driver::protocols::tests::chosen_alpha", "carrier::driver::protocols::tests::chosen_beta"]
        if receipt[0]["executed"] != expected or receipt[0]["ignored_not_executed"] != ["carrier::driver::protocols::tests::ignored_failure"]:
            raise ValueError("runner fixture selected or executed the wrong cases")
    finally:
        ROOT = original


def lint_arguments(spec):
    # Every package lints every target, so test code meets the same gate as
    # the all-target clippy of process feedback.
    return [*package_arguments(spec), *feature_arguments(spec), "--all-targets"]


def lint(targets):
    directory = ROOT / "target/ci-selected"
    directory.mkdir(parents=True, exist_ok=True)
    unique = []
    for spec in targets:
        if lint_arguments(spec) not in unique:
            unique.append(lint_arguments(spec))
    for index, selected in enumerate(unique):
        arguments = ["cargo", "clippy", "--locked", *selected, "--", "-D", "warnings"]
        _, status = capture(arguments, directory / f"{index}.lint.log")
        if status:
            raise ValueError("selected target lint failed: " + str(status))


PROCESS_CASES = tuple(sorted(tuple("process_smoke::" + name for name in (
    "real_server_client_forward_exact_loopback_bytes",
    "real_process_rejects_empty_allowlist_and_wrong_pin",
    "real_process_startup_validation_and_busy_listener",
    "real_process_recovers_after_target_becomes_available",
    "real_process_console_shutdown_rebind_and_server_restart",
    "real_process_client_cancels_active_native_dial",
    "startup::real_first_run_bootstrap_without_arguments",
)) + (
    "process_smoke::composed::real_composed_client_console_stop_and_restart_in_signal_and_standby",
    "process_smoke::composed::real_composed_server_console_stop_and_restart_in_signal_and_standby",
    "process_smoke::composed::real_composed_key_only_payload_and_server_restart_in_signal_and_standby",
    "process_smoke::composed::real_composed_denied_key_never_reaches_target_in_signal_and_standby",
    "process_smoke::composed::real_composed_standby_forwards_when_dht_and_client_relay_are_unavailable",
    "process_smoke::composed::real_composed_operator_contract_bind_allowlist_output_and_service_stop",
)))


def product_executable(messages, name, source_path=None):
    if name not in {"shaar-server", "shaar-client", "shaar", "shaar-peer-probe"}:
        raise ValueError("unknown process-feedback product")
    source = (ROOT / source_path).resolve() if source_path else (ROOT / "crates" / name / "src/main.rs").resolve()
    found = set()
    for line in messages.splitlines():
        item = json.loads(line)
        target = item.get("target", {})
        if (item.get("reason") != "compiler-artifact"
                or item.get("profile", {}).get("test") is not False
                or target.get("kind") != ["bin"] or target.get("name") != name):
            continue
        if Path(target["src_path"]).resolve() != source:
            continue
        binary = Path(item["executable"]).resolve()
        if not binary.is_relative_to((ROOT / "target").resolve()):
            raise ValueError("product executable escaped the target directory")
        if not binary.is_file():
            raise ValueError("compiled product executable is missing")
        found.add(binary)
    if len(found) != 1:
        raise ValueError("Cargo must report exactly one product executable")
    return found.pop()


def process_inventory(listing, ignored_listing):
    inventory = set(VERIFY.parse_listing(listing, ""))
    ignored = set(VERIFY.parse_listing(ignored_listing, ""))
    if not ignored <= inventory:
        raise ValueError("ignored inventory is not a subset of the binary inventory")
    expected = set(PROCESS_CASES)
    real_process = {name for name in inventory
                    if name.startswith("process_smoke::") and name.rsplit("::", 1)[-1].startswith("real_")}
    if real_process != expected or not expected <= ignored:
        raise ValueError("compiled ignored process inventory differs from the reviewed cases")
    return list(PROCESS_CASES)


def process_feedback():
    directory = ROOT / "target/ci-process"
    directory.mkdir(parents=True, exist_ok=True)
    build, status = capture(
        ["cargo", "build", "--locked", "-p", "shaar-server", "-p", "shaar-client", "--message-format=json"],
        directory / "products.build.jsonl", stderr=directory / "products.build.stderr")
    if status:
        raise ValueError("process-feedback product build failed: " + str(status))
    products = {}
    legacy_environment = {}
    for name, variable in (("shaar-server", "SHAAR_SERVER_EXE"), ("shaar-client", "SHAAR_CLIENT_EXE")):
        binary = product_executable(build, name)
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        products[name] = {"executable": str(binary), "sha256": digest, "bytes": binary.stat().st_size}
        legacy_environment[variable] = str(binary)
    legacy_environment["SHAAR_SERVER_PREFIX"] = ""
    legacy_environment["SHAAR_CLIENT_PREFIX"] = ""
    arguments = ["cargo", "test", "--locked", "-p", "shaar", "--test", "identity"]
    messages, status = capture(arguments + ["--no-run", "--message-format=json"],
                               directory / "identity.build.jsonl", stderr=directory / "identity.build.stderr")
    if status:
        raise ValueError("process-feedback test compilation failed: " + str(status))
    binary = executable(messages, POLICY.target("shaar", kind="test", name="identity"))
    listing, status = capture([str(binary), "--list", "--format=terse"], directory / "identity.list.log")
    if status:
        raise ValueError("process test inventory failed")
    ignored, status = capture([str(binary), "--list", "--ignored", "--format=terse"], directory / "identity.ignored.log")
    if status:
        raise ValueError("ignored process test inventory failed")
    selected = process_inventory(listing, ignored)
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("process-feedback source revision is not an exact SHA")
    # One reviewed case selection drives both role-prefixed harness passes.
    receipt = {"head": revision, "scope": "process-lifecycle-feedback-not-full-P13",
               "products": products, "selected": selected, "runs": {}}
    path = directory / "receipt.json"

    def run_pass(label, environment):
        runs = {"prefixes": {key: environment[key] for key in ("SHAAR_SERVER_PREFIX", "SHAAR_CLIENT_PREFIX")},
                "selected": selected, "verified_passed": []}
        receipt["runs"][label] = runs
        receipt["unverified_run"] = label
        for index, case in enumerate(selected):
            runs["unverified_case"] = case
            path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
            output, status = capture(arguments + ["--", "--ignored", "--exact", "--color", "never", case],
                                     directory / f"run-{label}-{index}.log", stderr=directory / f"run-{label}-{index}.stderr.log",
                                     extra_env=environment)
            if status:
                runs.update(status="failed", exit_code=status)
                path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
                raise ValueError(label + " process case failed; Cargo exit code: " + str(status))
            VERIFY.verify({"process": case + ": test\n"},
                          {"process": (VERIFY.cargo_execution(output), status)}, "")
            runs["verified_passed"].append(case)
        if Counter(runs["verified_passed"]) != Counter(selected):
            raise ValueError("selected and executed process cases differ")
        runs.pop("unverified_case")
        runs["status"] = "passed"
        # The completed pass clears the unverified marker on disk before the
        # next phase, so a later unified build failure still leaves the legacy
        # pass recorded as verified.
        receipt.pop("unverified_run")
        path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    run_pass("legacy", legacy_environment)
    unified, status = capture(
        ["cargo", "build", "--locked", "-p", "shaar-server", "--features", "unified",
         "--bin", "shaar", "--message-format=json"],
        directory / "unified.build.jsonl", stderr=directory / "unified.build.stderr")
    if status:
        receipt["unified_build"] = {"status": "failed", "exit_code": status}
        path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        raise ValueError("unified process-feedback product build failed: " + str(status))
    binary = product_executable(unified, "shaar", "crates/shaar-server/src/cli/shaar.rs")
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    receipt["unified_products"] = {"shaar": {"executable": str(binary), "sha256": digest,
                                             "bytes": binary.stat().st_size,
                                             "source_path": "crates/shaar-server/src/cli/shaar.rs",
                                             "features": ["unified"], "profile_test": False}}
    path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    run_pass("unified", {"SHAAR_SERVER_EXE": str(binary), "SHAAR_CLIENT_EXE": str(binary),
                         "SHAAR_SERVER_PREFIX": "server", "SHAAR_CLIENT_PREFIX": "client"})
    receipt["status"] = "passed"
    path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print("Verified reviewed process lifecycle cases:", len(selected), "legacy and unified")


def native_gate_off(build):
    """The build reports an iroh artifact and none with the test-only packet gate."""
    iroh = [item for item in map(json.loads, build.splitlines())
            if item.get("reason") == "compiler-artifact" and item.get("target", {}).get("name") == "iroh"]
    return bool(iroh) and not any("shaar-native-gate" in item.get("features", []) for item in iroh)


def product_manifest():
    """Normal products plus the explicit namespace helper binary; provenance only, no test execution."""
    directory = ROOT / "target/ci-product"
    directory.mkdir(parents=True, exist_ok=True)
    build, status = capture(
        ["cargo", "build", "--locked", "-p", "shaar-server", "-p", "shaar-client", "--message-format=json"],
        directory / "products.build.jsonl", stderr=directory / "products.build.stderr")
    if status:
        raise ValueError("product build failed: " + str(status))
    products = {}
    for name in ("shaar-server", "shaar-client"):
        binary = product_executable(build, name)
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        products[name] = {"executable": str(binary), "sha256": digest, "bytes": binary.stat().st_size,
                          "source_path": str(ROOT / "crates" / name / "src/main.rs"), "profile_test": False}
    if not native_gate_off(build):
        raise ValueError("normal products must be built with the native packet gate feature OFF")
    unified, status = capture(
        ["cargo", "build", "--locked", "-p", "shaar-server", "--features", "unified",
         "--bin", "shaar", "--message-format=json"],
        directory / "shaar.build.jsonl", stderr=directory / "shaar.build.stderr")
    if status:
        raise ValueError("unified shaar product build failed: " + str(status))
    shaar_binary = product_executable(unified, "shaar", "crates/shaar-server/src/cli/shaar.rs")
    with shaar_binary.open("rb") as stream:
        shaar_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    products["shaar"] = {"executable": str(shaar_binary), "sha256": shaar_digest, "bytes": shaar_binary.stat().st_size,
                         "source_path": str(ROOT / "crates/shaar-server/src/cli/shaar.rs"),
                         "profile_test": False, "features": ["unified"]}
    # The controlled network's `peer` group ends: a normal program on the public SDK behind its own feature.
    probe, status = capture(
        ["cargo", "build", "--locked", "-p", "shaar", "--features", "peer-probe",
         "--bin", "shaar-peer-probe", "--message-format=json"],
        directory / "probe.build.jsonl", stderr=directory / "probe.build.stderr")
    if status:
        raise ValueError("peer probe product build failed: " + str(status))
    if not native_gate_off(probe):
        raise ValueError("the peer probe must be built with the native packet gate feature OFF")
    probe_binary = product_executable(probe, "shaar-peer-probe", "crates/shaar/probes/peer.rs")
    with probe_binary.open("rb") as stream:
        probe_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    products["shaar-peer-probe"] = {"executable": str(probe_binary), "sha256": probe_digest,
                                    "bytes": probe_binary.stat().st_size,
                                    "source_path": str(ROOT / "crates/shaar/probes/peer.rs"),
                                    "profile_test": False, "features": ["peer-probe"]}
    arguments = ["cargo", "test", "--locked", "-p", "shaar", "--test", "identity"]
    messages, status = capture(arguments + ["--no-run", "--message-format=json"],
                               directory / "identity.build.jsonl", stderr=directory / "identity.build.stderr")
    if status:
        raise ValueError("helper test compilation failed: " + str(status))
    helper = executable(messages, POLICY.target("shaar", kind="test", name="identity"))
    ignored, status = capture([str(helper), "--list", "--ignored", "--format=terse"], directory / "identity.ignored.log")
    if status or "process_smoke::composed::nat::fixture_child" not in set(VERIFY.parse_listing(ignored, "")):
        raise ValueError("explicit namespace helper is not an ignored test of the compiled binary")
    with helper.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    products["identity-helper"] = {"executable": str(helper), "sha256": digest, "bytes": helper.stat().st_size,
                                   "profile_test": True}
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    manifest = {"source_revision": revision, "normal_native_gate_enabled": False, "products": products}
    contract = load("runner_product_contract", ROOT / ".github/probes/nat-topology/quic/product/contract.py")
    contract.validate_manifest(manifest, revision)
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Product manifest recorded for", revision, sorted(products))


RESOURCE_DIR = ROOT / "target/ci-resources"
RESOURCE_CASES = (
    "process_smoke::composed::resources::measure_resource_budget_direct",
    "process_smoke::composed::resources::measure_resource_budget_composed",
)


def check_resource_report(text):
    """Every recorded budget row must pass; an empty report is not evidence."""
    report = json.loads(text)
    rows = report.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("resource report has no measured rows")
    failed = [row.get("name") for row in rows if row.get("ok") is not True]
    if failed:
        raise ValueError("resource budgets violated: " + ", ".join(map(str, failed)))
    return len(rows)


def resource_build():
    """Release products and the ignored harness binary; compiles only, executes nothing."""
    RESOURCE_DIR.mkdir(parents=True, exist_ok=True)
    build, status = capture(
        ["cargo", "build", "--release", "--locked", "-p", "shaar-server", "-p", "shaar-client", "--message-format=json"],
        RESOURCE_DIR / "products.build.jsonl", stderr=RESOURCE_DIR / "products.build.stderr")
    if status:
        raise ValueError("resource product build failed: " + str(status))
    products = {}
    for name in ("shaar-server", "shaar-client"):
        binary = product_executable(build, name)
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        products[name] = {"executable": str(binary), "sha256": digest, "bytes": binary.stat().st_size}
    arguments = ["cargo", "test", "--locked", "-p", "shaar", "--test", "identity"]
    messages, status = capture(arguments + ["--no-run", "--message-format=json"],
                               RESOURCE_DIR / "identity.build.jsonl", stderr=RESOURCE_DIR / "identity.build.stderr")
    if status:
        raise ValueError("resource harness compilation failed: " + str(status))
    harness = executable(messages, POLICY.target("shaar", kind="test", name="identity"))
    ignored, status = capture([str(harness), "--list", "--ignored", "--format=terse"], RESOURCE_DIR / "identity.ignored.log")
    if status or not set(RESOURCE_CASES) <= set(VERIFY.parse_listing(ignored, "")):
        raise ValueError("resource harness cases are not ignored tests of the compiled binary")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("resource source revision is not an exact SHA")
    receipt = {"head": revision, "profile": "release", "products": products, "harness": str(harness),
               "cases": list(RESOURCE_CASES)}
    (RESOURCE_DIR / "build.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print("Resource products and harness built for", revision)


def resource_run():
    """Runs the two measurement cases one at a time; the step timeout owns the 15 minute cap."""
    receipt = json.loads((RESOURCE_DIR / "build.json").read_text(encoding="utf-8"))
    reports = RESOURCE_DIR / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    environment = {
        "SHAAR_SERVER_EXE": receipt["products"]["shaar-server"]["executable"],
        "SHAAR_CLIENT_EXE": receipt["products"]["shaar-client"]["executable"],
        "SHAAR_RESOURCE_REPORT_DIR": str(reports),
        "SHAAR_RESOURCE_PROFILE": receipt["profile"],
    }
    summary = {"head": receipt["head"], "cases": {}}
    errors = []
    for index, case in enumerate(receipt["cases"]):
        if case not in RESOURCE_CASES:
            raise ValueError("unreviewed resource case")
        output, status = capture(
            [receipt["harness"], "--ignored", "--exact", "--nocapture", "--test-threads=1", case],
            RESOURCE_DIR / f"run-{index}.log", stderr=RESOURCE_DIR / f"run-{index}.stderr.log",
            extra_env=environment)
        mode = case.rsplit("_", 1)[-1]
        entry = {"exit_code": status, "rows": 0}
        try:
            if status or "1 passed; 0 failed" not in output:
                raise ValueError("measurement case did not pass exactly once: " + str(status))
            entry["rows"] = check_resource_report((reports / (mode + ".json")).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            entry["error"] = str(error)
            errors.append(case + ": " + str(error))
        summary["cases"][case] = entry
    summary["status"] = "failed" if errors else "passed"
    (RESOURCE_DIR / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if errors:
        raise ValueError("; ".join(errors))
    print("Resource budgets verified:", {case: entry["rows"] for case, entry in summary["cases"].items()})

PLATFORM_TARGETS = frozenset((
    "x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc",
    "aarch64-apple-darwin", "x86_64-apple-darwin", "aarch64-linux-android"))


def platform_build(target):
    """Release products for one platform target; provenance only, no execution."""
    if target not in PLATFORM_TARGETS:
        raise ValueError("platform build target is not reviewed: " + repr(target))
    directory = ROOT / "target/platform-build" / target
    directory.mkdir(parents=True, exist_ok=True)
    linker = os.environ.get("CARGO_TARGET_" + target.upper().replace("-", "_") + "_LINKER", "")
    toolchain = subprocess.check_output(["rustc", "--version", "--verbose"], cwd=ROOT, text=True).strip()
    print("Platform build:", target, "linker:", linker or "<target default>")
    print(toolchain)
    products = {}
    plans = (
        (("shaar-server", "shaar-client"), ["-p", "shaar-server", "-p", "shaar-client"], "products"),
        (("shaar",), ["-p", "shaar-server", "--features", "unified", "--bin", "shaar"], "shaar"),
    )
    for names, selection, label in plans:
        build, status = capture(
            ["cargo", "build", "--release", "--locked", "--target", target,
             *selection, "--message-format=json"],
            directory / (label + ".build.jsonl"), stderr=directory / (label + ".build.stderr"))
        if status:
            raise ValueError("platform " + label + " build failed for " + target + ": " + str(status))
        iroh = [item for item in map(json.loads, build.splitlines())
                if item.get("reason") == "compiler-artifact" and item.get("target", {}).get("name") == "iroh"]
        if not iroh or any("shaar-native-gate" in item.get("features", []) for item in iroh):
            raise ValueError("platform products must be built with the native packet gate feature OFF")
        for name in names:
            binary = product_executable(
                build, name,
                "crates/shaar-server/src/cli/shaar.rs" if name == "shaar" else None)
            staged = directory / binary.name
            shutil.copy2(binary, staged)
            with staged.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            products[name] = {"executable": staged.name, "sha256": digest, "bytes": staged.stat().st_size}
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("platform source revision is not an exact SHA")
    manifest = {"source_revision": revision, "target": target, "profile": "release",
                "toolchain": toolchain, "cargo_linker": linker, "products": products,
                "evidence": "build-only"}
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Platform products staged for", target, sorted(products))


def main():
    mode = sys.argv[1]
    if mode == "product-manifest":
        product_manifest()
        return
    if mode == "process-feedback":
        process_feedback()
        return
    if mode == "resource-build":
        resource_build()
        return
    if mode == "resource-run":
        resource_run()
        return
    if mode == "platform-build":
        if len(sys.argv) < 3:
            raise ValueError("platform-build requires one reviewed target argument")
        platform_build(sys.argv[2])
        return
    if mode == "self-test":
        self_test()
        return
    targets = json.loads(os.environ["CI_TARGETS"])
    validate(targets)
    if mode == "lint":
        lint(targets)
    elif mode == "test":
        tests(targets)
    else:
        raise ValueError("unknown selected-target runner mode")


if __name__ == "__main__":
    main()
