"""Prepare reviewed production dependency sources as data, before any Cargo build."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tomllib

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy  # noqa: E402
import runtime  # noqa: E402

PACKAGES = {
    "noq-proto": "554fa94a7dd9ef63d7b2dbf7d851466945d4ee6a0f76f512dba1f3a406d2a872",
    "iroh": "1a77268a1eee8cc08d4379f5ec1fb141ed801e8d3b002cd2eaa339505dcb0359",
    "noq": "89e91d0e85b20fd0d66cada5764e57c072812060005b731d4aa9513a11027753",
}
VERSION = "1.7.0"
MAX_ARCHIVE = 2 * 1024 * 1024


def validate_archive(path, package, lock):
    if path.stat().st_size > MAX_ARCHIVE:
        raise ValueError("backend archive exceeds the reviewed size bound")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    matches = [entry for entry in lock["package"] if entry["name"] == package and entry["version"] == VERSION]
    if len(matches) != 1 or matches[0].get("checksum") != PACKAGES[package] or digest != PACKAGES[package]:
        raise ValueError("backend archive does not match the reviewed lock checksum")


def prepare(archives, lock_path, destination):
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    # Validate every input before creating any output. Never overwrite a prepared tree.
    for package in PACKAGES:
        validate_archive(archives[package], package, lock)
    destination.mkdir(parents=True, exist_ok=False)
    roots = {}
    for package in PACKAGES:
        directory = destination / package
        directory.mkdir()
        with tarfile.open(archives[package]) as archive:
            archive.extractall(directory, filter="data")
        root = directory / f"{package}-{VERSION}"
        manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        if manifest["package"]["name"] != package or manifest["package"]["version"] != VERSION:
            raise ValueError("backend package identity mismatch")
        if manifest["package"].get("license") != "MIT OR Apache-2.0":
            raise ValueError("backend license changed")
        roots[package] = root
    runtime.apply(roots["noq"])
    runtime.local_abort_runtime(roots["noq"])
    runtime.local_abort_proto(roots["noq-proto"])
    runtime.native_cid_events(roots["noq"])
    runtime.native_path_retention(roots["noq"])
    policy.apply(roots["noq-proto"])
    policy.initial_packet_capacity(roots["noq-proto"])
    policy.native_cid_events(roots["noq-proto"])
    policy.native_path_retention(roots["noq-proto"])
    policy.endpoint_capacity(roots["noq-proto"])
    policy.listener_limits(roots["iroh"])
    policy.connection_limit_bridge(roots["iroh"])
    policy.joined_actor_shutdown(roots["iroh"])
    policy.native_path_bridge(roots["iroh"])
    policy.native_path_retention_bridge(roots["iroh"])
    runtime.admission_bridge(roots["noq-proto"], roots["iroh"])
    wrapper = roots["iroh"] / "src/endpoint/quic.rs"
    wrapper.write_text(policy.forwarder(wrapper.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
    for root in roots.values():
        manifest = root / "Cargo.toml"
        manifest.write_text(manifest.read_text(encoding="utf-8") + "\n[workspace]\n", encoding="utf-8", newline="\n")
    gate_preimages = {relative: hashlib.sha256((roots["iroh"] / relative).read_bytes()).hexdigest()
                     for relative in runtime.NATIVE_GATE_SWAPS}
    runtime.native_packet_gate(roots["iroh"])
    provenance = {"version": VERSION, "archives": PACKAGES,
                  "patch_sha256": hashlib.sha256(Path(policy.__file__).read_bytes()).hexdigest(),
                  "patch_sources": {name: hashlib.sha256((Path(__file__).parent / name).read_bytes()).hexdigest()
                                    for name in ("policy/__init__.py", "policy/budgets.py", "policy/common.py",
                                                 "policy/native_path.py", "policy/payload.py",
                                                 "policy/shutdown.py", "runtime.py", "actor_shutdown.rs",
                                                 "limits/ingress_budget.rs", "limits/initial_cases.rs")},
                  "fixture_instrumentation": True,
                  "fixture_feature": runtime.NATIVE_GATE_FEATURE,
                  "fixture_feature_default_enabled": False,
                  "fixture_scope": "SDK-test endpoint-wide Native IP loss; production feature off",
                  "fixture_source_sha256": hashlib.sha256(runtime.NATIVE_GATE_MODULE.encode()).hexdigest(),
                  "fixture_preimage_sha256": gate_preimages,
                  "completed_native_path_bridge": True,
                  "native_cid_readiness_event": True,
                  "native_path_retention": True,
                  "driver_local_abort": True}
    (destination / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    return roots


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--noq-archive", type=Path, required=True)
    parser.add_argument("--iroh-archive", type=Path, required=True)
    parser.add_argument("--runtime-archive", type=Path, required=True)
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    roots = prepare({"noq-proto": args.noq_archive, "iroh": args.iroh_archive, "noq": args.runtime_archive}, args.lock, args.destination)
    print(json.dumps({name: str(path) for name, path in roots.items()}))


if __name__ == "__main__":
    main()
