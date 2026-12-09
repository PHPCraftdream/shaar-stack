# Copyright 2026 PHPCraftdream
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Precise lock update routing, handoff, and evidence for candidate resolution."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tomllib
from pathlib import Path

NATIVE_GRAPH = Path(__file__).resolve().parents[1]
for _entry in (str(NATIVE_GRAPH), str(NATIVE_GRAPH / "fixture")):
    if _entry not in sys.path:
        sys.path.insert(0, _entry)
import graph

ROOT_MANIFEST = "Cargo.toml"
IROH_MANIFEST = ".github/probes/iroh-paths/Cargo.toml"
ARTIFACT_KEYS = ("cwd", "stdout_log", "stdout_sha256", "stderr_log", "stderr_sha256")
SUMMARY: dict | None = None

PRECISE_MANIFESTS = ("Cargo.toml", "crates/shaar-ygg-core/Cargo.toml",
                     ".github/probes/iroh-paths/Cargo.toml")
PRECISE_VERSION = re.compile(
    r"(?P<core>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


def request_entries() -> list[dict]:
    """Parsed dispatch entries; empty input means the legacy root-only route."""
    text = os.environ.get("PRECISE_UPDATES", "")
    return parse_precise_updates(text) if text else []


def includes_root(entries: list[dict]) -> bool:
    return not entries or any(entry["manifest"] == ROOT_MANIFEST for entry in entries)


def lock_path(manifest: str, root: Path) -> Path:
    return (root / manifest).parent / "Cargo.lock"


def _precise_version_valid(version: str) -> bool:
    match = PRECISE_VERSION.fullmatch(version)
    if match is None:
        return False
    prerelease, plus, build = version[match.end("core"):].partition("+")
    if plus and any(re.fullmatch(r"[0-9A-Za-z-]+", p) is None for p in build.split(".")):
        return False
    for part in (prerelease[1:].split(".") if prerelease else []):
        if (part == "" or re.fullmatch(r"[0-9A-Za-z-]+", part) is None
                or (part.isdigit() and len(part) > 1 and part[0] == "0")):
            return False
    return True


def parse_precise_updates(text: str) -> list[dict]:
    """Strictly parse '<manifest>|<name>@<old>|<new>' entries; fail closed."""
    if not isinstance(text, str) or not text:
        raise ValueError("precise updates input must be a non-empty string")
    entries: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for raw in text.split(";"):
        if not raw:
            raise ValueError("precise updates contain an empty entry")
        fields = raw.split("|")
        if len(fields) != 3:
            raise ValueError(f"precise entry must be <manifest>|<name>@<old>|<new>: {raw!r}")
        manifest, package_spec, new_version = fields
        if manifest not in PRECISE_MANIFESTS or ".." in manifest or manifest.startswith("/"):
            raise ValueError(f"precise manifest is not an allowed relative path: {manifest!r}")
        name, separator, old_version = package_spec.partition("@")
        if separator == "" or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name) is None:
            raise ValueError(f"precise package must be a valid <name>@<old>: {package_spec!r}")
        for version in (old_version, new_version):
            if not _precise_version_valid(version):
                raise ValueError(f"precise versions must be exact SemVer: {version!r}")
        if (manifest, name) in seen:
            raise ValueError(f"duplicate precise package entry: {manifest} {name}")
        seen.add((manifest, name))
        entries.append({"manifest": manifest, "name": name,
                        "old": old_version, "new": new_version})
    if len(entries) > 8:
        raise ValueError("at most 8 precise update entries are allowed")
    return entries


def precise_update_argv(entry: dict) -> list[str]:
    return ["cargo", "update", "--manifest-path", entry["manifest"],
            "-p", f"{entry['name']}@{entry['old']}", "--precise", entry["new"]]


def precise_identity_changes(before_bytes: bytes, after_bytes: bytes) -> list[dict]:
    """Changed package identities (name, version, checksum) between lock bytes."""
    def identities(lock_bytes: bytes) -> set[tuple]:
        document = tomllib.loads(lock_bytes.decode("utf-8"))
        return {(package.get("name"), package.get("version"), package.get("checksum"))
                for package in document.get("package", [])}
    def sort_key(item: tuple) -> tuple:
        return (item[0], item[1], item[2] if item[2] is not None else "")
    before = identities(before_bytes)
    after = identities(after_bytes)
    removed = [{"name": name, "version": version, "checksum": checksum, "status": "removed"}
               for name, version, checksum in sorted(before - after, key=sort_key)]
    added = [{"name": name, "version": version, "checksum": checksum, "status": "added"}
             for name, version, checksum in sorted(after - before, key=sort_key)]
    return removed + added


def _bootstrap(manifest: str, *, root: Path, run) -> None:
    if manifest == IROH_MANIFEST and not lock_path(manifest, root).is_file():
        argv = ["cargo", "generate-lockfile", "--manifest-path", manifest]
        _, code = run(argv, log_name="precise-iroh-lock-bootstrap.log")
        if code:
            raise RuntimeError("iroh probe lock bootstrap failed before precise updates")


def write_precise_evidence(logs: Path, entries: list[dict], records: list[dict],
                           originals: dict[str, bytes], read_after) -> dict:
    logs.mkdir(parents=True, exist_ok=True)
    recorded = {record["index"] for record in records}
    for index, entry in enumerate(entries):
        if index not in recorded:
            records.append(dict(entry, index=index, argv=None, exit_code=None,
                                status="not_run", log=None))
    records.sort(key=lambda record: record["index"])
    workspace_deltas: dict[str, dict] = {}
    for manifest in sorted({entry["manifest"] for entry in entries} | set(originals)):
        before_bytes = originals.get(manifest)
        current = None
        if before_bytes is not None:
            try:
                current = read_after(manifest)
            except (OSError, ValueError):
                current = None
        changed = []
        changed_error = None
        if before_bytes is not None and current is not None:
            try:
                changed = precise_identity_changes(before_bytes, current)
            except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                changed_error = f"{type(error).__name__}: {error}"
        before_sha = None if before_bytes is None else hashlib.sha256(before_bytes).hexdigest()
        after_sha = None if current is None else hashlib.sha256(current).hexdigest()
        workspace_deltas[manifest] = {"before_sha256": before_sha, "after_sha256": after_sha,
                                      "changed": changed, "changed_error": changed_error}
        slug = manifest[:-5].replace("/", "__")
        for suffix, data in (("before", before_bytes), ("after", current)):
            if data is not None:
                (logs / f"precise-{slug}.{suffix}.lock").write_bytes(data)
    lines = [f"{record['manifest']} {record['argv']} status={record['status']} "
             f"exit={record['exit_code']}" for record in records]
    (logs / "precise-updates.argv.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    summary = {"accepted": False, "entries": records,
               "workspace_deltas": workspace_deltas}
    write_summary(logs, summary)
    return summary


def write_summary(logs: Path, summary: dict) -> None:
    logs.mkdir(parents=True, exist_ok=True)
    (logs / "precise-updates.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def rewrite_root_delta(summary: dict, before: bytes, candidate: bytes) -> dict:
    """Bind raw candidate root delta data (SHA-256 and identities) to exact bytes.

    Does not run graph.audit_lock_delta; the audited delta is attached later
    by the caller once product metadata audits succeed.
    """
    workspace = dict(summary.get("workspace_deltas") or {})
    record = {
        "before_sha256": hashlib.sha256(before).hexdigest(),
        "after_sha256": hashlib.sha256(candidate).hexdigest(),
        "delta": None,
        "changed": [],
        "changed_error": None,
    }
    # Hashes above are final regardless of parsing; never let a malformed
    # candidate raise out of the evidence rewrite.
    try:
        record["changed"] = precise_identity_changes(before, candidate)
    except (ValueError, tomllib.TOMLDecodeError, KeyError, TypeError, AttributeError) as error:
        record["changed_error"] = type(error).__name__
    workspace[ROOT_MANIFEST] = record
    summary["workspace_deltas"] = workspace
    return summary


def apply(root_lock: bytes, *, root: Path, logs: Path, commands: list, run) -> dict | None:
    """Apply dispatched precise lock updates; empty input keeps the legacy route."""
    global SUMMARY
    SUMMARY = None
    entries = request_entries()
    if not entries:
        return None
    originals: dict[str, bytes] = {}
    if includes_root(entries):
        originals[ROOT_MANIFEST] = root_lock
    records: list[dict] = []
    try:
        for entry in entries:
            manifest = entry["manifest"]
            if manifest in originals:
                continue
            try:
                _bootstrap(manifest, root=root, run=run)
                originals[manifest] = graph.read_lock(lock_path(manifest, root))
            except (OSError, ValueError, RuntimeError) as error:
                detail = f"({entry['name']} {entry['old']} -> {entry['new']}): {error}"
                raise RuntimeError(f"cannot capture {entry['manifest']} {detail}") from error
        for index, entry in enumerate(entries):
            argv = precise_update_argv(entry)
            log_name = f"precise-{index:02d}-{entry['name']}.log"
            _, code = run(argv, log_name=log_name)
            record = dict(entry, index=index, argv=argv, exit_code=code,
                          status="succeeded" if code == 0 else "failed", log=log_name)
            saved = next((item for item in reversed(commands)
                          if item.get("stdout_log") == log_name), {})
            record.update({key: saved.get(key) for key in ARTIFACT_KEYS})
            records.append(record)
            if code:
                detail = f"{entry['manifest']}: {entry['name']} {entry['old']} -> {entry['new']}"
                raise RuntimeError(f"precise update failed for {detail} (exit {code})")
    finally:
        SUMMARY = write_precise_evidence(
            logs, entries, records, originals,
            lambda manifest: graph.read_lock(lock_path(manifest, root)))
    return SUMMARY
