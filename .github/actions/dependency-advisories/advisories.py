"""Read RustSec advisories for locked packages without trusting database content."""

import argparse
import os
import re
import stat
import sys
import tomllib
from dataclasses import dataclass
from datetime import date, datetime
from functools import cmp_to_key

MAX_LOCK_BYTES = 4 * 1024 * 1024
MAX_ADVISORY_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_ADVISORY_FILES = 20_000
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*\Z")
ID_RE = re.compile(r"RUSTSEC-[0-9]{4}-[0-9]{4,}\Z")
VERSION_RE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
TARGET_RE = re.compile(
    r"(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?)?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z"
)
RANGE_RE = re.compile(r"(>=|<=|>|<|=|\^|~)?\s*(\S+)\Z")
FENCE_RE = re.compile(r"(?m)^```toml\s*\r?\n(.*?)^```\s*$", re.DOTALL)


# Reviewed forks whose advisories are filed under the parent's name.
FORK_PARENTS = {
    "n0-mainline": "mainline",  # its README: a fork of nuhvi/dht
    "noq": "quinn",  # its README: started as a fork of Quinn
    "noq-proto": "quinn-proto",  # part of the same fork
    "noq-udp": "quinn-udp",  # part of the same fork
}


class ScanError(Exception):
    """A lock or database error that prevents a complete scan."""


class Bounds:
    """Half-open or closed interval endpoints computed from one comparator."""

    def __init__(self, lower, lower_inclusive, upper, upper_inclusive):
        self.lower = lower
        self.lower_inclusive = lower_inclusive
        self.upper = upper
        self.upper_inclusive = upper_inclusive


@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int
    prerelease: tuple

    @property
    def core(self):
        return (self.major, self.minor, self.patch)


def _parse_prerelease(raw):
    parts = raw.split(".")
    if any(not part for part in parts):
        raise ValueError("invalid prerelease")
    if any(part.isdigit() and len(part) > 1 and part[0] == "0" for part in parts):
        raise ValueError("numeric prerelease identifiers cannot have leading zeroes")
    return tuple(int(part) if part.isdigit() else part for part in parts)


def parse_version(value):
    """Parse a strict three-component semantic version (lock candidates)."""
    if not isinstance(value, str):
        raise ValueError("version must be text")
    match = VERSION_RE.fullmatch(value)
    if not match:
        raise ValueError("invalid semantic version")
    major, minor, patch = (int(match.group(i)) for i in (1, 2, 3))
    identifiers = () if match.group(4) is None else _parse_prerelease(match.group(4))
    return Version(major, minor, patch, identifiers)


def parse_requirement_target(value):
    """Parse a requirement target of one, two, or three components."""
    match = TARGET_RE.fullmatch(value)
    if not match:
        raise ValueError("invalid requirement version")
    components = 1 + (match.group(2) is not None) + (match.group(3) is not None)
    if components < 3 and match.group(4) is not None:
        raise ValueError("invalid requirement version")
    major, minor, patch = (int(match.group(i) or 0) for i in (1, 2, 3))
    identifiers = () if match.group(4) is None else _parse_prerelease(match.group(4))
    return Version(major, minor, patch, identifiers), components


def compare_versions(left, right):
    """Compare semantic versions, ignoring build metadata."""
    left_core = left.core
    right_core = right.core
    if left_core != right_core:
        return (left_core > right_core) - (left_core < right_core)
    if not left.prerelease and not right.prerelease:
        return 0
    if not left.prerelease:
        return 1
    if not right.prerelease:
        return -1
    for first, second in zip(left.prerelease, right.prerelease):
        if first == second:
            continue
        if isinstance(first, int) and isinstance(second, str):
            return -1
        if isinstance(first, str) and isinstance(second, int):
            return 1
        return (first > second) - (first < second)
    return (len(left.prerelease) > len(right.prerelease)) - (
        len(left.prerelease) < len(right.prerelease)
    )


def _next_component(major, minor, patch, components):
    if components == 1:
        return Version(major + 1, 0, 0, ())
    if components == 2:
        return Version(major, minor + 1, 0, ())
    return Version(major, minor, patch + 1, ())


def _parse_comparator(text):
    match = RANGE_RE.fullmatch(text.strip())
    if not match:
        raise ValueError("invalid version requirement")
    operator = match.group(1) or "^"
    version, components = parse_requirement_target(match.group(2))
    if operator == ">=":
        bounds = Bounds(version, True, None, False)
    elif operator == ">":
        if components < 3:
            bounds = Bounds(_next_component(*version.core, components), True, None, False)
        else:
            bounds = Bounds(version, False, None, False)
    elif operator == "<=":
        if components < 3:
            bounds = Bounds(None, False, _next_component(*version.core, components), False)
        else:
            bounds = Bounds(None, False, version, True)
    elif operator == "<":
        bounds = Bounds(None, False, version, False)
    elif operator == "=":
        if components < 3:
            upper = _next_component(*version.core, components)
            bounds = Bounds(version, True, upper, False)
        else:
            bounds = Bounds(version, True, version, True)
    elif operator == "~":
        if components < 2:
            upper = Version(version.major + 1, 0, 0, ())
        else:
            upper = Version(version.major, version.minor + 1, 0, ())
        bounds = Bounds(version, True, upper, False)
    else:
        if components < 2 or version.major:
            upper = Version(version.major + 1, 0, 0, ())
        elif components < 3:
            upper = Version(0, version.minor + 1, 0, ())
        elif version.major:
            upper = Version(version.major + 1, 0, 0, ())
        elif version.minor:
            upper = Version(0, version.minor + 1, 0, ())
        else:
            upper = Version(0, 0, version.patch + 1, ())
        bounds = Bounds(version, True, upper, False)
    return version, bounds


def matches_requirement(candidate, requirement):
    """Return whether a version satisfies Cargo-style conjunctive comparators."""
    version = parse_version(candidate)
    if not isinstance(requirement, str) or not requirement.strip():
        raise ValueError("requirement must be nonempty text")
    comparators = [_parse_comparator(part) for part in requirement.split(",")]
    if version.prerelease and not any(
        ref.prerelease and ref.core == version.core for ref, _ in comparators
    ):
        return False
    for _, bounds in comparators:
        if bounds.lower is not None:
            ordering = compare_versions(version, bounds.lower)
            if ordering < 0 or (ordering == 0 and not bounds.lower_inclusive):
                return False
        if bounds.upper is not None:
            ordering = compare_versions(version, bounds.upper)
            if ordering > 0 or (ordering == 0 and not bounds.upper_inclusive):
                return False
    return True


def _safe_name(name):
    return isinstance(name, str) and NAME_RE.fullmatch(name) is not None


def _read_regular(path, limit, label):
    try:
        before = os.lstat(path)
    except OSError as exc:
        raise ScanError(f"cannot inspect {label}: {exc}") from exc
    if not stat.S_ISREG(before.st_mode):
        raise ScanError(f"{label} is not a regular file")
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        raise ScanError("platform cannot safely refuse symbolic links")
    try:
        descriptor = os.open(path, os.O_RDONLY | nofollow)
    except OSError as exc:
        raise ScanError(f"cannot safely open {label}: {exc}") from exc
    try:
        with os.fdopen(descriptor, "rb") as stream:
            current = os.fstat(stream.fileno())
            if not stat.S_ISREG(current.st_mode):
                raise ScanError(f"{label} is not a regular file")
            if current.st_size > limit:
                raise ScanError(f"{label} exceeds the {limit}-byte read limit")
            content = stream.read(limit)
            if os.fstat(stream.fileno()).st_size > limit:
                raise ScanError(f"{label} exceeds the {limit}-byte read limit")
    except ScanError:
        raise
    except OSError as exc:
        raise ScanError(f"cannot read {label}: {exc}") from exc
    if len(content) != current.st_size:
        raise ScanError(f"{label} changed while being read")
    if len(content) > limit:
        raise ScanError(f"{label} exceeds the {limit}-byte read limit")
    return content


def _load_lock(lock_path, *, forks_only=False, sources=None):
    """Parse the lock. When ``sources`` is a set and ``forks_only`` is set,
    it receives ``(name, raw_version)`` for fork entries carrying a
    ``source`` key (an alternate registry or git dependency)."""
    content = _read_regular(lock_path, MAX_LOCK_BYTES, "Cargo.lock")
    try:
        lock = tomllib.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ScanError(f"invalid Cargo.lock: {exc}") from exc
    packages = lock.get("package")
    if not isinstance(packages, list):
        raise ScanError("Cargo.lock has no package list")
    locked = {}
    try:
        for package in packages:
            if not isinstance(package, dict):
                raise ValueError("package entry must be a table")
            name = package.get("name")
            if not _safe_name(name):
                raise ValueError("package name is not a safe path component")
            raw_version = package.get("version")
            version = parse_version(raw_version)
            if forks_only:
                # Review identity includes build metadata, unlike SemVer precedence.
                if name in FORK_PARENTS:
                    locked.setdefault(name, {})[raw_version] = version
                    if sources is not None and "source" in package:
                        sources.add((name, raw_version))
            else:
                locked.setdefault(name, set()).add(version)
    except (ValueError, TypeError) as exc:
        raise ScanError(f"invalid Cargo.lock package entry: {exc}") from exc
    return content, locked


def _parse_advisory(content, expected_package, expected_id):
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("advisory is not UTF-8") from exc
    match = FENCE_RE.search(text)
    if not match:
        raise ValueError("missing TOML front matter fence")
    try:
        data = tomllib.loads(match.group(1))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"invalid TOML front matter: {exc}") from exc
    advisory = data.get("advisory")
    versions = data.get("versions")
    if not isinstance(advisory, dict) or not isinstance(versions, dict):
        raise ValueError("front matter requires advisory and versions tables")
    identifier = advisory.get("id")
    package = advisory.get("package")
    published = advisory.get("date")
    informational = advisory.get("informational")
    withdrawn = advisory.get("withdrawn")
    if not isinstance(identifier, str) or identifier != expected_id:
        raise ValueError("advisory id does not match its filename")
    if not ID_RE.fullmatch(identifier):
        raise ValueError("invalid advisory id")
    if package != expected_package or not _safe_name(package):
        raise ValueError("advisory package does not match its directory")
    if not isinstance(published, (str, date, datetime)):
        raise ValueError("advisory date is missing or invalid")
    if isinstance(published, str):
        try:
            date.fromisoformat(published)
        except ValueError as exc:
            raise ValueError("advisory date is invalid") from exc
    if isinstance(published, datetime):
        published = published.date()
    if informational is not None and not isinstance(informational, str):
        raise ValueError("informational must be text")
    if withdrawn is not None and not isinstance(withdrawn, (str, date, datetime)):
        raise ValueError("withdrawn must be a date")
    if isinstance(withdrawn, str):
        try:
            withdrawn = date.fromisoformat(withdrawn)
        except ValueError as exc:
            raise ValueError("withdrawn date is invalid") from exc
    if isinstance(withdrawn, datetime):
        withdrawn = withdrawn.date()
    parsed_ranges = {}
    for field in ("patched", "unaffected"):
        ranges = versions.get(field, [])
        if not isinstance(ranges, list) or any(
            not isinstance(item, str) for item in ranges
        ):
            raise ValueError(f"versions.{field} must be a list of strings")
        for requirement in ranges:
            try:
                [_parse_comparator(part) for part in requirement.split(",")]
            except ValueError as exc:
                message = f"invalid versions.{field} requirement: {exc}"
                raise ValueError(message) from exc
        parsed_ranges[field] = ranges
    return {
        "id": identifier,
        "informational": informational,
        "withdrawn": bool(withdrawn),
        "patched": parsed_ranges["patched"],
        "unaffected": parsed_ranges["unaffected"],
    }


def _kind(informational):
    return {"unmaintained": "unmaintained", "unsound": "unsound"}.get(
        informational, "notice" if informational is not None else "vulnerability"
    )


def _sanitized_id(filename):
    """Render an unsafe advisory filename stem as a printable identifier."""
    identifier = filename[:-3] if filename.endswith(".md") else filename
    sanitized = re.sub(r"[^A-Za-z0-9_.+-]", "_", identifier)
    return sanitized or "unknown"


def _record(identifier, package, version, kind, *, fork=None):
    rendered_version = _version_text(version) if fork is None else f"{fork}@{version}"
    return (
        f"advisory id={identifier} package={package} version={rendered_version} "
        f"kind={kind}"
    )


def _database_root(path):
    try:
        mode = os.lstat(path).st_mode
    except OSError as exc:
        raise ScanError(f"cannot inspect advisory database root: {exc}") from exc
    if not stat.S_ISDIR(mode):
        raise ScanError("advisory database root is not a real directory")
    return path


def _candidate_names(package_path, package, remaining):
    try:
        mode = os.lstat(package_path).st_mode
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ScanError(f"cannot inspect package directory {package}: {exc}") from exc
    if not stat.S_ISDIR(mode):
        raise ScanError(f"package path is not a real directory: {package}")
    names = []
    try:
        with os.scandir(package_path) as directory:
            for entry in directory:
                if entry.name.startswith("RUSTSEC-") and entry.name.endswith(".md"):
                    if len(names) >= remaining:
                        raise ScanError("advisory candidate count exceeds its configured limit")
                    names.append(entry.name)
    except OSError as exc:
        raise ScanError(f"cannot read package directory {package}: {exc}") from exc
    names.sort()
    return names


def scan(lock_path, database_path):
    """Return vulnerability records, warning records, skipped counts, and
    malformed-file notices."""
    lock_bytes, locked = _load_lock(lock_path)
    remaining = MAX_TOTAL_BYTES - len(lock_bytes)
    if remaining < 0:
        raise ScanError("Cargo.lock exceeds the aggregate read budget")
    root = _database_root(database_path)
    crates_path = os.path.join(root, "crates")
    try:
        crates_mode = os.lstat(crates_path).st_mode
    except OSError as exc:
        raise ScanError(
            f"cannot inspect advisory database crates directory: {exc}"
        ) from exc
    if not stat.S_ISDIR(crates_mode):
        raise ScanError("advisory database crates path is not a real directory")
    vulnerabilities = []
    warnings = []
    malformed = []
    withdrawn = 0
    candidate_count = 0
    for package in sorted(locked):
        if not _safe_name(package):
            raise ScanError("unsafe package name in lock")
        package_path = os.path.join(crates_path, package)
        names = _candidate_names(package_path, package, MAX_ADVISORY_FILES - candidate_count)
        candidate_count += len(names)
        for name in names:
            path = os.path.join(package_path, name)
            try:
                mode = os.lstat(path).st_mode
            except OSError as exc:
                raise ScanError(f"cannot inspect advisory {path}: {exc}") from exc
            if not stat.S_ISREG(mode):
                raise ScanError(f"advisory is not a regular file: {path}")
            try:
                advisory_size = os.stat(path, follow_symlinks=False).st_size
            except OSError as exc:
                raise ScanError(f"cannot inspect advisory {path}: {exc}") from exc
            if advisory_size > MAX_ADVISORY_BYTES:
                raise ScanError(
                    f"advisory exceeds the {MAX_ADVISORY_BYTES}-byte read limit"
                )
            allowance = min(MAX_ADVISORY_BYTES, remaining)
            content = _read_regular(path, allowance, "advisory " + path)
            remaining -= len(content)
            expected_id = name[:-3]
            try:
                advisory = _parse_advisory(content, package, expected_id)
            except ValueError as exc:
                malformed.append(f"{path}: {exc}")
                for version in sorted(
                    locked[package], key=cmp_to_key(compare_versions)
                ):
                    warnings.append(
                        _record(_sanitized_id(name), package, version, "unreadable")
                    )
                continue
            if advisory["withdrawn"]:
                withdrawn += 1
                continue
            kind = _kind(advisory["informational"])
            for version in sorted(locked[package], key=cmp_to_key(compare_versions)):
                if any(
                    matches_requirement(_version_text(version), item)
                    for item in advisory["unaffected"]
                ):
                    continue
                if any(
                    matches_requirement(_version_text(version), item)
                    for item in advisory["patched"]
                ):
                    continue
                record = _record(advisory["id"], package, version, kind)
                if kind == "vulnerability":
                    vulnerabilities.append(record)
                else:
                    warnings.append(record)
    skipped = len(malformed) + withdrawn
    return vulnerabilities, warnings, skipped, malformed


def fork_parent_records(lock_path, database_path):
    """List parent advisories of locked forks. Versions are unrelated, so none is matched."""
    sourced = set()
    _, locked = _load_lock(lock_path, forks_only=True, sources=sourced)
    crates_path = os.path.join(_database_root(database_path), "crates")
    records = []
    remaining = MAX_TOTAL_BYTES
    candidate_count = 0
    for fork, parent in sorted(FORK_PARENTS.items()):
        if fork not in locked:
            continue
        package_path = os.path.join(crates_path, parent)
        names = _candidate_names(package_path, parent, MAX_ADVISORY_FILES - candidate_count)
        candidate_count += len(names)
        builds = locked[fork]
        precedence = cmp_to_key(compare_versions)
        versions = sorted(builds, key=lambda raw: (precedence(builds[raw]), raw))
        for name in names:
            identifier = name[:-3]
            path = os.path.join(package_path, name)
            limit = min(MAX_ADVISORY_BYTES, remaining)
            content = _read_regular(path, limit, "advisory " + path)
            remaining -= len(content)
            try:
                if _parse_advisory(content, parent, identifier)["withdrawn"]:
                    continue
                kind = "fork-parent"
            except ValueError:
                identifier = _sanitized_id(name)
                kind = "unreadable"
            for version in versions:
                # Source-bound fork builds cannot be matched to the reviewed
                # path build of the same version; they stay unaccepted.
                kind_text = (
                    "unreadable"
                    if identifier == "RUSTSEC-2026-0524"
                    and (fork, version) in sourced
                    else kind
                )
                records.append(
                    _record(identifier, parent, version, kind_text, fork=fork)
                )
    return records


def _version_text(version):
    value = f"{version.major}.{version.minor}.{version.patch}"
    if version.prerelease:
        value += "-" + ".".join(map(str, version.prerelease))
    return value


def format_report(vulnerabilities, warnings, skipped=0):
    lines = ["vulnerabilities:"]
    lines.extend(vulnerabilities)
    lines.append("warnings:")
    lines.extend(warnings)
    lines.append(
        f"summary: vulnerabilities={len(vulnerabilities)} "
        f"warnings={len(warnings)} skipped={skipped}"
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", required=True, help="root Cargo.lock path")
    parser.add_argument("--database", required=True, help="cloned advisory-db root")
    args = parser.parse_args(argv)
    try:
        vulnerabilities, warnings, skipped, malformed = scan(args.lock, args.database)
        warnings.extend(fork_parent_records(args.lock, args.database))
    except ScanError as exc:
        print(f"RustSec scan error: {exc}", file=sys.stderr)
        return 2
    for message in malformed:
        print(f"RustSec malformed advisory skipped: {message}", file=sys.stderr)
    print(format_report(vulnerabilities, warnings, skipped))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
