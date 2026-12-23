"""Add the Sha'ar SDK to an application that already exists. Reads only, never writes.

fragment  prints the dependency line and the [patch.crates-io] block to paste
check     reads `cargo metadata` output; fails unless every patched crate is the prepared copy
align     prints `cargo update` commands toward the tested versions; warns about untested ones
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE_FEATURE = "shaar-native-gate"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# `python -I` leaves the script directory out of sys.path.
RENDER = _load("sdk_consumer_render_impl", HERE / "render_consumer_manifest.py")
LOCKS = _load(
    "sdk_consumer_lock_impl",
    HERE.parents[3] / ".github/scripts/tests/notice_tests/sdk_consumer_lock.py",
)


def _read_toml(path: Path) -> dict:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"cannot read {path.as_posix()} as TOML: {error}") from error


def _manifest(path: Path) -> Path:
    manifest = (path / "Cargo.toml" if path.is_dir() else path).resolve()
    if not manifest.is_file():
        raise ValueError(f"no manifest at {path.as_posix()}")
    return manifest


def fragment(checkout: Path, app: Path, member: Path | None = None) -> tuple[str, list[str]]:
    """The text to paste, and notes about what the application already patches."""
    app = _manifest(app)
    member = _manifest(member) if member else app
    patches = RENDER.rebased_patches(checkout / "Cargo.toml", app.parent)
    shaar = RENDER._rebase((checkout / RENDER.SHAAR_PATH_IN_ROOT).resolve(), member.parent)
    existing = _read_toml(app).get("patch", {}).get("crates-io", {})
    notes = []
    if existing:
        notes.append(
            "the application already has [patch.crates-io]: add the entries to that table, "
            "a second table is a TOML error"
        )
        ours = sorted(set(existing) & {crate for crate, _ in patches})
        if ours:
            notes.append(f"the application patches the same crates itself: {', '.join(ours)}")
    lines = [
        "# Under [dependencies] of the crate that uses the SDK.",
        f"shaar = {{ path = {RENDER._toml_string(shaar)} }}",
        "",
        "# In the workspace root manifest. It applies to the whole application.",
        "[patch.crates-io]",
        *RENDER.patch_lines(patches),
    ]
    return "\n".join(lines) + "\n", notes


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(os.path.realpath(left)) == os.path.normcase(os.path.realpath(right))


def prepared_copies(checkout: Path) -> dict[str, tuple[str, Path]]:
    """Each patched crate of the product: the version and directory of its prepared copy."""
    manifest = checkout / "Cargo.toml"
    table = RENDER._patch_table(_read_toml(manifest), manifest.as_posix())
    copies = {}
    for crate, entry in table.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ValueError(f"patch entry '{crate}' has no path")
        directory = (checkout / entry["path"]).resolve()
        package = _read_toml(directory / "Cargo.toml").get("package", {})
        if not isinstance(package.get("version"), str):
            raise ValueError(f"prepared copy of '{crate}' names no version")
        copies[crate] = (package["version"], directory)
    return copies


def check_metadata(metadata: dict, checkout: Path) -> list[str]:
    """Every way the resolved graph differs from the reviewed one; empty when none does."""
    copies = prepared_copies(checkout)
    try:
        packages = {package["id"]: package for package in metadata["packages"]}
        nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}

        def directory(package: dict) -> Path:
            return Path(package["manifest_path"]).parent

        def prepared(package: dict) -> bool:
            copy = copies[package["name"]]
            return package["source"] is None and _same_path(directory(package), copy[1])

        problems = []
        roots = [
            key for key, package in packages.items()
            if package["name"] == "shaar"
            and _same_path(directory(package), checkout / RENDER.SHAAR_PATH_IN_ROOT)
        ]
        if not roots:
            problems.append("the application does not depend on shaar from this checkout")
        used, pending = set(), list(roots)
        while pending:
            key = pending.pop()
            if key not in used:
                used.add(key)
                pending.extend(nodes[key]["dependencies"])
        for key, package in packages.items():
            name, version = package["name"], package["version"]
            if name not in copies or prepared(package):
                continue
            tested = copies[name][0]
            if version == tested:
                kind = "a registry" if str(package["source"]).startswith("registry+") else "another"
                problems.append(
                    f"{name} {version} is {kind} copy, not the prepared one; "
                    f"run: cargo update -p {name}@{version} --precise {tested}"
                )
            elif key in used:
                problems.append(f"shaar uses {name} {version} without the patch (prepared: {tested})")
        for key, node in nodes.items():
            if packages[key]["name"] == "iroh" and GATE_FEATURE in node["features"]:
                problems.append(f"iroh has the test-only feature {GATE_FEATURE}")
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"not `cargo metadata --format-version 1` output: {error!r}") from error
    return sorted(problems)


def _compatible(name: str, version: str) -> tuple[str, str]:
    """Versions with an equal key are the ones Cargo unifies into one."""
    core = version.split("+", 1)[0]
    if "-" in core:
        return name, core
    major, minor, patch = (core.split(".") + ["", ""])[:3]
    if major != "0":
        return name, major
    return name, f"0.{minor}" if minor != "0" else f"0.0.{patch}"


def _shaar_closure(packages: list[dict]) -> list[dict] | None:
    """What shaar pulls in according to the lock, or None while the lock has no shaar."""
    by_name: dict[str, list[int]] = {}
    for index, package in enumerate(packages):
        by_name.setdefault(package["name"], []).append(index)
    pending = [i for i in by_name.get("shaar", []) if "source" not in packages[i]]
    if not pending:
        return None
    used = set()
    while pending:
        index = pending.pop()
        if index in used:
            continue
        used.add(index)
        for dependency in packages[index].get("dependencies", []):
            name, *rest = dependency.split(" ")
            pending.extend(
                i for i in by_name.get(name, []) if not rest or packages[i]["version"] == rest[0]
            )
    return [packages[i] for i in sorted(used)]


def align(app: list[dict], product: list[dict]) -> tuple[list[str], list[str]]:
    """Commands toward the tested versions, and warnings about versions nobody tested."""
    tested = {_compatible(p["name"], p["version"]): p["version"] for p in product}
    exact = {(p["name"], p["version"]) for p in product}
    names = {p["name"] for p in product}
    closure = _shaar_closure(app)
    commands, warnings = [], []
    for package in app if closure is None else closure:
        name, version = package["name"], package["version"]
        source = package.get("source")
        # Before the first resolution only the crates shared with the product are of interest.
        if source is None or (closure is None and name not in names):
            continue
        want = tested.get(_compatible(name, version))
        if source.startswith("registry+") and want and want != version:
            commands.append(f"cargo update -p {name}@{version} --precise {want}")
        if (name, version) not in exact:
            warnings.append(f"untested version: {name} {version}")
    return sorted(commands), sorted(warnings)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--checkout", type=Path, default=HERE.parents[3],
                        help="the Sha'ar checkout with prepared sources (default: this one)")
    commands = parser.add_subparsers(dest="command", required=True)
    paste = commands.add_parser("fragment")
    paste.add_argument("--app", type=Path, required=True, help="workspace root of the application")
    paste.add_argument("--member", type=Path, help="the crate that uses the SDK, if not the root")
    check = commands.add_parser("check")
    check.add_argument("--metadata", type=Path, required=True,
                       help="file with `cargo metadata --format-version 1` output")
    update = commands.add_parser("align")
    update.add_argument("--app-lock", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # The output is pasted into files and shells: no CR on Windows.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    try:
        checkout = args.checkout.resolve()
        if args.command == "fragment":
            text, notes = fragment(checkout, args.app, args.member)
            sys.stdout.write(text)
            for note in notes:
                print(f"note: {note}", file=sys.stderr)
        elif args.command == "check":
            # Bytes: json detects UTF-16, which a PowerShell redirect writes.
            metadata = json.loads(args.metadata.read_bytes())
            problems = check_metadata(metadata, checkout)
            for problem in problems:
                print(f"SDK check failed: {problem}", file=sys.stderr)
            if problems:
                return 1
            print("SDK_CHECK_OK")
        else:
            commands, warnings = align(
                LOCKS.load_lock(args.app_lock, "application"),
                LOCKS.load_lock(checkout / "Cargo.lock", "product"),
            )
            for warning in warnings:
                print(f"warning: {warning}", file=sys.stderr)
            for command in commands:
                print(command)
    except (OSError, ValueError) as error:
        print(f"SDK integration failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
