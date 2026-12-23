"""Render the detached SDK consumer Cargo.toml from the product root manifest.

Reads the ``[patch.crates-io]`` table from the product root manifest, rebases
every patch path from the product root to the consumer manifest's parent
directory, and writes the complete consumer manifest used by the detached
consumer fixture. Every rebased patch target must exist; a missing prepared
source tree fails with nonzero status and the helper never falls back to the
crates.io registry. A patch entry or patch source that the helper cannot carry
over faithfully is an error, never a silent omission.
"""
from __future__ import annotations

import json
import os
import sys
import tomllib
from pathlib import Path, PureWindowsPath

PACKAGE_NAME = "shaar-sdk-consumer"
SHAAR_PATH_IN_ROOT = "crates/shaar"
PATCH_SECTION = "patch"  # top-level table name in the parsed document
PATCH_SOURCE = "crates-io"  # nested sub-table name under "patch"
# `io-std` reads the parent fixture's GO command; `time` bounds application
# deadlines; the rest serve the runtime, piped I/O and the exchange.
TOKIO_FEATURES = ["io-util", "io-std", "macros", "rt-multi-thread", "time"]
PREPARE_HINT = "product sources must be prepared first"


class ConsumerManifestError(ValueError):
    """Raised when the consumer manifest cannot be rendered."""


def _toml_string(value: str) -> str:
    """Quote ``value`` as a TOML basic string (safe for spaces and any Unicode)."""
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _rebase(target: Path, consumer_root: Path) -> str:
    """Express ``target`` (absolute) relative to ``consumer_root``: a forward-slash
    relative path when both live on the same drive, else an absolute one."""
    try:
        relative = Path(os.path.relpath(target, consumer_root))
    except ValueError:  # different drives on Windows
        relative = None
    if relative is None or relative.is_absolute() or PureWindowsPath(str(relative)).drive:
        return Path(os.path.abspath(target)).as_posix()
    return relative.as_posix()


def _patch_table(document: dict, label: str) -> dict:
    """The ``[patch.crates-io]`` table, checked to be the only non-empty patch source."""
    sections = document.get(PATCH_SECTION)
    table = sections.get(PATCH_SOURCE) if isinstance(sections, dict) else None
    if not isinstance(table, dict) or not table:
        raise ConsumerManifestError(
            f"product root manifest {label} has no non-empty [{PATCH_SECTION}.{PATCH_SOURCE}] "
            f"table; {PREPARE_HINT}"
        )
    others = sorted(name for name in sections if name != PATCH_SOURCE)
    if others:
        raise ConsumerManifestError(
            f"product root manifest {label} has patch sources the helper cannot carry over: "
            f"{', '.join(others)}"
        )
    return table


def rebased_patches(product_manifest: Path, consumer_root: Path) -> list[tuple[str, str]]:
    """Every patch entry of the product, its path expressed relative to ``consumer_root``."""
    product_root = product_manifest.resolve().parent
    label = product_manifest.as_posix()
    try:
        with product_manifest.open("rb") as handle:
            document = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConsumerManifestError(
            f"cannot read product root manifest {label} as TOML: {error}"
        ) from error
    rebased: list[tuple[str, str]] = []
    for crate, entry in _patch_table(document, label).items():
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ConsumerManifestError(f"patch entry '{crate}' in {label} has no path")
        extra = sorted(key for key in entry if key != "path")
        if extra:
            raise ConsumerManifestError(
                f"patch entry '{crate}' in {label} has keys the helper cannot carry over: "
                f"{', '.join(extra)}"
            )
        target = (product_root / entry["path"]).resolve()
        if not target.exists():
            raise ConsumerManifestError(
                f"prepared source tree for '{crate}' is missing: {target.as_posix()}; "
                f"{PREPARE_HINT}"
            )
        rebased.append((crate, _rebase(target, consumer_root)))
    return rebased


def patch_lines(rebased: list[tuple[str, str]]) -> list[str]:
    return [f"{crate} = {{ path = {_toml_string(path)} }}" for crate, path in rebased]


def render_manifest(product_manifest: Path, consumer_manifest: Path) -> str:
    """Render the consumer manifest with every patch entry rebased and write it."""
    product_manifest = Path(product_manifest)
    consumer_manifest = Path(consumer_manifest)
    product_root = product_manifest.resolve().parent
    consumer_root = consumer_manifest.resolve().parent
    rebased = rebased_patches(product_manifest, consumer_root)
    shaar_path = _rebase((product_root / SHAAR_PATH_IN_ROOT).resolve(), consumer_root)
    features = ", ".join(_toml_string(name) for name in TOKIO_FEATURES)
    lines = [
        "[workspace]",
        'resolver = "3"',
        "",
        "[package]",
        f"name = {_toml_string(PACKAGE_NAME)}",
        'version = "0.1.0"',
        'edition = "2024"',
        "publish = false",
        "",
        "[dependencies]",
        f"shaar = {{ path = {_toml_string(shaar_path)} }}",
        f'tokio = {{ version = "=1.54.1", features = [{features}] }}',
        "",
        f"[{PATCH_SECTION}.{PATCH_SOURCE}]",
    ]
    lines.extend(patch_lines(rebased))
    text = "\n".join(lines) + "\n"
    consumer_root.mkdir(parents=True, exist_ok=True)
    try:
        handle = consumer_manifest.open("x", encoding="utf-8", newline="\n")
    except FileExistsError as error:
        raise ConsumerManifestError(
            f"{consumer_manifest.as_posix()} already exists and is left unchanged; "
            "render to a fresh file name beside the host workspace manifest"
        ) from error
    with handle:
        handle.write(text)
    return text


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2:
        print(
            "usage: render_consumer_manifest.py <product-root-Cargo.toml> <output-consumer-Cargo.toml>",
            file=sys.stderr,
        )
        return 2
    try:
        render_manifest(Path(argv[0]), Path(argv[1]))
    except ConsumerManifestError as error:
        print(f"SDK consumer manifest rendering failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
