# SPDX-License-Identifier: MIT OR Apache-2.0
"""Record which repository files a prepare recipe read, and detect stale trees.

Usage: python -I recipe_inputs.py ROOT --record TREE [--record TREE ...] SCRIPT [ARGS ...]

Runs SCRIPT as `__main__` under an audit hook and, only if it succeeds, writes into
every TREE the digests of all files under ROOT it opened: the recipe itself, imported
helpers, patch sources, locks and pinned manifests. The arguments (archive paths
masked) are recorded too. `target/` and archives are not
inputs (archive pins live in the recipe scripts). No list is maintained by hand.
"""
from __future__ import annotations

import hashlib
import json
import os
import runpy
import sys
from pathlib import Path

RECORD = "local-inputs.json"
ARCHIVE_SUFFIXES = (".crate", ".tar.gz", ".tgz")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def arguments(argv) -> list[str]:
    """Recipe arguments as recorded: where the archives lie is not an input."""
    return ["<archive>" if word.endswith(ARCHIVE_SUFFIXES) else word for word in argv]


def stale_reason(root: Path, trees: tuple[str, ...], argv: list[str]) -> str | None:
    """None: nothing prepared yet. "": made from the current inputs. Else why not."""
    present = [tree for tree in trees if os.path.lexists(root / tree)]
    if not present:
        return None
    if len(present) != len(trees):
        return "incomplete: " + ", ".join(t for t in trees if t not in present) + " is missing"
    changed: set[str] = set()
    for tree in trees:
        try:
            record = json.loads((root / tree / RECORD).read_text(encoding="utf-8"))
            inputs = dict(record["inputs"])
            if record["argv"] != arguments(argv):
                changed.add("recipe arguments")
        except (OSError, ValueError, KeyError, TypeError):
            inputs = {}
        if not inputs:
            return f"unknown origin: {tree} has no usable record of its recipe inputs"
        for name, expected in inputs.items():
            path = root / name
            if not path.is_file() or digest(path) != expected:
                changed.add(name)
    return "recipe inputs changed: " + ", ".join(sorted(changed)) if changed else ""


def _relative(root: str, opened) -> str | None:
    if not isinstance(opened, (str, bytes)):
        return None
    path = os.path.abspath(os.fsdecode(opened))
    if not os.path.normcase(path).startswith(os.path.normcase(root + os.sep)):
        return None
    name = path[len(root) + 1:].replace(os.sep, "/")
    parts = name.split("/")
    if parts[0] == "target" or "__pycache__" in parts or name.endswith(ARCHIVE_SUFFIXES):
        return None
    return name


def main(argv: list[str]) -> None:
    root = os.path.abspath(argv[0])
    rest = argv[1:]
    trees = []
    while rest[:1] == ["--record"]:
        trees.append(Path(root, rest[1]))
        rest = rest[2:]
    script = os.path.abspath(rest[0])
    opened: set[str] = set()

    def hook(event, args):
        if event == "open":
            name = _relative(root, args[0])
            if name is not None:
                opened.add(name)

    # Cached bytecode would hide the source read of an imported helper.
    sys.dont_write_bytecode = True
    sys.pycache_prefix = os.path.join(root, "target", ".no-pycache")
    sys.argv = [script, *rest[1:]]
    sys.addaudithook(hook)
    try:
        runpy.run_path(script, run_name="__main__")
    except SystemExit as exit_:
        if exit_.code not in (None, 0):
            raise
    inputs = {name: digest(Path(root, name)) for name in sorted(opened) if Path(root, name).is_file()}
    text = json.dumps({"argv": arguments(rest), "inputs": inputs}, indent=2) + "\n"
    for tree in trees:
        (tree / RECORD).write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1:])
