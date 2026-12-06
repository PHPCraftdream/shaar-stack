"""Compare a detached SDK consumer lock against the product lock (CI only)."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
import tomllib


def package_entries(lock: dict, label: str) -> list[dict]:
    packages = lock.get("package")
    if not isinstance(packages, list):
        raise ValueError(f"{label} lock has no package array")
    for index, package in enumerate(packages):
        if not isinstance(package, dict):
            raise ValueError(f"{label} lock package {index} is not a table")
        if not isinstance(package.get("name"), str) or not isinstance(package.get("version"), str):
            raise ValueError(f"{label} lock package {index} has no name or version")
        for field in ("source", "checksum"):
            if field in package and not isinstance(package[field], str):
                raise ValueError(f"{label} lock package {index} has an invalid {field}")
    return packages


def load_lock(path: Path, label: str) -> list[dict]:
    try:
        lock = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"cannot read {label} lock {path}: {error}") from error
    if not isinstance(lock, dict):
        raise ValueError(f"{label} lock root is not a table")
    return package_entries(lock, label)


def _identity(package: dict) -> tuple[str, str, str | None, str | None]:
    return (package["name"], package["version"], package.get("source"), package.get("checksum"))


def check_locks(product: list[dict], consumer: list[dict], root_name: str) -> str:
    roots = [package for package in consumer if package["name"] == root_name]
    if len(roots) != 1:
        raise ValueError(f"expected exactly one fixture root package {root_name!r}; found {len(roots)}")
    dependencies = roots[0].get("dependencies")
    if not isinstance(dependencies, list) or any(not isinstance(item, str) for item in dependencies):
        raise ValueError(f"fixture root package {root_name!r} has an invalid dependency list")
    if not any(dependency.split(" ", 1)[0] == "shaar" for dependency in dependencies):
        raise ValueError(f"fixture root package {root_name!r} does not depend on shaar")

    product_entries: dict[tuple[str, str], list[dict]] = {}
    for package in product:
        product_entries.setdefault((package["name"], package["version"]), []).append(package)

    checked = 0
    for package in consumer:
        if package is roots[0]:
            continue
        candidates = product_entries.get((package["name"], package["version"]), [])
        if not candidates:
            raise ValueError(
                f"consumer package {package['name']} {package['version']} is absent from product lock"
            )
        identity = _identity(package)
        if not any(_identity(candidate) == identity for candidate in candidates):
            product_sources = ", ".join(
                f"source={candidate.get('source')!r}, checksum={candidate.get('checksum')!r}"
                for candidate in candidates
            )
            raise ValueError(
                f"consumer package {package['name']} {package['version']} has source/checksum "
                f"{identity[2:]!r}, not present in product lock ({product_sources})"
            )
        checked += 1
    return (
        f"SDK_CONSUMER_LOCK_OK: {checked} non-root package entries match product lock; "
        f"ignored fixture root {root_name}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--product-lock", type=Path, required=True)
    parser.add_argument("--consumer-lock", type=Path, required=True)
    parser.add_argument("--root-package", required=True)
    args = parser.parse_args(argv)
    try:
        receipt = check_locks(
            load_lock(args.product_lock, "product"),
            load_lock(args.consumer_lock, "consumer"),
            args.root_package,
        )
    except ValueError as error:
        print(f"SDK consumer lock check failed: {error}", file=sys.stderr)
        return 1
    print(receipt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
