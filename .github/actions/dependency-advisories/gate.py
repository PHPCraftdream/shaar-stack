"""Annotate every reported advisory; in a full run fail on one without a live acceptance."""

import argparse
import datetime
import os
import re
import sys
import tomllib

ENTRY = re.compile(r"advisory id=(\S+) package=(\S+) version=(\S+) kind=(\S+)")
FIELDS = {"id", "package", "reason"}
# The gate runs in isolated mode. Validate the token without normalizing its version.
NAME = r"[A-Za-z0-9][A-Za-z0-9_.+-]*"
NUMBER = r"(?:0|[1-9][0-9]*)"
PRE = rf"(?:{NUMBER}|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
FORK = re.compile(
    rf"{NAME}@{NUMBER}\.{NUMBER}\.{NUMBER}"
    rf"(?:-{PRE}(?:\.{PRE})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def review_key(item, blocked):
    if not isinstance(item, dict):
        raise ValueError("each review must be a table")
    scope = "fork-parent" if blocked else item.get("kind", "direct")
    if scope not in ("direct", "fork-parent"):
        raise ValueError("acceptance kind must be direct or fork-parent")
    fields = FIELDS | ({"fork"} if scope == "fork-parent" else set())
    if not blocked:
        fields.add("expires")
        if "kind" in item:
            fields.add("kind")
        if type(item.get("expires")) is not datetime.date:
            raise ValueError("an acceptance needs an expiry date")
    if set(item) != fields:
        raise ValueError("review fields must be: " + ", ".join(sorted(fields)))
    for field in fields - {"expires"}:
        value = item[field]
        if not isinstance(value, str) or not value.strip() or value.splitlines() != [value]:
            raise ValueError(f"{field} must be nonempty one-line text")
    if scope == "fork-parent":
        if (not re.fullmatch(r"RUSTSEC-[0-9]{4}-[0-9]{4,}", item["id"])
                or not re.fullmatch(NAME, item["package"])):
            raise ValueError("invalid parent advisory id or package")
        if not FORK.fullmatch(item["fork"]):
            raise ValueError("fork must be an exact name@version token")
    return item["id"], item["package"], scope, item.get("fork", "")


def load_accepted(text):
    reviews = {}
    for section, items in tomllib.loads(text).items():
        if section not in ("accepted", "blocked") or not isinstance(items, list):
            raise ValueError("expected [[accepted]] or [[blocked]] reviews")
        for item in items:
            key = review_key(item, section == "blocked")
            if key in reviews:
                raise ValueError("duplicate or conflicting review: " + item["id"])
            reviews[key] = item
    return reviews


def judge(report, accepted, today):
    """Return (lines, rejected, unused) for the entries of one report."""
    lines, rejected, seen = [], 0, set()
    for line in report.splitlines():
        match = ENTRY.fullmatch(line.strip())
        if not match:
            continue
        identifier, package, version, kind = match.groups()
        scope = kind if kind in ("fork-parent", "unreadable") else "direct"
        key = (identifier, package, scope, version if scope == "fork-parent" else "")
        seen.add(key)
        item = accepted.get(key)
        if kind == "unreadable" or item is None:
            verdict = "NOT ACCEPTED"
        elif "expires" not in item:
            verdict = f"BLOCKED: {item['reason']}"
        elif today > item["expires"]:
            verdict = f"ACCEPTANCE EXPIRED on {item['expires']}"
        else:
            verdict = f"accepted until {item['expires']}: {item['reason']}"
        rejected += not verdict.startswith("accepted")
        lines.append(f"{identifier} {package} {version} ({kind}): {verdict}")
    return lines, rejected, sorted(set(accepted) - seen)


def main(argv=None, today=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    parser.add_argument("--accepted", required=True)
    parser.add_argument("--full", required=True, choices=("true", "false"))
    args = parser.parse_args(argv)
    with open(args.accepted, encoding="utf-8") as source:
        accepted = load_accepted(source.read())
    with open(args.report, encoding="utf-8") as source:
        lines, rejected, unused = judge(source.read(), accepted, today or datetime.date.today())
    for line in lines:
        print("::warning::RustSec " + line)
    for identifier, package, scope, fork in unused:
        item = accepted[identifier, package, scope, fork]
        label = "accepted" if "expires" in item else "blocked"
        print(f"::notice::{label} advisory no longer reported: {identifier} {package} ({scope}) {fork}".rstrip())
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as output:
            output.write("## RustSec advisories\n\n" + ("".join(f"- {line}\n" for line in lines) or "None reported.\n"))
    if rejected and args.full == "true":
        print(f"::error::{rejected} advisory entries lack a live acceptance", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
