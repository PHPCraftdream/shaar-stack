"""Annotate every reported advisory; in a full run fail on one without a live acceptance."""

import argparse
import datetime
import os
import re
import sys
import tomllib

ENTRY = re.compile(r"advisory id=(\S+) package=(\S+) version=(\S+) kind=(\S+)")
FIELDS = {"id", "package", "reason", "expires"}


def load_accepted(text):
    accepted = {}
    for item in tomllib.loads(text).get("accepted", []):
        if (set(item) != FIELDS or type(item["expires"]) is not datetime.date
                or any(not isinstance(item[key], str) or not item[key].strip() or "\n" in item[key]
                       for key in FIELDS - {"expires"})):
            raise ValueError("an acceptance needs id, package, one-line reason and an expiry date")
        key = (item["id"], item["package"])
        if key in accepted:
            raise ValueError("duplicate acceptance: " + item["id"])
        accepted[key] = item
    return accepted


def judge(report, accepted, today):
    """Return (lines, rejected, unused) for the entries of one report."""
    lines, rejected, seen = [], 0, set()
    for line in report.splitlines():
        match = ENTRY.fullmatch(line.strip())
        if not match:
            continue
        identifier, package, version, kind = match.groups()
        seen.add((identifier, package))
        item = accepted.get((identifier, package))
        if item is None:
            verdict = "NOT ACCEPTED"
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
    for identifier, package in unused:
        print(f"::notice::accepted advisory no longer reported: {identifier} {package}")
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
