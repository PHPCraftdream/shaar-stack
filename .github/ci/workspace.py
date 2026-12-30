"""Cargo and test runs outside the selected targets: dependents, isolated cases, non-empty runs."""

import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

RAN = re.compile(rb"^(?:Ran (\d+) tests? in |test result: \S+ (\d+) passed; (\d+) failed)")


def runner():
    # Loaded on demand: `counted` must work with whatever Python a job already has.
    spec = importlib.util.spec_from_file_location("workspace_runner", Path(__file__).with_name("run.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def features(run):
    return ",".join(sorted(package + "/" + feature
                           for (package, _, _), names in run.POLICY.REQUIRED_FEATURES.items() for feature in names))


def dependents(run, targets):
    """A changed library must not break a package that uses it."""
    run.validate(targets)
    if not any(spec["kind"] == "lib" for spec in targets):
        return
    directory = run.ROOT / "target/ci-selected"
    directory.mkdir(parents=True, exist_ok=True)
    _, status = run.capture(["cargo", "clippy", "--workspace", "--lib", "--bins", "--locked",
                             "--features", features(run), "--", "-D", "warnings"],
                            directory / "dependents.lint.log")
    if status:
        raise ValueError("a dependent of the changed library does not lint: " + str(status))


def isolated_skips(run):
    return [argument for name in sorted(run.POLICY.ISOLATED_CASES) for argument in ("--skip", name)]


def isolated(run):
    """The full scope skips these in the parallel run and runs each alone here."""
    directory = run.ROOT / "target/ci-selected"
    directory.mkdir(parents=True, exist_ok=True)
    for index, name in enumerate(sorted(run.POLICY.ISOLATED_CASES)):
        # With one thread the harness writes the name before the case runs and its result after,
        # so a line that the product writes to stderr meanwhile must not land between them.
        output, status = run.capture(["cargo", "test", "--locked", "--workspace", "--lib", "--features", features(run),
                                      "--", "--exact", "--color", "never", "--test-threads=1", name],
                                     directory / f"isolated-{index}.log",
                                     stderr=directory / f"isolated-{index}.stderr.log")
        if status:
            raise ValueError("isolated case failed: " + name)
        if output.splitlines().count("test " + name + " ... ok") != 1:
            raise ValueError("isolated case did not run exactly once: " + name)


def counted(command, output):
    """Run a test command, pass its output through, and refuse a green run of zero tests."""
    total = 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
        for line in process.stdout:
            output.write(line)
            output.flush()
            match = RAN.match(line)
            if match:
                total += sum(int(value) for value in match.groups() if value)
    if process.returncode:
        return process.returncode
    if not total:
        raise ValueError("the command succeeded without running any test")
    return 0


def main():
    mode = sys.argv[1]
    if mode == "counted":
        raise SystemExit(counted(sys.argv[2:], sys.stdout.buffer))
    run = runner()
    if mode == "dependents":
        dependents(run, json.loads(os.environ["CI_TARGETS"]))
    elif mode == "isolated":
        isolated(run)
    elif mode == "isolated-skips":
        # Bytes keep a carriage return out of the shell arguments on Windows.
        sys.stdout.buffer.write("".join(value + "\n" for value in isolated_skips(run)).encode("ascii"))
    else:
        raise ValueError("unknown workspace mode")


if __name__ == "__main__":
    main()
