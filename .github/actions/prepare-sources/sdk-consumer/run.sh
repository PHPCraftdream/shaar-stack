#!/usr/bin/env bash
set -euo pipefail

# The documented detached-consumer recipe: the manifest is rendered from the product root
# manifest into a directory that is not the fixture directory and has a space in its name.
fixture=.github/actions/prepare-sources/sdk-consumer
consumer="target/sdk consumer checkout"
export CARGO_TARGET_DIR="$PWD/target/sdk consumer target"
stderr_file=$(mktemp)
artifact_file=$(mktemp)
trap 'rm -f "$stderr_file" "$artifact_file"' EXIT

python -I -m unittest discover -s .github/scripts/tests/notice_tests -p 'test_sdk_*.py'
rm -rf -- "$consumer"
mkdir -p -- "$consumer/src"
cp "$fixture/src/main.rs" "$consumer/src/main.rs"
python -I "$fixture/render_consumer_manifest.py" Cargo.toml "$consumer/Cargo.toml"
cp Cargo.lock "$consumer/Cargo.lock"
(cd "$consumer" && cargo metadata --format-version 1 >/dev/null)
python -I .github/scripts/tests/notice_tests/sdk_consumer_lock.py --product-lock Cargo.lock --consumer-lock "$consumer/Cargo.lock" --root-package shaar-sdk-consumer
(cd "$consumer" && cargo build --locked)
if ! (cd "$consumer" && cargo run --locked) 2>"$stderr_file"; then
    cat "$stderr_file" >&2
    exit 1
fi
if grep -En '^(shaar: |shaar-server: |shaar-client: )' "$stderr_file"; then
    echo "SDK consumer emitted product diagnostics to stderr" >&2
    exit 1
fi

# Compile the public-network walkthroughs against the detached manifest. Never run them.
mkdir -p -- "$consumer/examples"
cp crates/shaar/examples/key_only_{server,client}.rs "$consumer/examples/"
(cd "$consumer" && cargo build --locked --example key_only_server --example key_only_client)

# Only the loopback contacts walkthrough runs; its explicit sink writes to stderr.
cp crates/shaar/examples/contacts.rs "$consumer/examples/contacts.rs"
contacts=$(cd "$consumer" && cargo run --locked --example contacts -- contacts-state)
if [ "$contacts" != "SDK_CONTACTS_OK" ]; then
    echo "expected the SDK_CONTACTS_OK receipt, found: $contacts" >&2
    exit 1
fi

# The composed detached case: stage the example into the rendered workspace,
# build it there, and run the product-side driver against that one executable.
# The driver requires exactly one final receipt and a normal child exit; its
# internal absolute deadlines cover scenario, teardown and reap stages, but
# the FULL 120 s wall bound is enforced by the GNU `timeout` wrapper below,
# not by the driver alone (its transit startup is unbounded by design).
if ! command -v timeout >/dev/null 2>&1; then
    echo "GNU 'timeout' is required to bound the composed scenario at 120 s" >&2
    exit 1
fi
mkdir -p -- "$consumer/examples"
cp "$fixture/examples/composed.rs" "$consumer/examples/composed.rs"
(cd "$consumer" && cargo build --locked --example composed \
    --message-format=json) >"$artifact_file"
example=$(python -I - "$artifact_file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as artifacts:
    for line in artifacts:
        message = json.loads(line)
        if (message.get("reason") == "compiler-artifact"
                and message.get("target", {}).get("name") == "composed"):
            executable = message.get("executable")
            if executable:
                print(executable)
                break
    else:
        raise SystemExit("Cargo did not report the composed example executable")
PY
)
case "$(uname -s)" in
    # Git Bash on Windows: pwd returns an MSYS /d/... path that the driver's
    # std::env::var + native process spawn would not resolve; hand the child a
    # native Windows path (mixed form: drive letter with forward slashes).
    MINGW*|MSYS*|CYGWIN*) example_abs=$(cygpath -am "$example") ;;
    *) example_abs="$(cd -- "$(dirname -- "$example")" && pwd)/$(basename -- "$example")" ;;
esac
output_file=$(mktemp)
trap 'rm -f "$stderr_file" "$artifact_file" "$output_file"' EXIT
# Build the product harness BEFORE the timed run: a cold build must not consume the 120 s scenario budget.
cargo test --locked -p shaar --test identity --no-run
# Outer wall bound for the composed `cargo test` run only; the build above
# stays outside it. `-k 1s 119s`: SIGTERM at 119 s, SIGKILL 1 s later, so the
# TOTAL is at most 120 s including the kill grace. This assumes GNU coreutils
# `timeout` syntax and signal semantics; the `command -v` guard above only
# verifies that a name resolves on PATH, not that it is the compatible GNU
# implementation. No availability or compatibility has been tested or claimed
# here for any environment, including Git Bash. `timeout` runs the command in
# its own process group, so the whole cargo/test tree is signalled.
if ! SHAAR_SDK_COMPOSED_EXE="$example_abs" \
    timeout -k 1s 119s \
    cargo test --locked -p shaar --test identity -- \
    process_smoke::composed::sdk_consumer::detached_key_only_handler --ignored --exact --nocapture \
    2>"$stderr_file" | tee "$output_file"; then
    cat "$stderr_file" >&2
    exit 1
fi
receipts=$(grep -c '^SDK_CONSUMER_COMPOSED_OK$' "$output_file" || true)
if [ "$receipts" != "1" ]; then
    echo "expected exactly one SDK_CONSUMER_COMPOSED_OK receipt, found $receipts" >&2
    exit 1
fi
paths=$(grep -c '^SDK_CONSUMER_COMPOSED_PATH=native$' "$output_file" || true)
if [ "$paths" != "1" ]; then
    echo "expected exactly one SDK_CONSUMER_COMPOSED_PATH=native line, found $paths" >&2
    exit 1
fi

# An application with its own lock and dependencies adds the SDK by the documented steps.
bash "$fixture/existing/run.sh"
