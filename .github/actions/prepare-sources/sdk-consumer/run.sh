#!/usr/bin/env bash
set -euo pipefail

fixture=.github/actions/prepare-sources/sdk-consumer
stderr_file=$(mktemp)
trap 'rm -f "$stderr_file"' EXIT
python -I -m unittest discover -s .github/scripts/tests/notice_tests -p test_sdk_consumer_lock.py
cp Cargo.lock "$fixture/Cargo.lock"
cargo build --manifest-path "$fixture/Cargo.toml"
python -I "$fixture/lock_check.py" --product-lock Cargo.lock --consumer-lock "$fixture/Cargo.lock" --root-package shaar-sdk-consumer
cargo build --manifest-path "$fixture/Cargo.toml" --locked
if ! cargo run --manifest-path "$fixture/Cargo.toml" --locked 2>"$stderr_file"; then
    cat "$stderr_file" >&2
    exit 1
fi
if grep -En '^(shaar: |shaar-server: |shaar-client: )' "$stderr_file"; then
    echo "SDK consumer emitted product diagnostics to stderr" >&2
    exit 1
fi
