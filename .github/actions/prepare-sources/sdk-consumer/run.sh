#!/usr/bin/env bash
set -euo pipefail

# The documented detached-consumer recipe: the manifest is rendered from the product root
# manifest into a directory that is not the fixture directory and has a space in its name.
fixture=.github/actions/prepare-sources/sdk-consumer
consumer="target/sdk consumer checkout"
stderr_file=$(mktemp)
trap 'rm -f "$stderr_file"' EXIT

python -I -m unittest discover -s .github/scripts/tests/notice_tests -p test_sdk_consumer_lock.py
rm -rf -- "$consumer"
mkdir -p -- "$consumer/src"
cp "$fixture/src/main.rs" "$consumer/src/main.rs"
python -I "$fixture/render_consumer_manifest.py" Cargo.toml "$consumer/Cargo.toml"
cp Cargo.lock "$consumer/Cargo.lock"
(cd "$consumer" && cargo build)
python -I "$fixture/lock_check.py" --product-lock Cargo.lock --consumer-lock "$consumer/Cargo.lock" --root-package shaar-sdk-consumer
(cd "$consumer" && cargo build --locked)
if ! (cd "$consumer" && cargo run --locked) 2>"$stderr_file"; then
    cat "$stderr_file" >&2
    exit 1
fi
if grep -En '^(shaar: |shaar-server: |shaar-client: )' "$stderr_file"; then
    echo "SDK consumer emitted product diagnostics to stderr" >&2
    exit 1
fi
