#!/usr/bin/env bash
set -euo pipefail

fixture=.github/actions/prepare-sources/sdk-consumer
python -I -m unittest discover -s .github/scripts/tests/notice_tests -p test_sdk_consumer_lock.py
cp Cargo.lock "$fixture/Cargo.lock"
cargo build --manifest-path "$fixture/Cargo.toml"
python -I "$fixture/lock_check.py" --product-lock Cargo.lock --consumer-lock "$fixture/Cargo.lock" --root-package shaar-sdk-consumer
cargo build --manifest-path "$fixture/Cargo.toml" --locked
cargo run --manifest-path "$fixture/Cargo.toml" --locked
