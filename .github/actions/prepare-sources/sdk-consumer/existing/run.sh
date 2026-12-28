#!/usr/bin/env bash
set -euo pipefail

# The documented steps that add the SDK to an application with its own lock and dependencies.
# Run from the checkout root with prepared sources.
integrate="$PWD/.github/actions/prepare-sources/sdk-consumer/integrate.py"
fixture=.github/actions/prepare-sources/sdk-consumer/existing
app="target/existing application"
# A target folder of its own. The product and the detached consumer share the other one, and this
# application reaches the same path crates from another workspace: once every version matched, cargo
# took one half of the graph from there and rebuilt the other (run 52337724731).
export CARGO_TARGET_DIR="$PWD/target/existing application target"
rm -rf -- "$CARGO_TARGET_DIR"

rm -rf -- "$app"
mkdir -p -- "$app/src"
cp "$fixture/Cargo.toml" "$app/Cargo.toml"
cp "$fixture/main.rs" "$app/src/main.rs"
# The lock comes from the product lock: every registry version is a reviewed one.
cp Cargo.lock "$app/Cargo.lock"
cargo fetch --locked
# Resolve what the application adds without downloading it, then set the older tokio and the
# reviewed versions of what the registry multibase pulls in, so nothing newer is downloaded.
(cd "$app" && cargo update --workspace)
(cd "$app" && cargo update -p tokio --precise 1.53.0)
for reviewed in base256emoji@1.0.2 const-str@0.4.3 match-lookup@0.1.3 base45@3.2.0; do
    (cd "$app" && cargo update -p "${reviewed%@*}" --precise "${reviewed#*@}")
done
(cd "$app" && cargo fetch --locked)

# Negative control: before the steps the check fails, and for the registry copy.
(cd "$app" && cargo metadata --format-version 1 --locked >metadata.json)
if python -I "$integrate" check --metadata "$app/metadata.json" 2>"$app/before.txt"; then
    echo "the check passed before the SDK was added" >&2
    exit 1
fi
cat "$app/before.txt"
grep -q 'multibase 0\.9\.3 is a registry copy' "$app/before.txt"
grep -q 'does not depend on shaar' "$app/before.txt"

# Step 1: paste the fragment.
python -I "$integrate" fragment --app "$app" >>"$app/Cargo.toml"

# From here nothing is downloaded. Cargo may still pick a newer version from its index; the
# steps below move it back to the tested one, and the lock check refuses what is left.
export CARGO_NET_OFFLINE=true

# Step 2: run what `align` prints until it prints nothing.
first=$(python -I "$integrate" align --app-lock "$app/Cargo.lock")
grep -qx 'cargo update -p tokio@1\.53\.0 --precise 1\.54\.1' <<<"$first"
commands=$first
for _ in 1 2 3 4 5 6 7 8; do
    # As the guide says: every command runs; a refused one is answered by the next round. A chain
    # of packages that pin each other needs a round per link.
    (cd "$app" && bash -uxo pipefail <<<"$commands") || true
    commands=$(python -I "$integrate" align --app-lock "$app/Cargo.lock")
    [ -n "$commands" ] || break
done
if [ -n "$commands" ]; then
    echo "align still prints commands: $commands" >&2
    exit 1
fi

# Step 3: check, then build.
(cd "$app" && cargo metadata --format-version 1 >metadata.json)
python -I "$integrate" check --metadata "$app/metadata.json"
# Stronger than the documented check: nothing untested is compiled here.
python -I .github/scripts/tests/notice_tests/sdk_consumer_lock.py \
    --product-lock Cargo.lock --consumer-lock "$app/Cargo.lock" --root-package existing-application
(cd "$app" && cargo build --locked)
