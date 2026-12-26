#!/usr/bin/env bash
# Native path retention cases against the reviewed protocol archive lock.
set -euo pipefail
python -I - <<'PY'
import hashlib
from pathlib import Path
import shutil
source = Path("target/backend/noq-proto/noq-proto-1.3.0")
destination = Path("target/native-retention/noq-proto-1.3.0")
shutil.copytree(source, destination, ignore=shutil.ignore_patterns("target", "__pycache__"))
module = destination / "src/tests/mod.rs"
text = module.read_text(encoding="utf-8")
if "mod native_retention;" in text:
    raise ValueError("unexpected existing native retention tests")
module.write_text(text + "\nmod native_retention;\n", encoding="utf-8")
shutil.copyfile(
    ".github/probes/iroh-paths/gate/bridge/support/native_retention.rs",
    destination / "src/tests/native_retention.rs",
)
original_lock = (source / "Cargo.lock").read_bytes()
if (destination / "Cargo.lock").read_bytes() != original_lock:
    raise ValueError("protocol archive test lock changed")
print("Protocol archive test lock SHA256:", hashlib.sha256(original_lock).hexdigest())
PY
log="$RUNNER_TEMP/shaar-native-retention.log"
bash .github/scripts/p2p/discovery/owned_dns/cargo.sh tests::native_retention:: native-retention "$log" noq_proto target/native-retention/noq-proto-1.3.0/src/lib.rs target/native-retention/noq-proto-1.3.0/target normal --locked --manifest-path target/native-retention/noq-proto-1.3.0/Cargo.toml --lib
proto_limits_receipt="$RUNNER_TEMP/shaar-inventory-proto-limits/cargo-run.log"
if [ -e "$proto_limits_receipt" ]; then
    : > "$proto_limits_receipt"
fi
bash .github/scripts/p2p/discovery/owned_dns/cargo.sh memory_limits:: proto-limits "$RUNNER_TEMP/shaar-proto-limits.log" noq_proto target/native-retention/noq-proto-1.3.0/src/lib.rs target/native-retention/noq-proto-1.3.0/target normal --locked --manifest-path target/native-retention/noq-proto-1.3.0/Cargo.toml --lib

for case_name in \
    an_oversized_cached_token_stops_the_connection \
    a_fitting_cached_token_leaves_a_normal_initial \
    an_oversized_retry_token_stops_the_connection \
    a_fitting_retry_token_leaves_a_normal_initial \
    closing_with_a_pending_ack_leaves_exact_close_room \
    a_close_in_the_first_packet_drains_on_the_close_timer
do
    if ! grep -Fq "memory_limits::initial_cases::${case_name} ... ok" "$proto_limits_receipt"; then
        echo "FAIL: proto-limits receipt missing passing result for ${case_name}" >&2
        exit 1
    fi
done
