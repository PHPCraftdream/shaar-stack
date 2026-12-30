#!/usr/bin/env bash
# Native path retention cases against the reviewed protocol archive lock.
set -euo pipefail
python -I - <<'PY'
import hashlib
from pathlib import Path
import shutil
source = Path("target/backend/noq-proto/noq-proto-1.7.0")
destination = Path("target/native-retention/noq-proto-1.7.0")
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

bash .github/scripts/p2p/discovery/owned_dns/cargo.sh tests::native_retention:: native-retention "$log" noq_proto target/native-retention/noq-proto-1.7.0/src/lib.rs target/native-retention/noq-proto-1.7.0/target normal --locked --manifest-path target/native-retention/noq-proto-1.7.0/Cargo.toml --lib
proto_limits_receipt="$RUNNER_TEMP/shaar-inventory-proto-limits/cargo-run.log"
bash .github/scripts/p2p/discovery/owned_dns/cargo.sh connection::initial_cases:: proto-limits "$RUNNER_TEMP/shaar-proto-limits.log" noq_proto target/native-retention/noq-proto-1.7.0/src/lib.rs target/native-retention/noq-proto-1.7.0/target normal --locked --manifest-path target/native-retention/noq-proto-1.7.0/Cargo.toml --lib

receipt_text=$(tr -d '\r' < "$proto_limits_receipt")
expected_cases=(
    an_oversized_cached_token_stops_the_connection
    a_fitting_cached_token_leaves_a_normal_initial
    retry_token_state_stays_inside_the_initial_budget
    a_fitting_retry_token_leaves_a_normal_initial
    closing_with_a_pending_ack_leaves_exact_close_room
    a_peer_min_ack_delay_above_the_rtt_ceiling_stays_ordered
    a_close_in_the_first_packet_drains_on_the_close_timer
    a_slow_peer_does_not_prolong_the_closing_period
)
for case_name in "${expected_cases[@]}"; do
    if ! grep -Fq "connection::initial_cases::${case_name} ... ok" <<<"$receipt_text"; then
        echo "FAIL: proto-limits receipt missing passing result for ${case_name}" >&2
        exit 1
    fi
done
observed_cases=$(grep -Ec 'connection::initial_cases::.* \.\.\. ok$' <<<"$receipt_text") || observed_cases=0
if [ "$observed_cases" -ne "${#expected_cases[@]}" ]; then
    echo "FAIL: proto-limits receipt has ${observed_cases} passing connection::initial_cases:: results, expected ${#expected_cases[@]}" >&2
    exit 1
fi
