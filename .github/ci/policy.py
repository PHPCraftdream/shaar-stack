"""Explicit module ownership, not a transitive all-P2P test expansion."""

import os
import re

DOMAINS = ("dns", "discovery", "mainline", "publication", "carrier", "carrier_frames", "relay", "resolver", "kad", "backend", "sdk", "apps", "license", "native_graph", "ygg")
PACKAGES = {
    "shaar-p2p": ("lib", "shaar_p2p"), "shaar": ("lib", "shaar"),
    "shaar-platform": ("lib", "shaar_platform"), "shaar-ygg": ("lib", "shaar_ygg"),
    "shaar-ygg-core": ("lib", "shaar_ygg_core"),
    # S1: the role packages are library-plus-binary; the unit-test inventory lives in the libraries.
    "shaar-server": ("lib", "shaar_server"), "shaar-client": ("lib", "shaar_client"),
    # The messenger example application: a root workspace member; its tests are all in the library
    # (the window binary only calls it, and lint covers every target).
    "shaar-messenger": ("lib", "shaar_messenger"),
}
# Packages outside the root workspace: own manifest and lock, run by manifest path.
NESTED = {"shaar-ygg-core": "crates/shaar-ygg-core/Cargo.toml"}
# The messenger example is nested under the SDK directory but is a root workspace member.
MESSENGER_DIR = "crates/shaar/examples/messenger/"
NESTED_MANIFESTS = {MESSENGER_DIR + "Cargo.toml": "shaar-messenger"}
# The window's page and the node tests of its logic; the tests stay outside the shipped assets.
PAGE_TESTS = MESSENGER_DIR + "page-tests/"
PAGE_INPUTS = (MESSENGER_DIR + "assets/", PAGE_TESTS)
# What the Windows window is built from, and the smoke test that drives the built binary.
WINDOW_TESTS = MESSENGER_DIR + "window-tests/"
WINDOW_INPUTS = (*(MESSENGER_DIR + name for name in ("src/", "assets/", "Cargo.toml")), WINDOW_TESTS)
# Manifests that link the Yggdrasil adapter into the guarded normal SDK graph; changing one runs the graph proof.
GRAPH_INPUTS = frozenset({"crates/shaar-ygg/Cargo.toml", "crates/shaar-ygg-core/Cargo.toml"})
# Recipes whose prepared trees the graph proof compares by digest against the control revision's own
# preparation (fixture/baseline prepare_sources); editing one changes those digests, so the proof must run.
GRAPH_RECIPES = (
    ".github/scripts/backend/", ".github/scripts/p2p/prepare.py",
    ".github/scripts/p2p/discovery/simple_dns/prepare.py", ".github/scripts/p2p/discovery/dns/",
    ".github/scripts/p2p/discovery/resolver/", ".github/scripts/p2p/discovery/kad/",
)
# Product files the real-carrier frame proof rewrites in a disposable copy (instrument.PRODUCT_FILES); moving or
# editing one breaks that proof, so it must run even though the file belongs to an ordinary suite.
CARRIER_FRAME_INPUTS = frozenset({
    "crates/shaar-p2p/src/bridge/driver.rs", "crates/shaar/src/network/admission/mod.rs",
    "crates/shaar/src/network/signaling/tests/owned_tests.rs",
})
SUITES = {
    "protocols": ("shaar-p2p", ("carrier::driver::protocols::", "infrastructure::tests::identification::")),
    "carrier-core": ("shaar-p2p", ("carrier::driver::tests::", "carrier::driver::fault_tests::", "carrier::driver::boundary::tests::", "carrier::driver::events::request_owner::tests::")),
    "infrastructure": ("shaar-p2p", ("carrier::driver::infrastructure::tests::",)),
    "carrier-admission": ("shaar-p2p", ("carrier_destination_", "carrier::driver::admission_tests::")),
    "carrier-circuit": ("shaar-p2p", ("carrier::driver::circuit_io::",)),
    "roles": ("shaar-p2p", ("discovery::roles::",)),
    "contacts": ("shaar-p2p", ("discovery::roles::infrastructure::tests::contacts::",)),
    "discovery-config": ("shaar-p2p", (
        "discovery::tests::", "discovery::canonical_tests::", "discovery_address_",
    )),
    "addresses": ("shaar-p2p", ("discovery_address_",)),
    "destination-guard": ("shaar-p2p", ("destination_guard_",)),
    "owned-dns": ("shaar-p2p", ("owned_dns_", "wire_dns_", "dns::tests::support::")),
    "carrier-relay": ("shaar-p2p", (
        "carrier::driver::relay::", "carrier::driver::relay_retention_tests::",
        "carrier::driver::relay_roles_tests::",
    )),
    "relay-gate": ("shaar-p2p", ("carrier::driver::roles_gate_tests::", "carrier::driver::roles_tests::",
                                 "infrastructure::tests::identification::handoff::")),
    "relay-measure": ("shaar-p2p", ("carrier::driver::relay_measure_budget::",)),
    "relay-server": ("shaar-p2p", ("relay_server::",)),
    "p2p-bridge": ("shaar-p2p", ("bridge::",)),
    "p2p-executor": ("shaar-p2p", ("executor::",)),
    # The codec has no unit cases: the bridge drives it in the library, `tests/packet.rs` states its contract.
    "p2p-packet": ("shaar-p2p", ("bridge::",)),
    "sdk-network": ("shaar", ("network::",)),
    "sdk-identity": ("shaar", ("identity::",)),
    "sdk-config": ("shaar", ("config::",)),
    "server-guide": ("shaar-server", ("tests::allowlist::",)),
    "sdk-signaling": ("shaar", ("network::signaling::",)),
    "sdk-admission": ("shaar", ("network::admission::",)),
    "sdk-forwarding": ("shaar", ("network::forwarding::",)),
    # The one admission case that the backend recipes own.
    "backend-parked-set": ("shaar", (
        "network::admission::policy::pending::tests::"
        "real_first_datagrams_fill_the_parked_set_and_the_allowed_peer_still_connects",
    )),
    "native-discovery": ("shaar", ("native_discovery::",)),
    "sdk-path": ("shaar", ("path::",)),
    # The B3 dispatch boundary: the exact new dispatch test modules only.
    "server-dispatch": ("shaar", (
        "startup::role::server::dispatch::dispatch_tests::ingress_cases::",
        "startup::role::server::dispatch::dispatch_tests::live_key_cases::",
        "startup::role::server::dispatch::dispatch_tests::charge_cases::",
        "startup::role::server::dispatch::dispatch_tests::panic_cases::",
        "startup::role::server::dispatch::dispatch_tests::close_cases::",
        "startup::role::server::dispatch::attached_role::watch_cases::actions::",
        "startup::role::server::dispatch::attached::tests::attached_role_cases::",
    )),
    # The B4 overlay ingress: the exact new overlay test modules only.
    "server-overlay": ("shaar", (
        "startup::role::server::overlay::acceptor_cases::",
        "startup::role::server::overlay::dispatch_cases::",
        "startup::role::server::overlay::pool_cases::",
        "startup::role::server::overlay::registry_cases::",
        "startup::role::server::overlay::role_cases::",
        "startup::role::server::overlay::tests::",
    )),
    # The B1b work-gate accounts and raw-seam cases: the exact new test modules only.
    "sdk-work-gate-b1b": ("shaar", (
        "startup::facade::runtime::tests::work::accounts::",
        "startup::facade::runtime::tests::work::raw_seams::",
        "startup::facade::runtime::generation_tests::threads::config::weight_presence_",
    )),
    "sdk-guide": ("shaar", ("startup::facade::tests::guide::",)),
    "sdk-startup": ("shaar", ("startup::",)),
    # The encrypted resolver and its cache, with every test outside it that resolves through it or builds its plan.
    "sdk-bootstrap-dns": ("shaar", (
        "startup::preflight::",
        "startup::tests::preflight_tests::",
        "startup::tests::role_tests::lifecycle_cases::efficiency::",
        "identity::provision::network::tests::",
    )),
    # Addresses, live keys and rotation: every facade server run holds its lease and control cell.
    "sdk-flex": ("shaar", (
        "startup::facade::server::",
        "startup::facade::tests::",
        "startup::facade::runtime::",
        "startup::role::server::dispatch::",
        "startup::tests::role_tests::lifecycle_cases::",
    )),
    # The shared runtime: everything that starts a facade role, and the budgets that size it.
    "sdk-runtime": ("shaar", (
        "startup::facade::",
        "startup::budget::",
        "startup::role::server::dispatch::",
        "startup::tests::role_tests::lifecycle_cases::",
    )),
    "startup-dht-contract": ("shaar", (
        "startup::tests::role_tests::lifecycle_cases::efficiency::"
        "known_and_cold_startup_measure_first_target_bytes_without_ready_route_bias",
    )),
    # The messenger example application: the pure core library cases only.
    "apps": ("shaar-messenger", ("",)),
}

# First matching owner wins. Shared wiring gets small contract suites, not SDK/dependency campaigns.
RULES = (
    (MESSENGER_DIR, ("apps",)),
    # The SDK example that a library test compiles and runs; the detached consumer runs it too.
    ("crates/shaar/examples/contacts.rs", ("sdk-startup",)),
    ("crates/shaar-p2p/src/bridge/", ("p2p-bridge",)),
    ("crates/shaar-p2p/src/executor.rs", ("p2p-executor", "relay-server")),
    ("crates/shaar-p2p/src/packet.rs", ("p2p-packet",)),
    # Mounted by `#[path]`: the relay uses the circuit budget, the retention tests include the codec.
    ("crates/shaar-p2p/src/carrier/circuit_io.rs", ("carrier-circuit", "carrier-relay")),
    # Nested relay server integration modules are all filtered through relay_server::;
    # the directory prefix covers lifecycle.rs and future sibling modules.
    ("crates/shaar-p2p/tests/relay_server_integration/", ("relay-server",)),
    ("crates/shaar-p2p/tests/relay_server_integration.rs", ("relay-server",)),
    ("crates/shaar-p2p/src/carrier/relay/server/", ("relay-server",)),
    ("crates/shaar-p2p/src/carrier/relay/tests/budget.rs", ("relay-server",)),
    ("crates/shaar-p2p/src/carrier/relay/tests/listener_outcomes.rs", ("relay-server",)),
    ("crates/shaar-p2p/tests/relay_expiry/codec.rs", ("carrier-relay",)),
    ("crates/shaar/src/network/mod.rs", ("sdk-network",)),
    ("crates/shaar/src/network/session/observe.rs", ("sdk-network",)),
    ("crates/shaar/src/network/session", ("sdk-network",)),
    ("crates/shaar/src/network/error.rs", ("sdk-network",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/protocols/", ("protocols",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/infrastructure_tests/identification.rs", ("protocols",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/infrastructure_tests/discovery_public.rs", ("infrastructure",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/infrastructure", ("infrastructure",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/boundary", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/events.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/events/mod.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/events/request_owner.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/events/request_owner_tests.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/driver/runtime/setup.rs", ("carrier-core",)),
    ("crates/shaar-p2p/examples/relay_measure/", ("relay-measure",)),
    ("crates/shaar-p2p/src/carrier/driver/mod.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/driver/admission_tests/", ("carrier-admission",)),
    ("crates/shaar-p2p/src/carrier/driver/roles_", ("carrier-admission",)),
    ("crates/shaar-p2p/src/carrier/driver/relay_", ("carrier-relay",)),
    ("crates/shaar-p2p/src/carrier/relay/gate", ("carrier-relay", "relay-gate")),
    ("crates/shaar-p2p/src/carrier/relay/", ("carrier-relay",)),
    ("crates/shaar-p2p/src/carrier/tests.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/fault_tests.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/carrier/admission.rs", ("carrier-admission", "infrastructure")),
    ("crates/shaar-p2p/src/carrier/mod.rs", ("carrier-core",)),
    ("crates/shaar-p2p/src/discovery/roles/infrastructure/tests/contacts.rs", ("contacts",)),
    ("crates/shaar-p2p/src/discovery/roles/", ("roles",)),
    ("crates/shaar-p2p/src/discovery/address", ("addresses",)),
    ("crates/shaar-p2p/src/discovery/scope", ("addresses",)),
    ("crates/shaar-p2p/src/discovery/", ("discovery-config",)),
    ("crates/shaar-p2p/src/dns/transport", ("destination-guard",)),
    ("crates/shaar-p2p/src/dns/", ("owned-dns",)),
    (".github/scripts/p2p/discovery/simple_dns/", ("native-discovery",)),
    ("crates/shaar/src/native_discovery/runtime/tests/fixture.rs",
     ("native-discovery", "startup-dht-contract")),
    ("crates/shaar/src/native_discovery/runtime/tests/fixture/",
     ("native-discovery", "startup-dht-contract")),
    # The growth-miss case module stays on the existing native-discovery suite.
    ("crates/shaar/src/native_discovery/runtime/owner/resolver/growth_tests.rs",
     ("native-discovery",)),
    ("crates/shaar/src/native_discovery/", ("native-discovery",)),
    ("crates/shaar/src/path/", ("sdk-path",)),
    # `preflight/mod.rs` and `resolve.rs` sit on every role start and stay with the whole startup suite.
    ("crates/shaar/src/startup/preflight/secure/", ("sdk-bootstrap-dns",)),
    ("crates/shaar/src/startup/preflight/persist/", ("sdk-bootstrap-dns",)),
    ("crates/shaar/src/startup/preflight/resolve/tests.rs", ("sdk-bootstrap-dns",)),
    ("crates/shaar/src/startup/preflight/resolve/downgrade_tests.rs", ("sdk-bootstrap-dns",)),
    ("crates/shaar/src/startup/preflight/resolve/early_tests.rs", ("sdk-bootstrap-dns",)),
    ("crates/shaar/src/startup/preflight/resolve/a3_", ("sdk-bootstrap-dns",)),
    ("crates/shaar/src/startup/facade/server/peer/actions.rs", ("sdk-startup", "sdk-path")),
    ("crates/shaar/src/startup/facade/server/peer/retry_api.rs", ("sdk-startup", "sdk-path")),
    ("crates/shaar/src/startup/facade/server/peer/tests.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/role/client/run_loop/actions.rs", ("sdk-startup", "sdk-path")),
    ("crates/shaar/src/startup/role/client/run_loop/disconnect_tests.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/role/client/spray/offer.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/role/client/spray_tests/pause_cycle.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/role/client/run_loop/direct.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/facade/tests/composed/messenger_composed/standby/actions.rs",
     ("sdk-startup", "sdk-path")),
    ("crates/shaar/src/startup/facade/tests/composed/messenger_composed/standby/economy.rs",
     ("sdk-startup", "sdk-path")),
    ("crates/shaar/src/startup/role/server/dispatch/attached_role/watch_cases/mod.rs",
     ("server-dispatch", "sdk-startup")),
    ("crates/shaar/src/startup/role/server/dispatch/attached_role/watch_cases/actions.rs",
     ("server-dispatch", "sdk-startup")),
    ("crates/shaar/src/startup/role/server/dispatch/attached_role/watch_cases/pause_cases.rs",
     ("server-dispatch", "sdk-startup")),
    ("crates/shaar/src/startup/role/server/dispatch/attached_role/tests.rs",
     ("server-dispatch", "sdk-startup")),
    ("crates/shaar/src/startup/role/server/dispatch/attached_role/mod.rs",
     ("server-dispatch", "sdk-startup", "sdk-path")),
    ("crates/shaar/src/startup/facade/server/peer/watch.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/facade/server/flex/", ("sdk-flex",)),
    ("crates/shaar/src/startup/role/server/dispatch/tests/", ("server-dispatch",)),
    (
        "crates/shaar/src/startup/role/server/dispatch/dispatch_tests.rs",
        ("server-dispatch",),
    ),
    (
        "crates/shaar/src/startup/role/server/overlay/mod.rs",
        ("sdk-work-gate-b1b", "server-overlay"),
    ),
    (
        "crates/shaar/src/startup/role/server/overlay/",
        ("server-overlay",),
    ),
    ("crates/shaar/src/startup/role/server/dispatch/", ("server-dispatch", "sdk-startup")),
    # The B1b budget work sources and their accounts test module keep their own
    # narrower entries ahead of the broad facade runtime/ and startup prefixes.
    ("crates/shaar/src/startup/facade/budget/", ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/runtime/tests/work/accounts.rs",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/runtime/generation/work.rs",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/server/mod.rs",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/client.rs",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/runtime/generation_tests/threads/config.rs",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/runtime/tests/work/accounts/",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/runtime/tests/work/raw_seams.rs",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/runtime/tests/work/mod.rs",
     ("sdk-work-gate-b1b", "sdk-startup")),
    ("crates/shaar/src/startup/facade/runtime/", ("sdk-runtime",)),
    ("crates/shaar/src/startup/facade/tests/sink.rs", ("sdk-startup",)),
    # The direct reaping suite keeps its own narrower entry ahead of the broad facade tests prefix.
    ("crates/shaar/src/startup/facade/tests/direct/reaping.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/facade/tests/", ("sdk-startup",)),
    ("crates/shaar/src/startup/facade/tests/direct/", ("sdk-startup",)),
    ("crates/shaar/src/startup/facade/tests/composed/weighted.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/facade/tests/composed/", ("sdk-startup",)),
    ("crates/shaar/src/startup/tests/role_tests/", ("sdk-startup",)),
    ("crates/shaar/src/startup/relay.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/resources/maintain/tests/held_lookup_retry_tests.rs", ("sdk-startup",)),
    (
        "crates/shaar/src/startup/resources/maintain/tests/held_lookup_retry_deadline_tests.rs",
        ("sdk-startup",),
    ),
    ("crates/shaar/src/startup/resources/maintain/tests/publication_gate_tests.rs", ("sdk-startup",)),
    ("crates/shaar/src/startup/", ("sdk-startup",)),
    ("crates/shaar/src/identity/address_key/", ("sdk-identity", "native-discovery")),
    ("crates/shaar/src/identity/", ("sdk-identity",)),
    # The shared address rules live under config/ and decide in every layer that dials or publishes.
    ("crates/shaar/src/config/raw/address_scope", ("sdk-config", "sdk-admission", "sdk-signaling",
                                                   "sdk-forwarding", "native-discovery", "sdk-startup")),
    ("crates/shaar/src/config/network/own_relay/", ("sdk-config",)),
    ("crates/shaar/src/config/network/ygg/", ("sdk-config",)),
    ("crates/shaar/src/config/network/", ("sdk-config",)),
    ("crates/shaar/src/config/", ("sdk-config",)),
    # Documented examples are parsed verbatim by the tests of their owners.
    ("docs/guide/sdk-example", ("sdk-startup",)),
    ("docs/guide/examples/allowlist", ("server-guide",)),
    ("docs/guide/examples/server", ("sdk-config",)),
    ("docs/guide/examples/client", ("sdk-config",)),
    (
        "crates/shaar/src/network/signaling/owner.rs",
        ("sdk-work-gate-b1b", "sdk-signaling"),
    ),
    (
        "crates/shaar/src/network/signaling/spray/run.rs",
        ("sdk-work-gate-b1b", "sdk-signaling"),
    ),
    ("crates/shaar/src/network/signaling/ports/mapping/tests/", ("sdk-signaling",)),
    ("crates/shaar/src/network/signaling/ports/mapping/", ("sdk-signaling",)),
    ("crates/shaar/src/network/signaling/", ("sdk-signaling",)),
    ("crates/shaar/src/network/admission/budget/", ("sdk-admission",)),
    ("crates/shaar/src/network/admission/", ("sdk-admission",)),
    ("crates/shaar/src/network/forwarding/lifecycle_tests/rate_policy.rs", ("sdk-forwarding",)),
    ("crates/shaar/src/network/forwarding/pump/rate_tests.rs", ("sdk-forwarding",)),
    ("crates/shaar/src/network/forwarding/", ("sdk-forwarding",)),
)
PROOFS = (
    (".github/probes/nat-topology/quic/product/", "ci_policy"),
    (".github/probes/nat-topology/", "ci_policy"),
    (".github/probes/native-graph-proof/", "native_graph"),
    (".github/probes/native-graph-multibase/", "native_graph"),
    (".github/probes/native-graph/", "native_graph"),
    (".github/probes/ygg/", "ygg"),
    (".github/probes/public-smoke/", "ci_policy"),
    (".github/probes/iroh-paths/carrier/", "carrier_frames"),
    # The noq-proto cases the backend step installs into the prepared protocol archive.
    (".github/probes/iroh-paths/gate/bridge/support/native_retention.rs", "backend"),
    (".github/probes/iroh-paths/gate/bridge/support/packet_identity.py", "carrier_frames"),
    (".github/probes/iroh-paths/ci/native_retention.sh", "backend"),
    # The payload gate's source recipe and its policy cases.
    (".github/probes/iroh-paths/gate/prepare.py", "backend"),
    (".github/probes/iroh-paths/gate/transform.py", "backend"),
    (".github/probes/iroh-paths/gate/payload_policy", "backend"),
    (".github/scripts/p2p/carrier-wire-proof/", "carrier"),
    (".github/scripts/p2p/relay/", "relay"),
    (".github/scripts/p2p/discovery/mainline/ci/publication/", "publication"),
    (".github/scripts/p2p/discovery/mainline/", "mainline"),
    (".github/scripts/p2p/discovery/resolver/", "resolver"),
    (".github/scripts/p2p/discovery/kad/", "kad"),
    (".github/scripts/p2p/discovery/dns/", "dns"),
    (".github/scripts/p2p/discovery/owned_dns/", "ci_policy"),
    (".github/scripts/p2p/discovery/foundation", "dns"),
    # The backend step in ci.yml runs it; the negative control is a backend input.
    (".github/probes/iroh-paths/ci/protocol_close.sh", "backend"),
    (".github/probes/iroh-paths/ci/windows_native_lifecycle.sh", "ci_policy"),
    (".github/scripts/backend/", "backend"),
    # The backend source preparation reads this lock (`prepare.py --lock`).
    (".github/probes/iroh-paths/Cargo.toml", "backend"),
    (".github/probes/iroh-paths/Cargo.lock", "backend"),
    (".github/scripts/tests/noq_driver/", "backend"),
    (".github/actions/dependency-license/", "license"),
    (".github/scripts/dependency_licenses.py", "license"),
    (".github/deny.toml", "license"),
    # The license action runs the notice test package (both modules) through one isolated discovery.
    (".github/scripts/tests/notice_tests/", "license"),
    # Preserved third-party legal material; owned by the license domain like root LICENSE-*.
    ("docs/legal/notices-material/", "license"),
    (".github/ci/", "ci_policy"),
    (".github/workflows/ci.yml", "ci_policy"),
    (".github/workflows/sdk-lock.yml", "ci_policy"),
    (".github/workflows/platform-build.yml", "ci_policy"),
    # The merged gate workflow owning both the iroh bridge and noq backend jobs.
    (".github/workflows/iroh-gate.yml", "ci_policy"),
    # Deleted workflow paths (nat-topology.yml, quic-nat.yml, noq-gate.yml) stay selectable:
    # cumulative integration-base diffs list removed paths.
    (".github/workflows/noq-gate.yml", "ci_policy"),
    (".github/actions/dependency-advisories/", "ci_policy"),
    (".github/actions/prepare-sources/", "ci_policy"),
    (".github/actions/lifecycle-diagnostics/", "ci_policy"),
    (".github/actions/native-graph-proof/", "ci_policy"),
    (".github/actions/wire-proofs/", "ci_policy"),
    (".github/actions/archive-proofs/", "ci_policy"),
    (".github/scripts/tests/", "ci_policy"),
    # The Android harness is built and run locally on a device; CI only checks the structure.
    ("crates/shaar-platform/android/", "ci_policy"),
    (".github/scripts/check_structure.py", "ci_policy"),
    (".github/scripts/scan_identity_output.py", "ci_policy"),
    (".github/scripts/p2p/prepare.py", "relay"),
    (".github/scripts/p2p/checks.py", "relay"),
    (".github/scripts/p2p/lease.rs", "relay"),
    (".github/scripts/p2p/graph.py", "carrier"),
    (".github/scripts/verify_infrastructure_registry.sh", "discovery"),
)


# Action edits that pull in whole proof domains beyond the ci_policy owner itself.
ACTION_PROOFS = {
    ".github/actions/native-graph-proof/": ("ci_policy", "native_graph"),
    ".github/actions/wire-proofs/": ("ci_policy", "relay", "carrier", "carrier_frames"),
    ".github/actions/archive-proofs/": ("ci_policy", "publication", "mainline", "sdk", "resolver", "dns",
                                        "discovery", "kad", "backend"),
}
# Library owners keep their suites; these integration-test binaries are compiled by the same
# sources, so their targets run supplemental to whatever owner the path already selects.
SUPPLEMENTAL_TESTS = (
    ("crates/shaar/src/config/", (("shaar", "config"), ("shaar", "config_load"), ("shaar", "config_endpoints"))),
    ("crates/shaar/src/network/", (("shaar", "sdk_network"),)),
    ("crates/shaar/src/startup/facade/", (("shaar", "sdk_network"),)),
    ("crates/shaar/src/identity/", (("shaar", "identity"),)),
    # The admission endpoint owner: the backend gate integration proof compiles it too.
    ("crates/shaar/src/network/admission/mod.rs", (("shaar", "backend_gate"),)),
    ("crates/shaar-p2p/src/carrier/relay/server/", (("shaar-p2p", "relay_server_integration"),)),
    ("crates/shaar-p2p/src/carrier/mod.rs", (("shaar-p2p", "relay_server_integration"),)),
    ("crates/shaar-p2p/tests/relay_expiry/codec.rs", (("shaar-p2p", "relay_server_integration"),)),
    ("crates/shaar-p2p/tests/relay_server_integration/", (("shaar-p2p", "relay_server_integration"),)),
    ("crates/shaar-p2p/tests/relay_server_integration.rs", (("shaar-p2p", "relay_server_integration"),)),
    ("crates/shaar-p2p/src/carrier/", (("shaar-p2p", "relay_cancel"), ("shaar-p2p", "relay_expiry"),
                                       ("shaar-p2p", "relay_lifecycle"))),
    # The base58 address text lives in the discovery address source.
    ("crates/shaar-p2p/src/discovery/address", (("shaar-p2p", "multibase_base58"),)),
    # The executor drives the relay lifecycle proofs; it compiles their binaries too.
    ("crates/shaar-p2p/src/executor.rs", (("shaar-p2p", "relay_expiry"), ("shaar-p2p", "relay_lifecycle"))),
    ("crates/shaar-platform/src/", (("shaar-platform", "trace"), ("shaar-platform", "winfile"))),
    ("crates/shaar-ygg-core/src/", (("shaar-ygg-core", "exchange"), ("shaar-ygg-core", "lifecycle"))),
    # The witness target is declared against an external fixture path; the library
    # entry source compiles it, so a lib.rs change selects it like any proof input.
    ("crates/shaar/src/lib.rs", (("shaar", "native_graph_witness"),)),
)
# Identity harness inputs that can change which role prefix the unified process starts with;
# only these additionally select the unified bin (ordinary fixtures stay identity-only).
IDENTITY_PROCESS_INPUTS = frozenset(
    "crates/shaar/tests/identity/process_smoke/" + relative for relative in (
        "mod.rs", "startup.rs", "unavailable.rs", "rejection.rs", "shutdown.rs", "cancellation.rs",
        "composed/mod.rs", "composed/operator.rs", "composed/outage.rs", "composed/payload.rs",
        "composed/denial.rs", "composed/resources/mod.rs",
    ))
# Bin targets whose tests only compile with manifest required-features enabled.
REQUIRED_FEATURES = {("shaar-server", "bin", "shaar"): ("unified",),
                     ("shaar", "bin", "shaar-peer-probe"): ("peer-probe",)}
# Cases whose real-time windows lie near the 4 s path idle and the 5 s connection idle of the product. Each runs
# in its own test process after the ordinary batches, so a loaded runner cannot starve its transport (FLAKE-NEG-W2).
ISOLATED_CASES = frozenset({
    "network::admission::negotiation_tests::native_loss_is_observed_while_the_same_signaling_connection_stays_alive",
})


def target(package, filters=("",), kind=None, name=None, features=None):
    default_kind, default_name = PACKAGES[package]
    spec = {"package": package, "kind": kind or default_kind, "name": name or default_name,
            "filters": sorted(set(filters))}
    if features:
        spec["features"] = sorted(set(features))
    return spec


def peer_probe():
    """The controlled network's probe of the SDK `Peer`: its own unit cases and all-target lint."""
    return target("shaar", kind="bin", name="shaar-peer-probe",
                  features=REQUIRED_FEATURES[("shaar", "bin", "shaar-peer-probe")])


def select(paths, *, full=False):
    flags = {name: full for name in (*DOMAINS, "ci_policy", "identity_probe")}
    targets, suites, reasons = {}, ({"full"} if full else set()), []
    if not paths and not full:
        raise ValueError("No comparison paths established; specify a valid base or explicit full trigger")
    manifest_packages = {path.split("/")[1] for path in paths
                         if re.fullmatch(r"crates/[^/]+/Cargo.toml", path)}
    manifest_packages |= {package for manifest, package in NESTED_MANIFESTS.items() if manifest in paths}

    def add(spec):
        key = (spec["package"], spec["kind"], spec["name"])
        old = targets.setdefault(key, {**spec, "filters": []})
        old["filters"] = sorted(set(old["filters"]) | set(spec["filters"]))

    for path in sorted(set(paths)):
        owned = []
        if not path or path.startswith("/") or ".." in path.split("/"):
            raise ValueError("Invalid changed path")
        if full:
            owned = ["full"]
        elif path == "crates/shaar/resolver-catalog/entries/eligible.json":
            flags["resolver"] = True
            add(target("shaar", SUITES["sdk-bootstrap-dns"][1]))
            owned = ["resolver", "sdk-bootstrap-dns"]
        elif path.startswith("crates/shaar/resolver-catalog/"):
            flags["resolver"] = True
            owned = ["resolver"]
        elif path in {
            "docs/guide/sdk-api.md",
            "crates/shaar/examples/key_only_server.rs",
            "crates/shaar/examples/key_only_client.rs",
        }:
            flags["sdk"] = True
            add(target(*SUITES["sdk-guide"]))
            owned = ["sdk-guide"]
        elif path.endswith(".md") or path in {".gitignore", ".gitattributes", ".github/.gitattributes"}:
            owned = ["documentation"]
        elif path.startswith("crates/shaar/probes/"):
            add(peer_probe())
            owned = ["bin:shaar-peer-probe"]
        elif path.startswith(".github/actions/prepare-sources/sdk-consumer/"):
            flags["sdk"] = True
            owned = ["sdk-consumer"]
        elif path in {
            ".github/scripts/tests/notice_tests/sdk_consumer_lock.py",
            ".github/scripts/tests/notice_tests/test_sdk_consumer_lock.py",
            ".github/scripts/tests/notice_tests/test_sdk_integrate.py",
        }:
            flags["sdk"] = True
            owned = ["sdk-consumer"]
        elif path in {"LICENSE-MIT", "LICENSE-APACHE"}:
            flags["license"] = True
            owned = ["license"]
        elif path.startswith(PAGE_TESTS):
            # No Rust source reads them: the node step alone owns them.
            owned = ["page"]
        elif path.startswith(WINDOW_TESTS):
            # The Windows smoke step alone owns them.
            owned = ["window"]
        elif path == "crates/shaar/Cargo.toml":
            add(target("shaar"))
            flags["license"] = True
            owned = ["package:shaar"]
        elif path == "Cargo.toml":
            for package in ("shaar", "shaar-p2p"):
                add(target(package))
            flags["sdk"] = True
            flags["license"] = True
            owned = ["workspace-manifest"]
        elif path == "Cargo.lock":
            if manifest_packages:
                flags["license"] = True
                for package in sorted(manifest_packages):
                    add(target(package))
                owned = sorted(manifest_packages)
            elif "Cargo.toml" in paths:
                flags["license"] = True
                for package in ("shaar", "shaar-p2p"):
                    add(target(package))
                owned = ["workspace-manifest"]
            else:
                raise ValueError("No test impact rule for Cargo.lock change without an owned manifest; no automatic full fallback")
        else:
            for prefix, names in RULES:
                if path.startswith(prefix):
                    for name in names:
                        package, filters = SUITES[name]
                        add(target(package, filters))
                    owned = list(names)
                    if prefix == "crates/shaar-p2p/src/packet.rs":
                        add(target("shaar-p2p", kind="test", name="packet"))
                    if prefix == MESSENGER_DIR:
                        flags["apps"] = True
                        if path.endswith("Cargo.toml"):
                            flags["license"] = True
                    break
            if not owned:
                for prefix, proof in PROOFS:
                    if path.startswith(prefix):
                        flags[proof] = True
                        if proof == "native_graph":
                            add(target("shaar", kind="test", name="native_graph_witness"))
                        owned = [proof]
                        break
        if not owned:
            # Exactly the absent retired workflows stay selectable: cumulative
            # integration-base diffs still list their removed paths.
            if path in {".github/workflows/nat-topology.yml", ".github/workflows/quic-nat.yml"} \
                    and not os.path.isfile(path):
                flags["ci_policy"] = True
                owned = ["ci_policy"]
            else:
                match = re.fullmatch(r"crates/([^/]+)/tests/([A-Za-z_][A-Za-z0-9_-]*)\.rs", path)
                if path == "docs/guide/examples/keygen.rs":
                    add(target("shaar", kind="test", name="sdk_network"))
                    owned = ["integration:sdk_network"]
                elif path.startswith("crates/shaar/tests/identity/"):
                    # Harness changes must re-run the reviewed process cases; only role-prefix-
                    # affecting inputs (module wiring, startup) also need the unified bin.
                    add(target("shaar", kind="test", name="identity"))
                    owned = ["integration:identity"]
                    if path in IDENTITY_PROCESS_INPUTS:
                        add(target("shaar-server", kind="bin", name="shaar",
                                   features=REQUIRED_FEATURES[("shaar-server", "bin", "shaar")]))
                        owned = ["integration:identity", "bin:shaar"]
                elif path.startswith("crates/shaar/tests/fixtures/"):
                    # The ktav fixtures are included by exactly these config integration tests.
                    add(target("shaar", kind="test", name="config"))
                    add(target("shaar", kind="test", name="config_load"))
                    owned = ["integration:config", "integration:config_load"]
                elif path == "crates/shaar-server/Cargo.toml":
                    # The S2 manifest owns both the library and the unified bin.
                    add(target("shaar-server"))
                    add(target("shaar-server", kind="bin", name="shaar",
                               features=REQUIRED_FEATURES[("shaar-server", "bin", "shaar")]))
                    flags["license"] = True
                    owned = ["package:shaar-server", "bin:shaar"]
                elif path.startswith("crates/shaar-server/src/cli/"):
                    source = path[len("crates/shaar-server/src/cli/"):]
                    if source == "shaar.rs":
                        # The bin entry point only needs "unified".
                        add(target("shaar-server", kind="bin", name="shaar",
                                   features=REQUIRED_FEATURES[("shaar-server", "bin", "shaar")]))
                        owned = ["bin:shaar"]
                    else:
                        # The cli library is shared: it feeds both the server library tests and
                        # the unified bin, so neither selection may replace the other. The
                        # shared contract sources (lib.rs, mod.rs, tests/mod.rs) need both; every
                        # other cli file keeps the plain server library mapping.
                        add(target("shaar-server"))
                        owned = ["package:shaar-server"]
                        if source in {"lib.rs", "mod.rs", "tests/mod.rs"}:
                            add(target("shaar-server", kind="bin", name="shaar",
                                       features=REQUIRED_FEATURES[("shaar-server", "bin", "shaar")]))
                            owned = ["package:shaar-server", "bin:shaar"]
                elif match and match[1] in PACKAGES:
                    add(target(match[1], kind="test", name=match[2]))
                    owned = ["integration:" + match[2]]
                else:
                    for package in PACKAGES:
                        binary_or_small = package not in {"shaar", "shaar-p2p"} and path.startswith(f"crates/{package}/src/")
                        shared_entry = path == f"crates/{package}/src/lib.rs"
                        nested_lock = package in NESTED and path == f"crates/{package}/Cargo.lock"
                        script = path == f"crates/{package}/build.rs" and package in {"shaar-server", "shaar-client"}
                        if script:
                            # The build script sets the stack of the executables; `stack` reads it back.
                            add(target(package, kind="test", name="stack"))
                        if binary_or_small or shared_entry or nested_lock or script or path == f"crates/{package}/Cargo.toml":
                            add(target(package))
                            if path.endswith("Cargo.toml"):
                                flags["license"] = True
                            owned = ["package:" + package]
                            break
        # The shared sources compile these integration binaries too; run them supplemental
        # (a full run already builds every target, so it stays out of the supplemental loop).
        if not full:
            # Action edits pull in their whole proof domains, nested paths and .md
            # documentation under the action directories included.
            for prefix, extra in ACTION_PROOFS.items():
                if path.startswith(prefix):
                    for name in extra:
                        flags[name] = True
            for prefix, specs in SUPPLEMENTAL_TESTS:
                if path.startswith(prefix):
                    for package, name in specs:
                        add(target(package, kind="test", name=name))
            # The backend recipe owns the admission policy the parked-set case covers;
            # run exactly that case instead of the whole admission module.
            if path == ".github/scripts/backend/runtime.py":
                add(target(*SUITES["backend-parked-set"]))
        # A change of the gate workflow itself must also run the job CI calls from it.
        if path == ".github/workflows/iroh-gate.yml":
            flags["backend"] = True
        if not owned:
            raise ValueError("No test impact rule for " + path + "; add its owner mapping (no automatic full fallback)")
        # The detached composed SDK case: its exact shared wire source and the
        # product-side driver's module wiring are SDK-case inputs too.
        if path.startswith((
            "crates/shaar/src/startup/facade/",
            "docs/guide/sdk-example",
            "crates/shaar/examples/contacts.rs",
            "crates/shaar/src/native_discovery/runtime/tests/fixture/wire.rs",
            "crates/shaar/tests/identity/process_smoke/composed/mod.rs",
        )):
            flags["sdk"] = True
        # The probe is built on the facade; without this an SDK change could break it unseen.
        if not full and path.startswith("crates/shaar/src/startup/facade/"):
            add(peer_probe())
        if path.startswith("crates/shaar/src/identity/store"):
            flags["identity_probe"] = True
        if not full and path.startswith(PAGE_INPUTS) and not path.endswith(".md"):
            flags["page"] = True
            if "page" not in owned:
                owned.append("page")
        if not full and path.startswith(WINDOW_INPUTS) and not path.endswith(".md"):
            flags["window"] = True
            if "window" not in owned:
                owned.append("window")
        suites.update(owned)
        reasons.append({"path": path, "suites": owned})
    if (GRAPH_INPUTS & set(paths) or any(path.startswith(GRAPH_RECIPES) for path in paths)) and not full:
        flags["native_graph"] = True
        add(target("shaar", kind="test", name="native_graph_witness"))
    if CARRIER_FRAME_INPUTS & set(paths) and not full:
        flags["carrier_frames"] = True
    if full:
        flags["page"] = flags["window"] = True
    flags.update(full=full, rust=full or bool(targets), product=bool(targets))
    flags["prepare"] = full or bool(targets) or any(flags[name] for name in DOMAINS) or flags.get("window", False)
    return {"selection": flags, "targets": [targets[key] for key in sorted(targets)],
            "suites": sorted(suites), "reasons": reasons}
