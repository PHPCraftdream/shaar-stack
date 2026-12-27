"""CI-only controls for candidate graph verification and source preparation."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import graph  # noqa: E402
import prepare  # noqa: E402
from relay.checks import OperationSourceChecks  # noqa: E402, F401
from relay.fixtures.wire.checks import WireSourceChecks  # noqa: E402, F401


class GraphChecks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.relay = Path(self.temporary.name) / "relay"
        self.swarm = Path(self.temporary.name) / "swarm"
        self.kad = Path(self.temporary.name) / "kad"
        self.dns = Path(self.temporary.name) / "dns"
        self.resolver = Path(self.temporary.name) / "resolver"
        self.simple_dns = Path(__file__).resolve().parents[3] / "target/p2p/simple-dns/simple-dns-0.13.1"
        self.old = {"package": [{"name": "bytes", "version": "1.12.1", "source": "registry", "checksum": "old"}]}
        self.new = copy.deepcopy(self.old)
        self.metadata = {"packages": [], "resolve": {"nodes": []}}
        for name, version in graph.FAMILY.items():
            root = {"libp2p-relay": self.relay, "libp2p-swarm": self.swarm, "libp2p-kad": self.kad, "libp2p-dns": self.dns, "hickory-resolver": self.resolver, "simple-dns": self.simple_dns}.get(name)
            local = root is not None
            source = None if local else "registry"
            identity = f"{name}@{version}"
            self.new["package"].append({"name": name, "version": version, "source": source, "checksum": None if local else name})
            self.metadata["packages"].append({"name": name, "version": version, "source": source, "id": identity,
                                               "manifest_path": str(root / "Cargo.toml") if local else "registry"})
            self.metadata["resolve"]["nodes"].append({"id": identity})

        simple_dns = next(package for package in self.new["package"] if package["name"] == "simple-dns")
        simple_dns["dependencies"] = ["kept-edge"]
        self.old["package"].append({"name": "simple-dns", "version": "0.13.1", "source": "registry+https://github.com/rust-lang/crates.io-index", "checksum": "8aea2b78df6bbe38fb98d2c8140ada65fb63a314246a0c38626140dd21c69ff7", "dependencies": ["kept-edge"]})

    def test_simple_dns_registry_identity_replacement_preserves_edges(self):
        receipt = graph.validate(self.old, self.new, self.metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)
        self.assertTrue(receipt["reviewed_simple_dns_identity_replacement"])
        self.assertEqual(receipt["retained_package_identities"], 1)
        self.assertEqual(len(receipt["added_package_identities"]), 8)
        changed = copy.deepcopy(self.new)
        changed["package"][-1]["dependencies"] = ["different-edge"]
        with self.assertRaisesRegex(ValueError, "dependency edge"):
            graph.validate(self.old, changed, self.metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)

    def test_complete_resolved_family_preserves_existing_identity(self):
        receipt = graph.validate(self.old, self.new, self.metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)
        self.assertEqual(receipt["retained_package_identities"], 1)
        self.assertEqual(len(receipt["added_package_identities"]), 8)
        self.assertTrue(receipt["reviewed_simple_dns_identity_replacement"])

    def test_no_deps_or_empty_resolve_is_rejected(self):
        for resolve in [None, {"nodes": []}]:
            self.metadata["resolve"] = resolve
            with self.assertRaisesRegex(ValueError, "full resolved metadata"):
                graph.validate(self.old, self.new, self.metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)

    def test_existing_identity_removal_or_mutation_is_rejected(self):
        for field in ["name", "version", "source", "checksum"]:
            changed = copy.deepcopy(self.new)
            changed["package"][0][field] = "changed"
            with self.assertRaisesRegex(ValueError, "existing package identity"):
                graph.validate(self.old, changed, self.metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)
        changed = copy.deepcopy(self.new)
        changed["package"].pop(0)
        with self.assertRaisesRegex(ValueError, "existing package identity"):
            graph.validate(self.old, changed, self.metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)

    def test_wrong_unresolved_or_duplicate_family_is_rejected(self):
        for mode in ["version", "unresolved", "duplicate"]:
            metadata = copy.deepcopy(self.metadata)
            if mode == "version":
                metadata["packages"][0]["version"] = "0.0.0"
            elif mode == "unresolved":
                metadata["resolve"]["nodes"].pop(0)
            else:
                metadata["packages"].append(copy.deepcopy(metadata["packages"][0]))
            with self.assertRaisesRegex(ValueError, "reviewed source APIs"):
                graph.validate(self.old, self.new, metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)

    def test_candidate_lock_family_must_match_metadata(self):
        self.new["package"][1]["version"] = "0.0.0"
        with self.assertRaisesRegex(ValueError, "candidate lock family"):
            graph.validate(self.old, self.new, self.metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)

    def test_stock_or_wrong_path_prepared_sources_are_rejected(self):
        for name, root in (("libp2p-relay", self.relay), ("libp2p-swarm", self.swarm), ("libp2p-kad", self.kad), ("libp2p-dns", self.dns), ("hickory-resolver", self.resolver), ("simple-dns", self.simple_dns)):
            for field, value in (("source", "registry"), ("manifest_path", str(root.parent / "other/Cargo.toml"))):
                metadata = copy.deepcopy(self.metadata)
                package = next(p for p in metadata["packages"] if p["name"] == name)
                package[field] = value
                with self.assertRaisesRegex(ValueError, f"prepared source: {name}"):
                    graph.validate(self.old, self.new, metadata, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)

    def test_source_anchor_drift_is_rejected(self):
        for replace in [graph.replace, prepare.replace]:
            for source in ["missing", "anchor anchor"]:
                with self.assertRaises(ValueError):
                    replace(source, "anchor", "new")

    def repository_fixture(self, adopted, name=None):
        repository = Path(self.temporary.name) / (name or ("adopted" if adopted else "scaffold"))
        sdk = repository / "crates/shaar-p2p"
        sdk.mkdir(parents=True)
        root = '[workspace]\nmembers = ["crates/shaar-p2p"]\n[patch.crates-io]\n'
        for name in ("iroh", "noq-proto", "noq"):
            relative = f"target/backend/{name}/{name}-1.7.0"
            source = repository / relative
            source.mkdir(parents=True)
            (source / "Cargo.toml").write_text("source fixture", encoding="utf-8")
            root += f'{name} = {{ path = "{relative}" }}\n'
        if adopted:
            root += 'hickory-resolver = { path = "target/p2p/resolver/hickory-resolver-0.26.3" }\n'
            root += 'libp2p-dns = { path = "target/p2p/dns/libp2p-dns-0.45.0" }\n'
            root += 'libp2p-kad = { path = "target/p2p/kad/libp2p-kad-0.49.0" }\n'
            root += 'libp2p-relay = { path = "target/p2p/relay/libp2p-relay-0.22.0" }\n'
            root += 'libp2p-swarm = { path = "target/p2p/swarm/libp2p-swarm-0.48.0" }\n'
            root += 'simple-dns = { path = "target/p2p/simple-dns/simple-dns-0.13.1" }\n'
        (repository / "Cargo.toml").write_text(root, encoding="utf-8")
        (repository / "Cargo.lock").write_text("version = 4\n", encoding="utf-8")
        dependencies = graph.DEPENDENCIES if adopted else "[dependencies]\n"
        (sdk / "Cargo.toml").write_text('[package]\nname = "shaar-p2p"\nversion = "0.1.0"\n' + dependencies, encoding="utf-8")
        (self.relay / "src").mkdir(parents=True, exist_ok=True)
        (self.relay / "src/bounded_lease.rs").write_text("owned lease fixture", encoding="utf-8")
        self.swarm.mkdir(parents=True, exist_ok=True)
        (self.swarm / "Cargo.toml").write_text('''[target.'cfg(target_family="wasm")'.dependencies.wasm-bindgen-futures]
version = "=0.4.79"\n''', encoding="utf-8")
        self.kad.mkdir(parents=True, exist_ok=True)
        (self.kad / "Cargo.toml").write_text("source fixture", encoding="utf-8")
        self.dns.mkdir(parents=True, exist_ok=True)
        (self.dns / "Cargo.toml").write_text("source fixture", encoding="utf-8")
        self.resolver.mkdir(parents=True, exist_ok=True)
        (self.resolver / "Cargo.toml").write_text("source fixture", encoding="utf-8")
        return repository

    def test_staging_works_before_and_after_product_adoption_without_duplicate_patches(self):
        for adopted in (False, True):
            repository = self.repository_fixture(adopted)
            original = (repository / "Cargo.toml").read_bytes()
            destination = repository / "candidate"
            graph.create(repository, destination, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)
            import tomllib
            staged = tomllib.loads((destination / "Cargo.toml").read_text())
            self.assertEqual(staged["patch"]["crates-io"]["libp2p-relay"]["path"], self.relay.resolve().as_posix())
            self.assertEqual(staged["patch"]["crates-io"]["libp2p-swarm"]["path"], self.swarm.resolve().as_posix())
            self.assertEqual(staged["patch"]["crates-io"]["libp2p-kad"]["path"], self.kad.resolve().as_posix())
            self.assertEqual(staged["patch"]["crates-io"]["libp2p-dns"]["path"], self.dns.resolve().as_posix())
            self.assertEqual(staged["patch"]["crates-io"]["hickory-resolver"]["path"], self.resolver.resolve().as_posix())
            self.assertEqual(staged["patch"]["crates-io"]["simple-dns"]["path"], self.simple_dns.resolve().as_posix())
            self.assertEqual((repository / "Cargo.toml").read_bytes(), original)
            self.assertEqual((destination / "baseline.lock").read_bytes(), (repository / "Cargo.lock").read_bytes())

    def test_wrong_product_family_is_rejected_before_candidate_is_created(self):
        repository = self.repository_fixture(True)
        manifest = repository / "crates/shaar-p2p/Cargo.toml"
        manifest.write_text(manifest.read_text().replace("=0.57.1", "=0.57.0"), encoding="utf-8")
        destination = repository / "candidate"
        with self.assertRaisesRegex(ValueError, "product dependency family"):
            graph.create(repository, destination, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)
        self.assertFalse(destination.exists())

    def test_unpatched_family_accepts_bare_full_floors(self):
        repository = self.repository_fixture(True)
        manifest = repository / "crates/shaar-p2p/Cargo.toml"
        manifest.write_text(
            manifest.read_text().replace("=0.57.1", "0.57.1").replace("=0.30.0", "0.30.0"),
            encoding="utf-8",
        )
        destination = repository / "candidate"
        original_lock = (repository / "Cargo.lock").read_bytes()
        graph.create(repository, destination, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)
        self.assertEqual((destination / "crates/shaar-p2p/Cargo.toml").read_text(encoding="utf-8"), manifest.read_text(encoding="utf-8"))
        self.assertEqual((destination / "baseline.lock").read_bytes(), original_lock)
        rejected = (("=0.57.1", "0.57.*"), ("=0.30.0", "0.30.*"), ("=0.57.1", "0.57.2"), ("=0.30.0", "0.30.1"), ("=0.48.0", "0.48"), ("=0.22.0", "0.22"))
        for index, (old, new) in enumerate(rejected):
            repository = self.repository_fixture(True, f"rejected-{index}")
            manifest = repository / "crates/shaar-p2p/Cargo.toml"
            manifest.write_text(manifest.read_text().replace(old, new), encoding="utf-8")
            destination = repository / "candidate-reject"
            with self.assertRaisesRegex(ValueError, "product dependency family"):
                graph.create(repository, destination, self.relay, self.swarm, self.kad, self.dns, self.resolver, self.simple_dns)
            self.assertFalse(destination.exists())

    def test_prepared_lease_and_monotonic_expiry_provenance_are_exact(self):
        import hashlib
        import json
        repository = Path(__file__).resolve().parents[3]
        destination = repository / "target/p2p/relay"
        root = destination / "libp2p-relay-0.22.0"
        receipt = json.loads((destination / "provenance.json").read_text(encoding="utf-8"))
        self.assertEqual(receipt["reservation_expiry_api"], "validated-monotonic-instant")
        self.assertTrue(receipt["authenticated_relay_connection_context"])
        owned = Path(__file__).with_name("lease.rs").read_bytes()
        self.assertEqual((root / "src/bounded_lease.rs").read_bytes(), owned)
        self.assertEqual(receipt["lease_source_sha256"], hashlib.sha256(owned).hexdigest())
        self.assertEqual(receipt["relay_operation_gate"], "owner-captured-generation-v1")
        for group in ("prepared_source_sha256", "operation_source_sha256"):
            for name, digest in receipt[group].items():
                self.assertEqual(hashlib.sha256((root / "src" / name).read_bytes()).hexdigest(), digest)
        for name, digest in receipt["operation_patch_sha256"].items():
            self.assertEqual(hashlib.sha256((Path(__file__).parent / "relay" / name).read_bytes()).hexdigest(), digest)
        protocol = (root / "src/protocol/outbound_hop.rs").read_text(encoding="utf-8")
        self.assertLess(protocol.index("checked_add(lease.expires_after)"), protocol.index("Delay::new(lease.renew_after)"))
        self.assertIn("        expires_at,", protocol)
        for name in ("priv_client/handler.rs", "priv_client.rs"):
            text = (root / "src" / name).read_text(encoding="utf-8")
            self.assertIn("expires_at: web_time::Instant", text)
        reservation = (root / "src/priv_client/handler/reservation.rs").read_text(encoding="utf-8")
        self.assertIn("operation, renewal, limit, expires_at", reservation)

    def test_relay_events_preserve_the_authenticated_control_connection(self):
        repository = Path(__file__).resolve().parents[3]
        client = (repository / "target/p2p/relay/libp2p-relay-0.22.0/src/priv_client.rs").read_text(encoding="utf-8")
        events = client[client.index("pub enum Event {"):client.index("enum ReservationStatus")]
        self.assertEqual(events.count("connection_id: ConnectionId"), 3)
        self.assertEqual(client.count("connection_id: connection,"), 3)
        self.assertIn("relay_peer_id: event_source, connection_id: connection, src_peer_id", client)

    def test_cancelled_relay_requests_are_checked_before_pending_admission(self):
        repository = Path(__file__).resolve().parents[3]
        root = repository / "target/p2p/relay/libp2p-relay-0.22.0/src"
        client = (root / "priv_client.rs").read_text(encoding="utf-8")
        dispatch = client[client.index("let action = match ready!(self.from_transport.poll_next_unpin(cx))"):]
        self.assertLess(dispatch.index("if to_listener.is_closed()"), dispatch.index(".insert(listener_id"))
        self.assertLess(dispatch.index("if send_back.is_canceled()"), dispatch.index(".insert(listener_id"))
        transport = (root / "priv_client/transport.rs").read_text(encoding="utf-8")
        close = transport[transport.index("fn close(&mut self, reason: Result<(), Error>)"):]
        self.assertLess(close.index("self.from_behaviour.close()"), close.index("TransportEvent::ListenerClosed"))
        handler = (root / "priv_client/handler.rs").read_text(encoding="utf-8")
        self.assertIn("if to_listener.is_closed() || !operation.matches", handler)
        self.assertIn("if !to_dial.is_canceled() && operation.matches", handler)
        self.assertIn("future_operation.run(async move", handler)
        self.assertIn("!operation.live() || !self.current(&operation)", handler)

    def test_existing_prepared_expiry_source_is_never_overwritten(self):
        import hashlib
        repository = Path(__file__).resolve().parents[3]
        destination = repository / "target/p2p/relay"
        before = {str(path.relative_to(destination)): hashlib.sha256(path.read_bytes()).hexdigest()
                  for path in destination.rglob("*") if path.is_file()}
        archive = repository / "target/p2p/relay-archive/relay.crate"
        with self.assertRaises(FileExistsError):
            prepare.prepare(archive, destination)
        after = {str(path.relative_to(destination)): hashlib.sha256(path.read_bytes()).hexdigest()
                 for path in destination.rglob("*") if path.is_file()}
        self.assertEqual(after, before)

    def test_invalid_archive_never_creates_destination(self):
        archive = Path(self.temporary.name) / "wrong.crate"
        archive.write_bytes(b"not a reviewed archive")
        destination = Path(self.temporary.name) / "prepared"
        for build in (prepare.prepare, prepare.prepare_swarm):
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                build(archive, destination)
            self.assertFalse(destination.exists())


if __name__ == "__main__":
    unittest.main()
