"""CI-only preparation controls and clean-source calibration package generation."""
import argparse
import hashlib
import json
import tarfile
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy  # noqa: E402
import prepare  # noqa: E402


def make_probe(destination, probe):
    target = destination / "probe"
    target.mkdir()
    shutil.copytree(probe / "src", target / "src")
    (target / "tests").mkdir()
    for source in (probe / "tests/baseline_custom_only.rs", probe / "gate/bridge/calibration.rs"):
        shutil.copyfile(source, target / "tests" / source.name)
    manifest = (probe / "Cargo.toml").read_text(encoding="utf-8")
    manifest += "\n[patch.crates-io]\n" + "".join(
        f'{name} = {{ path = "../{name}/{name}-{prepare.VERSION}" }}\n' for name in prepare.PACKAGES)
    (target / "Cargo.toml").write_text(manifest, encoding="utf-8")
    lock = (probe / "Cargo.lock").read_text(encoding="utf-8")
    blocks = lock.split("[[package]]")
    matched = set()
    for index, block in enumerate(blocks[1:], 1):
        package = tomllib.loads("[[package]]" + block)["package"][0]
        if package["name"] in prepare.PACKAGES and package["version"] == prepare.VERSION:
            if package.get("checksum") != prepare.PACKAGES[package["name"]]:
                raise ValueError("clean calibration lock checksum mismatch")
            blocks[index] = "\n".join(line for line in block.split("\n")
                                      if not line.startswith(("source =", "checksum =")))
            matched.add(package["name"])
    if matched != set(prepare.PACKAGES):
        raise ValueError("clean calibration lock entries missing")
    (target / "Cargo.lock").write_text("[[package]]".join(blocks), encoding="utf-8")


class PreparationChecks(unittest.TestCase):
    def test_shared_policy_is_exactly_the_runtime_policy_used_by_gate(self):
        for relative in ("src/config/transport.rs", "src/connection/spaces.rs", "src/connection/mod.rs",
                         "src/connection/datagrams.rs", "src/config/mod.rs", "src/endpoint.rs"):
            production = (ROOTS["noq-proto"] / relative).read_text(encoding="utf-8")
            gate = (ARGS.gate_noq / relative).read_text(encoding="utf-8")
            if relative == "src/connection/mod.rs":
                production = prepare.runtime.transform_abort(
                    production, prepare.proto_memory.PROTO_LIMIT_SWAPS[relative], reverse=True)
                production = prepare.runtime.transform_abort(production, prepare.runtime.PROTO_ABORT_SWAPS, reverse=True)
                production = policy.replace(production, policy.NATIVE_CID_FIRST, "")
                production = policy.replace(production, policy.NATIVE_CID_READY, "")
                production = policy.strip_native_path_retention(production)
            if relative in ("src/endpoint.rs", "src/connection/mod.rs"):
                gate = prepare.runtime.admission_source(relative, gate)
            suffix = '\n#[cfg(test)]\n#[path = "payload_policy_bounds.rs"]\nmod payload_policy_bounds;\n'
            if relative.endswith("datagrams.rs"):
                self.assertTrue(gate.endswith(suffix))
                gate = gate[:-len(suffix)]
            self.assertEqual(production, gate)

    def test_production_has_no_spike_or_ciphertext_instrumentation(self):
        for root in ROOTS.values():
            self.assertEqual(tomllib.loads((root / "Cargo.toml").read_text())["package"]["license"], "MIT OR Apache-2.0")
            self.assertTrue(list(root.glob("LICENSE*")))
        for package, relative in [("iroh", "src/endpoint/connection.rs"), ("iroh", "src/socket/transports.rs"),
                                  ("iroh", "src/socket/transports/ip.rs"),
                                  ("iroh", "src/endpoint/quic.rs"), ("noq-proto", "src/connection/packet_builder.rs")]:
            text = (ROOTS[package] / relative).read_text(encoding="utf-8")
            for forbidden in ("spike_open_ip_path", "spike_disable_nat_traversal", "spike_new", "raw.data ="):
                self.assertNotIn(forbidden, text)
        self.assertFalse((ROOTS["noq-proto"] / "src/tests/payload_policy.rs").exists())
        self.assertFalse((ROOTS["noq-proto"] / "src/connection/payload_policy_bounds.rs").exists())
        wrapper = (ROOTS["iroh"] / "src/endpoint/quic.rs").read_text(encoding="utf-8")
        self.assertEqual(wrapper.count("pub fn application_data_filter("), 1)
        provenance = ARGS.destination / "provenance.json"
        receipt = json.loads(provenance.read_text())
        self.assertTrue(receipt["fixture_instrumentation"], "the optional test source must be disclosed")
        self.assertEqual(receipt["fixture_feature"], prepare.runtime.NATIVE_GATE_FEATURE)
        self.assertFalse(receipt["fixture_feature_default_enabled"])
        self.assertEqual(json.loads(provenance.read_text())["completed_native_path_bridge"], True)
        self.assertEqual(json.loads(provenance.read_text())["native_cid_readiness_event"], True)
        for package, relative in [("iroh", "src/endpoint/connection.rs"), ("iroh", "src/socket/transports.rs"),
                                  ("iroh", "src/socket/transports/ip.rs"),
                                  ("noq-proto", "src/connection/packet_builder.rs"), ("noq-proto", "src/connection/qlog.rs")]:
            with tarfile.open(ARCHIVES[package]) as archive:
                with archive.extractfile(f"{package}-{prepare.VERSION}/{relative}") as original:
                    actual = (ROOTS[package] / relative).read_bytes()
                    if package == "iroh" and relative in prepare.runtime.NATIVE_GATE_SWAPS:
                        actual = prepare.runtime.native_gate_text(relative, actual.decode("utf-8"), reverse=True).encode("utf-8")
                    if package == "noq-proto" and relative == "src/connection/packet_builder.rs":
                        actual = prepare.runtime.transform_abort(actual.decode("utf-8"), prepare.proto_memory.PACKET_BUILDER_SWAPS, reverse=True).encode("utf-8")
                    if package == "iroh" and relative == "src/endpoint/connection.rs":
                        actual = policy.replace(actual.decode("utf-8"), policy.NATIVE_PATH_API, "").encode("utf-8")
                    elif package == "iroh" and relative == "src/socket/transports.rs":
                        actual = policy.replace(actual.decode("utf-8"), policy.NATIVE_SOCKET_HANDLES, "").encode("utf-8")
                    elif package == "iroh" and relative == "src/socket/transports/ip.rs":
                        actual = policy.replace(actual.decode("utf-8"), policy.NATIVE_SOCKET_HANDLE, "").encode("utf-8")
                    self.assertEqual(actual, original.read())

    def test_native_packet_gate_has_exact_reversal_and_is_not_a_default_feature(self):
        runtime = prepare.runtime
        root = ROOTS["iroh"]
        manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(manifest["features"][runtime.NATIVE_GATE_FEATURE], [])
        self.assertNotIn(runtime.NATIVE_GATE_FEATURE, manifest["features"]["default"])
        self.assertEqual((root / "src/socket/native_gate.rs").read_text(encoding="utf-8"), runtime.NATIVE_GATE_MODULE)
        receipt = json.loads((ARGS.destination / "provenance.json").read_text(encoding="utf-8"))
        for relative in runtime.NATIVE_GATE_SWAPS:
            actual = (root / relative).read_text(encoding="utf-8")
            before = runtime.native_gate_text(relative, actual, reverse=True)
            self.assertEqual(hashlib.sha256(before.encode()).hexdigest(), receipt["fixture_preimage_sha256"][relative])
            drift = runtime.native_gate_text(relative, actual + "\n// unexpected source drift\n", reverse=True)
            self.assertNotEqual(hashlib.sha256(drift.encode()).hexdigest(), receipt["fixture_preimage_sha256"][relative])
            self.assertNotIn(runtime.NATIVE_GATE_FEATURE, before)
            self.assertEqual(runtime.native_gate_text(relative, before), actual)
            with self.assertRaisesRegex(ValueError, "source mismatch"):
                runtime.native_gate_text(relative, actual + actual, reverse=True)
            if relative != "Cargo.toml":
                tampered = actual.replace('#[cfg(feature = "shaar-native-gate")]', '', 1)
                with self.assertRaisesRegex(ValueError, "source mismatch"):
                    runtime.native_gate_text(relative, tampered, reverse=True)

    def test_native_packet_gate_refuses_existing_module_without_source_writes(self):
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as directory:
            root = Path(directory)
            module = root / "src/socket/native_gate.rs"
            module.parent.mkdir(parents=True)
            module.write_text("preserve unrelated source", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unexpected existing"):
                prepare.runtime.native_packet_gate(root)
            self.assertEqual(module.read_text(), "preserve unrelated source")
            self.assertEqual(len(list(root.rglob("*"))), 3)

    def test_checksum_failure_never_creates_output(self):
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            directory = Path(temporary)
            invalid = directory / "invalid.crate"
            invalid.write_bytes(b"not the reviewed source")
            for package in prepare.PACKAGES:
                archives = dict(ARCHIVES, **{package: invalid})
                with self.subTest(package=package), self.assertRaisesRegex(ValueError, "checksum"):
                    prepare.prepare(archives, ARGS.probe / "Cargo.lock", directory / "output")
                self.assertFalse((directory / "output").exists())

    def test_size_lock_and_existing_destination_fail_closed(self):
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            directory = Path(temporary)
            invalid = directory / "large.crate"
            with invalid.open("wb") as stream:
                stream.truncate(prepare.MAX_ARCHIVE + 1)
            lock = tomllib.loads((ARGS.probe / "Cargo.lock").read_text())
            with self.assertRaisesRegex(ValueError, "size bound"):
                prepare.validate_archive(invalid, "iroh", lock)
            for package in lock["package"]:
                if package["name"] == "iroh":
                    package["checksum"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "checksum"):
                prepare.validate_archive(ARCHIVES["iroh"], "iroh", lock)
            with self.assertRaises(FileExistsError):
                prepare.prepare(ARCHIVES, ARGS.probe / "Cargo.lock", directory)

    def test_listener_bridge_rejects_repeat_preparation_without_overwriting(self):
        root = ROOTS["iroh"]
        paths = [root / "src/endpoint.rs", root / "src/socket.rs"]
        before = [path.read_bytes() for path in paths]
        with self.assertRaisesRegex(ValueError, "listener limits source already modified"):
            policy.listener_limits(root)
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_connection_limits_reject_repeat_preparation_without_overwriting(self):
        for root, apply, files in [
            (ROOTS["noq-proto"], policy.endpoint_capacity, ("src/config/mod.rs", "src/endpoint.rs")),
            (ROOTS["iroh"], policy.connection_limit_bridge, ("src/endpoint.rs", "src/socket.rs")),
        ]:
            paths = [root / name for name in files]
            before = [path.read_bytes() for path in paths]
            with self.assertRaisesRegex(ValueError, "already modified"):
                apply(root)
            self.assertEqual([path.read_bytes() for path in paths], before)

    def test_actor_shutdown_module_is_owned_and_repeat_does_not_overwrite(self):
        root = ROOTS["iroh"]
        paths = [root / name for name in ("src/lib.rs", "src/socket.rs", "src/actor_shutdown.rs",
                                          "src/runtime.rs", "src/socket/remote_map.rs",
                                          "src/socket/remote_map/remote_state.rs", "src/socket/transports.rs",
                                          "src/socket/transports/ip.rs", "src/endpoint.rs")]
        before = [path.read_bytes() for path in paths]
        self.assertEqual(before[2], Path(policy.__file__).with_name("actor_shutdown.rs").read_bytes())
        with self.assertRaisesRegex(ValueError, "actor shutdown module already exists"):
            policy.joined_actor_shutdown(root)
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_peer_actor_children_share_the_runtime_destruction_barrier(self):
        root = ROOTS["iroh"]
        socket = (root / "src/socket.rs").read_text(encoding="utf-8")
        runtime = (root / "src/runtime.rs").read_text(encoding="utf-8")
        remote = (root / "src/socket/remote_map.rs").read_text(encoding="utf-8")
        child = (root / "src/socket/remote_map/remote_state.rs").read_text(encoding="utf-8")
        self.assertLess(socket.index("let runtime = Arc::new"), socket.index("RemoteMap::new("))
        self.assertIn("                runtime.clone(),", socket)
        self.assertIn("            &self.runtime,", remote)
        self.assertIn("tasks.spawn(runtime.track_child(", child)
        self.assertIn("crate::actor_shutdown::track_child(&self.tasks, future)", runtime)
        self.assertIn("self.tasks.wait().await", runtime)
        self.assertLess(socket.index("finish_actor(task).await"), socket.index("self.runtime.shutdown().await"))

    def test_native_kernel_close_follows_all_task_barriers(self):
        socket = (ROOTS["iroh"] / "src/socket.rs").read_text(encoding="utf-8")
        self.assertLess(socket.index("let native_sockets = transports.native_socket_handles()"),
                        socket.index("let endpoint = noq::Endpoint::new_with_abstract_socket"))
        self.assertIn("            native_sockets,", socket)
        self.assertLess(socket.index('shutdown_barrier = "endpoint actor joined"'),
                        socket.index("self.runtime.shutdown().await"))
        self.assertLess(socket.index("self.runtime.shutdown().await"),
                        socket.index('shutdown_barrier = "endpoint runtime joined"'))
        self.assertLess(socket.index('shutdown_barrier = "endpoint runtime joined"'),
                        socket.index("close_native_sockets(&self.native_sockets).await"))
        self.assertLess(socket.index("close_native_sockets(&self.native_sockets).await"),
                        socket.index('shutdown_barrier = "endpoint native sockets closed"'))
        connection = (ROOTS["noq-proto"] / "src/connection/mod.rs").read_text(encoding="utf-8")
        self.assertEqual(connection.count('close_deadline = ?(now + 3 * pto_max)'), 1)
        self.assertEqual(connection.count('close_timer_expired = true'), 1)
        self.assertIn('shutdown_barrier = "wait_all_draining start"', socket)
        self.assertIn('shutdown_barrier = "wait_all_draining done"', socket)
        self.assertLess(socket.index("close_native_sockets(&self.native_sockets).await"),
                        socket.index("self.sock.shutdown.closed.store"))

    def test_protocol_grace_bounds_only_observation_before_mandatory_joins(self):
        socket = (ROOTS["iroh"] / "src/socket.rs").read_text(encoding="utf-8")
        self.assertEqual(socket.count(policy.PROTOCOL_CLOSE_NEW), 1)
        self.assertNotIn(policy.PROTOCOL_CLOSE_OLD, socket)
        close = socket.split("pub(crate) async fn close(&self) {", 1)[1].split("pub(crate) fn abort", 1)[0]
        ordered = (
            'self.noq_endpoint().close(0u16.into(), b"")',
            "crate::actor_shutdown::wait_for_protocol_close(",
            "self.noq_endpoint().wait_all_draining(),",
            "self.sock.shutdown.at_endpoint_closed.cancel()",
            "crate::actor_shutdown::finish_actor(task).await",
            "self.runtime.shutdown().await",
            "crate::actor_shutdown::close_native_sockets(&self.native_sockets).await",
            "self.sock.shutdown.closed.store",
        )
        positions = [close.index(anchor) for anchor in ordered]
        self.assertEqual(positions, sorted(positions))
        self.assertNotIn("return", close[positions[1]:positions[-1]])
        self.assertNotIn("wait_idle()", close)
        self.assertNotIn("wait_all_draining().await", close)
        self.assertIn("trace!(protocol_draining,", close)
        endpoint = (ROOTS["iroh"] / "src/endpoint.rs").read_text(encoding="utf-8")
        self.assertEqual(endpoint.count(policy.PROTOCOL_CLOSE_DOC_NEW), 1)
        self.assertNotIn(policy.PROTOCOL_CLOSE_DOC_OLD, endpoint)
        self.assertIn("Native UDP sockets are explicitly closed even if endpoint or connection handles remain.", endpoint)
        owned = Path(policy.__file__).with_name("actor_shutdown.rs").read_text(encoding="utf-8")
        helper = owned.split("pub(crate) async fn wait_for_protocol_close(", 1)[1].split("\n}", 1)[0]
        self.assertIn("time::timeout(Duration::from_secs(3), observer)", helper)
        for forbidden in ("spawn", "abort", "JoinHandle", "wait_idle"):
            self.assertNotIn(forbidden, helper)

    def test_protocol_grace_anchor_drift_does_not_overwrite_inputs(self):
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            root = Path(temporary)
            with tarfile.open(ARCHIVES["iroh"]) as archive:
                archive.extractall(root, filter="data")
            root = root / f"iroh-{prepare.VERSION}"
            socket = root / "src/socket.rs"
            original = socket.read_text(encoding="utf-8")
            patched = policy.replace(original, policy.PROTOCOL_CLOSE_OLD, policy.PROTOCOL_CLOSE_NEW)
            self.assertEqual(policy.replace(patched, policy.PROTOCOL_CLOSE_NEW, policy.PROTOCOL_CLOSE_OLD), original)
            with self.assertRaises(ValueError):
                policy.replace(patched, policy.PROTOCOL_CLOSE_OLD, policy.PROTOCOL_CLOSE_NEW)
            socket.write_text(policy.replace(original, policy.PROTOCOL_CLOSE_OLD, "        // Changed close observer."), encoding="utf-8")
            paths = [root / name for name in (
                "src/lib.rs", "src/socket.rs", "src/endpoint.rs", "src/runtime.rs", "src/socket/remote_map.rs",
                "src/socket/remote_map/remote_state.rs", "src/socket/transports.rs", "src/socket/transports/ip.rs",
            )]
            before = [path.read_bytes() for path in paths]
            with self.assertRaises(ValueError):
                policy.joined_actor_shutdown(root)
            self.assertEqual([path.read_bytes() for path in paths], before)
            self.assertFalse((root / "src/actor_shutdown.rs").exists())

    def test_runtime_ingress_transform_rejects_repeat_without_overwriting(self):
        root = ROOTS["noq"]
        paths = [root / name for name in ("src/lib.rs", "src/endpoint.rs", "src/connection.rs")]
        before = [path.read_bytes() for path in paths]
        with self.assertRaisesRegex(ValueError, "existing ingress budget module"):
            prepare.runtime.apply(root)
        self.assertEqual([path.read_bytes() for path in paths], before)

    def test_local_abort_reversal_repeat_and_drift_are_guarded(self):
        runtime = prepare.runtime
        for package, apply, names in (
            ("noq", runtime.local_abort_runtime, ("src/connection.rs", "src/endpoint.rs")),
            ("noq-proto", runtime.local_abort_proto, ("src/connection/mod.rs",)),
        ):
            paths = [ROOTS[package] / name for name in names]
            before = [path.read_bytes() for path in paths]
            with self.assertRaises(ValueError):
                apply(ROOTS[package])
            self.assertEqual([path.read_bytes() for path in paths], before)
            with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
                root = Path(temporary)
                with tarfile.open(ARCHIVES[package]) as archive:
                    archive.extractall(root, filter="data")
                root = root / f"{package}-{prepare.VERSION}"
                if package == "noq":
                    runtime.apply(root)
                    # Other production transforms affect different anchors.
                    runtime.native_cid_events(root)
                    runtime.native_path_retention(root)
                else:
                    policy.apply(root)
                    policy.native_cid_events(root)
                    policy.native_path_retention(root)
                    prepare.proto_memory.apply(root)
                    connection = root / "src/connection/mod.rs"
                    connection.write_text(runtime.admission_source("src/connection/mod.rs", connection.read_text(encoding="utf-8")), encoding="utf-8")
                baseline = [(root / name).read_text(encoding="utf-8") for name in names]
                apply(root)
                actual = [(root / name).read_text(encoding="utf-8") for name in names]
                self.assertEqual(actual, [value.decode("utf-8") for value in before])
                swaps = runtime.RUNTIME_ABORT_SWAPS if package == "noq" else runtime.PROTO_ABORT_SWAPS
                self.assertEqual(runtime.transform_abort(actual[0], swaps, reverse=True), baseline[0])
                if package == "noq":
                    self.assertEqual(policy.replace(actual[1], runtime.ENDPOINT_ABORT_NEW,
                                                    runtime.ENDPOINT_ABORT_OLD), baseline[1])
                for name, value in zip(names, baseline):
                    (root / name).write_text(value, encoding="utf-8")
                drift = root / names[-1]
                drift.write_text("source anchor drift", encoding="utf-8")
                snapshot = [(root / name).read_bytes() for name in names]
                with self.assertRaises(ValueError):
                    apply(root)
                self.assertEqual([(root / name).read_bytes() for name in names], snapshot)

    def test_protocol_memory_limits_are_exact_and_guarded(self):
        limits = prepare.proto_memory
        root = ROOTS["noq-proto"]
        paths = [root / name for name in limits.PROTO_LIMIT_SWAPS]
        before = [path.read_bytes() for path in paths]
        connection = (root / "src/connection/mod.rs").read_text(encoding="utf-8")
        self.assertEqual(connection.count("queue_retired(&mut pending.retire_cids, path_id, retired)?;"), 2)
        self.assertNotIn(".push((path_id, frame.sequence))", connection)
        self.assertEqual(connection.count("cid_state.on_cid_sent(issued.sequence);"), 1)
        with self.assertRaisesRegex(ValueError, "existing protocol memory limits"):
            limits.apply(root)
        self.assertEqual([path.read_bytes() for path in paths], before)
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            clean = Path(temporary)
            with tarfile.open(ARCHIVES["noq-proto"]) as archive:
                archive.extractall(clean, filter="data")
            clean = clean / f"noq-proto-{prepare.VERSION}"
            # The last file drifts, so the earlier ones must stay unwritten.
            (clean / "src/connection/assembler.rs").write_text("source anchor drift", encoding="utf-8")
            paths = [clean / name for name in limits.PROTO_LIMIT_SWAPS]
            before = [path.read_bytes() for path in paths]
            with self.assertRaisesRegex(ValueError, "source mismatch"):
                limits.apply(clean)
            self.assertEqual([path.read_bytes() for path in paths], before)

    def test_driver_abort_returns_original_error_and_drops_resources_after_unlock(self):
        runtime = prepare.runtime
        text = (ROOTS["noq"] / "src/connection.rs").read_text(encoding="utf-8")
        self.assertIn("return Poll::Ready(Err(error));", text)
        self.assertIn(runtime.DRIVER_DROP_NEW, text)
        self.assertIn("state.conn_events.take()", runtime.DRIVER_DROP_NEW)
        self.assertLess(runtime.DRIVER_DROP_NEW.index("};"), runtime.DRIVER_DROP_NEW.index("drop(resources)"))
        self.assertLess(runtime.DRIVER_ABORT.index("abort_local("), runtime.DRIVER_ABORT.index("forward_endpoint_events()"))
        self.assertLess(runtime.DRIVER_ABORT.index("forward_endpoint_events()"), runtime.DRIVER_ABORT.index("forward_app_events(shared)"))
        self.assertIn("if self.error.is_none()", runtime.DRIVER_ABORT)
        self.assertIn("std::mem::take(&mut state.open_path)", runtime.DRIVER_DROP_NEW)
        self.assertLess(runtime.ENDPOINT_ABORT_NEW.index("};"), runtime.ENDPOINT_ABORT_NEW.index("drop(senders)"))
        self.assertLess(runtime.ENDPOINT_ABORT_NEW.index("};"), runtime.ENDPOINT_ABORT_NEW.index("notify_waiters()"))
        self.assertTrue(json.loads((ARGS.destination / "provenance.json").read_text())["driver_local_abort"])

    def test_source_anchor_drift_and_repeat_patch_are_rejected(self):
        for source in ("", "unexpected source", "aa"):
            with self.assertRaises(ValueError):
                policy.replace(source, "a", "replacement")
        wrapper = (ROOTS["iroh"] / "src/endpoint/quic.rs").read_text(encoding="utf-8")
        with self.assertRaises(ValueError):
            policy.forwarder("missing API anchor")
        # Noq's exact anchors reject applying the production patch twice.
        text = (ROOTS["noq-proto"] / "src/connection/spaces.rs").read_text(encoding="utf-8")
        with self.assertRaises(ValueError):
            policy.spaces(text)
        self.assertIn("application_data_filter", wrapper)


class ProductWorkspaceChecks(unittest.TestCase):
    def test_product_manifest_uses_prepared_backend_without_qlog(self):
        repo = ARGS.probe.resolve().parents[2]
        root = tomllib.loads((repo / "Cargo.toml").read_text(encoding="utf-8"))
        for name in prepare.PACKAGES:
            expected = f"target/backend/{name}/{name}-{prepare.VERSION}"
            self.assertEqual(root["patch"]["crates-io"][name], {"path": expected})
        sdk = tomllib.loads((repo / "crates/shaar/Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(sdk["dependencies"]["iroh"]["version"], "=1.3.0")
        self.assertFalse(sdk["dependencies"]["iroh"]["default-features"])
        self.assertNotIn("qlog", sdk["dependencies"]["iroh"]["features"])
        self.assertNotIn(prepare.runtime.NATIVE_GATE_FEATURE, sdk["dependencies"]["iroh"]["features"])
        self.assertIn(prepare.runtime.NATIVE_GATE_FEATURE, sdk["dev-dependencies"]["iroh"]["features"])
        self.assertEqual(sdk["dev-dependencies"]["iroh"]["version"], "=1.3.0")
        self.assertFalse(sdk["dev-dependencies"]["iroh"]["default-features"])
        self.assertTrue((repo / "crates/shaar/tests/backend_gate.rs").is_file())

    def test_native_path_bridge_is_completed_only_and_waits_for_exact_establishment(self):
        path = ROOTS["iroh"] / "src/endpoint/connection.rs"
        before = path.read_bytes()
        text = before.decode("utf-8")
        self.assertEqual(text.count(policy.NATIVE_PATH_API), 1)
        self.assertIn("impl Connection<HandshakeCompleted> {\n" + policy.NATIVE_PATH_API, text)
        api = policy.NATIVE_PATH_API
        self.assertLess(api.index("self.inner.path_events()"), api.index("open_path_ensure_retained("))
        self.assertLess(api.index("self.paths_stream()"), api.index("open_path_ensure_retained("))
        for required in ("snapshot.get(id)", "opened && observed", "self.inner.closed()", "PathEvent::Abandoned", "native path event history lost", "PathStatus::Backup", "self.side().is_server()"):
            self.assertIn(required, api)
        self.assertIn("id: abandoned, reason, ..", api)
        self.assertIn('format!("native path {id:?} was abandoned: {reason:?}")', api)
        for forbidden in ("pending_open_paths", "tokio::spawn", "PathStatus::Available", "application_data_filter"):
            self.assertNotIn(forbidden, api)
        with self.assertRaises(ValueError):
            policy.native_path_bridge(ROOTS["iroh"])
        self.assertEqual(path.read_bytes(), before)

    def test_native_retention_is_atomic_and_pruning_keeps_a_survivor(self):
        proto = (ROOTS["noq-proto"] / "src/connection/mod.rs").read_text(encoding="utf-8")
        self.assertEqual(proto.count(policy.NATIVE_RETENTION_PROTO_API), 1)
        api = policy.NATIVE_RETENTION_PROTO_API
        self.assertLess(api.index("self.open_path_ensure("), api.index("retained_by_application = true"))
        self.assertLess(api.index("path.retained_by_application)"), api.index("self.close_path("))
        runtime = (ROOTS["noq"] / "src/connection.rs").read_text(encoding="utf-8")
        retained = runtime.split("pub fn open_path_ensure_retained(", 1)[1].split("/// Opens an additional path", 1)[0]
        self.assertLess(retained.index('lock_and_wake("open_path")'), retained.index(".open_path_ensure_retained("))
        close = (ROOTS["noq"] / "src/path.rs").read_text(encoding="utf-8")
        self.assertEqual(close.count(prepare.runtime.NATIVE_RETENTION_CLOSE), 1)
        restored_close = policy.replace(close, prepare.runtime.NATIVE_RETENTION_CLOSE, "")
        with tarfile.open(ARCHIVES["noq"]) as archive:
            original_close = archive.extractfile(f"noq-{prepare.VERSION}/src/path.rs").read()
        self.assertEqual(restored_close.encode("utf-8"), original_close)
        self.assertLess(prepare.runtime.NATIVE_RETENTION_CLOSE.index("lock_and_wake"),
                        prepare.runtime.NATIVE_RETENTION_CLOSE.index(".close_path_if_unretained("))
        remote = (ROOTS["iroh"] / "src/socket/remote_map/remote_state.rs").read_text(encoding="utf-8")
        self.assertIn(policy.NATIVE_PRUNE_SURVIVOR, remote)
        self.assertIn("match path.close_if_unretained()", remote)
        for old, new in reversed(policy.NATIVE_PRUNE_SWAPS):
            remote = policy.replace(remote, new, old)
        remote = policy.replace(remote,
            "NoqPathEvent::RemoteStatus { .. } | NoqPathEvent::ObservedAddr { .. } | NoqPathEvent::RemoteCidsAvailable { .. } => {",
            "NoqPathEvent::RemoteStatus { .. } | NoqPathEvent::ObservedAddr { .. } => {")
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            baseline = Path(temporary)
            with tarfile.open(ARCHIVES["iroh"]) as archive:
                archive.extractall(baseline, filter="data")
            baseline = baseline / f"iroh-{prepare.VERSION}"
            policy.joined_actor_shutdown(baseline)
            expected = (baseline / "src/socket/remote_map/remote_state.rs").read_bytes()
        self.assertEqual(remote.encode("utf-8"), expected)
        for root, apply, names in (
            (ROOTS["noq-proto"], policy.native_path_retention, ("src/connection/mod.rs", "src/connection/paths.rs")),
            (ROOTS["noq"], prepare.runtime.native_path_retention, ("src/connection.rs", "src/path.rs")),
            (ROOTS["iroh"], policy.native_path_retention_bridge, ("src/socket/remote_map/remote_state.rs",)),
        ):
            before = [(root / name).read_bytes() for name in names]
            with self.assertRaisesRegex(ValueError, "retention"):
                apply(root)
            self.assertEqual([(root / name).read_bytes() for name in names], before)

    def test_native_retention_runtime_drift_rejects_before_any_overwrite(self):
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            root = Path(temporary)
            with tarfile.open(ARCHIVES["noq"]) as archive:
                archive.extractall(root, filter="data")
            root = root / f"noq-{prepare.VERSION}"
            path = root / "src/path.rs"
            path.write_text(path.read_text(encoding="utf-8").replace("    /// Closes this path.\n", "    /// Changed close anchor.\n"), encoding="utf-8")
            paths = [root / "src/connection.rs", path]
            before = [path.read_bytes() for path in paths]
            with self.assertRaises(ValueError):
                prepare.runtime.native_path_retention(root)
            self.assertEqual([path.read_bytes() for path in paths], before)

    def test_native_cid_forwarding_is_an_explicit_production_step(self):
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            root = Path(temporary)
            with tarfile.open(ARCHIVES["noq"]) as archive:
                archive.extractall(root, filter="data")
            root = root / f"noq-{prepare.VERSION}"
            prepare.runtime.apply(root)
            path = root / "src/connection.rs"
            self.assertNotIn("RemoteCidsAvailable", path.read_text(encoding="utf-8"))
            prepare.runtime.native_cid_events(root)
            before = path.read_bytes()
            self.assertIn("RemoteCidsAvailable", before.decode("utf-8"))
            with self.assertRaises(ValueError):
                prepare.runtime.native_cid_events(root)
            self.assertEqual(path.read_bytes(), before)

    def test_native_cid_event_is_emitted_only_after_accepted_first_cid(self):
        root = ROOTS["noq-proto"]
        paths_path = root / "src/connection/paths.rs"
        connection_path = root / "src/connection/mod.rs"
        paths = paths_path.read_text(encoding="utf-8")
        connection = connection_path.read_text(encoding="utf-8")
        self.assertEqual(paths.count(policy.NATIVE_CID_EVENT), 1)
        self.assertEqual(connection.count(policy.NATIVE_CID_FIRST), 1)
        self.assertEqual(connection.count(policy.NATIVE_CID_READY), 1)
        start = connection.index(policy.NATIVE_CID_FIRST)
        inserted = connection.index("match remote_cids.insert(frame)", start)
        notified = connection.index(policy.NATIVE_CID_READY, inserted)
        self.assertLess(start, inserted)
        self.assertLess(inserted, notified)
        self.assertIn("continue;", connection[inserted:notified])
        runtime = (ROOTS["noq"] / "src/connection.rs").read_text(encoding="utf-8")
        self.assertIn("PathEvent::RemoteStatus { .. } | PathEvent::RemoteCidsAvailable { .. }", runtime)
        remote = (ROOTS["iroh"] / "src/socket/remote_map/remote_state.rs").read_text(encoding="utf-8")
        self.assertIn("NoqPathEvent::RemoteCidsAvailable { .. }", remote)
        with tarfile.open(ARCHIVES["noq-proto"]) as archive:
            original = archive.extractfile(f"noq-proto-{prepare.VERSION}/src/connection/paths.rs").read()
        restored = policy.replace(paths, policy.NATIVE_CID_EVENT, "")
        restored = policy.replace(restored, policy.NATIVE_RETENTION_FIELD, "")
        self.assertEqual(restored.encode("utf-8"), original)
        before = (paths_path.read_bytes(), connection_path.read_bytes())
        with self.assertRaises(ValueError):
            policy.native_cid_events(root)
        self.assertEqual(before, (paths_path.read_bytes(), connection_path.read_bytes()))
        api = policy.NATIVE_PATH_API
        self.assertLess(api.index("self.inner.path_events()"), api.index("open_path_ensure_retained("))
        self.assertIn("Err(noq::PathError::RemoteCidsExhausted)", api)
        self.assertIn("Some(Ok(noq::PathEvent::RemoteCidsAvailable", api)
        self.assertNotIn("sleep(", api)
        self.assertNotIn("yield_now", api)

    def test_native_path_bridge_anchor_mismatch_does_not_overwrite(self):
        with tempfile.TemporaryDirectory(dir=ARGS.destination) as temporary:
            root = Path(temporary)
            path = root / "src/endpoint/connection.rs"
            path.parent.mkdir(parents=True)
            original = b"impl Connection<HandshakeCompleted> { source drift"
            path.write_bytes(original)
            with self.assertRaises(ValueError):
                policy.native_path_bridge(root)
            self.assertEqual(path.read_bytes(), original)

    def test_product_lock_pins_the_reviewed_backend_family(self):
        repo = ARGS.probe.resolve().parents[2]
        actual = tomllib.loads((repo / "Cargo.lock").read_text(encoding="utf-8"))["package"]
        baseline = tomllib.loads((ARGS.probe / "Cargo.lock").read_text(encoding="utf-8"))["package"]
        for name in ("iroh", "iroh-base", "noq", "noq-proto", "noq-udp"):
            matches = [package for package in actual if package["name"] == name]
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["version"], prepare.VERSION)
            if name in prepare.PACKAGES:
                self.assertNotIn("source", matches[0])
            else:
                reviewed = next(package for package in baseline if package["name"] == name)
                self.assertEqual(matches[0]["checksum"], reviewed["checksum"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--noq-archive", type=Path, required=True)
    parser.add_argument("--iroh-archive", type=Path, required=True)
    parser.add_argument("--runtime-archive", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--gate-noq", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    ARGS, remaining = parser.parse_known_args()
    ARCHIVES = {"noq-proto": ARGS.noq_archive, "iroh": ARGS.iroh_archive, "noq": ARGS.runtime_archive}
    ROOTS = prepare.prepare(ARCHIVES, ARGS.probe / "Cargo.lock", ARGS.destination)
    make_probe(ARGS.destination, ARGS.probe)
    unittest.main(argv=[sys.argv[0], *remaining])
