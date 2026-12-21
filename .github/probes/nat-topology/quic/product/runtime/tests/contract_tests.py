"""CI-only pure product schema/ownership contracts; no privileged network operations."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("shaar_product_contract", Path(__file__).resolve().parents[2] / "contract.py")
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)
spec = importlib.util.spec_from_file_location("shaar_product_network", Path(__file__).resolve().parents[2] / "network.py")
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)
spec = importlib.util.spec_from_file_location("shaar_product_phase", Path(__file__).resolve().parents[1] / "phase.py")
phase = importlib.util.module_from_spec(spec)
spec.loader.exec_module(phase)
spec = importlib.util.spec_from_file_location("shaar_ci_run", Path(__file__).resolve().parents[6] / "ci" / "run.py")
ci_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_run)


class ProductContractTests(unittest.TestCase):
    def config(self, directory):
        prefix = "snaabbcc"
        return {"prefix": prefix, "nonce": "a" * 32, "out_dir": str(directory), "run_pid": 42,
                "helper_uid": 1001, "helper_gid": 1001, "ip": dict(contract.IPS),
                "translated_ports": [41010, 41020],
                "ns": {name: prefix + "-" + suffix for name, suffix in contract.SUFFIXES.items()}}

    def test_case_inventory_and_phase_budgets_remain_closed(self):
        self.assertEqual(list(contract.CASES), [
            "native-signal", "native-standby", "blocked-standby", "blocked-signal", "lan-signal", "lan-standby",
            "relay-denied-signal", "failover-standby", "failover-signal", "denied-blocked-standby", "dht-drop-signal",
            "outage-standby", "dnat-cone-signal", "dnat-cone-standby", "dnat-cone-relay-signal", "dnat-cone-relay-standby",
            "dnat-cone-norelay-signal", "dnat-cone-norelay-standby", "dnat-cone-relaypunch-signal", "dnat-cone-relaypunch-standby",
            "dnat-cone-dhtdrop-signal", "dnat-cone-encrypted-signal", "dnat-cone-encrypted-standby",
            "dnat-mapped-signal", "dnat-mapped-standby", "dnat-mapped-refused-signal", "dnat-mapped-shifted-signal",
            "chain-full-signal", "chain-hop2-natpmp-only", "chain-hop2-refused-signal", "chain-hop2-silent-signal", "chain-loss-refused-signal",
            "dnat-sym-signal", "dnat-sym-standby",
            "hole-signal", "hole-standby", "switch-signal", "switch-standby", "relay-full-signal", "relay-full-standby",
            "ipv6-signal", "ipv6-standby", "denied-native-signal", "recover-standby"])
        self.assertEqual(contract.PHASE_SECONDS, 1200)
        self.assertEqual(contract.CASE_SECONDS, 150)
        self.assertEqual(contract.MAX_CHILDREN, 16)
        self.assertEqual(contract.CLEANUP_RESERVE, 45)
        self.assertEqual(contract.FAILOVER_SECONDS, 10.0)
        # 12 product cases and 2 live controls, each with two per-router quotas, leave headroom under 64 MiB.
        self.assertEqual(12 * 2 * contract.PRODUCT_QUOTA + 2 * 2 * contract.FAULT_QUOTA, 56 * 1024 * 1024)
        for name, spec in contract.CASES.items():
            self.assertIn(spec["net"], contract.NETS, name)
            self.assertEqual(spec["udp_blocked"], spec["net"] == "blocked", name)
            self.assertIn(contract.client_ns(spec), ("host_a", "rtr_a"), name)
            self.assertIn(contract.ip_for(spec["server_ns"]), {**contract.IPS, **contract.CHAIN_IPS}.values(), name)
        self.assertEqual(contract.ip_for("rtr_b"), "203.0.113.2")
        self.assertEqual(contract.final_client_exit(contract.CASES["denied-blocked-standby"]), 1)
        self.assertEqual(contract.final_client_exit(contract.CASES["native-signal"]), 0)
        self.assertEqual(contract.identity_roles(contract.CASES["denied-blocked-standby"])[-1], "client2")
        self.assertEqual(contract.identity_roles(contract.CASES["native-signal"]), contract.IDENTITY_ROLES)
        self.assertEqual(contract.CASES["blocked-signal"]["target_accepts"], 0)
        self.assertEqual(contract.CASES["blocked-signal"]["client_exit"], 1)
        self.assertFalse(contract.CASES["native-standby"]["udp_blocked"])
        self.assertTrue(contract.CASES["blocked-standby"]["udp_blocked"])

    def test_dht_observed_fixture_option_is_opted_in_by_exactly_the_punch_cases(self):
        self.assertEqual(contract.DHT_OBSERVED_KEY, "dht_observed")
        self.assertEqual(contract.DHT_OBSERVED_ENV, "SHAAR_NAT_DHT_OBSERVED")
        opted = {name for name, spec in contract.CASES.items() if contract.DHT_OBSERVED_KEY in spec}
        self.assertEqual(opted, {"dnat-cone-norelay-signal", "dnat-cone-norelay-standby", "dnat-cone-relaypunch-signal",
                                 "dnat-cone-relaypunch-standby", "dnat-cone-dhtdrop-signal", "dnat-cone-encrypted-signal",
                                 "dnat-cone-encrypted-standby", "dnat-mapped-signal", "dnat-mapped-standby",
                                 "dnat-mapped-refused-signal", "dnat-mapped-shifted-signal"})

    def test_mapped_trio_closes_every_other_path_so_only_the_router_mapping_can_carry_the_client(self):
        cases = contract.CASES
        trio = (("dnat-mapped-signal", "grant", "signal", 1, 0), ("dnat-mapped-standby", "grant", "standby", 1, 0),
                ("dnat-mapped-refused-signal", "refuse", "signal", 0, 1))
        self.assertEqual({name for name, spec in cases.items() if "gateway" in spec}
                         - {"dnat-mapped-shifted-signal"} - set(contract.CHAIN_CASES), {item[0] for item in trio})
        for name, gateway, mode, accepts, code in trio:
            spec = cases[name]
            self.assertEqual((spec["net"], spec["gateway"], spec["mode"], spec["target_accepts"], spec["client_exit"]),
                             ("mapped", gateway, mode, accepts, code), name)
            self.assertTrue(spec["norelay"] and spec["ygg_client_blocked"] and spec["dht_observed"], name)
            self.assertEqual((spec["publish"], spec["nat"], spec["server_ns"]), ("plain", "cone", "host_b"), name)
            self.assertNotIn("direct", spec, name)
            self.assertEqual(spec.get("route_line", False), gateway == "grant", name)
        # The control differs from the signal case only by the gateway's answer and the outcome that follows from it.
        twin = {key: value for key, value in cases["dnat-mapped-signal"].items()
                if key not in ("gateway", "route_line", "target_accepts", "client_exit")}
        control = {key: value for key, value in cases["dnat-mapped-refused-signal"].items()
                   if key not in ("gateway", "target_accepts", "client_exit")}
        self.assertEqual(control, twin)
        self.assertEqual(contract.ROUTER_LAN, {"rtr_b": "10.0.2.1"})
        self.assertEqual(contract.identity_roles(cases["dnat-mapped-signal"]), contract.IDENTITY_ROLES)
        ready = {"role": "gateway", "nonce": "a" * 32, "pid": 7, "mode": "grant"}
        contract.validate_ready(ready, "gateway", "a" * 32, 7)
        contract.validate_ready({**ready, "mode": "shifted"}, "gateway", "a" * 32, 7)
        for bad in ({**ready, "mode": "open"}, {**ready, "pid": 8}, {**ready, "nonce": "b" * 32}):
            with self.assertRaises(ValueError):
                contract.validate_ready(bad, "gateway", "a" * 32, 7)

    def test_the_shifted_case_keeps_v_as_the_real_endpoint_and_reports_a_decoy_only_in_pcp(self):
        spec = contract.CASES["dnat-mapped-shifted-signal"]
        self.assertEqual((spec["net"], spec["gateway"], spec["mode"], spec["target_accepts"], spec["client_exit"]),
                         ("mapped", "shifted", "signal", 1, 0), "dnat-mapped-shifted-signal")
        self.assertTrue(spec["norelay"] and spec["ygg_client_blocked"] and spec["dht_observed"], "dnat-mapped-shifted-signal")
        self.assertEqual((spec["publish"], spec["nat"], spec["server_ns"], spec.get("route_line")),
                         ("plain", "cone", "host_b", True), "dnat-mapped-shifted-signal")
        # The DNAT match and the record endpoint stay on V; the reported PCP address is a fixture-only decoy.
        self.assertEqual(contract.ip_for("rtr_b_wan"), "203.0.113.2")
        self.assertEqual(contract.SHIFTED_PORT, 29999)
        self.assertNotIn(contract.SHIFTED_REPORTED_IP, {**contract.IPS, **contract.CHAIN_IPS}.values())
        self.assertNotEqual(contract.SHIFTED_REPORTED_IP, contract.ip_for("rtr_b_wan"))
        record = {"native_addresses": ["10.0.2.2:40000", "203.0.113.2:29999"]}
        self.assertTrue(contract.names_endpoint(record, "203.0.113.2:29999"))
        for split in (["10.0.2.2:40000", "203.0.113.2:40000"], ["10.0.2.2:29999"], ["203.0.113.10:29999"]):
            self.assertFalse(contract.names_endpoint({"native_addresses": split}, "203.0.113.2:29999"), split)
        # The shifted leaf differs from the granted mapped signal case only by the gateway mode and its outcomes.
        twin = {key: value for key, value in contract.CASES["dnat-mapped-signal"].items() if key != "gateway"}
        mine = {key: value for key, value in spec.items() if key != "gateway"}
        self.assertEqual(mine, twin)

    def test_chain_group_cases_pin_the_serial_hop_profiles_and_verdicts(self):
        self.assertEqual(contract.CHAIN_CASES, ("chain-full-signal", "chain-hop2-natpmp-only", "chain-hop2-refused-signal", "chain-hop2-silent-signal", "chain-loss-refused-signal"))
        self.assertEqual([name for name, spec in contract.CASES.items() if "chain" in spec], list(contract.CHAIN_CASES))
        self.assertEqual((contract.CHAIN_GRANTED, contract.CHAIN_CLOSED, contract.ip_for("srv")), ((1, 0), (0, 1), "10.0.4.2"))
        self.assertEqual((contract.CHAIN_GRANT_SECONDS, contract.CHAIN_LOSS_SECONDS, contract.CHAIN_LOST_REFUSED, contract.CASES["chain-loss-refused-signal"]["flow"]), (60, 45, "shaar: chain outcome=lost reason=refused", "chain-loss"))
        for name in contract.CHAIN_CASES:
            spec = contract.CASES[name]
            self.assertEqual((spec["net"], spec["mode"], spec["server_ns"], spec["nat"], spec["publish"]),
                             ("mapped", "signal", "srv", "cone", "plain"), name)
            self.assertTrue(spec["norelay"] and spec["ygg_client_blocked"] and "dht_observed" not in spec and "direct" not in spec, name)
            self.assertTrue(spec["chain"][0] in ("pcp", "natpmp") and spec["chain"][1] in ("pcp", "natpmp", "refuse", "none"), name)
            self.assertEqual(spec.get("route_line", False), name in ("chain-full-signal", "chain-hop2-natpmp-only", "chain-loss-refused-signal"), name)
        self.assertEqual([(contract.CASES[name]["chain"], contract.CASES[name]["gateway"],
                           contract.CASES[name]["target_accepts"], contract.CASES[name]["client_exit"],
                           contract.CASES[name].get("chain_lifetime")) for name in contract.CHAIN_CASES],
                         [(("natpmp", "pcp"), "grant", 1, 0, None), (("pcp", "natpmp"), "grant", 1, 0, None),
                          (("pcp", "refuse"), "refuse", 0, 1, None), (("pcp", "none"), "grant", 0, 1, None), (("pcp", "pcp"), "grant", 1, 0, 60)])

    def test_chain_dispatch_group_table_and_allocation_follow_the_amendment(self):
        self.assertEqual(set(phase.GROUPS), {"base", "nat", "faults", "punch", "mapped", "shifted", "chain"})
        self.assertEqual([entry[2] for entry in phase.GROUPS["chain"] if entry[1] == "product"], list(contract.CHAIN_CASES))
        self.assertEqual((phase.GROUPS["chain"][0], phase.GROUPS["chain"][-2:]), (phase.PLAN[0], phase.PLAN[-2:]))
        allocated = phase.allocated(phase.GROUPS["chain"])
        self.assertEqual(allocated, 5 * 3 * contract.PRODUCT_QUOTA + 2 * 2 * contract.FAULT_QUOTA)
        self.assertLessEqual(allocated, 38 * 1024 * 1024)

    def test_new_row_cases_declare_their_flows_exits_and_identities(self):
        cases = contract.CASES
        # Relay-configured cones (A5) stay unflipped after L4b: they have no reflexive source (the L4b proof is the relaypunch pair).
        for name in ("dnat-cone-signal", "dnat-cone-standby"):
            self.assertEqual((cases[name]["nat"], cases[name]["direct"], cases[name]["target_accepts"], cases[name]["client_exit"]),
                             ("cone", False, 0, 1), name)
            self.assertTrue(cases[name]["ygg_client_blocked"], name)
            for absent in ("relay_first", "norelay", "relay_punch", "dht_observed", "publish", "dht_denied"):
                self.assertNotIn(absent, cases[name], name)
        for name in ("dnat-cone-relay-signal", "dnat-cone-relay-standby"):
            self.assertEqual((cases[name]["nat"], cases[name]["direct"], cases[name]["target_accepts"], cases[name]["client_exit"]),
                             ("cone", False, 0, 1), name)
            self.assertTrue(cases[name]["ygg_client_blocked"], name)
            self.assertTrue(cases[name]["relay_first"], name)
            for absent in ("norelay", "relay_punch", "dht_observed", "publish", "dht_denied"):
                self.assertNotIn(absent, cases[name], name)
        for name, blocked in (("dnat-cone-norelay-signal", False), ("dnat-cone-norelay-standby", False)):
            self.assertEqual((cases[name]["nat"], cases[name]["direct"], cases[name]["target_accepts"], cases[name]["client_exit"]),
                             ("cone", True, 1, 0), name)
            self.assertTrue(cases[name]["norelay"], name)
            self.assertTrue(cases[name]["dht_observed"], name)
            self.assertEqual(cases[name]["publish"], "plain", name)
            self.assertEqual(cases[name]["ygg_client_blocked"], blocked, name)
        # The L4b pair: relay pinned in both configs, Ygg closed to the Client, reflexive endpoint published, direct expected.
        for name in ("dnat-cone-relaypunch-signal", "dnat-cone-relaypunch-standby"):
            self.assertEqual((cases[name]["nat"], cases[name]["direct"], cases[name]["target_accepts"], cases[name]["client_exit"]),
                             ("cone", True, 1, 0), name)
            self.assertTrue(cases[name]["relay_punch"], name)
            self.assertTrue(cases[name]["dht_observed"], name)
            self.assertEqual(cases[name]["publish"], "plain", name)
            self.assertTrue(cases[name]["ygg_client_blocked"], name)
            for absent in ("norelay", "relay_first", "dht_denied"):
                self.assertNotIn(absent, cases[name], name)
        guard = cases["dnat-cone-dhtdrop-signal"]
        self.assertEqual((guard["nat"], guard["direct"], guard["target_accepts"], guard["client_exit"]),
                         ("cone", False, 0, 1), "dnat-cone-dhtdrop-signal")
        self.assertTrue(guard["dht_denied"], "dnat-cone-dhtdrop-signal")
        self.assertFalse(guard["ygg_client_blocked"], "dnat-cone-dhtdrop-signal")
        # The guard differs from dnat-cone-norelay-signal ONLY by the dropped Client DHT answers.
        twin = {key: value for key, value in cases["dnat-cone-norelay-signal"].items() if key not in ("direct", "target_accepts", "client_exit")}
        mine = {key: value for key, value in guard.items() if key not in ("direct", "target_accepts", "client_exit", "dht_denied")}
        self.assertEqual(mine, twin)
        # Deliberate A6 negative control: pinned to today's values; any accidental flip must fail here.
        for name in ("dnat-sym-signal", "dnat-sym-standby"):
            self.assertEqual((cases[name]["nat"], cases[name]["direct"]), ("random", False), name)
        self.assertEqual((cases["dnat-sym-signal"]["target_accepts"], cases["dnat-sym-signal"]["client_exit"]), (0, 1))
        self.assertEqual((cases["dnat-sym-standby"]["target_accepts"], cases["dnat-sym-standby"]["client_exit"]), (1, 0))
        self.assertEqual(cases["dnat-sym-signal"]["ygg_client_blocked"], False, "dnat-sym-signal")
        self.assertEqual(cases["dnat-sym-standby"]["ygg_client_blocked"], False, "dnat-sym-standby")
        for name in ("dnat-cone-signal", "dnat-sym-standby"):
            self.assertEqual(cases[name]["server_ns"], "host_b")
        for name in ("hole-signal", "hole-standby", "switch-signal", "switch-standby"):
            self.assertEqual((cases[name]["net"], cases[name]["target_accepts"], cases[name]["ygg_client_blocked"]), ("nat", 2, True), name)
        self.assertEqual(contract.client_bind(cases["switch-signal"]), "0.0.0.0")
        self.assertEqual(contract.client_bind(cases["native-signal"]), "10.0.1.2")
        self.assertEqual(contract.client_bind(cases["lan-signal"]), "203.0.113.1")
        full = cases["relay-full-standby"]
        self.assertTrue(contract.server_fails(full))
        self.assertFalse(contract.server_fails(cases["native-signal"]))
        self.assertEqual((full["fillers"], full["server_exit"], full["client_exit"], full["target_accepts"]), (2, 1, None, 0))
        self.assertEqual(contract.identity_roles(full), ("wan", "target", "server", "filler1", "filler2"))
        self.assertEqual(contract.identity_roles(cases["recover-standby"])[-1], "client2")
        self.assertEqual(contract.final_client_exit(cases["recover-standby"]), 0)
        self.assertEqual(contract.final_client_exit(full), None)
        for name in ("ipv6-signal", "ipv6-standby"):
            self.assertEqual((cases[name]["net"], cases[name]["client_ns"], cases[name]["server_ns"]), ("ipv6", "rtr_a", "rtr_b"), name)
            self.assertEqual((cases[name]["hint"], cases[name]["flow"], cases[name]["target_accepts"]), ("v6", "ipv6", 1), name)
        self.assertEqual(contract.SEGMENT_NETS, ("lan", "ipv6"))
        self.assertEqual(cases["denied-native-signal"]["net"], "nat")
        for spec in cases.values():
            self.assertIn(spec.get("flow", "single"), ("single", "failover", "denied-key", "hole", "switch", "ipv6", "outage-recovery", "relay-full", "chain-loss"))

    def test_case_table_groups_and_negative_controls_are_consistent(self):
        cases = contract.CASES
        for name, spec in cases.items():
            if name.startswith("dnat-"):
                self.assertEqual(spec["nat"], "cone" if ("cone" in name or "mapped" in name) else "random", name)
            if spec.get("direct"):
                self.assertEqual((spec["target_accepts"], spec["client_exit"]), (1, 0), name)
            # dnat-sym-standby is the one fail-closed-for-direct case whose payload rides Yggdrasil (accepts 1, exit 0).
            if spec["net"] == "dnat" and not spec["direct"] and name != "dnat-sym-standby":
                self.assertEqual((spec["target_accepts"], spec["client_exit"]), (0, 1), name)
        literal = [{"mode": "signal", "nat": "random", "direct": False, "ygg_client_blocked": False, "target_accepts": 0, "client_exit": 1},
                   {"mode": "standby", "nat": "random", "direct": False, "ygg_client_blocked": False, "target_accepts": 1, "client_exit": 0}]
        for name, want in zip(("dnat-sym-signal", "dnat-sym-standby"), literal):
            today = {key: value for key, value in cases[name].items() if key not in contract.DNAT}
            self.assertEqual(today, want, name)

    def test_namespace_targets_cannot_escape_or_acquire_root_products(self):
        allowed = Path(contract.__file__).resolve().parents[2] / "out"
        allowed.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=allowed) as directory:
            original = self.config(Path(directory))
            self.assertEqual(contract.validate_config(original, "a" * 40, "native-signal"), Path(directory))
            for mutation in ("namespace", "address", "ports", "uid", "nonce", "path", "prefix"):
                changed = copy.deepcopy(original)
                if mutation == "namespace":
                    changed["ns"]["host_a"] = "default"
                elif mutation == "address":
                    changed["ip"]["wan"] = "192.0.2.10"
                elif mutation == "ports":
                    changed["translated_ports"] = [40001, 40002]
                elif mutation == "uid":
                    changed["helper_uid"] = 0
                elif mutation == "nonce":
                    changed["nonce"] += "0"
                elif mutation == "path":
                    changed["out_dir"] = str(allowed.parent)
                else:
                    changed["prefix"] = "../../foreign"
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    contract.validate_config(changed, "a" * 40, "native-signal")
            with self.assertRaises(ValueError):
                contract.validate_config(original, "develop", "native-signal")
            with self.assertRaises(ValueError):
                contract.validate_config(original, "a" * 40, "unreviewed")

    def test_ready_and_publication_records_bind_owned_pid_nonce_and_wire_sequence(self):
        nonce, key = "a" * 32, "b" * 64
        ready = {"role": "keys", "nonce": nonce, "pid": 42, "server_key": key, "client_key": "c" * 64}
        contract.validate_ready(ready, "keys", nonce, 42)
        for field, value in (("role", "wan"), ("nonce", "0" * 32), ("pid", 43), ("client_key", key)):
            changed = dict(ready)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                contract.validate_ready(changed, "keys", nonce, 42)
        # This is metadata framing, not a cryptographic positive control.
        envelope = key + "0" * 128 + (7).to_bytes(8, "big").hex()
        publication = {"nonce": nonce, "sequence": 7, "signed_envelope_hex": envelope,
                       "native_addresses": ["203.0.113.10:40001"]}
        contract.validate_publication(publication, nonce, key)
        for field, value in (("nonce", "0" * 32), ("sequence", 8), ("signed_envelope_hex", "00"), ("native_addresses", [])):
            changed = dict(publication)
            changed[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                contract.validate_publication(changed, nonce, key)

    def test_a_record_names_the_router_address_only_for_an_exact_ip(self):
        record = {"native_addresses": ["10.0.2.2:54867", "203.0.113.20:54867", 7]}
        self.assertFalse(contract.names_address(record, "203.0.113.2"), "a longer address is not a match")
        self.assertTrue(contract.names_address({"native_addresses": ["10.0.2.2:54867", "203.0.113.2:54867"]}, "203.0.113.2"))
        self.assertTrue(contract.names_address(record, "203.0.113.20"))
        self.assertFalse(contract.names_address({"native_addresses": []}, "203.0.113.2"))
        self.assertFalse(contract.names_address({"sealed": True}, "203.0.113.2"), "a sealed record lists no address")
        self.assertGreaterEqual(contract.MAX_PUBLICATIONS, 2)

    def test_encrypted_cases_are_the_relay_less_punch_pair_with_a_sealed_record(self):
        cases = contract.CASES
        for name, mode in (("dnat-cone-encrypted-signal", "signal"), ("dnat-cone-encrypted-standby", "standby")):
            twin = cases[name.replace("encrypted", "norelay")]
            self.assertEqual(cases[name]["publish"], "encrypted", name)
            self.assertEqual(cases[name]["mode"], mode, name)
            # Only the publication differs from the plain relay-less pair, whose direct path is already accepted.
            self.assertEqual({key: value for key, value in cases[name].items() if key != "publish"},
                             {key: value for key, value in twin.items() if key != "publish"}, name)

    def test_sealed_publication_has_no_plain_address_and_hides_every_owned_address(self):
        nonce, key = "a" * 32, "b" * 64
        for sealed_bytes in (b"\x01" * 96, b"shaar1.AbCd-_" * 8):
            envelope = key + "0" * 128 + (7).to_bytes(8, "big").hex() + sealed_bytes.hex()
            sealed = {"nonce": nonce, "sequence": 7, "signed_envelope_hex": envelope, "native_addresses": [], "sealed": True}
            self.assertIs(contract.validate_publication(sealed, nonce, key, sealed=True), sealed)
            # A plain record is not accepted for an encrypted case, and a sealed record not for a plain case.
            with self.assertRaises(ValueError):
                contract.validate_publication(dict(sealed, sealed=False), nonce, key, sealed=True)
            with self.assertRaises(ValueError):
                contract.validate_publication(dict(sealed, native_addresses=["203.0.113.10:40001"]), nonce, key, sealed=True)
            with self.assertRaises(ValueError):
                contract.validate_publication(sealed, nonce, key)
        base = key + "0" * 128 + (7).to_bytes(8, "big").hex()
        for value in {**contract.IPS, **contract.CHAIN_IPS}.values():
            for leaked in (value.encode("ascii"), bytes(int(part) for part in value.split("."))):
                changed = {"nonce": nonce, "sequence": 7, "signed_envelope_hex": base + b"xx".hex() + leaked.hex(),
                           "native_addresses": [], "sealed": True}
                with self.subTest(value=value, leaked=leaked), self.assertRaises(ValueError):
                    contract.validate_publication(changed, nonce, key, sealed=True)

    def test_normal_product_manifest_cannot_use_test_profiles_or_enable_the_packet_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            products = {name: {"executable": str(root / name), "bytes": 1, "sha256": "b" * 64,
                               "source_path": "/repo/crates/" + name + "/src/main.rs", "profile_test": False}
                        for name in ("shaar-server", "shaar-client", "identity-helper")}
            products["shaar"] = {"executable": str(root / "shaar"), "bytes": 1, "sha256": "b" * 64,
                                 "source_path": "/repo/crates/shaar-server/src/cli/shaar.rs",
                                 "profile_test": False, "features": ["unified"]}
            manifest = {"source_revision": "a" * 40, "normal_native_gate_enabled": False, "products": products}
            contract.validate_manifest(manifest, "a" * 40)
            for mutation in ("source", "gate", "profile", "path", "set", "extra",
                             "shaar-source", "shaar-profile", "shaar-features", "shaar-features-extra",
                             "shaar-no-features", "shaar-digest", "shaar-size", "shaar-missing"):
                changed = copy.deepcopy(manifest)
                if mutation == "source":
                    changed["source_revision"] = "c" * 40
                elif mutation == "gate":
                    changed["normal_native_gate_enabled"] = True
                elif mutation == "profile":
                    changed["products"]["shaar-server"]["profile_test"] = True
                elif mutation == "path":
                    changed["products"]["shaar-client"]["source_path"] = "/repo/fixture/main.rs"
                elif mutation == "extra":
                    changed["products"]["legacy-extra"] = dict(
                        changed["products"]["shaar-client"], source_path="/repo/crates/legacy-extra/src/main.rs")
                elif mutation == "shaar-source":
                    changed["products"]["shaar"]["source_path"] = "/repo/crates/shaar-server/src/main.rs"
                elif mutation == "shaar-profile":
                    changed["products"]["shaar"]["profile_test"] = True
                elif mutation == "shaar-features":
                    changed["products"]["shaar"]["features"] = ["other"]
                elif mutation == "shaar-features-extra":
                    changed["products"]["shaar"]["features"] = ["unified", "other"]
                elif mutation == "shaar-no-features":
                    changed["products"]["shaar"].pop("features")
                elif mutation == "shaar-digest":
                    changed["products"]["shaar"]["sha256"] = "b" * 63
                elif mutation == "shaar-size":
                    changed["products"]["shaar"]["bytes"] = 0
                elif mutation == "set":
                    changed["products"].pop("identity-helper")
                else:
                    changed["products"].pop("shaar")
                with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                    contract.validate_manifest(changed, "a" * 40)

    @unittest.skipUnless(sys.platform == "linux", "namespace evidence uses Linux O_NOFOLLOW")
    def test_regular_evidence_reads_reject_symlinks_and_byte_overruns(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real, link = root / "record.json", root / "link.json"
            real.write_text(json.dumps({"ok": True}), encoding="utf-8")
            self.assertEqual(contract.bounded_json(real), {"ok": True})
            link.symlink_to(real)
            with self.assertRaises(OSError):
                contract.bounded_json(link)
            with self.assertRaises(ValueError):
                contract.bounded_json(real, 1)
            with self.assertRaises(ValueError):
                contract.file_digest(real, 1)


class NetworkContractTests(unittest.TestCase):
    def evidence(self):
        # Synthetic metadata tests the verifier only, never kernel or NAT acceptance.
        table = "snaabbcc_product"
        base = {"family": "inet", "table": table}
        objects = [{"table": {"family": "inet", "name": table}}]
        for name, kind, hook, priority in (("budget", "filter", "forward", -300),
                                           ("paths", "filter", "forward", -200),
                                           ("natout", "nat", "postrouting", 100),
                                           ("seen", "filter", "postrouting", 200),
                                           ("lanin", "filter", "input", -200),
                                           ("lanout", "filter", "output", -200)):
            objects.append({"chain": {**base, "name": name, "type": kind, "hook": hook,
                                      "prio": priority, "policy": "accept"}})
        for name in sorted(network.COUNTERS):
            objects.append({"counter": {**base, "name": name, "packets": 0, "bytes": 0}})
        objects.append({"quota": {**base, "name": "phase_budget", "bytes": network.QUOTAS["product"], "used": 0, "inv": True}})
        for comment in ("budget", "no-ipv6", "other-tcp-block", "udp-nat", "tcp-nat",
                        "native-block", "dht-query", "dht-reply", "snat-seen"):
            chain = ("budget" if comment == "budget" else "natout" if comment.endswith("-nat")
                     else "seen" if comment == "snat-seen" else "paths")
            objects.append({"rule": {**base, "chain": chain, "expr": [{"counter": "test_metadata"}], "comment": "p13-" + comment}})
        return {"nftables": objects}

    def object(self, document, kind, name):
        return next(entry[kind] for entry in document["nftables"] if kind in entry and entry[kind].get("name") == name)

    def test_rule_compiler_keeps_native_and_ygg_exclusions_separate(self):
        import re
        self.assertEqual(network.CASES, set(contract.CASES))
        self.assertEqual(network.QUOTAS, {"product": contract.PRODUCT_QUOTA, "fault": contract.FAULT_QUOTA})
        ports = {"dht": 42001, "relay": 42002, "transit": 42003}
        for case in network.CASES:
            profile = network.PROFILES[case]
            for router in ("rtr_a", "rtr_b"):
                text = network.rules("snaabbcc", router, case, ports)
                self.assertIn(f"over {contract.PRODUCT_QUOTA} bytes", text)
                self.assertIn("quota name phase_budget counter name quota_drop drop", text)
                self.assertIn("meta nfproto ipv6 counter name ipv6_drop drop", text)
                flavor = network.NAT_FLAVORS[profile.get("nat", "range")]
                self.assertIn(flavor, text)
                # nft keywords such as snat/dnat/filter cannot be chain names (real nft rejected "snat"); the product
                # rules carry no DNAT statement (the mapped gateway owns its own table; only the shifted guard matches
                # the ct dnat status, never a dnat statement).
                self.assertEqual(re.findall(r"add chain inet \S+ (\w+) ", text),
                                 ["budget", "paths", "lanin", "lanout", "natout", "seen"])
                self.assertIn("udp dport != 42001 ct status snat counter name native_snat", text)
                # Port-range NAT needs an explicit transport match in the rule.
                self.assertIn(f"ip protocol udp counter name udp_nat {flavor} comment", text)
                self.assertIn("meta l4proto tcp counter name tcp_nat masquerade", text)
                self.assertNotIn("ct state", text)
                self.assertNotIn("flush ruleset", text)
                self.assertNotIn("dnat ip", text)
                if profile["udp"] == "blocked":
                    self.assertIn("p13-native-block", text)
                    self.assertIn("udp dport 42001 accept", text)
                else:
                    self.assertNotIn("p13-native-block", text)
                self.assertEqual("p13-dht-block" in text, bool(profile.get("dht_drop")) and router == "rtr_a")
                self.assertEqual("p13-lan-native" in text, bool(profile.get("lan")))
                self.assertEqual("p13-lan-ygg-block" in text, bool(profile.get("lan")) and router == "rtr_a")
                if router == "rtr_a":
                    for service, port, counter in (("relay", 42002, "relay_tcp"), ("transit", 42003, "ygg_tcp")):
                        accept = f"tcp dport {port} counter name {counter} accept"
                        self.assertEqual(accept in text, service in profile["tcp_a"], (case, service))
                else:
                    self.assertIn("tcp dport 42002 counter name relay_tcp accept", text)
                    self.assertIn("tcp dport 42003 counter name ygg_tcp accept", text)
        self.assertIn("over 2097152 bytes", network.rules("snaabbcc", "rtr_a", "native-signal", ports, "fault"))

    def test_runtime_lan_and_outage_profiles_match_the_reviewed_path_policy(self):
        profiles = network.PROFILES
        self.assertEqual(profiles["failover-standby"]["udp"], "runtime")
        self.assertEqual(set(profiles["failover-standby"]["tcp_a"]), {"relay", "transit"})
        self.assertEqual(profiles["relay-denied-signal"]["tcp_a"], ("transit",))
        self.assertEqual(profiles["outage-standby"], {"udp": "blocked", "tcp_a": ()})
        ports = {"dht": 42001, "relay": 42002, "transit": 42003}
        outage = network.rules("snaabbcc", "rtr_a", "outage-standby", ports)
        self.assertNotIn("counter name relay_tcp accept", outage)
        self.assertNotIn("counter name ygg_tcp accept", outage)
        lan = network.rules("snaabbcc", "rtr_b", "lan-signal", ports)
        self.assertIn("lanin ip saddr 203.0.113.1 ip daddr 203.0.113.2 meta l4proto udp counter name lan_native", lan)
        lan = network.rules("snaabbcc", "rtr_a", "lan-standby", ports)
        self.assertIn("lanin ip saddr 203.0.113.2 ip daddr 203.0.113.1 meta l4proto udp counter name lan_native", lan)
        self.assertIn("lanout ip daddr 203.0.113.10 tcp dport 42003 counter name tcp_drop drop", lan)
        self.assertIn("lanout ip saddr 203.0.113.1 ip daddr 203.0.113.2 meta l4proto udp counter name lan_sent", lan)
        self.assertIn("lanout ip saddr 203.0.113.2 ip daddr 203.0.113.1 meta l4proto udp counter name lan_sent",
                      network.rules("snaabbcc", "rtr_b", "lan-signal", ports))

    def test_new_row_profiles_add_only_their_own_observations(self):
        ports = {"dht": 42001, "relay": 42002, "transit": 42003}
        rules = lambda router, case: network.rules("snaabbcc", router, case, ports)
        cone, sym_b = rules("rtr_a", "dnat-cone-signal"), rules("rtr_b", "dnat-sym-standby")
        self.assertIn("natout ip saddr 10.0.1.2 ip protocol udp counter name udp_nat masquerade comment", cone)
        self.assertIn("seen ip saddr 203.0.113.1 ip daddr 203.0.113.2 meta l4proto udp ct status snat counter name peer_sent", cone)
        self.assertIn("paths ip saddr 203.0.113.2 ip daddr 10.0.1.2 meta l4proto udp counter name peer_recv", cone)
        self.assertIn("seen ip saddr 203.0.113.1 meta l4proto udp udp dport != 42001 ct status snat counter name native_out", cone)
        self.assertIn("natout ip saddr 10.0.2.2 ip protocol udp counter name udp_nat masquerade fully-random comment", sym_b)
        self.assertIn("seen ip saddr 203.0.113.2 ip daddr 203.0.113.1 meta l4proto udp ct status snat counter name peer_sent", sym_b)
        self.assertNotIn("tcp dport 42003 counter name ygg_tcp accept", cone)
        self.assertIn("tcp dport 42003 counter name ygg_tcp accept", rules("rtr_a", "dnat-sym-signal"))
        self.assertNotIn("p13-native-block", cone)
        hole, switch = rules("rtr_a", "hole-signal"), rules("rtr_a", "switch-standby")
        self.assertIn("lanin ip daddr 203.0.113.1 meta l4proto udp counter name hole_in", hole)
        self.assertIn("natout ip saddr 10.0.1.2 ip protocol udp udp dport != 42001 counter name native_new", hole)
        self.assertLess(hole.index("counter name native_new"), hole.index("counter name udp_nat"))
        self.assertIn("natout ip saddr 10.0.1.0/24 ip protocol udp counter name udp_nat masquerade to :41010-41020 comment", switch)
        self.assertIn("natout ip saddr 10.0.1.0/24 meta l4proto tcp counter name tcp_nat masquerade comment", switch)
        self.assertNotIn("counter name hole_in", switch)
        stateful = 'lanin ip daddr %s meta l4proto udp counter name hole_in drop comment "p13-stateful-in"'
        for case in ("dnat-cone-norelay-signal", "dnat-cone-norelay-standby", "dnat-cone-relaypunch-signal", "dnat-cone-relaypunch-standby",
                     "dnat-cone-dhtdrop-signal", "dnat-cone-encrypted-signal", "dnat-cone-encrypted-standby"):
            self.assertIn(stateful % "203.0.113.1", rules("rtr_a", case), case)
            self.assertIn(stateful % "203.0.113.2", rules("rtr_b", case), case)
            self.assertNotIn("ct state", rules("rtr_a", case), case)
        for case in ("dnat-mapped-signal", "dnat-mapped-standby", "dnat-mapped-refused-signal"):
            self.assertIn(stateful % "203.0.113.1", rules("rtr_a", case), case)
            self.assertIn(stateful % "203.0.113.2", rules("rtr_b", case), case)
            self.assertIn("natout ip saddr 10.0.2.2 ip protocol udp counter name udp_nat masquerade comment", rules("rtr_b", case), case)
            for service in ("relay_tcp", "ygg_tcp"):
                self.assertNotIn(f"counter name {service} accept", rules("rtr_a", case), (case, service))
                self.assertIn(f"counter name {service} accept", rules("rtr_b", case), (case, service))
            self.assertFalse(any(line.startswith("add rule") and "counter name shifted_in" in line
                                 for line in rules("rtr_b", case).splitlines()), case)
        # The shifted leaf keeps the stateful drops and adds the Router-B exact-ingress guard.
        shifted_b, shifted_a = rules("rtr_b", "dnat-mapped-shifted-signal"), rules("rtr_a", "dnat-mapped-shifted-signal")
        self.assertIn(stateful % "203.0.113.2", shifted_b, "dnat-mapped-shifted-signal")
        # Static alternate ingress is dropped until MAP; exact p/q/V accept is inserted at paths-chain head.
        self.assertIn("counter name shifted_alt drop comment \"p13-shifted-alt\"", shifted_b)
        guard = network.shifted_guard_rule("snaabbcc", 40000, 29999)
        self.assertEqual(guard, "insert rule inet snaabbcc_product paths ip saddr 203.0.113.1 ip daddr 10.0.2.2 meta l4proto udp udp dport 40000 ct original ip daddr 203.0.113.2 ct original proto-dst 29999 ct status dnat counter name shifted_in accept comment \"p13-shifted-in\"\n")
        self.assertFalse(any(line.startswith("add rule") and "counter name shifted_in" in line
                             for line in shifted_a.splitlines()), "the guard is Router-B only")
        shifted_profile = network.PROFILES["dnat-mapped-shifted-signal"]
        self.assertTrue(shifted_profile["stateful"] and shifted_profile["shifted_guard"])
        self.assertEqual(shifted_profile["nat"], "cone")
        self.assertEqual(shifted_profile["tcp_a"], ())
        shifted_spec = contract.CASES["dnat-mapped-shifted-signal"]
        self.assertTrue(shifted_spec["norelay"] and shifted_spec["ygg_client_blocked"])
        for case in ("dnat-cone-signal", "dnat-cone-relay-signal", "dnat-sym-signal", "hole-signal", "native-signal"):
            self.assertNotIn("p13-stateful-in", rules("rtr_a", case), case)
        self.assertIn("counter name hole_in comment", hole)
        v6a, v6b = rules("rtr_a", "ipv6-signal"), rules("rtr_b", "ipv6-standby")
        self.assertIn("lanin ip6 saddr 2001:db8:13::2 ip6 daddr 2001:db8:13::1 meta l4proto udp counter name lan6_native", v6a)
        self.assertIn("lanout ip6 saddr 2001:db8:13::1 ip6 daddr 2001:db8:13::2 meta l4proto udp counter name lan6_sent", v6a)
        self.assertIn("lanin ip6 saddr 2001:db8:13::1 ip6 daddr 2001:db8:13::2 meta l4proto udp counter name lan6_native", v6b)
        self.assertIn("meta nfproto ipv6 counter name ipv6_drop drop", v6a)
        self.assertEqual(network.V6, {"rtr_a": "2001:db8:13::1", "rtr_b": "2001:db8:13::2"})
        self.assertEqual(contract.V6, network.V6)
        for name in ("peer_sent", "peer_recv", "native_out", "native_new", "hole_in", "lan6_native", "lan6_sent"):
            self.assertIn(name, network.COUNTERS)
            self.assertNotIn(f"counter name {name}", rules("rtr_a", "native-signal"), name)
        for case in ("denied-native-signal", "relay-full-signal", "recover-standby"):
            self.assertIn(case, network.PROFILES)

    def test_network_commands_cannot_change_the_host_or_foreign_namespaces(self):
        cfg = {"prefix": "snaabbcc", "ns": {"rtr_a": "snaabbcc-rtr-a", "rtr_b": "snaabbcc-rtr-b"}}
        for router in ("rtr_a", "rtr_b"):
            plan = network.commands(cfg, router, "/usr/sbin/nft", "/usr/sbin/ip")
            for argv in plan.values():
                self.assertEqual(argv[:4], ["/usr/sbin/ip", "netns", "exec", cfg["ns"][router]])
            self.assertIn("--check", plan["check_rules"])
        for role in ("wan", "host_a", "default", ""):
            with self.assertRaises(ValueError):
                network.commands(cfg, role, "/usr/sbin/nft", "/usr/sbin/ip")
        for changed in ({**cfg, "prefix": "../../host"}, {**cfg, "ns": {"rtr_a": "default"}}):
            with self.assertRaises(ValueError):
                network.commands(changed, "rtr_a", "/usr/sbin/nft", "/usr/sbin/ip")
        ports = {"dht": 42001, "relay": 42002, "transit": 42003}
        for changed in ({**ports, "relay": 42003}, {**ports, "dht": True}, {**ports, "transit": 65536}, {**ports, "extra": 1}):
            with self.assertRaises(ValueError):
                network.rules("snaabbcc", "rtr_a", "blocked-signal", changed)
        with self.assertRaises(ValueError):
            network.rules("snaabbcc", "rtr_a", "native-signal", ports, "unbounded")

    def test_nft_metadata_requires_fresh_monotonic_budgets_and_real_drop_counters(self):
        before, after = self.evidence(), self.evidence()
        self.object(after, "counter", "native_drop").update(packets=2, bytes=200)
        self.object(after, "counter", "udp_nat").update(packets=1, bytes=100)
        self.object(after, "quota", "phase_budget")["used"] = 300
        result = network.verify(before, after, "snaabbcc", "product", blocked=True)
        self.assertEqual(result["quota_used"], 300)
        natted = copy.deepcopy(after)
        self.object(natted, "counter", "native_drop").update(packets=0, bytes=0)
        self.object(natted, "counter", "native_snat").update(packets=3, bytes=300)
        network.verify(before, natted, "snaabbcc", "product", require_nat=True)
        for counter in ("udp_nat", "native_snat"):
            lacking = copy.deepcopy(natted)
            self.object(lacking, "counter", counter)["packets"] = 0
            with self.subTest(lacking=counter), self.assertRaises(ValueError):
                network.verify(before, lacking, "snaabbcc", "product", require_nat=True)
        escaped = copy.deepcopy(after)
        self.object(escaped, "counter", "native_snat")["packets"] = 1
        with self.assertRaises(ValueError):
            network.verify(before, escaped, "snaabbcc", "product", blocked=True)
        with self.assertRaises(ValueError):
            network.verify(before, natted, "snaabbcc", "product", blocked=True, require_nat=True)
        for mutation in ("quota-hit", "drop-hit", "zero-native", "ipv6", "rollback", "changed-rule", "dirty-start"):
            initial, final = copy.deepcopy(before), copy.deepcopy(after)
            if mutation == "quota-hit":
                self.object(final, "quota", "phase_budget")["used"] = network.QUOTAS["product"]
            elif mutation == "drop-hit":
                self.object(final, "counter", "quota_drop")["packets"] = 1
            elif mutation == "zero-native":
                self.object(final, "counter", "native_drop")["packets"] = 0
            elif mutation == "ipv6":
                self.object(final, "counter", "ipv6_drop")["packets"] = 1
            elif mutation == "rollback":
                self.object(initial, "quota", "phase_budget")["used"] = 301
            elif mutation == "changed-rule":
                final["nftables"][-1]["rule"]["expr"] = [{"accept": None}]
            else:
                self.object(initial, "counter", "tcp_nat")["packets"] = 1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                network.verify(initial, final, "snaabbcc", "product", blocked=True)

    def test_server_side_router_needs_no_drop_counter_but_keeps_rule_identity(self):
        before, after = self.evidence(), self.evidence()
        # Client side must observe drops; the Server-side router may legitimately see none.
        with self.assertRaises(ValueError):
            network.verify(before, after, "snaabbcc", "product", blocked=True)
        result = network.verify(before, after, "snaabbcc", "product", blocked=True, require_drop=False)
        self.assertEqual(result["quota_used"], 0)
        self.object(after, "counter", "native_drop").update(packets=1, bytes=10)
        network.verify(before, after, "snaabbcc", "product", blocked=True, require_drop=True)
        missing = self.evidence()
        missing["nftables"] = [row for row in missing["nftables"] if row.get("rule", {}).get("comment") != "p13-native-block"]
        with self.assertRaises(ValueError):
            network.verify(before, missing, "snaabbcc", "product", blocked=True, require_drop=False)

    def test_nft_inventory_rejects_missing_duplicate_or_foreign_objects(self):
        for mutation in ("missing-quota", "duplicate-counter", "foreign-table", "weak-quota", "missing-rule", "wrong-hook", "negative-counter"):
            document = self.evidence()
            if mutation == "missing-quota":
                document["nftables"] = [row for row in document["nftables"] if "quota" not in row]
            elif mutation == "duplicate-counter":
                document["nftables"].append({"counter": copy.deepcopy(self.object(document, "counter", "native_drop"))})
            elif mutation == "foreign-table":
                self.object(document, "counter", "tcp_drop")["table"] = "foreign"
            elif mutation == "weak-quota":
                self.object(document, "quota", "phase_budget")["inv"] = False
            elif mutation == "missing-rule":
                document["nftables"] = [row for row in document["nftables"] if row.get("rule", {}).get("comment") != "p13-budget"]
            elif mutation == "wrong-hook":
                self.object(document, "chain", "budget")["hook"] = "input"
            else:
                self.object(document, "counter", "tcp_drop")["packets"] = -1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                network.snapshot(document, "snaabbcc", "product")


class ProducerManifestTests(unittest.TestCase):
    def test_the_manifest_stage_records_the_unified_shaar_and_passes_the_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            names = ("shaar-server", "shaar-client", "shaar", "identity-helper")
            paths = {name: root / "target" / "debug" / name for name in names}
            for path in paths.values():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.name.encode())

            def artifact(name, source):
                return {"reason": "compiler-artifact", "profile": {"test": False},
                        "target": {"kind": ["bin"], "name": name, "src_path": str(root / source)},
                        "executable": str(paths[name])}

            legacy = [{"reason": "compiler-artifact", "features": ["default"], "target": {"name": "iroh"}},
                      artifact("shaar-server", "crates/shaar-server/src/main.rs"),
                      artifact("shaar-client", "crates/shaar-client/src/main.rs")]
            unified = [artifact("shaar", "crates/shaar-server/src/cli/shaar.rs")]
            seen = []

            def capture(arguments, log, *, stderr=None, extra_env=None):
                seen.append(list(arguments))
                if arguments[0] == "cargo":
                    items = unified if "--features" in arguments else legacy
                    text = chr(10).join(json.dumps(item) for item in items) + chr(10)
                else:
                    text = "listing" + chr(10)
                log.write_text(text, encoding="utf-8")
                return text, 0

            listing = ["process_smoke::composed::nat::fixture_child"]
            with patch.object(ci_run, "ROOT", root), patch.object(ci_run, "capture", side_effect=capture), \
                    patch.object(ci_run, "load", return_value=contract), \
                    patch.object(ci_run, "executable", return_value=paths["identity-helper"]), \
                    patch.object(ci_run.VERIFY, "parse_listing", return_value=listing), \
                    patch.object(ci_run.subprocess, "check_output", return_value="a" * 40):
                ci_run.product_manifest()
            manifest = json.loads((root / "target/ci-product/manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(sorted(manifest["products"]), sorted(names))
            self.assertEqual(seen[0], ["cargo", "build", "--locked", "-p", "shaar-server", "-p", "shaar-client",
                                       "--message-format=json"])
            self.assertEqual(seen[1], ["cargo", "build", "--locked", "-p", "shaar-server", "--features", "unified",
                                       "--bin", "shaar", "--message-format=json"])
            shaar = manifest["products"]["shaar"]
            self.assertEqual(Path(shaar["executable"]).resolve(), paths["shaar"].resolve())
            self.assertEqual((shaar["sha256"], shaar["bytes"], shaar["profile_test"], shaar["features"]),
                             (hashlib.sha256(b"shaar").hexdigest(), len(b"shaar"), False, ["unified"]))
            self.assertEqual(Path(shaar["source_path"]), root / "crates/shaar-server/src/cli/shaar.rs")
            for name in ("shaar-server", "shaar-client"):
                entry = manifest["products"][name]
                self.assertEqual(Path(entry["executable"]).resolve(), paths[name].resolve())
                self.assertEqual((entry["sha256"], entry["bytes"], entry["profile_test"], Path(entry["source_path"])),
                                 (hashlib.sha256(name.encode()).hexdigest(), len(name), False,
                                  root / "crates" / name / "src/main.rs"))
