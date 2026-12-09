"""Point 4 contract tests split out of test_catalog to keep files under 700 lines."""
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import catalog
import core

AS_OF = "2026-12-09"


class LineageContractTests(unittest.TestCase):
    def test_mass_growth_floor_bounds_new_single_lineage_profiles(self):
        source_digests = {name: "e" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        base = {
            "ipv4": ["8.8.8.8"],
            "transports": [{"protocol": "doh", "port": 443,
                            "path": "/dns-query", "method": "GET"}],
            "filtering": "unfiltered", "logging": "unknown", "provider": "Owner",
        }

        def assemble(count):
            candidates = [{**base, "name": "resolver" + str(index) + ".example",
                           "source_id": "curlwiki", "lineage_group": "curlwiki"}
                          for index in range(count)]
            return catalog._assemble(candidates, source_digests, AS_OF)[0]

        prior = "dns-ffffffffffffffffffff"
        # Below the growth floor: newly admitted single-lineage eligible profiles stay eligible.
        below = assemble(4)
        self.assertTrue(all(item["eligibility"]["state"] == "eligible" for item in below))
        self.assertEqual(catalog._hold_mass_growth(below, {prior}, 1, baseline_present=True), 0)
        # At the floor: nothing is held yet.
        at_floor = assemble(5)
        self.assertEqual(catalog._hold_mass_growth(
            at_floor, {prior}, 1, baseline_present=True), 0)
        # Above the floor: every new eligible profile is held as mass change.
        above = assemble(6)
        self.assertEqual(catalog._hold_mass_growth(
            above, {prior}, 1, baseline_present=True), 6)
        self.assertTrue(all(item["eligibility"] ==
                            {"state": "held", "reason": "mass-change-held"}
                            for item in above))
        # The fraction can push the threshold above the fixed floor.
        fraction = assemble(6)
        self.assertEqual(catalog._hold_mass_growth(
            fraction, {prior}, 30, baseline_present=True), 0)
        fraction = assemble(7)
        self.assertEqual(catalog._hold_mass_growth(
            fraction, {prior}, 30, baseline_present=True), 7)

    def test_strict_corroboration_requires_lineages_on_the_same_transport(self):
        source_digests = {name: "a" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "filtering": "unfiltered", "logging": "unknown", "provider": "Operator"}
        doh = {"protocol": "doh", "port": 443, "path": "/dns-query", "method": "GET"}
        dot = {"protocol": "dot", "port": 853, "path": None, "method": None}
        # Two lineages attest DoH, one attests DoT: DoH carries the corroboration.
        same = [
            {**endpoint, "transports": [doh], "source_id": "curlwiki",
             "lineage_group": "curlwiki"},
            {**endpoint, "transports": [doh], "source_id": "adguard",
             "lineage_group": "adguard"},
            {**endpoint, "transports": [dot], "source_id": "dnscrypt",
             "lineage_group": "dnscrypt"},
        ]
        rows, _ = catalog._assemble(same, source_digests, AS_OF)
        self.assertEqual(len(rows), 1)
        self.assertEqual([item["protocol"] for item in rows[0]["transports"]], ["doh", "dot"])
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "eligible", "reason": "corroborated-unfiltered"})
        self.assertEqual(rows[0]["transport_lineages"],
                         {"doh:443:/dns-query": ["adguard", "curlwiki"],
                          "dot:853:-": ["dnscrypt"]})
        core.validate_profile(rows[0], as_of=AS_OF)
        # The same two lineages split across the two transports never corroborate.
        split = [
            {**endpoint, "transports": [doh], "source_id": "curlwiki",
             "lineage_group": "curlwiki"},
            {**endpoint, "transports": [dot], "source_id": "adguard",
             "lineage_group": "adguard"},
        ]
        rows, _ = catalog._assemble(split, source_digests, AS_OF)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["lineage_groups"], ["adguard", "curlwiki"])
        self.assertEqual(rows[0]["transport_lineages"],
                         {"doh:443:/dns-query": ["curlwiki"], "dot:853:-": ["adguard"]})
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "eligible", "reason": "listed-not-filtering"})
        core.validate_profile(rows[0], as_of=AS_OF)
        # Tampering the split profile into the strict reason is rejected: no single
        # transport carries two distinct lineages, so strict evidence is absent.
        tampered = dict(rows[0])
        tampered["eligibility"] = {"state": "eligible",
                                   "reason": "corroborated-unfiltered"}
        with self.assertRaisesRegex(core.CatalogError, "eligibility-admission-failed"):
            core.validate_profile(tampered, as_of=AS_OF)

    def test_second_run_over_identical_feeds_is_byte_stable(self):
        source_digests = {name: "e" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "transports": [{"protocol": "doh", "port": 443,
                                    "path": "/dns-query", "method": "GET"}],
                    "filtering": "unfiltered", "logging": "unknown", "provider": "Owner"}
        # A valid operator id that can never arise from name-derived assembly of the
        # feeds below, so the fresh candidate's assembled id provably differs from the
        # baseline id and only reconciliation may bridge the gap.
        prior_id = "op-11111111111111111111"

        def feeds():
            return [{**endpoint, "source_id": "curlwiki", "lineage_group": "curlwiki"}]

        def pipeline(candidates, baseline):
            profiles, exclusions = catalog._assemble(candidates, source_digests, AS_OF,
                                                     keep_keys=True)
            profiles, held, unaccepted = catalog._carry_baseline(profiles, baseline)
            exclusions.update(held)
            catalog._reconcile_operator_ids(profiles)
            baseline_eligible = sum(profile["eligibility"]["state"] == "eligible"
                                    for profile in baseline)
            baseline_ids = {profile["provider_id"] for profile in baseline}
            mass = catalog._hold_mass_growth(profiles, baseline_ids, baseline_eligible,
                                             baseline_present=True,
                                             unaccepted=unaccepted)
            if mass:
                exclusions["mass-change-held"] = mass
            profiles.sort(key=lambda item: item["provider_id"])
            return profiles, exclusions

        def strip_operator_keys(rows):
            # Rows, not positional indices: every profile in the output may carry the
            # private key set, so drop it wherever it appears before comparing bytes.
            for row in rows:
                if isinstance(row, dict):
                    row.pop("_operator_keys", None)

        fresh, _ = catalog._assemble(feeds(), source_digests, AS_OF, keep_keys=True)
        # The fresh candidate assembles to its own id, not the deliberately different
        # prior id: the eventual match can only come from reconciliation against the
        # baseline's prior operator id, never from shared assembly identity.
        self.assertEqual(fresh[0]["name"], "resolver.example")
        self.assertNotEqual(fresh[0]["operator_id"], prior_id)

        # The legacy profile shares the registrable domain of the current resolver, but
        # its baseline operator_id is a valid, deliberately different prior id.
        legacy, _ = catalog._assemble(
            [{**endpoint, "name": "legacy.resolver.example", "source_id": "curlwiki",
              "lineage_group": "curlwiki"}], source_digests, AS_OF, keep_keys=True)
        legacy[0]["operator_id"] = prior_id
        # Run 1 over the feeds with the legacy-only baseline: the fresh profile joins the
        # carried profile's operator group and adopts its prior operator id.
        first, exclusions1 = pipeline(feeds(), legacy)
        self.assertEqual(exclusions1, {"baseline-provider-not-revoked": 1})
        self.assertEqual({p["operator_id"] for p in first}, {prior_id})
        strip_operator_keys(first)
        first_bytes = core.canonical_json(first)
        # Run 2 over identical feeds with run 1's output as the baseline: the fresh
        # profile's assembled operator id differs from the reconciled baseline id, but
        # that reconciliation-only difference must never hold the unchanged profile.
        # Comparing operator_id in _carry_baseline would hold it here: the flattened
        # facts match, yet the fresh candidate assembles to an id different from the
        # recorded prior id, so the byte-equality and eligibility assertions below
        # would fail.
        second, exclusions2 = pipeline(feeds(), first)
        self.assertEqual(exclusions2, {"baseline-provider-not-revoked": 1})
        strip_operator_keys(second)
        self.assertEqual(core.canonical_json(second), first_bytes)
        self.assertTrue(all(item["eligibility"]["state"] == "eligible"
                            for item in second))

    def test_carry_baseline_keeps_matching_held_rows_unaccepted(self):
        source_digests = {name: "e" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        candidate = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                     "transports": [{"protocol": "doh", "port": 443,
                                     "path": "/dns-query", "method": "GET"}],
                     "filtering": "unfiltered", "logging": "unknown",
                     "provider": "Owner", "source_id": "curlwiki",
                     "lineage_group": "curlwiki"}
        rows, _ = catalog._assemble([candidate], source_digests, AS_OF)
        for reason in ("mass-change-held", "baseline-change-held"):
            held = dict(rows[0])
            held["eligibility"] = {"state": "held", "reason": reason}
            carried, exclusions, unaccepted = catalog._carry_baseline([dict(rows[0])], [held])
            self.assertIn(held["provider_id"], unaccepted)
            self.assertEqual(carried[0]["eligibility"],
                             {"state": "held", "reason": reason})
            self.assertEqual(exclusions, {})

    def test_mass_growth_holds_are_idempotent_across_identical_reruns(self):
        # Exercises the real run/output contract: catalog.build_catalog twice with
        # identical feeds over a real temporary input directory. Baseline N=4 eligible
        # rows, feeds add 16 candidates (12 new eligible profiles above the growth
        # floor of 5). Run one holds all twelve as mass change and its catalog is the
        # next baseline. Run two over identical feeds stays held and its catalog and
        # receipt are byte-identical to run one's. Only catalog._collect is patched,
        # to return deterministic synthetic candidates; source parsing and signature
        # verification are not the target here.
        source_files = {identity: relative for identity, (relative, _) in
                        catalog.SOURCE_FILES.items()}

        def synthetic(count):
            return [{"name": "resolver" + str(index) + ".example",
                     "ipv4": ["8.8.8.8"],
                     "transports": [{"protocol": "doh", "port": 443,
                                     "path": "/dns-query", "method": "GET"}],
                     "filtering": "unfiltered", "logging": "unknown",
                     "provider": "Owner" + str(index), "source_id": "curlwiki",
                     "lineage_group": "curlwiki"} for index in range(count)]

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            input_root = root / "input"
            for relative in set(source_files.values()):
                path = input_root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"unused: _collect is patched\n")
            baseline_path = root / "baseline.json"
            baseline_two_path = root / "baseline-two.json"
            original_collect = catalog._collect
            try:
                catalog._collect = lambda data, trusted_key=None: synthetic(candidate_count)

                def build(baseline_file):
                    return catalog.build_catalog(input_root, AS_OF,
                                                 baseline_path=baseline_file)

                # Seed run: only four candidates, so nothing is held; its profiles
                # are the initial canonical baseline of 4 valid eligible profiles,
                # written outside the input root.
                candidate_count = 4
                seed_catalog, seed_receipt = build(None)
                self.assertEqual(seed_receipt["eligible_count"], 4)
                self.assertEqual(seed_receipt["held_count"], 0)
                baseline_path.write_bytes(core.canonical_json(seed_catalog))

                candidate_count = 16
                first, receipt_one = build(baseline_path)
                self.assertEqual(receipt_one["exclusions"], {"mass-change-held": 12})
                self.assertEqual(receipt_one["held_count"], 12)
                self.assertEqual(receipt_one["eligible_count"], 4)
                held_one = [row for row in first["profiles"]
                            if row["eligibility"] == {"state": "held",
                                                      "reason": "mass-change-held"}]
                self.assertEqual(len(held_one), 12)
                baseline_two_path.write_bytes(core.canonical_json(first))

                first_bytes = core.canonical_json(first)
                first_receipt_bytes = core.canonical_json(receipt_one)
                second, receipt_two = build(baseline_two_path)
                self.assertEqual(receipt_two["exclusions"], {"mass-change-held": 12})
                self.assertEqual(receipt_two, receipt_one)
                self.assertEqual(core.canonical_json(second), first_bytes)
                self.assertEqual(core.canonical_json(receipt_two), first_receipt_bytes)
            finally:
                catalog._collect = original_collect

    def test_version1_baseline_missing_transport_lineages_fails_typed(self):
        source_digests = {name: "e" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        candidates = [{"name": "resolver.example", "ipv4": ["8.8.8.8"],
                       "transports": [{"protocol": "doh", "port": 443,
                                       "path": "/dns-query", "method": "GET"}],
                       "filtering": "unfiltered", "logging": "unknown",
                       "provider": "Owner", "source_id": "curlwiki",
                       "lineage_group": "curlwiki"}]
        rows, _ = catalog._assemble(candidates, source_digests, AS_OF)
        stale = dict(rows[0])
        stale.pop("transport_lineages")
        baseline = {"catalog_version": 1, "as_of": AS_OF, "profiles": [stale]}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            path.write_bytes(core.canonical_json(baseline))
            with self.assertRaisesRegex(core.CatalogError, "baseline-schema-mismatch"):
                catalog._baseline_profiles(path)
