"""Operator grouping contract tests for DNS-CATALOG-2."""
from pathlib import Path
import base64
import sys
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import adapters
import catalog

AS_OF = "2026-12-09"


def baseline_profile(**changes):
    value = {
        "provider_id": "dns-0123456789abcdef0123",
        "operator_id": "op-0123456789abcdef0123",
        "name": "resolver.example", "ipv4": ["8.8.8.8"],
        "transports": [{"protocol": "doh", "port": 443, "path": "/dns-query", "method": "GET"}],
        "jurisdiction": "unknown", "filtering": "unfiltered", "logging": "unknown",
        "source_ids": ["curlwiki", "adguard"], "lineage_groups": ["curlwiki", "adguard"],
        "transport_lineages": {"doh:443:/dns-query": ["adguard", "curlwiki"]},
        "upstream_digest": "a" * 64, "added": AS_OF, "reviewed": AS_OF,
        "eligibility": {"state": "eligible", "reason": "corroborated-unfiltered"},
    }
    value.update(changes)
    return value


class OperatorGroupingTests(unittest.TestCase):
    DIGESTS = {name: "7" * 64 for name in
               ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}

    ENDPOINT = {"ipv4": ["8.8.8.8"],
                "transports": [{"protocol": "doh", "port": 443,
                                "path": "/dns-query", "method": "GET"}],
                "filtering": "unfiltered", "logging": "unknown"}

    def _operator_map(self, candidates):
        rows, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF)
        return {row["name"]: row["operator_id"] for row in rows}

    def test_hosts_under_multipart_suffix_domain_share_operator(self):
        candidates = [
            {**self.ENDPOINT, "name": "dns.example.co.uk", "provider": "UK DNS One",
             "source_id": "curlwiki", "lineage_group": "curlwiki"},
            {**self.ENDPOINT, "name": "dot.example.co.uk", "provider": "UK DNS Two",
             "source_id": "dnscrypt", "lineage_group": "dnscrypt"},
            {**self.ENDPOINT, "name": "other.test", "provider": "Unrelated Corp",
             "source_id": "adguard", "lineage_group": "adguard"},
        ]
        ids = self._operator_map(candidates)
        self.assertEqual(ids["dns.example.co.uk"], ids["dot.example.co.uk"])
        self.assertNotEqual(ids["dns.example.co.uk"], ids["other.test"])
        for row_id in ids.values():
            self.assertRegex(row_id, r"^op-[0-9a-f]{20}$")

    def test_same_normalized_label_across_unrelated_domains_shares_operator(self):
        candidates = [
            {**self.ENDPOINT, "name": "alpha.one.example", "provider": "Same Operator!",
             "source_id": "curlwiki", "lineage_group": "curlwiki"},
            {**self.ENDPOINT, "name": "beta.two.example", "provider": "same operator",
             "source_id": "adguard", "lineage_group": "adguard"},
            {**self.ENDPOINT, "name": "gamma.three.example", "provider": "Other Provider",
             "source_id": "dnsprivacy", "lineage_group": "dnsprivacy"},
        ]
        ids = self._operator_map(candidates)
        self.assertEqual(ids["alpha.one.example"], ids["beta.two.example"])
        self.assertNotEqual(ids["alpha.one.example"], ids["gamma.three.example"])

    def test_union_is_transitive_and_ids_survive_candidate_order_reversal(self):
        # a shares a label with b; b shares a domain with c; a and c share nothing.
        first = {**self.ENDPOINT, "name": "a.one.example", "provider": "Chain Op",
                 "source_id": "curlwiki", "lineage_group": "curlwiki"}
        second = {**self.ENDPOINT, "name": "b.example.co.uk", "provider": "Chain Op",
                  "source_id": "adguard", "lineage_group": "adguard"}
        third = {**self.ENDPOINT, "name": "c.example.co.uk", "provider": "Tail Ltd",
                 "source_id": "dnsprivacy", "lineage_group": "dnsprivacy"}
        forward = self._operator_map([first, second, third])
        reverse = self._operator_map([third, second, first])
        self.assertEqual(forward, reverse)
        self.assertEqual(len(set(forward.values())), 1)

    def test_distinct_metadata_labels_for_one_endpoint_are_all_unioned(self):
        candidates = [
            {**self.ENDPOINT, "name": "resolver.example", "provider": "Alpha Hosting",
             "source_id": "curlwiki", "lineage_group": "curlwiki"},
            {**self.ENDPOINT, "name": "resolver.example", "provider": "Beta Hosting",
             "source_id": "adguard", "lineage_group": "adguard"},
            {**self.ENDPOINT, "name": "mirror.example", "provider": "Alpha Hosting",
             "source_id": "adguard", "lineage_group": "adguard"},
        ]
        ids = self._operator_map(candidates)
        # mirror.example joins through the shared normalized label of the resolver endpoint.
        self.assertEqual(ids["resolver.example"], ids["mirror.example"])

    def test_operator_and_filtering_conflicts_stay_ineligible_but_labels_do_not_conflict(self):
        base = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                "transports": [{"protocol": "doh", "port": 443, "path": "/", "method": "GET"}],
                "logging": "unknown", "provider": "Operator"}
        filtering_conflict = [dict(base, source_id="curlwiki", lineage_group="curlwiki",
                                   filtering="unfiltered"),
                              dict(base, source_id="adguard", lineage_group="adguard",
                                   filtering="filtering")]
        rows, _ = catalog._assemble(filtering_conflict, self.DIGESTS, AS_OF)
        self.assertEqual(rows[0]["eligibility"]["reason"], "conflicting-facts")
        # Differing source metadata labels only affect operator grouping, never eligibility.
        label_mix = [dict(base, filtering="unfiltered", provider="Alpha Hosting",
                          source_id="curlwiki", lineage_group="curlwiki"),
                     dict(base, filtering="unknown", provider="Beta Hosting",
                          source_id="adguard", lineage_group="adguard")]
        rows, _ = catalog._assemble(label_mix, self.DIGESTS, AS_OF)
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "eligible", "reason": "corroborated-unfiltered"})

    def test_conflicting_declarations_are_ineligible_not_last_writer_wins(self):
        base = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                "transports": [{"protocol": "doh", "port": 443, "path": "/", "method": "GET"}],
                "logging": "unknown", "provider": "Operator"}
        candidates = [dict(base, source_id="curlwiki", lineage_group="curlwiki",
                           filtering="unfiltered"),
                      dict(base, source_id="adguard", lineage_group="adguard",
                           filtering="filtering")]
        rows, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF)
        self.assertEqual(rows[0]["eligibility"]["reason"], "conflicting-facts")

    def test_matching_candidate_with_diverging_operator_id_stays_eligible_and_adopts_prior_id(self):
        # Every fact compared by _carry_baseline matches the baseline record; only the
        # freshly assembled operator id differs. The candidate must remain eligible and,
        # after reconciliation, adopt the baseline's prior operator id.
        baseline = baseline_profile(operator_id="op-11111111111111111111")
        candidates = [{"name": baseline["name"], "ipv4": baseline["ipv4"],
                      "transports": baseline["transports"], "filtering": "unfiltered",
                      "logging": "unknown", "source_id": "curlwiki",
                      "lineage_group": "curlwiki", "provider": "Different owner"}]
        current, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF)
        self.assertNotEqual(current[0]["operator_id"], baseline["operator_id"])
        baseline["provider_id"] = current[0]["provider_id"]
        carried, _, _ = catalog._carry_baseline(current, [baseline])
        self.assertEqual(len(carried), 1)
        self.assertEqual(carried[0]["eligibility"]["state"], "eligible")
        catalog._reconcile_operator_ids(carried)
        self.assertEqual(carried[0]["operator_id"], baseline["operator_id"])

    def test_carried_baseline_profiles_share_prior_operator_without_current_presence(self):
        # Two eligible baseline profiles, different registrable domains and provider
        # labels, one prior operator id; both vanish from the current feed.
        prior_id = "op-aaaaaaaaaaaaaaaaaaaa"
        baseline = [
            baseline_profile(provider_id="dns-11111111111111111111",
                             name="alpha.first.example", operator_id=prior_id),
            baseline_profile(provider_id="dns-22222222222222222222",
                             name="beta.second.example", operator_id=prior_id),
        ]
        candidates = [{**self.ENDPOINT, "name": "gamma.third.example",
                       "provider": "Third Host", "source_id": "dnsprivacy",
                       "lineage_group": "dnsprivacy"}]
        fresh, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF, keep_keys=True)
        carried, exclusions, _ = catalog._carry_baseline(fresh, baseline)
        self.assertEqual(exclusions.get("baseline-provider-not-revoked"), 2)
        self.assertEqual({row["name"] for row in carried},
                         {"alpha.first.example", "beta.second.example",
                          "gamma.third.example"})
        catalog._reconcile_operator_ids(carried)
        ids = {row["name"]: row["operator_id"] for row in carried}
        self.assertEqual(ids["alpha.first.example"], prior_id)
        self.assertEqual(ids["beta.second.example"], prior_id)
        self.assertNotEqual(ids["gamma.third.example"], prior_id)
        for row in carried:
            self.assertEqual(row["eligibility"]["state"], "eligible")
        fresh_again, _ = catalog._assemble(list(reversed(candidates)), self.DIGESTS, AS_OF,
                                           keep_keys=True)
        carried_again, _, _ = catalog._carry_baseline(fresh_again, baseline)
        catalog._reconcile_operator_ids(carried_again)
        self.assertEqual({row["name"]: row["operator_id"] for row in carried_again}, ids)

    def test_operator_union_covers_carried_baseline_and_survives_order(self):
        # Baseline: a.example.net and r.aaa.org share the label "AAA Host", so their prior
        # operator id is derived from the smallest key of that component, domain:aaa.org.
        baseline_rows, _ = catalog._assemble(
            [{**self.ENDPOINT, "name": "a.example.net", "provider": "AAA Host",
              "source_id": "curlwiki", "lineage_group": "curlwiki"},
             {**self.ENDPOINT, "name": "r.aaa.org", "provider": "AAA Host",
              "source_id": "adguard", "lineage_group": "adguard"}],
            self.DIGESTS, AS_OF)
        self.assertEqual(len({row["operator_id"] for row in baseline_rows}), 1)
        baseline = [row for row in baseline_rows if row["name"] == "a.example.net"]
        candidates = [
            {**self.ENDPOINT, "name": "b.example.net", "provider": "AAA Host",
             "source_id": "curlwiki", "lineage_group": "curlwiki"},
            {**self.ENDPOINT, "name": "r2.aaa.org", "provider": "AAA Host",
             "source_id": "adguard", "lineage_group": "adguard"},
        ]
        fresh, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF, keep_keys=True)
        carried, exclusions, _ = catalog._carry_baseline(fresh, baseline)
        # Only a.example.net is carried; it keeps its prior operator id until reconciliation.
        self.assertIn("baseline-provider-not-revoked", exclusions)
        self.assertEqual(carried[0]["name"], "a.example.net")
        self.assertEqual(carried[0]["operator_id"], baseline[0]["operator_id"])
        self.assertEqual({row["name"] for row in carried},
                         {"a.example.net", "b.example.net", "r2.aaa.org"})
        catalog._reconcile_operator_ids(carried)
        after = {row["name"]: row["operator_id"] for row in carried}
        self.assertEqual(len(set(after.values())), 1)
        self.assertEqual(after["a.example.net"], after["b.example.net"])
        self.assertEqual(after["a.example.net"], baseline[0]["operator_id"])
        for row in carried:
            self.assertEqual(row["eligibility"]["state"], "eligible")
        reversed_rows, _ = catalog._assemble(list(reversed(candidates)), self.DIGESTS, AS_OF,
                                             keep_keys=True)
        # Reversal must include the carried baseline row before comparing 3 rows to 3.
        reversed_carried, _, _ = catalog._carry_baseline(reversed_rows, baseline)
        catalog._reconcile_operator_ids(reversed_carried)
        self.assertEqual(sorted(after.values()),
                         sorted(row["operator_id"] for row in reversed_carried))

    def test_matching_baseline_candidate_is_carried_once_not_duplicated(self):
        # A current candidate identical to its baseline record is popped from current and
        # carried exactly once; the whole catalog must still validate afterwards.
        from core import validate_catalog
        baseline = baseline_profile(name="match.example",
                                    provider_id="dns-33333333333333333333")
        candidates = [{"name": "match.example", "ipv4": baseline["ipv4"],
                       "transports": baseline["transports"], "filtering": "unfiltered",
                       "logging": "unknown", "source_id": "curlwiki",
                       "lineage_group": "curlwiki", "provider": "Same Owner"}]
        current, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF, keep_keys=True)
        baseline["provider_id"] = current[0]["provider_id"]
        # Align all flattened facts so _carry_baseline takes the matching (pop) branch.
        baseline["operator_id"] = current[0]["operator_id"]
        baseline["upstream_digest"] = current[0]["upstream_digest"]
        carried, exclusions, _ = catalog._carry_baseline(current, [baseline])
        self.assertEqual(len(carried), 1)
        self.assertEqual({row["provider_id"] for row in carried}, {baseline["provider_id"]})
        self.assertNotIn("baseline-change-held", exclusions)
        self.assertNotIn("baseline-provider-not-revoked", exclusions)
        self.assertIn("prior:" + baseline["operator_id"], carried[0]["_operator_keys"])
        catalog._reconcile_operator_ids(carried)
        self.assertEqual(carried[0]["operator_id"], baseline["operator_id"])
        validate_catalog({"catalog_version": 1, "as_of": AS_OF,
                          "profiles": sorted(carried, key=lambda row: row["provider_id"])})

    def test_two_carried_profiles_with_shared_prior_id_reconcile_to_one_operator(self):
        # Two baseline profiles share exactly one prior operator id, differ in domains
        # and provider labels, and are both absent from the current feed; a fresh
        # candidate is present. Both carried rows must keep the shared prior id and the
        # whole reconciled row list must validate as a catalog.
        from core import validate_catalog
        prior_id = "op-bbbbbbbbbbbbbbbbbbbb"
        baseline = [
            baseline_profile(provider_id="dns-11111111111111111111",
                             name="alpha.first.example", operator_id=prior_id,
                             source_ids=["curlwiki"], lineage_groups=["curlwiki"],
                             transport_lineages={"doh:443:/dns-query": ["curlwiki"]},
                             eligibility={"state": "eligible",
                                          "reason": "listed-not-filtering"}),
            baseline_profile(provider_id="dns-22222222222222222222",
                             name="beta.second.example", operator_id=prior_id,
                             source_ids=["adguard"], lineage_groups=["adguard"],
                             transport_lineages={"doh:443:/dns-query": ["adguard"]},
                             eligibility={"state": "eligible",
                                          "reason": "listed-not-filtering"}),
        ]
        candidates = [{**self.ENDPOINT, "name": "gamma.third.example",
                       "provider": "Third Host", "source_id": "dnsprivacy",
                       "lineage_group": "dnsprivacy"}]
        fresh, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF, keep_keys=True)
        carried, exclusions, _ = catalog._carry_baseline(fresh, baseline)
        self.assertEqual(exclusions.get("baseline-provider-not-revoked"), 2)
        self.assertEqual(len(carried), 3)
        catalog._reconcile_operator_ids(carried)
        ids = {row["name"]: row["operator_id"] for row in carried}
        self.assertEqual(ids["alpha.first.example"], prior_id)
        self.assertEqual(ids["beta.second.example"], prior_id)
        self.assertNotEqual(ids["gamma.third.example"], prior_id)
        validate_catalog({"catalog_version": 1, "as_of": AS_OF,
                          "profiles": sorted(carried, key=lambda row: row["provider_id"])})

    def test_matching_candidate_with_prior_ids_in_domain_component_adopts_smallest_prior_id(self):
        # The matching baseline row's facts all match the current candidate; only the
        # recorded operator id differs. The candidate must remain eligible and, after
        # reconciliation over the shared domain component, adopt the smallest prior id
        # (op-1111...) rather than keep its recorded larger id (op-ffff...).
        absent = baseline_profile(provider_id="dns-11111111111111111111",
                                  name="a.first.example",
                                  operator_id="op-11111111111111111111")
        matching = baseline_profile(provider_id="dns-22222222222222222222",
                                    name="b.first.example",
                                    operator_id="op-ffffffffffffffffffff")
        candidates = [{**self.ENDPOINT, "name": "b.first.example",
                       "provider": "Second Host", "source_id": "curlwiki",
                       "lineage_group": "curlwiki"}]
        fresh, _ = catalog._assemble(candidates, self.DIGESTS, AS_OF, keep_keys=True)
        matching["provider_id"] = fresh[0]["provider_id"]
        carried, _, _ = catalog._carry_baseline(fresh, [absent, matching])
        states = {row["name"]: row["eligibility"]["state"] for row in carried}
        self.assertEqual(states["a.first.example"], "eligible")
        self.assertEqual(states["b.first.example"], "eligible")
        catalog._reconcile_operator_ids(carried)
        ids = {row["name"]: row["operator_id"] for row in carried}
        self.assertEqual(ids["a.first.example"], "op-11111111111111111111")
        self.assertEqual(ids["b.first.example"], "op-11111111111111111111")
        for row in carried:
            self.assertEqual(row["eligibility"]["state"], states[row["name"]])


def _dot_stamp(properties=0):
    """Synthetic DoT (protocol 3) stamp: address 9.9.9.9, empty hash list, host
    dot.example — matching the parser layout address, hash list, hostname."""
    raw = bytes([3]) + properties.to_bytes(8, "little")
    raw += bytes([len(b"9.9.9.9")]) + b"9.9.9.9"
    raw += b"\x00"  # empty hash list precedes the hostname
    raw += bytes([len(b"dot.example")]) + b"dot.example"
    encoded = base64.b64encode(raw).decode().rstrip("=")
    return "sdns://" + encoded.replace("+", "-").replace("/", "_")


class DnscryptMetadataTests(unittest.TestCase):
    """Heading/prose metadata semantics of parse_dnscrypt on synthetic fixtures."""

    def _parse(self, document, stamp_properties=0):
        doc = document.replace("{STAMP}", _dot_stamp(stamp_properties))
        with patch("minisign.verify_dnscrypt_pair"):
            return adapters.parse_dnscrypt(doc.encode("utf-8"), b"", trusted_key="test")

    def test_heading_alone_declares_filtering_and_country(self):
        rows = self._parse("## Fixture ad-blocking resolver in Germany\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")
        self.assertEqual(rows[0]["jurisdiction"], "DE")

    def test_prose_filtering_resolver_declares_filtering(self):
        rows = self._parse("## fixture.example\n\nFiltering resolver.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_hostux_without_filtering_wording_resolves_unfiltered(self):
        rows = self._parse("## hostux.example\n\nDoH resolver without filtering.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_no_ad_blocking_resolves_unfiltered(self):
        rows = self._parse("## plain.example\n\nNo ad blocking here.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_unfiltered_word_resolves_unfiltered(self):
        rows = self._parse("## plain.example\n\nAn unfiltered resolver.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_negation_before_filter_word_cancels_positive(self):
        rows = self._parse("## plain.example\n\nThis resolver has no DNS filtering at "
                           "all.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_neutral_phrases_and_same_sentence_conflict(self):
        # Each explicitly neutral/unfiltered phrasing must resolve to "unfiltered" on
        # its own, without relying on a broad erase-after-negation pass.
        for prose in ("without filtering", "no filtering", "unfiltered",
                      "does not filter", "non-filtering", "no ad blocking"):
            rows = self._parse("## neutral.example\n\nA resolver, " + prose + ".\n\n"
                               "{STAMP}\n")
            self.assertEqual(rows[0]["filtering"], "unfiltered", prose)
        # A positive declaration later in the same sentence as a negation is a real
        # conflict and must stay "filtering", never be erased into "unfiltered".
        rows = self._parse("## conflict.example\n\nNo filtering, but blocks malware.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_heading_resolver_in_hungary_sets_jurisdiction(self):
        rows = self._parse("## Fixture resolver in Hungary\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "HU")

    def test_explicit_nonfilter_phrase_resolves_unfiltered(self):
        rows = self._parse("## plain.example\n\nDoes not block or rewrite domains.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_noads_heading_declares_filtering(self):
        rows = self._parse("## Fixture noads resolver in Germany\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")
        self.assertEqual(rows[0]["jurisdiction"], "DE")

    def test_provider_heading_slug_sets_filtering_and_country(self):
        rows = self._parse("## ExampleDNS ad-blocking resolver in Germany\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")
        self.assertEqual(rows[0]["jurisdiction"], "DE")

    def test_operated_by_city_country_sets_jurisdiction(self):
        rows = self._parse("## moklav.example\n\nPublic resolver, operated by Example "
                           "Initiative in Tokyo, Japan.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "JP")

    def test_country_qualifying_resolver_sets_jurisdiction(self):
        rows = self._parse("## storm.example\n\nA Vienna, Austria resolver.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "AT")

    def test_usa_heading_alias_sets_jurisdiction(self):
        rows = self._parse("## Fixture resolver in the USA\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "US")

    def test_org_names_and_server_lists_stay_unknown_jurisdiction(self):
        rows = self._parse("## org.example\n\nRun by the Computer Incident Response "
                           "Center Luxembourg.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "unknown")
        rows = self._parse("## nodes.example\n\nNodes in Germany. Available through "
                           "servers in France.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "unknown")
        rows = self._parse("## hosted.example\n\nHosted in Bettembourg, Luxembourg.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "unknown")

    def test_hyphenated_no_filter_and_no_filters_resolves_unfiltered(self):
        rows = self._parse("## plain.example\n\nThis is a no-filter resolver.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")
        rows = self._parse("## plain2.example\n\nNo filters applied here.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_hosting_locations_stay_unknown_jurisdiction(self):
        rows = self._parse("## hosted.example\n\nHosted in Adelaide, Australia.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "unknown")
        rows = self._parse("## vps.example\n\nhosted on Vultr in Mexico.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "unknown")

    def test_operator_service_location_sets_country(self):
        rows = self._parse("## moklav.example\n\nMOKLAV resolver, operated in Tokyo, "
                           "Japan.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "JP")
        rows = self._parse("## located.example\n\nA DNS resolver located in Germany.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["jurisdiction"], "DE")

    def test_conflicting_declarations_never_relax_blocking(self):
        rows = self._parse("## conflicted.example\n\nBlocks ads and trackers. "
                           "No filtering is applied.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_narrow_nonblock_statement_is_not_unfiltered(self):
        rows = self._parse("## adult.example\n\nDoes not block adult content.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unknown")
        rows = self._parse("## caveat.example\n\nwithout adult-content filtering.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unknown")

    def test_coordinated_negation_covers_every_term_in_the_list(self):
        # The frozen dnscry.pt wording: negation extends over the whole coordinated
        # list, so no filtering/blocking/redirecting/rewriting term survives detection.
        rows = self._parse("## plain.example\n\nno intentional filtering, blocking, "
                           "redirecting or rewriting\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_coordinated_negation_covers_every_shared_term(self):
        rows = self._parse("## plain.example\n\nNo filtering or adblocking.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_coordinated_negation_covers_a_multiword_item(self):
        # "malware blocking" is one coordinated item: the negation must cover both of
        # its terms, not stop after "malware" and leave "blocking" as a positive.
        rows = self._parse("## plain.example\n\nNo filtering or malware blocking.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_positive_only_multiword_declaration_stays_filtering(self):
        rows = self._parse("## plain.example\n\nMalware blocking is enabled.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_positive_after_semicolon_with_adult_caveat_stays_filtering(self):
        # The narrow adult-content caveat must not swallow across the semicolon, so the
        # later "blocks adult content" clause stays a positive declaration.
        rows = self._parse("## clause.example\n\nDoes not block ads; blocks adult "
                           "content.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_positive_after_exclamation_stays_filtering(self):
        # A negation cue must not reach a positive term past an exclamation break.
        rows = self._parse("## clause.example\n\nNo logs! Blocks malware.\n\n"
                           "{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_negation_never_crosses_punctuation_or_clause_boundaries(self):
        # Strict boundary oracle: "No logs" must terminate at each stop so the
        # single positive term "Blocks" after it stays visible ("filtering").
        # If a named stop is removed from the adapter's negation logic, the
        # negation span reaches across it and consumes "Blocks", so the row
        # resolves "unfiltered" and this fails with that boundary in the message.
        for boundary in (";", ".", "!", "?", ":", "but", "however"):
            prose = "No logs " + boundary + " Blocks."
            rows = self._parse("## boundary.example\n\n" + prose + "\n\n{STAMP}\n")
            self.assertEqual(rows[0]["filtering"], "filtering", boundary)

    def test_does_not_block_or_filter_resolves_unfiltered(self):
        rows = self._parse("## plain.example\n\nThis resolver does not block or "
                           "filter.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "unfiltered")

    def test_positive_after_clause_break_stays_filtering(self):
        # A positive term after a clause break ("but", semicolon) stays visible even
        # though the coordinated list before it is negated.
        rows = self._parse("## clause.example\n\nNo filtering, blocking, redirecting "
                           "or rewriting; but blocks ads.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_positive_block_with_narrow_caveat_stays_filtering(self):
        rows = self._parse("## caveat-block.example\n\nBlocks ads, trackers, and "
                           "malware without adult-content filtering.\n\n{STAMP}\n")
        self.assertEqual(rows[0]["filtering"], "filtering")

    def test_stamp_flags_fallback_and_prose_override(self):
        # No prose declaration: the stamp no-filtering bit (0x4) stays authoritative.
        rows = self._parse("## fallback.example\n\n{STAMP}\n", stamp_properties=4)
        self.assertEqual(rows[0]["filtering"], "unfiltered")
        # Source prose overrides an absent stamp bit; a blocking declaration also
        # overrides a stamp bit that claims no filtering.
        rows = self._parse("## override.example\n\n{STAMP} Blocks ads.\n")
        self.assertEqual(rows[0]["filtering"], "filtering")
        rows = self._parse("## override2.example\n\n{STAMP} Blocks ads.\n",
                           stamp_properties=4)
        self.assertEqual(rows[0]["filtering"], "filtering")


if __name__ == "__main__":
    unittest.main()
