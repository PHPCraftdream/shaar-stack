"""Synthetic, no-network contract tests for DNS-CATALOG-1."""
import base64
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import adapters
import catalog
import core
import minisign

AS_OF = "2026-12-09"


def profile(**changes):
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


def stamp(protocol, flags, address, hostname, path=None, hashes=(), bootstraps=()):
    def field(text):
        encoded = text.encode("utf-8")
        return bytes([len(encoded)]) + encoded

    def vlp(items):
        if not items:
            return b"\x00"
        return b"".join(bytes([len(item) | (0x80 if index < len(items) - 1 else 0)]) + item
                        for index, item in enumerate(items))

    raw = (bytes([protocol]) + flags.to_bytes(8, "little") + field(address) +
           vlp(list(hashes)) + field(hostname))
    if protocol == 2:
        raw += field(path or "/dns-query")
    if bootstraps:
        raw += vlp([value.encode("utf-8") for value in bootstraps])
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _add(left, right):
    return minisign._add(left, right)


def _multiply(point, scalar):
    return minisign._multiply(point, scalar)


def _public_and_sign(seed, message):
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    public = minisign._encode_point(_multiply(minisign.BASE, scalar))
    nonce = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little")
    nonce %= minisign.ORDER
    r_point = _multiply(minisign.BASE, nonce)
    r_encoded = minisign._encode_point(r_point)
    challenge = int.from_bytes(
        hashlib.sha512(r_encoded + public + message).digest(), "little")
    challenge %= minisign.ORDER
    signature = r_encoded + (
        (nonce + challenge * scalar) % minisign.ORDER).to_bytes(32, "little")
    return public, signature


def synthetic_key_signature(data, prehashed=False):
    """Legacy "Ed" signs the file; "ED" signs its BLAKE2b-512 digest (as minisign does)."""
    seed = bytes(range(32))
    algorithm = b"ED" if prehashed else b"Ed"
    message = hashlib.blake2b(data, digest_size=64).digest() if prehashed else data
    public, signature = _public_and_sign(seed, message)
    key_id = b"fixtr001"
    encoded_key = base64.b64encode(algorithm + key_id + public).decode("ascii")
    encoded_signature = base64.b64encode(algorithm + key_id + signature).decode("ascii")
    trusted = "trusted comment: fixture"
    global_message = signature + trusted[len("trusted comment: "):].encode("utf-8")
    _, global_signature = _public_and_sign(seed, global_message)
    signed = ("untrusted comment: fixture\n" + encoded_signature + "\n" + trusted + "\n" +
              base64.b64encode(global_signature).decode("ascii") + "\n")
    return encoded_key, signed.encode("ascii")


class ValidationTests(unittest.TestCase):
    def test_hostname_boundaries_and_rejections(self):
        self.assertEqual(core.canonical_host("a.example"), "a.example")
        for host in ("Example.org", "*.example.org", "example.org.", "127.0.0.1",
                     "é.example", "a..b"):
            with self.subTest(host=host), self.assertRaises(core.CatalogError):
                core.canonical_host(host)

    def test_ipv4_special_ranges_reject_edges_and_allow_adjacent_values(self):
        rejected = ("0.0.0.0", "0.255.255.255", "10.0.0.0", "10.255.255.255",
                    "100.64.0.0", "100.127.255.255", "127.0.0.0", "127.255.255.255",
                    "169.254.0.0", "169.254.255.255", "172.16.0.0", "172.31.255.255",
                    "192.0.0.0", "192.0.0.255", "192.0.2.0", "192.0.2.255",
                    "192.88.99.0", "192.88.99.255", "192.168.0.0", "192.168.255.255",
                    "192.31.196.0", "192.31.196.255", "192.52.193.0", "192.52.193.255",
                    "192.175.48.0", "192.175.48.255", "198.18.0.0", "198.19.255.255",
                    "198.51.100.0", "198.51.100.255",
                    "203.0.113.0", "203.0.113.255", "224.0.0.0", "239.255.255.255",
                    "240.0.0.0", "255.255.255.255")
        for address in rejected:
            with self.subTest(address=address), self.assertRaises(core.CatalogError):
                core.public_ipv4(address)
        admitted = ("1.0.0.0", "11.0.0.0", "100.128.0.0", "128.0.0.0",
                    "169.255.0.0", "172.32.0.0", "192.0.1.0", "192.0.3.0",
                    "192.31.195.0", "192.31.197.0", "192.52.192.0", "192.52.194.0",
                    "192.169.0.0", "192.175.47.0", "192.175.49.0",
                    "198.20.0.0", "198.51.101.0", "203.0.114.0", "8.8.8.8")
        for address in admitted:
            self.assertEqual(core.public_ipv4(address), address)

    def test_ports_methods_paths_and_unknown_types(self):
        core.validate_transport({"protocol": "doh", "port": 443, "path": "/dns-query",
                                 "method": "GET"})
        core.validate_transport({"protocol": "dot", "port": 853, "path": None, "method": None})
        for bad in (
            {"protocol": "doh", "port": True, "path": "/", "method": "GET"},
            {"protocol": "doh", "port": 444, "path": "/", "method": "GET"},
            {"protocol": "doh", "port": 443, "path": "/", "method": None},
            {"protocol": "doh", "port": 443, "path": "/", "method": "PUT"},
            {"protocol": "dot", "port": 443, "path": None, "method": None},
            {"protocol": "doh", "port": 443, "path": "/?utm_source=x", "method": "GET"},
            {"protocol": "doh", "port": 443, "path": "https://evil.example/x", "method": "GET"},
            {"protocol": "doh", "port": 443, "path": "/x#fragment", "method": "GET"},
            {"protocol": "doh", "port": 443, "path": "/x@evil", "method": "GET"},
            {"protocol": "doh", "port": 443, "path": "/" + "x" * 256, "method": "GET"},
        ):
            with self.subTest(bad=bad), self.assertRaises(core.CatalogError):
                core.validate_transport(bad)
        for mutation in ({"unknown": 1}, {"filtering": []}, {"logging": None}, {"ipv4": [4]}):
            bad = profile(**mutation)
            with self.subTest(mutation=mutation), self.assertRaises(core.CatalogError):
                core.validate_profile(bad, as_of=AS_OF)

    def test_canonical_input_utf8_size_rows_and_nesting(self):
        encoded = core.canonical_json({"a": 1})
        self.assertEqual(core.parse_bounded_json(encoded), {"a": 1})
        for raw in (b"{\"a\":1}", b"\xff", b"\xef\xbb\xbf{}",
                    b"{" + b"[" * 16 + b"0" + b"]" * 16 + b"}"):
            with self.subTest(raw=raw[:20]), self.assertRaises(core.CatalogError):
                core.parse_bounded_json(raw)
        with self.assertRaisesRegex(core.CatalogError, "json-size"):
            core.parse_bounded_json(b"{}", limit=1)
        catalog_value = {"catalog_version": 1, "as_of": AS_OF,
                         "profiles": [profile() for _ in range(10001)]}
        with self.assertRaisesRegex(core.CatalogError, "row-limit"):
            core.validate_catalog(catalog_value)

    def test_entry_limit_rejects_ninth_profile_per_provider(self):
        entries = []
        for index in range(9):
            item = profile(name="r" + str(index) + ".example")
            entries.append(item)
        with self.assertRaisesRegex(core.CatalogError, "entries-per-provider-limit"):
            core.validate_catalog({"catalog_version": 1, "as_of": AS_OF, "profiles": entries})


class AdapterTests(unittest.TestCase):
    def test_dns_stamp_doh_dot_flags_hashes_bootstrap_and_rejections(self):
        doh = adapters.parse_dns_stamp(stamp(2, 7, "8.8.8.8:443", "resolver.example"), "Fixture")
        dot = adapters.parse_dns_stamp(stamp(3, 6, "1.1.1.1:853", "dot.example"), "Fixture")
        hashed = adapters.parse_dns_stamp(
            stamp(2, 0, "", "hash.example:443", hashes=(b"h" * 32,) * 2,
                  bootstraps=("8.8.4.4", "1.0.0.1")), "Fixture")
        self.assertEqual(doh["transport"]["protocol"], "doh")
        self.assertTrue(doh["dnssec"])
        self.assertEqual(doh["filtering"], "unfiltered")
        self.assertEqual(doh["logging"], "no-logs")
        self.assertEqual(dot["transport"]["protocol"], "dot")
        self.assertEqual(dot["filtering"], "unfiltered")
        hashed_dot = adapters.parse_dns_stamp(
            stamp(3, 0, "", "hashed-dot.example:853", hashes=(b"h" * 32,),
                  bootstraps=("9.9.9.9",)), "Fixture")
        self.assertEqual(hashed["ipv4"], ["1.0.0.1", "8.8.4.4"])
        self.assertEqual(hashed_dot["ipv4"], ["9.9.9.9"])
        zero_hash_dot = adapters.parse_dns_stamp(
            stamp(3, 0, "1.1.1.1:853", "plain-dot.example"), "Fixture")
        one_hash_doh = adapters.parse_dns_stamp(
            stamp(2, 0, "", "one.example", hashes=(b"k" * 32,),
                  bootstraps=("9.9.9.9",)), "Fixture")
        two_hash_dot = adapters.parse_dns_stamp(
            stamp(3, 0, "", "two.example:853", hashes=(b"k" * 32, b"m" * 32),
                  bootstraps=("8.8.8.8",)), "Fixture")
        self.assertEqual(zero_hash_dot["transport"]["protocol"], "dot")
        self.assertEqual(one_hash_doh["transport"]["protocol"], "doh")
        self.assertEqual(two_hash_dot["ipv4"], ["8.8.8.8"])
        missing = bytes([2]) + (0).to_bytes(8, "little") + b"\x00"
        with self.assertRaisesRegex(core.CatalogError, "invalid-stamp-hash-terminator"):
            adapters.parse_dns_stamp(
                base64.urlsafe_b64encode(missing).rstrip(b"=").decode("ascii"))
        with self.assertRaisesRegex(core.CatalogError, "invalid-stamp-layout"):
            adapters.parse_dns_stamp(stamp(
                3, 0, "", "bad-bootstrap.example:853", bootstraps=("192.0.2.1",)))
        self.assertIsNone(adapters.parse_dns_stamp(stamp(2, 0, "8.8.8.8:80", "bad.example")))
        self.assertIsNone(adapters.parse_dns_stamp(stamp(3, 0, "1.1.1.1:853", "bad.example:443")))
        with self.assertRaisesRegex(core.CatalogError, "invalid-stamp-layout"):
            adapters.parse_dns_stamp(
                stamp(2, 0, "8.8.8.8:443", "bad.example", path="/bad?x=1"))
        unsupported = base64.urlsafe_b64encode(b"\x04" + bytes(20)).decode().rstrip("=")
        self.assertIsNone(adapters.parse_dns_stamp(unsupported))
        malformed = stamp(2, 0, "8.8.8.8:443", "tail.example")
        raw = base64.urlsafe_b64decode(malformed + "=" * (-len(malformed) % 4)) + b"\x05x"
        malformed = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        with self.assertRaisesRegex(core.CatalogError, "invalid-stamp-layout"):
            adapters.parse_dns_stamp(malformed)

    def test_valid_stamp_with_no_addresses_keeps_empty_ipv4(self):
        result = adapters.parse_dns_stamp(
            stamp(2, 6, "", "resolver.example"), "Fixture")
        self.assertEqual(result["name"], "resolver.example")
        self.assertEqual(result["ipv4"], [])
        self.assertEqual(result["transport"],
                         {"protocol": "doh", "port": 443, "path": "/dns-query",
                          "method": "GET"})

    def test_malformed_stamp_base64_characters_are_rejected(self):
        valid = stamp(2, 6, "8.8.8.8:443", "resolver.example")
        broken = valid[:8] + "!@" + valid[10:]
        with self.assertRaisesRegex(core.CatalogError, "invalid-stamp-base64"):
            adapters.parse_dns_stamp(broken)

    def test_curlwiki_adguard_and_dnsprivacy_parse_endpoint_facts(self):
        curl = (b"| Name | DOH URL | No Logging? | No Filter? | DNSSEC? | Comment |\n"
                b"|---|---|---|---|---|---|\n"
                b"| Example | https://resolver.example/dns-query<br>https://second.example/query | "
                b":heavy_check_mark: | :x: | Yes | ignored |\n")
        adguard = (b"## Providers\n| Protocol | Address |\n|---|---|\n"
                   b"| DoH | `https://ad.example/dns-query` |\n"
                   b"| DoT | `tls://dot.example` |\n")
        html = (b"<table><tr><th>Hosted by</th><th>IP addresses</th><th>TLS Ports</th>"
                b"<th>Hostname for TLS authentication</th></tr><tr><td>Fixture</td><td>8.8.8.8</td>"
                b"<td>853</td><td>dot.example</td></tr></table>")
        curl_rows = adapters.parse_curlwiki(curl)
        adguard_rows = adapters.parse_adguard(adguard)
        html_rows = adapters.parse_dnsprivacy(html)
        self.assertEqual(len(curl_rows), 2)
        self.assertEqual(curl_rows[0]["filtering"], "filtering")
        self.assertEqual(curl_rows[0]["logging"], "no-logs")
        self.assertEqual(adguard_rows[0]["provider"], "ad.example")
        self.assertEqual(adguard_rows[0]["transports"][0]["protocol"], "doh")
        self.assertEqual(adguard_rows[1]["transports"][0]["protocol"], "dot")
        self.assertEqual(html_rows[0]["ipv4"], ["8.8.8.8"])
        self.assertEqual(html_rows[0]["name"], "dot.example")

    def test_curlwiki_labeled_segments_with_multiple_urls_survive(self):
        curl = (b"| Name | DOH URL | No Logging? | No Filter? | DNSSEC? | Comment |\n"
                b"|---|---|---|---|---|---|\n"
                b"| Fixture | Perth: https://perth.example/dns-query<br>"
                b"Metro: https://metro.example/query | Yes | Yes | Yes | note text |\n")
        rows = adapters.parse_curlwiki(curl)
        self.assertEqual([row["name"] for row in rows],
                         ["perth.example", "metro.example"])
        self.assertEqual(rows[0]["transports"][0]["path"], "/dns-query")
        self.assertEqual(rows[0]["filtering"], "unfiltered")
        self.assertEqual(rows[0]["logging"], "no-logs")

    def test_dnsprivacy_html_grid_expands_colspan_and_rowspan(self):
        html = (
            "<table>"
            "<tr><th rowspan='2'>Hosted by</th><th rowspan='2'>IP addresses</th>"
            "<th rowspan='2'>TLS Ports</th><th rowspan='2'>Hostname for TLS authentication</th>"
            "<th rowspan='2'>SPKI</th><th colspan='4'>Notes</th></tr>"
            "<tr><th>DNSSEC</th><th>No Logging</th><th>No Filter</th>"
            "<th>Score</th></tr>"
            "<tr><td>Provider A</td><td>8.8.8.8</td><td>853</td><td>dot1.example</td>"
            "<td rowspan='2'>spki-a</td><td colspan='4' rowspan='2'>note-a</td></tr>"
            "<tr><td>Provider B</td><td>9.9.9.9</td><td>853</td><td>dot2.example</td></tr>"
            "</table>")
        rows = adapters.parse_dnsprivacy(html.encode("utf-8"))
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["name"] for row in rows],
                         ["dot1.example", "dot2.example"])
        self.assertEqual([row["provider"] for row in rows],
                         ["Provider A", "Provider B"])
        self.assertEqual([row["ipv4"] for row in rows], [["8.8.8.8"], ["9.9.9.9"]])
        for row in rows:
            self.assertEqual(row["transports"][0]["protocol"], "dot")
            self.assertEqual(row["transports"][0]["port"], 853)

    def test_html_unfittable_spans_and_invalid_spans_are_rejected(self):
        unfittable = ("<table><tr><td>a</td><td colspan='32'>b</td>"
                      "<td>c</td></tr></table>")
        with self.assertRaisesRegex(core.CatalogError, "html-cell-limit"):
            adapters.parse_dnsprivacy(unfittable.encode("utf-8"))
        invalid = "<table><tr><td colspan='0'>a</td></tr></table>"
        with self.assertRaisesRegex(core.CatalogError, "html-span-invalid"):
            adapters.parse_dnsprivacy(invalid.encode("utf-8"))
        huge = "<table><tr><td rowspan='99999'>a</td></tr></table>"
        with self.assertRaisesRegex(core.CatalogError, "html-span-invalid"):
            adapters.parse_dnsprivacy(huge.encode("utf-8"))

    def test_html_row_and_cell_overflow_are_rejected(self):
        many_rows = "<table>" + "<tr><td>a</td></tr>" * 10001 + "</table>"
        with self.assertRaisesRegex(core.CatalogError, "html-row-limit"):
            adapters.parse_dnsprivacy(many_rows.encode("utf-8"))
        huge_cell = "<table><tr><td>" + "x" * 8193 + "</td></tr></table>"
        with self.assertRaisesRegex(core.CatalogError, "html-cell-size"):
            adapters.parse_dnsprivacy(huge_cell.encode("utf-8"))

    def test_dnscrypt_adapter_requires_valid_signature_before_parse(self):
        fixture_stamp = stamp(2, 6, "8.8.8.8:443", "resolver.example")
        raw = ("## Fixture\nsdns://" + fixture_stamp + "\n").encode("utf-8")
        key, signature = synthetic_key_signature(raw)
        self.assertTrue(minisign.verify_minisign(raw, signature, key))
        rows = adapters.parse_dnscrypt(raw, signature, key)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "resolver.example")
        raw_without_stamp = b"## Fixture\naddress has no stamp\n"
        _, valid_signature = synthetic_key_signature(raw_without_stamp)
        self.assertTrue(minisign.verify_minisign(raw_without_stamp, valid_signature, key))
        self.assertEqual(adapters.parse_dnscrypt(raw_without_stamp, valid_signature, key), [])
        signature = signature.replace(b"fixture", b"forgery")
        with self.assertRaisesRegex(ValueError, "dnscrypt-signature-invalid"):
            adapters.parse_dnscrypt(raw_without_stamp, signature, key)
        lines = valid_signature.splitlines()
        damaged_line = bytearray(lines[1])
        damaged_line[20] ^= 1
        tampered_signature = b"\n".join((lines[0], bytes(damaged_line), lines[2], lines[3])) + b"\n"
        self.assertFalse(minisign.verify_minisign(raw_without_stamp, tampered_signature, key))
        with self.assertRaisesRegex(ValueError, "dnscrypt-signature-invalid"):
            adapters.parse_dnscrypt(raw_without_stamp, tampered_signature, key)
        self.assertFalse(minisign.verify_minisign(raw_without_stamp + b"x", valid_signature, key))
        _, valid_signature = synthetic_key_signature(raw_without_stamp)
        tampered = bytearray(valid_signature)
        tampered[40] ^= 1
        with self.assertRaisesRegex(ValueError, "dnscrypt-signature-invalid"):
            adapters.parse_dnscrypt(raw_without_stamp, bytes(tampered), key)

    def test_oversized_markdown_row_fails_closed(self):
        oversized = "|" + "x" * 8200 + "|"
        with self.assertRaisesRegex(core.CatalogError, "markdown-row-size"):
            adapters._split_markdown_row(oversized)
        self.assertIsNone(adapters._split_markdown_row("plain long " + "x" * 8200))

    def test_markdown_rows_over_column_bound_are_rejected(self):
        wide_header = "|" + "|".join("h" + str(index) for index in range(33)) + "|"
        with self.assertRaisesRegex(core.CatalogError, "markdown-columns"):
            adapters._markdown_tables(wide_header + "\n|---|\n")
        table = ("| Name | DOH URL |\n|---|---|\n"
                 "| Fixture | https://ok.example/dns-query |\n"
                 "|" + "|".join("cell" + str(index) for index in range(33)) + "|\n")
        with self.assertRaisesRegex(core.CatalogError, "markdown-columns"):
            adapters.parse_curlwiki(table.encode("utf-8"))

    def test_dnscrypt_overlong_line_fails_closed(self):
        fixture_stamp = stamp(2, 6, "8.8.8.8:443", "resolver.example")
        raw = ("## Fixture\nsdns://" + fixture_stamp + " " + "x" * 8300 + "\n").encode("utf-8")
        key, signature = synthetic_key_signature(raw)
        with self.assertRaisesRegex(core.CatalogError, "dnscrypt-row-size"):
            adapters.parse_dnscrypt(raw, signature, key)


class SignatureTests(unittest.TestCase):
    def test_rfc8032_ed25519_vector_verifies_independently(self):
        public_key = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(minisign.verify_ed25519(public_key, b"", signature))
        self.assertFalse(minisign.verify_ed25519(public_key, b"x", signature))

    def test_synthetic_ed25519_minisign_signature_verifies_and_tampering_fails(self):
        payload = b"test-data\n"
        key, signature = synthetic_key_signature(payload)
        self.assertTrue(minisign.verify_minisign(payload, signature, key))
        self.assertFalse(minisign.verify_minisign(payload + b"tamper", signature, key))
        self.assertFalse(minisign.verify_minisign(payload, signature, minisign.TRUSTED_KEY))

    def test_prehashed_and_legacy_algorithms_are_not_interchangeable(self):
        payload = b"test-data\n"
        key, signature = synthetic_key_signature(payload, prehashed=True)
        self.assertTrue(minisign.verify_minisign(payload, signature, key))
        self.assertFalse(minisign.verify_minisign(payload + b"tamper", signature, key))
        legacy_key, legacy = synthetic_key_signature(payload)
        self.assertFalse(minisign.verify_minisign(payload, signature, legacy_key))
        self.assertFalse(minisign.verify_minisign(payload, legacy, key))


class GeneratorTests(unittest.TestCase):
    def test_mass_growth_holds_new_eligible_profiles(self):
        source_digests = {name: "e" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        base = {
            "ipv4": ["8.8.8.8"],
            "transports": [{"protocol": "doh", "port": 443,
                            "path": "/dns-query", "method": "GET"}],
            "filtering": "unfiltered", "logging": "unknown", "provider": "Owner",
        }
        candidates = []
        for index in range(6):
            endpoint = {**base, "name": "resolver" + str(index) + ".example"}
            for source in ("curlwiki", "adguard"):
                candidates.append({**endpoint, "source_id": source,
                                   "lineage_group": source})
        profiles, _ = catalog._assemble(candidates, source_digests, AS_OF)
        prior = "dns-ffffffffffffffffffff"
        self.assertEqual(catalog._hold_mass_growth(
            profiles, {prior}, 1, baseline_present=True), 6)
        self.assertTrue(all(item["eligibility"] ==
                            {"state": "held", "reason": "mass-change-held"}
                            for item in profiles))
        fresh, _ = catalog._assemble(candidates, source_digests, AS_OF)
        self.assertEqual(catalog._hold_mass_growth(fresh, set(), 0), 0)

    def test_independent_endpoint_votes_do_not_require_duplicate_ip_votes(self):
        source_digests = {name: "d" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "transports": [{"protocol": "doh", "port": 443,
                                    "path": "/dns-query", "method": "GET"}],
                    "filtering": "unfiltered", "logging": "unknown", "provider": "Owner"}
        candidates = [
            dict(endpoint, source_id="dnscrypt", lineage_group="dnscrypt"),
            dict(endpoint, ipv4=[], source_id="curlwiki", lineage_group="curlwiki"),
        ]
        rows, _ = catalog._assemble(candidates, source_digests, AS_OF)
        self.assertEqual(rows[0]["ipv4"], ["8.8.8.8"])
        self.assertEqual(rows[0]["eligibility"]["state"], "eligible")

    def test_strict_two_lineage_unfiltered_stays_corroborated(self):
        source_digests = {name: "a" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "transports": [{"protocol": "doh", "port": 443, "path": "/dns-query",
                                    "method": "GET"}],
                    "filtering": "unfiltered", "logging": "no-logs"}
        candidates = [
            {**endpoint, "source_id": "curlwiki", "lineage_group": "curlwiki",
             "provider": "Operator"},
            {**endpoint, "source_id": "adguard", "lineage_group": "adguard",
             "provider": "Operator"},
        ]
        rows, _ = catalog._assemble(candidates, source_digests, AS_OF)
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "eligible", "reason": "corroborated-unfiltered"})

    def test_single_lineage_unfiltered_or_unknown_is_listed_not_filtering(self):
        source_digests = {name: "a" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "transports": [{"protocol": "doh", "port": 443, "path": "/dns-query",
                                    "method": "GET"}],
                    "logging": "unknown", "provider": "Operator"}
        single = [{**endpoint, "filtering": "unfiltered", "source_id": "curlwiki",
                   "lineage_group": "curlwiki"}]
        rows, _ = catalog._assemble(single, source_digests, AS_OF)
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "eligible", "reason": "listed-not-filtering"})
        core.validate_profile(rows[0], as_of=AS_OF)
        unknown = [{**endpoint, "filtering": "unknown", "source_id": "dnscrypt",
                    "lineage_group": "dnscrypt"}]
        rows, _ = catalog._assemble(unknown, source_digests, AS_OF)
        self.assertEqual(rows[0]["filtering"], "unknown")
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "eligible", "reason": "listed-not-filtering"})
        core.validate_profile(rows[0], as_of=AS_OF)

    def test_declared_filtering_is_ineligible_even_with_two_lineages(self):
        source_digests = {name: "a" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "transports": [{"protocol": "doh", "port": 443, "path": "/dns-query",
                                    "method": "GET"}],
                    "filtering": "filtering", "logging": "unknown", "provider": "Operator"}
        candidates = [
            {**endpoint, "source_id": "curlwiki", "lineage_group": "curlwiki"},
            {**endpoint, "source_id": "adguard", "lineage_group": "adguard"},
        ]
        rows, _ = catalog._assemble(candidates, source_digests, AS_OF)
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "ineligible", "reason": "filtering-declared"})

    def test_single_lineage_profiles_are_no_longer_excluded_for_lineage_count(self):
        source_digests = {name: "a" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "transports": [{"protocol": "doh", "port": 443, "path": "/dns-query",
                                    "method": "GET"}],
                    "filtering": "unfiltered", "logging": "unknown", "provider": "Operator"}
        mirrored = [
            {**endpoint, "source_id": "adguard", "lineage_group": "curlwiki"},
            {**endpoint, "source_id": "curlwiki", "lineage_group": "curlwiki"},
        ]
        rows, _ = catalog._assemble(mirrored, source_digests, AS_OF)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["lineage_groups"], ["curlwiki"])
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "eligible", "reason": "listed-not-filtering"})
        core.validate_profile(rows[0], as_of=AS_OF)

    def test_validator_rejects_removed_and_mismatched_reasons(self):
        core.validate_profile(profile(), as_of=AS_OF)
        for state, reason in (("ineligible", "insufficient-lineages"),
                              ("ineligible", "filtering-unknown")):
            bad = profile(eligibility={"state": state, "reason": reason})
            with self.subTest(reason=reason), self.assertRaisesRegex(
                    core.CatalogError, "eligibility-inconsistent"):
                core.validate_profile(bad, as_of=AS_OF)
        cases = (
            ({"state": "eligible", "reason": "listed-not-filtering"}, {}),
            ({"state": "eligible", "reason": "corroborated-unfiltered"},
             {"filtering": "unknown", "lineage_groups": ["curlwiki"],
              "transport_lineages": {"doh:443:/dns-query": ["curlwiki"]}}),
            ({"state": "eligible", "reason": "listed-not-filtering"}, {"filtering": "filtering"}),
            ({"state": "ineligible", "reason": "missing-public-ipv4"}, {}),
            ({"state": "ineligible", "reason": "filtering-declared"}, {}),
            ({"state": "ineligible", "reason": "filtering-declared"},
             {"ipv4": [], "filtering": "filtering"}),
            ({"state": "ineligible", "reason": "conflicting-facts"}, {"ipv4": []}),
        )
        for eligibility, overrides in cases:
            bad = profile(eligibility=eligibility, **overrides)
            with self.subTest(reason=eligibility["reason"]), self.assertRaisesRegex(
                    core.CatalogError, "eligibility-admission-failed"):
                core.validate_profile(bad, as_of=AS_OF)

    def test_baseline_profiles_parse_is_bounded_and_canonical(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            path.write_text("[" * 17 + "]" * 17, encoding="utf-8")
            with self.assertRaisesRegex(core.CatalogError, "nesting-limit"):
                catalog._baseline_profiles(path)

    def test_baseline_change_is_held_and_missing_feed_never_revokes(self):
        old = profile()
        changed = dict(old, ipv4=["1.1.1.1"])
        carried, exclusions, _ = catalog._carry_baseline([changed], [old])
        self.assertEqual(carried[0]["ipv4"], ["8.8.8.8"])
        self.assertEqual(carried[0]["eligibility"],
                         {"state": "held", "reason": "baseline-change-held"})
        absent, reasons, _ = catalog._carry_baseline([], [old])
        self.assertEqual(absent[0]["provider_id"], old["provider_id"])
        self.assertIn("baseline-provider-not-revoked", reasons)

    def test_baseline_carry_never_restores_eligibility_after_new_conflict(self):
        source_digests = {name: "e" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                    "transports": [{"protocol": "doh", "port": 443,
                                    "path": "/dns-query", "method": "GET"}],
                    "filtering": "unfiltered", "logging": "unknown", "provider": "Operator"}
        baseline, _ = catalog._assemble(
            [{**endpoint, "source_id": "curlwiki", "lineage_group": "curlwiki"}],
            source_digests, AS_OF)
        self.assertEqual(baseline[0]["eligibility"]["state"], "eligible")
        # Two sources now disagree on logging for the same endpoint.
        conflicting = [dict(endpoint, logging="no-logs", source_id="curlwiki",
                            lineage_group="curlwiki"),
                       dict(endpoint, logging="logs", source_id="adguard",
                            lineage_group="adguard")]
        fresh, _ = catalog._assemble(conflicting, source_digests, AS_OF)
        self.assertEqual(fresh[0]["eligibility"],
                         {"state": "ineligible", "reason": "conflicting-facts"})
        carried, _, _ = catalog._carry_baseline(fresh, baseline)
        self.assertEqual(carried[0]["eligibility"],
                         {"state": "ineligible", "reason": "conflicting-facts"})
        self.assertEqual(carried[0]["added"], baseline[0]["added"])

    def test_dnscrypt_prose_filtering_and_located_jurisdiction_are_preserved(self):
        raw = ("## No Filter Fixture\n"
               "Fully hosted in Limburg, DE. No filtering, no logs.\n"
               "sdns://" + stamp(2, 0, "8.8.8.8:443", "hosted.example") + "\n"
               "## Tiar Fixture\n"
               "Filtering resolver. Located in Falkenstein, Germany.\n"
               "sdns://" + stamp(2, 3, "8.8.4.4:443", "tiarap.example") + "\n").encode("utf-8")
        key, signature = synthetic_key_signature(raw)
        rows = adapters.parse_dnscrypt(raw, signature, key)
        # Prose declarations override a missing stamp bit; "hosted in" is not a jurisdiction.
        self.assertEqual([row["filtering"] for row in rows], ["unfiltered", "filtering"])
        self.assertEqual([row["jurisdiction"] for row in rows], ["unknown", "DE"])
        source_digests = {name: "3" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        profiles, _ = catalog._assemble(rows, source_digests, AS_OF)
        declared = next(item for item in profiles if item["name"] == "tiarap.example")
        self.assertEqual(declared["jurisdiction"], "DE")
        self.assertEqual(declared["eligibility"],
                         {"state": "ineligible", "reason": "filtering-declared"})
        core.validate_profile(declared, as_of=AS_OF)

    def test_conflicting_logging_facts_stay_ineligible_as_conflicting_facts(self):
        source_digests = {name: "f" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        base = {"name": "resolver.example", "ipv4": ["8.8.8.8"],
                "transports": [{"protocol": "doh", "port": 443, "path": "/", "method": "GET"}],
                "filtering": "unfiltered", "provider": "Operator"}
        candidates = [dict(base, logging="no-logs", source_id="curlwiki",
                           lineage_group="curlwiki"),
                      dict(base, logging="logs", source_id="adguard",
                           lineage_group="adguard")]
        rows, _ = catalog._assemble(candidates, source_digests, AS_OF)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["logging"], "unknown")
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "ineligible", "reason": "conflicting-facts"})
        core.validate_profile(rows[0], as_of=AS_OF)

    def test_profile_without_source_ipv4_is_kept_but_never_eligible(self):
        source_digests = {name: "9" * 64 for name in
                          ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
        endpoint = {"name": "resolver.example", "ipv4": [],
                    "transports": [{"protocol": "doh", "port": 443,
                                    "path": "/dns-query", "method": "GET"}],
                    "filtering": "unfiltered", "logging": "unknown", "provider": "Owner"}
        candidates = [
            dict(endpoint, source_id="curlwiki", lineage_group="curlwiki"),
            dict(endpoint, source_id="adguard", lineage_group="adguard"),
        ]
        rows, _ = catalog._assemble(candidates, source_digests, AS_OF)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ipv4"], [])
        self.assertEqual(rows[0]["eligibility"],
                         {"state": "ineligible", "reason": "missing-public-ipv4"})
        emit = {"catalog_version": 1, "as_of": AS_OF, "profiles": rows}
        core.validate_catalog(emit)
        root = Path(tempfile.mkdtemp())
        catalog.write_catalog(emit, {"receipt_version": 1}, root)
        catalog_bytes = (root / "entries/catalog.json").read_bytes()
        eligible_bytes = (root / "entries/eligible.json").read_bytes()
        self.assertIn(b"resolver.example", catalog_bytes)
        self.assertNotIn(b"resolver.example", eligible_bytes)
        written = sorted(path.relative_to(root).as_posix()
                         for path in root.rglob("*") if path.is_file())
        self.assertEqual(written,
                         ["entries/catalog.json", "entries/eligible.json",
                          "receipts/latest.json"])

    def test_full_build_is_byte_deterministic_with_four_synthetic_sources(self):
        root = Path(tempfile.mkdtemp())
        for relative in catalog.SOURCE_FILES.values():
            (root / relative[0]).parent.mkdir(parents=True, exist_ok=True)
        payload = ("## Fixture\nsdns://" + stamp(2, 7, "8.8.8.8:443", "resolver.example") +
                   "\n").encode("utf-8")
        key, signature = synthetic_key_signature(payload)
        (root / "dnscrypt/public-resolvers.md").write_bytes(payload)
        (root / "dnscrypt/public-resolvers.md.minisig").write_bytes(signature)
        (root / "curlwiki/DNS-over-HTTPS.md").write_text(
            "| Name | DOH URL | No Logging? | No Filter? | DNSSEC? | Comment |\n"
            "|---|---|---|---|---|---|\n"
            "| Fixture | https://resolver.example/dns-query | Yes | Yes | Yes | facts |\n",
            encoding="utf-8")
        (root / "adguard/dns-providers.md").write_text(
            "| Protocol | Address | Name |\n|---|---|---|\n"
            "| DoH | `https://resolver.example/dns-query` | Fixture |\n", encoding="utf-8")
        (root / "dnsprivacy/public_resolvers.html").write_text(
            "<table><tr><th>Hosted by</th><th>URL</th></tr>"
            "<tr><td>Fixture</td><td>https://resolver.example/dns-query</td></tr></table>",
            encoding="utf-8")
        first = catalog.build_catalog(root, AS_OF, trusted_key=key)
        second = catalog.build_catalog(root, AS_OF, trusted_key=key)
        first_root = root / "output-one"
        second_root = root / "output-two"
        catalog.write_catalog(first[0], first[1], first_root)
        catalog.write_catalog(second[0], second[1], second_root)
        first_files = {
            path.relative_to(first_root): path.read_bytes()
            for path in first_root.rglob("*") if path.is_file()
        }
        second_files = {
            path.relative_to(second_root): path.read_bytes()
            for path in second_root.rglob("*") if path.is_file()
        }
        self.assertEqual(first_files, second_files)
        self.assertEqual(sorted(first_files),
                         [Path("entries/catalog.json"), Path("entries/eligible.json"),
                          Path("receipts/latest.json")])
        self.assertEqual(first[0], second[0])
        self.assertEqual(first[1]["operator_count"], 1)
        self.assertEqual(first[1]["eligible_count"], 1)
        self.assertIn("resolver.example",
                      first_files[Path("entries/eligible.json")].decode("utf-8"))
        catalog_text = first_files[Path("entries/catalog.json")].decode("utf-8")
        self.assertNotIn("facts", catalog_text)
        self.assertNotIn("sdns://", catalog_text)


if __name__ == "__main__":
    unittest.main()
