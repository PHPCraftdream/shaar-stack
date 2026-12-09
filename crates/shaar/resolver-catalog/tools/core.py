"""Bounded, offline validation and canonical JSON helpers for DNS-CATALOG-1."""
import datetime
import ipaddress
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "schema.json").read_text(encoding="utf-8"))
ADMISSION = SCHEMA["admission"]
SPECIAL = tuple(ipaddress.ip_network(value) for value in
                SCHEMA["offline_ipv4_special_prefixes"]["prefixes"])
PROVIDERS = {"dnscrypt", "curlwiki", "adguard", "dnsprivacy"}
PROFILE_FIELDS = {
    "provider_id", "operator_id", "name", "ipv4", "transports", "jurisdiction",
    "filtering", "logging", "source_ids", "lineage_groups",
    "transport_lineages", "upstream_digest",
    "added", "reviewed", "eligibility",
}
ID_RE = re.compile(r"^(dns|op)-[0-9a-f]{20}$")
HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class CatalogError(ValueError):
    """Invalid or unsafe catalog input."""


def canonical_json(value):
    """Return canonical UTF-8 JSON with sorted keys, two spaces and final LF."""
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       separators=(",", ": "), allow_nan=False) + "\n").encode("utf-8")


def parse_bounded_json(raw, limit=None):
    """Parse strict UTF-8 canonical JSON after byte and nesting bounds are checked."""
    cap = ADMISSION["max_json_bytes"] if limit is None else limit
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
        raise CatalogError("invalid-json-limit")
    if not isinstance(raw, bytes) or len(raw) > cap:
        raise CatalogError("json-size")
    try:
        text = raw.decode("utf-8", errors="strict")
        if text.startswith("\ufeff"):
            raise CatalogError("utf8-bom")
        depth = 0
        quoted = escaped = False
        for char in text:
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in "[{":
                depth += 1
                if depth > ADMISSION["max_nesting"]:
                    raise CatalogError("nesting-limit")
            elif char in "]}":
                depth -= 1
                if depth < 0:
                    raise CatalogError("invalid-json")
        value = json.loads(text, parse_constant=lambda item: (_ for _ in ()).throw(
            CatalogError("non-finite-number")))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise CatalogError("invalid-json") from error
    if depth != 0 or canonical_json(value) != raw:
        raise CatalogError("non-canonical-json")
    return value


def _date(value, field):
    if not isinstance(value, str) or len(value) != 10:
        raise CatalogError("invalid-" + field)
    try:
        parsed = datetime.date.fromisoformat(value)
    except ValueError as error:
        raise CatalogError("invalid-" + field) from error
    if parsed.isoformat() != value:
        raise CatalogError("invalid-" + field)


def canonical_host(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        raise CatalogError("invalid-host")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as error:
        raise CatalogError("invalid-host") from error
    if value != value.lower() or value.endswith(".") or "*" in value:
        raise CatalogError("invalid-host")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise CatalogError("host-is-ip")
    labels = value.split(".")
    if len(labels) < 2 or any(not HOST_LABEL.fullmatch(label) for label in labels):
        raise CatalogError("invalid-host")
    return value


def public_ipv4(value):
    if not isinstance(value, str) or len(value) > 15:
        raise CatalogError("invalid-ipv4")
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as error:
        raise CatalogError("invalid-ipv4") from error
    if str(address) != value or any(address in network for network in SPECIAL):
        raise CatalogError("non-public-ipv4")
    return value


def validate_path(path):
    if not isinstance(path, str) or not 1 <= len(path) <= 256 or not path.startswith("/"):
        raise CatalogError("invalid-doh-path")
    if any(ord(char) < 33 or ord(char) > 126 for char in path):
        raise CatalogError("invalid-doh-path")
    if any(token in path for token in ("#", "@", "\\", "//", "?")):
        raise CatalogError("invalid-doh-path")
    return path


def validate_transport(transport):
    fields = {"protocol", "port", "path", "method"}
    if not isinstance(transport, dict) or set(transport) != fields:
        raise CatalogError("invalid-transport-fields")
    proto, port, path, method = (transport[key] for key in ("protocol", "port", "path", "method"))
    if not isinstance(proto, str):
        raise CatalogError("invalid-transport-protocol")
    if proto == "doh":
        if type(port) is not int or port != 443 or method not in ("GET", "POST"):
            raise CatalogError("invalid-doh-port-or-method")
        validate_path(path)
    elif proto == "dot":
        if type(port) is not int or port != 853 or path is not None or method is not None:
            raise CatalogError("invalid-dot-port")
    else:
        raise CatalogError("invalid-transport-protocol")


def transport_key(protocol, port, path):
    """Deterministic profile key for one (protocol, port, path) transport."""
    return protocol + ":" + str(port) + ":" + (path if path is not None else "-")


def validate_profile(profile, *, as_of=None):
    if not isinstance(profile, dict) or set(profile) != PROFILE_FIELDS:
        raise CatalogError("invalid-profile-fields")
    for key, prefix in (("provider_id", "dns-"), ("operator_id", "op-")):
        if not isinstance(profile[key], str) or not ID_RE.fullmatch(profile[key]) \
                or not profile[key].startswith(prefix):
            raise CatalogError("invalid-" + key)
    canonical_host(profile["name"])
    ips = profile["ipv4"]
    if not isinstance(ips, list) or len(ips) > 16:
        raise CatalogError("invalid-ipv4-list")
    if any(not isinstance(address, str) for address in ips) or len(ips) != len(set(ips)):
        raise CatalogError("invalid-ipv4-list")
    for address in ips:
        public_ipv4(address)
    transports = profile["transports"]
    if not isinstance(transports, list) or not 1 <= len(transports) <= 8:
        raise CatalogError("invalid-transports")
    for transport in transports:
        validate_transport(transport)
    transport_keys = [(item["protocol"], item["port"], item["path"]) for item in transports]
    if len(set(transport_keys)) != len(transport_keys):
        raise CatalogError("duplicate-transport")
    jurisdiction = profile["jurisdiction"]
    if not isinstance(jurisdiction, str) or (jurisdiction != "unknown" and
                                              not re.fullmatch(r"[A-Z]{2}", jurisdiction)):
        raise CatalogError("invalid-jurisdiction")
    if not isinstance(profile["filtering"], str) or profile["filtering"] not in {
            "unknown", "unfiltered", "filtering"}:
        raise CatalogError("invalid-filtering")
    logging = profile["logging"]
    if not isinstance(logging, str) or logging not in {"unknown", "no-logs", "logs"}:
        raise CatalogError("invalid-logging")
    for key in ("source_ids", "lineage_groups"):
        value = profile[key]
        if not isinstance(value, list) or not 1 <= len(value) <= 4:
            raise CatalogError("invalid-" + key)
        if any(not isinstance(item, str) or item not in PROVIDERS for item in value):
            raise CatalogError("invalid-" + key)
        if len(value) != len(set(value)):
            raise CatalogError("invalid-" + key)
    # Per-transport lineage evidence must cover exactly the profile transports, hold
    # only valid nonempty lineage sets, union to exactly `lineage_groups`, and agree
    # with the eligibility reason: strict corroboration needs two distinct lineages on
    # one transport plus explicit `unfiltered`; the ordinary reason forbids it.
    evidence = profile["transport_lineages"]
    expected_keys = {transport_key(item["protocol"], item["port"], item["path"])
                     for item in transports}
    if not isinstance(evidence, dict) or not evidence \
            or set(evidence) != expected_keys:
        raise CatalogError("invalid-transport-lineages")
    attested = set()
    strict_evidence = False
    for lineages in evidence.values():
        if not isinstance(lineages, list) or not 1 <= len(lineages) <= 4 \
                or any(not isinstance(item, str) or item not in PROVIDERS
                       for item in lineages) \
                or len(lineages) != len(set(lineages)) or sorted(lineages) != lineages:
            raise CatalogError("invalid-transport-lineages")
        attested.update(lineages)
        if len(lineages) >= 2:
            strict_evidence = True
    if attested != set(profile["lineage_groups"]):
        raise CatalogError("invalid-transport-lineages")
    digest = profile["upstream_digest"]
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise CatalogError("invalid-upstream-digest")
    _date(profile["added"], "added")
    _date(profile["reviewed"], "reviewed")
    if profile["reviewed"] < profile["added"] or (as_of and profile["reviewed"] > as_of):
        raise CatalogError("invalid-date-order")
    eligibility = profile["eligibility"]
    if not isinstance(eligibility, dict) or set(eligibility) != {"state", "reason"}:
        raise CatalogError("invalid-eligibility")
    if not isinstance(eligibility["state"], str) or eligibility["state"] not in {
            "eligible", "ineligible", "held"}:
        raise CatalogError("invalid-eligibility-state")
    # Reasons are tied to states: each admitted reason belongs to exactly one state.
    state_reasons = {
        "eligible": {"corroborated-unfiltered", "listed-not-filtering"},
        "ineligible": {"filtering-declared", "conflicting-facts", "missing-public-ipv4"},
        "held": {"baseline-change-held", "mass-change-held"},
    }
    if not isinstance(eligibility["reason"], str) or \
            eligibility["reason"] not in state_reasons[eligibility["state"]]:
        raise CatalogError("eligibility-inconsistent")
    if eligibility["state"] == "eligible":
        if len(ips) < 1 or profile["filtering"] == "filtering" or not profile["lineage_groups"]:
            raise CatalogError("eligibility-admission-failed")
        corroborated = profile["filtering"] == "unfiltered" and strict_evidence
        if eligibility["reason"] == "corroborated-unfiltered" and (
                not corroborated or len(set(profile["lineage_groups"])) < 2):
            raise CatalogError("eligibility-admission-failed")
        if eligibility["reason"] == "listed-not-filtering" and corroborated:
            raise CatalogError("eligibility-admission-failed")
    elif eligibility["state"] == "ineligible":
        reason = eligibility["reason"]
        if reason == "missing-public-ipv4" and ips:
            raise CatalogError("eligibility-admission-failed")
        if reason == "filtering-declared" and (
                not ips or profile["filtering"] != "filtering"):
            raise CatalogError("eligibility-admission-failed")
        if reason == "conflicting-facts" and not ips:
            raise CatalogError("eligibility-admission-failed")
    return profile


def validate_catalog(value):
    if not isinstance(value, dict) or set(value) != {"catalog_version", "as_of", "profiles"}:
        raise CatalogError("invalid-catalog-fields")
    if type(value["catalog_version"]) is not int or value["catalog_version"] != 1:
        raise CatalogError("invalid-catalog-version")
    _date(value["as_of"], "as-of")
    profiles = value["profiles"]
    if not isinstance(profiles, list):
        raise CatalogError("invalid-profiles")
    if len(profiles) > ADMISSION["max_rows"]:
        raise CatalogError("row-limit")
    provider_counts = {}
    identities = set()
    for profile in profiles:
        validate_profile(profile, as_of=value["as_of"])
        provider_counts[profile["provider_id"]] = provider_counts.get(profile["provider_id"], 0) + 1
        if provider_counts[profile["provider_id"]] > ADMISSION["max_entries_per_provider"]:
            raise CatalogError("entries-per-provider-limit")
        identity = profile["provider_id"], profile["name"]
        if identity in identities:
            raise CatalogError("duplicate-provider-profile")
        identities.add(identity)
    return value


def bounded_source(path, limit):
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise CatalogError("invalid-source-limit")
    path = Path(path)
    cap = min(limit, ADMISSION["max_input_bytes"])
    try:
        with path.open("rb") as handle:
            data = handle.read(cap + 1)
    except OSError as error:
        raise CatalogError("source-read") from error
    if len(data) > cap:
        raise CatalogError("source-size")
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise CatalogError("source-utf8") from error
    return data
