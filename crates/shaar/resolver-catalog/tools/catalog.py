"""Deterministic offline catalog compiler and command line entry point."""
import argparse
import datetime
import hashlib
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapters import parse_adguard, parse_curlwiki, parse_dnscrypt, parse_dnsprivacy
from core import (ADMISSION, CatalogError, bounded_source, canonical_json,
                  parse_bounded_json, public_ipv4, validate_catalog)

SOURCE_FILES = {
    "dnscrypt": ("dnscrypt/public-resolvers.md", 4 * 1024 * 1024),
    "dnscrypt-signature": ("dnscrypt/public-resolvers.md.minisig", 4096),
    "curlwiki": ("curlwiki/DNS-over-HTTPS.md", 2 * 1024 * 1024),
    "adguard": ("adguard/dns-providers.md", 2 * 1024 * 1024),
    "dnsprivacy": ("dnsprivacy/public_resolvers.html", 2 * 1024 * 1024),
}

# Fixed provenance metadata files permitted at the input root next to the four
# source directories. Their content is never read or emitted.
METADATA_FILES = {"RECORD.md", "SHA256SUMS.txt"}


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _stable_id(prefix, value):
    return prefix + _digest(value.encode("utf-8"))[:20]


def _operator_key(label):
    value = " ".join(label.casefold().split())
    return re.sub(r"[^a-z0-9]+", "-", value).strip("-")[:128] or "unknown-operator"


def _read_inputs(input_root):
    root = Path(input_root)
    if not root.is_dir() or root.is_symlink():
        raise CatalogError("invalid-input-root")
    expected = {Path(name) for name, _ in SOURCE_FILES.values()}
    expected_dirs = {str(parent) for file_path in expected
                     for parent in file_path.parents if str(parent) != "."}
    root_names = set()
    for path in root.iterdir():
        if path.is_symlink():
            raise CatalogError("invalid-input-path")
        root_names.add(path.name)
        if path.is_dir():
            if path.name not in expected_dirs:
                raise CatalogError("unexpected-input-directory")
        elif path.is_file():
            if path.name not in METADATA_FILES:
                raise CatalogError("unexpected-input-file")
            if path.stat().st_size > ADMISSION["max_input_bytes"]:
                raise CatalogError("input-size")
        else:
            raise CatalogError("invalid-input-path")
        if len(root_names) > len(expected_dirs) + len(METADATA_FILES):
            raise CatalogError("unexpected-input-directory")
    if {name for name in root_names if name not in METADATA_FILES} != expected_dirs:
        raise CatalogError("unexpected-input-directory")
    for directory in sorted(expected_dirs, key=str):
        parent = root / directory
        expected_names = {file_path.name for file_path in expected if str(file_path.parent) == directory}
        names = set()
        for path in parent.iterdir():
            if path.is_symlink() or not path.is_file():
                raise CatalogError("invalid-input-path")
            names.add(path.name)
            if len(names) > len(expected_names):
                raise CatalogError("input-files-mismatch")
        if names != expected_names:
            raise CatalogError("input-files-mismatch")
    data = {}
    for identity, (relative, limit) in SOURCE_FILES.items():
        path = root / relative
        if not path.is_file():
            raise CatalogError("missing-source:" + identity)
        data[identity] = bounded_source(path, limit)
    return data


def _collect(data, trusted_key=None):
    candidates = []
    candidates.extend(parse_dnscrypt(data["dnscrypt"], data["dnscrypt-signature"], trusted_key))
    candidates.extend(parse_curlwiki(data["curlwiki"]))
    candidates.extend(parse_adguard(data["adguard"]))
    candidates.extend(parse_dnsprivacy(data["dnsprivacy"]))
    if len(candidates) > ADMISSION["max_rows"]:
        raise CatalogError("row-limit")
    return candidates


def _endpoint_key(candidate):
    return (candidate["name"], candidate["transports"][0]["protocol"],
            candidate["transports"][0]["port"], candidate["transports"][0]["path"])


def _assemble(candidates, source_digests, as_of):
    grouped = {}
    for candidate in candidates:
        if not candidate["name"] or not candidate["transports"]:
            continue
        key = _endpoint_key(candidate)
        grouped.setdefault(key, []).append(candidate)
    by_provider = {}
    exclusions = {}
    for key, group in sorted(grouped.items()):
        name, protocol, port, path = key
        lineages = sorted({item["lineage_group"] for item in group})
        sources = sorted({item["source_id"] for item in group})
        addresses = sorted({
            public_ipv4(address) for item in group for address in item["ipv4"]
        })
        labels = sorted({_operator_key(item["provider"]) for item in group})
        facts = {item["filtering"] for item in group if item["filtering"] != "unknown"}
        conflict = len(facts) > 1
        filtering = "filtering" if "filtering" in facts else (
            "unfiltered" if "unfiltered" in facts else "unknown")
        logging_facts = {item["logging"] for item in group if item["logging"] != "unknown"}
        logging = next(iter(logging_facts)) if len(logging_facts) == 1 else "unknown"
        if len(logging_facts) > 1:
            conflict = True
        provider_id = _stable_id("dns-", name)
        operator_id = _stable_id("op-", labels[0] if len(labels) == 1 else name)
        evidence = {"endpoint": [name, protocol, port, path], "addresses": addresses,
                    "filtering": filtering, "sources": sources, "lineages": lineages}
        upstream_digest = _digest(canonical_json({"evidence": evidence,
                                                   "source_digests": {source: source_digests[source]
                                                                       for source in sources}}))
        slot = by_provider.setdefault(provider_id, {
            "provider_id": provider_id, "operator_id": operator_id, "name": name,
            "ipv4": set(), "transports": {}, "_transport_qualified": {},
            "jurisdiction": "unknown", "filtering": "unknown",
            "_filtering_facts": set(), "_qualified": False, "_conflict": False,
            "logging": logging, "source_ids": set(), "lineage_groups": set(),
            "upstream_digest": upstream_digest,
            "added": as_of, "reviewed": as_of,
            "eligibility": {"state": "ineligible", "reason": "filtering-unknown"},
        })
        transport = {"protocol": protocol, "port": port,
                     "path": path if protocol == "doh" else None,
                     "method": "GET" if protocol == "doh" else None}
        if slot["operator_id"] != operator_id:
            slot["_conflict"] = True
        if logging != "unknown" and slot["logging"] != "unknown" and slot["logging"] != logging:
            slot["_conflict"] = True
        if slot["logging"] == "unknown" and logging != "unknown":
            slot["logging"] = logging
        if filtering != "unknown":
            slot["_filtering_facts"].add(filtering)
        group_qualified = filtering == "unfiltered" and len(lineages) >= 2 and not conflict
        if len(slot["_filtering_facts"]) > 1:
            slot["_conflict"] = True
        if conflict:
            slot["_conflict"] = True
        if group_qualified:
            slot["_qualified"] = True
        slot["_transport_qualified"][(protocol, port, path)] = group_qualified
        slot["ipv4"].update(addresses)
        slot["transports"][(protocol, port, path)] = transport
        slot["source_ids"].update(sources)
        slot["lineage_groups"].update(lineages)
    profiles = []
    for slot in by_provider.values():
        slot["ipv4"] = sorted(slot["ipv4"])
        slot["transports"] = [slot["transports"][key]
                              for key in sorted(slot["transports"], key=str)]
        # A profile over its bounds keeps the first sorted items; the rest is counted, not lost silently.
        for field, limit in (("ipv4", ADMISSION["max_ipv4_per_profile"]),
                             ("transports", ADMISSION["max_transports_per_profile"])):
            if len(slot[field]) > limit:
                label = "profile-" + field + "-limit"
                exclusions[label] = exclusions.get(label, 0) + len(slot[field]) - limit
                slot[field] = slot[field][:limit]
        facts = slot.pop("_filtering_facts")
        slot["filtering"] = next(iter(facts)) if len(facts) == 1 else "unknown"
        transport_qualified = slot.pop("_transport_qualified")
        conflict = slot.pop("_conflict")
        qualified = slot.pop("_qualified") and all(transport_qualified.values())
        if not slot["ipv4"]:
            slot["eligibility"] = {"state": "ineligible", "reason": "missing-public-ipv4"}
        elif conflict:
            slot["eligibility"] = {"state": "ineligible", "reason": "conflicting-facts"}
        elif slot["filtering"] == "filtering":
            slot["eligibility"] = {"state": "ineligible", "reason": "filtering-declared"}
        elif slot["filtering"] == "unknown":
            slot["eligibility"] = {"state": "ineligible", "reason": "filtering-unknown"}
        elif not qualified:
            slot["eligibility"] = {"state": "ineligible", "reason": "insufficient-lineages"}
        else:
            slot["eligibility"] = {"state": "eligible", "reason": "corroborated-unfiltered"}
        slot["source_ids"] = sorted(slot["source_ids"])
        slot["lineage_groups"] = sorted(slot["lineage_groups"])
        slot["upstream_digest"] = _digest(canonical_json({
            "name": slot["name"], "ipv4": slot["ipv4"], "transports": slot["transports"],
            "sources": slot["source_ids"], "lineages": slot["lineage_groups"],
            "source_digests": {source: source_digests[source] for source in slot["source_ids"]},
        }))
        slot["logging"] = slot["logging"] if slot["logging"] != "unknown" else "unknown"
        profiles.append(slot)
    return profiles, exclusions


def _baseline_profiles(path):
    if path is None:
        return []
    raw = bounded_source(path, ADMISSION["max_json_bytes"])
    try:
        baseline = parse_bounded_json(raw)
    except CatalogError as error:
        raise CatalogError("baseline-invalid:" + str(error)) from error
    validate_catalog(baseline)
    return baseline["profiles"]


def _carry_baseline(profiles, baseline):
    current = {profile["provider_id"]: profile for profile in profiles}
    old = {profile["provider_id"]: profile for profile in baseline}
    exclusions = {}
    carried = []
    for provider_id, previous in old.items():
        candidate = current.get(provider_id)
        if candidate is None:
            carried.append(previous)
            exclusions["baseline-provider-not-revoked"] = exclusions.get(
                "baseline-provider-not-revoked", 0) + 1
            continue
        same = (candidate["name"] == previous["name"] and candidate["ipv4"] == previous["ipv4"]
                and candidate["transports"] == previous["transports"]
                and candidate["operator_id"] == previous["operator_id"]
                and candidate["filtering"] == previous["filtering"]
                and candidate["logging"] == previous["logging"])
        if same:
            candidate["added"] = previous["added"]
            if candidate["eligibility"]["state"] != "eligible":
                candidate["eligibility"] = previous["eligibility"]
                candidate["reviewed"] = previous["reviewed"]
            carried.append(candidate)
            continue
        safe = dict(previous)
        safe["eligibility"] = {"state": "held", "reason": "baseline-change-held"}
        carried.append(safe)
        exclusions["baseline-change-held"] = exclusions.get("baseline-change-held", 0) + 1
        current.pop(provider_id, None)
    carried.extend(current.values())
    return carried, exclusions


def _hold_mass_growth(profiles, baseline_ids, baseline_eligible, baseline_present=False):
    if not baseline_present:
        return 0
    threshold = max(ADMISSION["max_provider_growth_floor"],
                    int(baseline_eligible * ADMISSION["max_provider_growth_fraction"]))
    new_eligible = [profile for profile in profiles if profile["provider_id"] not in baseline_ids
                    and profile["eligibility"]["state"] == "eligible"]
    if len(new_eligible) <= threshold:
        return 0
    for profile in new_eligible:
        profile["eligibility"] = {"state": "held", "reason": "mass-change-held"}
    return len(new_eligible)


def build_catalog(input_root, as_of, baseline_path=None, *, trusted_key=None):
    if not isinstance(as_of, str):
        raise CatalogError("invalid-as-of")
    try:
        parsed_date = datetime.date.fromisoformat(as_of)
    except (TypeError, ValueError) as error:
        raise CatalogError("invalid-as-of") from error
    if parsed_date.isoformat() != as_of:
        raise CatalogError("invalid-as-of")
    data = _read_inputs(input_root)
    source_digests = {identity: _digest(content) for identity, content in data.items()
                      if identity != "dnscrypt-signature"}
    candidates = _collect(data, trusted_key)
    profiles, exclusions = _assemble(candidates, source_digests, as_of)
    baseline = _baseline_profiles(baseline_path)
    baseline_eligible = sum(profile["eligibility"]["state"] == "eligible" for profile in baseline)
    baseline_ids = {profile["provider_id"] for profile in baseline}
    profiles, held = _carry_baseline(profiles, baseline)
    exclusions.update(held)
    mass_held = _hold_mass_growth(profiles, baseline_ids, baseline_eligible,
                                  baseline_present=baseline_path is not None)
    if mass_held:
        exclusions["mass-change-held"] = mass_held
    profiles.sort(key=lambda item: item["provider_id"])
    catalog = {"catalog_version": 1, "as_of": as_of, "profiles": profiles}
    validate_catalog(catalog)
    source_coverage = {source: sum(source in profile["source_ids"] for profile in profiles)
                       for source in ("dnscrypt", "curlwiki", "adguard", "dnsprivacy")}
    receipt = {
        "receipt_version": 1, "as_of": as_of,
        "input_sha256": {source: _digest(data[identity]) for source, identity in (
            ("dnscrypt", "dnscrypt"), ("curlwiki", "curlwiki"), ("adguard", "adguard"),
            ("dnsprivacy", "dnsprivacy"), ("dnscrypt_signature", "dnscrypt-signature"))},
        "provider_count": len({profile["provider_id"] for profile in profiles}),
        "operator_count": len({profile["operator_id"] for profile in profiles}),
        "profile_count": len(profiles),
        "eligible_count": sum(
            profile["eligibility"]["state"] == "eligible" for profile in profiles),
        "ineligible_count": sum(
            profile["eligibility"]["state"] == "ineligible" for profile in profiles),
        "held_count": sum(profile["eligibility"]["state"] == "held" for profile in profiles),
        "source_coverage": source_coverage,
        "exclusions": dict(sorted(exclusions.items())),
        "freshness": {"as_of": as_of, "inputs_offline": True},
    }
    return catalog, receipt


def _provider_shard_paths(profiles):
    paths = {}

    def assign(items, depth, parent):
        if len(items) <= 4:
            for profile in items:
                paths[profile["provider_id"]] = parent / (profile["provider_id"] + ".json")
            return
        if depth >= 80:
            raise CatalogError("duplicate-provider-id")
        groups = {0: [], 1: []}
        for profile in items:
            digest = profile["provider_id"][4:]
            bit = (int(digest, 16) >> (79 - depth)) & 1
            groups[bit].append(profile)
        for bit, group in groups.items():
            if group:
                assign(group, depth + 1, parent / str(bit))

    assign(profiles, 0, Path("providers"))
    return paths


def write_catalog(catalog, receipt, output_root):
    root = Path(output_root)
    entries = root / "entries"
    receipts = root / "receipts"
    entries.mkdir(parents=True, exist_ok=True)
    receipts.mkdir(parents=True, exist_ok=True)
    validate_catalog(catalog)
    eligible = {**catalog, "profiles": [
        profile for profile in catalog["profiles"]
        if profile["eligibility"]["state"] == "eligible"
    ]}
    shard_paths = _provider_shard_paths(catalog["profiles"])
    for profile in catalog["profiles"]:
        entry_path = entries / shard_paths[profile["provider_id"]]
        entry_path.parent.mkdir(parents=True, exist_ok=True)
        shard = {"catalog_version": 1, "as_of": catalog["as_of"], "profiles": [profile]}
        data = canonical_json(shard)
        if len(data.splitlines()) >= 600:
            raise CatalogError("provider-shard-line-limit")
        entry_path.write_bytes(data)
    (entries / "catalog.json").write_bytes(canonical_json(catalog))
    (entries / "candidates.json").write_bytes(canonical_json(catalog))
    (entries / "eligible.json").write_bytes(canonical_json(eligible))
    for path in entries.glob("dns-*.json"):
        path.unlink()
    providers = entries / "providers"
    if providers.exists():
        for path in providers.rglob("*.json"):
            if path.relative_to(entries) not in shard_paths.values():
                path.unlink()
        for path in sorted(providers.rglob("*"), key=lambda item: len(item.parts), reverse=True):
            if path.is_dir() and not any(path.iterdir()):
                path.rmdir()
    (receipts / "latest.json").write_bytes(canonical_json(receipt))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", required=True, help="offline frozen source directory")
    parser.add_argument("--output-root", required=True, help="catalog output root")
    parser.add_argument("--as-of", required=True, help="explicit reproducible YYYY-MM-DD date")
    parser.add_argument("--baseline", help="optional prior canonical entries/catalog.json")
    args = parser.parse_args(argv)
    try:
        catalog, receipt = build_catalog(args.input_root, args.as_of, args.baseline)
        write_catalog(catalog, receipt, args.output_root)
    except (CatalogError, OSError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
