"""Deterministic offline catalog compiler and command line entry point."""
import argparse
import datetime
import hashlib
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapters import parse_adguard, parse_curlwiki, parse_dnscrypt, parse_dnsprivacy
from core import (ADMISSION, CatalogError, HOST_LABEL, bounded_source, canonical_json,
                  parse_bounded_json, public_ipv4, transport_key, validate_catalog)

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


MULTIPART_SUFFIXES = {"co.uk", "com.au", "co.jp", "com.br", "co.in", "co.za",
                      "org.uk", "com.cn", "co.kr", "com.tr", "com.mx"}


def _registrable_domain(host):
    """Last two labels, or three when the two-label tail is a listed multi-part suffix."""
    labels = [label for label in host.lower().split(".") if label]
    if len(labels) < 2 or any(not HOST_LABEL.fullmatch(label) for label in labels):
        return None
    depth = 3 if len(labels) >= 3 and ".".join(labels[-2:]) in MULTIPART_SUFFIXES else 2
    return ".".join(labels[-depth:])


def _endpoint_keys(candidate):
    keys = {"label:" + _operator_key(candidate["provider"])}
    domain = _registrable_domain(candidate["name"])
    if domain:
        keys.add("domain:" + domain)
    return keys


def _assign_operator_ids(slots):
    """Deterministic union-find over bounded profiles: profiles sharing any normalized
    label key or registrable domain key receive one operator id, transitively."""
    if len(slots) > ADMISSION["max_rows"]:
        raise CatalogError("row-limit")
    parent = {}

    def find(key):
        root = key
        while parent[root] != root:
            root = parent[root]
        while parent[key] != root:
            parent[key], key = root, parent[key]
        return root

    def union(left, right):
        parent.setdefault(left, left)
        parent.setdefault(right, right)
        low, high = sorted((find(left), find(right)))
        if low != high:
            parent[high] = low

    for slot in slots:
        keys = sorted(slot["_operator_keys"])
        parent.setdefault(keys[0], keys[0])
        for first, second in zip(keys, keys[1:]):
            union(first, second)
    for slot in slots:
        keys = sorted(slot["_operator_keys"])
        slot["operator_id"] = _stable_id("op-", find(keys[0]))


def _reconcile_operator_ids(profiles):
    """Rebuild operator ids over current and carried baseline profiles in one union so a
    retained baseline profile never survives as its own operator: fresh profiles reuse
    their assembled label and domain keys, retained profiles contribute their registrable
    domain and their namespaced prior operator id, so a baseline group stays unioned even
    when none of its profiles appear in current feeds. A component carrying prior ids
    keeps its smallest prior id, so pre-existing operator groups are never split or
    renamed; every component member, including held rows, receives that same id, so a
    held verdict can never keep a diverging recorded id that would split its group."""
    wrappers = []
    for profile in profiles:
        keys = set(profile.pop("_operator_keys")) if "_operator_keys" in profile else set()
        domain = _registrable_domain(profile["name"])
        if domain:
            keys.add("domain:" + domain)
        prior_ids = sorted(key[len("prior:"):] for key in keys if key.startswith("prior:"))
        if not keys:
            continue
        wrapper = {"_operator_keys": keys, "operator_id": None,
                   "_prior_id": prior_ids[0] if prior_ids else None}
        wrappers.append((profile, wrapper))
    _assign_operator_ids([wrapper for _, wrapper in wrappers])
    components = {}
    for _, wrapper in wrappers:
        components.setdefault(wrapper["operator_id"], []).append(wrapper)
    for members in components.values():
        prior_ids = sorted(member["_prior_id"] for member in members if member["_prior_id"])
        chosen = prior_ids[0] if prior_ids else members[0]["operator_id"]
        for wrapper in members:
            wrapper["operator_id"] = chosen
    for profile, wrapper in wrappers:
        # Held rows adopt the component id too: eligibility is preserved, but operator
        # identity must stay consistent across every member of the reconciled component.
        profile["operator_id"] = wrapper["operator_id"]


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


def _assemble(candidates, source_digests, as_of, keep_keys=False):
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
        keys = set()
        for item in group:
            keys.update(_endpoint_keys(item))
        facts = {item["filtering"] for item in group if item["filtering"] != "unknown"}
        conflict = len(facts) > 1
        filtering = "filtering" if "filtering" in facts else (
            "unfiltered" if "unfiltered" in facts else "unknown")
        logging_facts = {item["logging"] for item in group if item["logging"] != "unknown"}
        logging = next(iter(logging_facts)) if len(logging_facts) == 1 else "unknown"
        if len(logging_facts) > 1:
            conflict = True
        provider_id = _stable_id("dns-", name)
        evidence = {"endpoint": [name, protocol, port, path], "addresses": addresses,
                    "filtering": filtering, "sources": sources, "lineages": lineages}
        upstream_digest = _digest(canonical_json({"evidence": evidence,
                                                   "source_digests": {source: source_digests[source]
                                                                       for source in sources}}))
        slot = by_provider.setdefault(provider_id, {
            "provider_id": provider_id, "operator_id": None, "name": name,
            "ipv4": set(), "transports": {},
            "jurisdiction": "unknown", "filtering": "unknown",
            "_filtering_facts": set(), "_jurisdictions": set(),
            "_operator_keys": set(), "_conflict": False,
            "_transport_lineages": {},
            "logging": logging, "source_ids": set(), "lineage_groups": set(),
            "upstream_digest": upstream_digest,
            "added": as_of, "reviewed": as_of,
            "eligibility": {"state": "ineligible", "reason": "missing-public-ipv4"},
        })
        slot["_operator_keys"].update(keys)
        transport = {"protocol": protocol, "port": port,
                     "path": path if protocol == "doh" else None,
                     "method": "GET" if protocol == "doh" else None}
        if logging != "unknown" and slot["logging"] != "unknown" and slot["logging"] != logging:
            slot["_conflict"] = True
        if slot["logging"] == "unknown" and logging != "unknown":
            slot["logging"] = logging
        if filtering != "unknown":
            slot["_filtering_facts"].add(filtering)
        if len(slot["_filtering_facts"]) > 1:
            slot["_conflict"] = True
        if conflict:
            slot["_conflict"] = True
        for item in group:
            if item.get("jurisdiction", "unknown") != "unknown":
                slot["_jurisdictions"].add(item["jurisdiction"])
        slot["ipv4"].update(addresses)
        slot["transports"][(protocol, port, path)] = transport
        slot["source_ids"].update(sources)
        slot["lineage_groups"].update(lineages)
        # Corroboration evidence is per transport: a lineage only attests the exact
        # (protocol, port, path) endpoint group it was parsed from, so lineages are
        # recorded per transport key instead of being pooled across the profile.
        slot["_transport_lineages"].setdefault((protocol, port, path), set())
        slot["_transport_lineages"][(protocol, port, path)].update(lineages)
    slots = list(by_provider.values())
    _assign_operator_ids(slots)
    profiles = []
    for slot in slots:
        slot["ipv4"] = sorted(slot["ipv4"])
        slot["transports"] = [slot["transports"][key]
                              for key in sorted(slot["transports"], key=str)]
        transport_limit = ADMISSION["max_transports_per_profile"]
        # A profile over its bounds keeps the first sorted items; the rest is counted, not lost silently.
        if len(slot["ipv4"]) > ADMISSION["max_ipv4_per_profile"]:
            label = "profile-ipv4-limit"
            exclusions[label] = exclusions.get(label, 0) \
                + len(slot["ipv4"]) - ADMISSION["max_ipv4_per_profile"]
            slot["ipv4"] = slot["ipv4"][:ADMISSION["max_ipv4_per_profile"]]
        if len(slot["transports"]) > transport_limit:
            label = "profile-transports-limit"
            exclusions[label] = exclusions.get(label, 0) + len(slot["transports"]) - transport_limit
            slot["transports"] = slot["transports"][:transport_limit]
        kept_keys = {(item["protocol"], item["port"], item["path"])
                     for item in slot["transports"]}
        transport_lineages = {key: sorted(lineages)
                              for key, lineages in sorted(slot.pop("_transport_lineages").items())
                              if key in kept_keys}
        # Per-transport lineage evidence is a profile field: each retained transport key
        # maps to the sorted lineages attesting exactly that transport.
        slot["transport_lineages"] = {transport_key(*key): lineages
                                      for key, lineages in transport_lineages.items()}
        slot["lineage_groups"] = sorted(
            {lineage for lineages in slot["transport_lineages"].values()
             for lineage in lineages})
        # Strict corroboration needs two distinct lineages attesting one and the
        # same retained transport, not two lineages somewhere in the profile.
        corroborated = any(len(lineages) >= 2 for lineages in transport_lineages.values())
        facts = slot.pop("_filtering_facts")
        slot["filtering"] = next(iter(facts)) if len(facts) == 1 else "unknown"
        jurisdictions = slot.pop("_jurisdictions")
        # Only stated geography reaches the profile; hosting locations never do.
        slot["jurisdiction"] = next(iter(jurisdictions)) if len(jurisdictions) == 1 \
            else "unknown"
        conflict = slot.pop("_conflict")
        if not slot["ipv4"]:
            slot["eligibility"] = {"state": "ineligible", "reason": "missing-public-ipv4"}
        elif conflict:
            slot["eligibility"] = {"state": "ineligible", "reason": "conflicting-facts"}
        elif slot["filtering"] == "filtering":
            slot["eligibility"] = {"state": "ineligible", "reason": "filtering-declared"}
        elif slot["filtering"] == "unfiltered" and corroborated:
            slot["eligibility"] = {"state": "eligible", "reason": "corroborated-unfiltered"}
        else:
            slot["eligibility"] = {"state": "eligible", "reason": "listed-not-filtering"}
        slot["source_ids"] = sorted(slot["source_ids"])
        slot["upstream_digest"] = _digest(canonical_json({
            "name": slot["name"], "ipv4": slot["ipv4"], "transports": slot["transports"],
            "sources": slot["source_ids"], "lineages": slot["lineage_groups"],
            "transport_lineages": [[list(key), lineages]
                                   for key, lineages in transport_lineages.items()],
            "source_digests": {source: source_digests[source] for source in slot["source_ids"]},
        }))
        if not keep_keys:
            slot.pop("_operator_keys", None)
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
    entries = baseline.get("profiles") if isinstance(baseline, dict) else None
    if isinstance(entries, list) and any(
            isinstance(profile, dict) and "transport_lineages" not in profile
            for profile in entries):
        # Pre-catalog-transport-lineages version-1 baselines are not accepted: only
        # baselines generated by the current builder are valid carry inputs.
        raise CatalogError("baseline-schema-mismatch")
    validate_catalog(baseline)
    return baseline["profiles"]


def _carry_baseline(profiles, baseline):
    current = {profile["provider_id"]: profile for profile in profiles}
    old = {profile["provider_id"]: profile for profile in baseline}
    exclusions = {}
    unaccepted = set()
    carried = []
    for provider_id, previous in old.items():
        candidate = current.get(provider_id)
        if candidate is None:
            if previous.get("operator_id"):
                previous.setdefault("_operator_keys", set())
                previous["_operator_keys"].add("prior:" + previous["operator_id"])
            carried.append(previous)
            exclusions["baseline-provider-not-revoked"] = exclusions.get(
                "baseline-provider-not-revoked", 0) + 1
            continue
        # operator_id is deliberately excluded: it is derived from name-derived keys and
        # prior-key reconciliation, so it can differ from the baseline id purely because
        # reconciliation reassigned a shared prior id — never because this provider's
        # operator changed. Comparing it would hold an unchanged profile on a second run
        # over identical feeds once the reconciled id was recorded in the baseline.
        same = (candidate["name"] == previous["name"] and candidate["ipv4"] == previous["ipv4"]
                and candidate["transports"] == previous["transports"]
                and candidate["filtering"] == previous["filtering"]
                and candidate["logging"] == previous["logging"])
        if same:
            if previous.get("operator_id"):
                candidate.setdefault("_operator_keys", set())
                candidate["_operator_keys"].add("prior:" + previous["operator_id"])
            candidate["added"] = previous["added"]
            prior_reason = previous["eligibility"].get("reason")
            if (previous["eligibility"]["state"] == "held"
                    and prior_reason in ("mass-change-held", "baseline-change-held")):
                # A held baseline row whose current facts still match is never accepted:
                # it stays held with its prior reason and growth accounting must keep
                # seeing it as still-new, so an identical rerun holds exactly the same
                # rows again and the emitted catalog is byte-identical across runs.
                candidate["eligibility"] = {"state": "held", "reason": prior_reason}
                unaccepted.add(provider_id)
            # Never restore a prior verdict: a candidate that is now conflicting, held,
            # or otherwise ineligible must keep the freshly assembled state even when
            # the flattened facts compare equal to the baseline.
            if (candidate["eligibility"]["state"] == "eligible"
                    and previous["eligibility"]["state"] == "eligible"):
                candidate["reviewed"] = previous["reviewed"]
            carried.append(candidate)
            current.pop(provider_id, None)
            continue
        safe = dict(previous)
        if previous.get("operator_id"):
            safe["_operator_keys"] = {"prior:" + previous["operator_id"]}
        safe["eligibility"] = {"state": "held", "reason": "baseline-change-held"}
        carried.append(safe)
        exclusions["baseline-change-held"] = exclusions.get("baseline-change-held", 0) + 1
        # A prior held row whose facts changed stays unaccepted too: growth accounting
        # must keep seeing it as still-new, never silently re-accept the changed row.
        if (previous["eligibility"]["state"] == "held"
                and previous["eligibility"].get("reason") in
                ("mass-change-held", "baseline-change-held")):
            unaccepted.add(provider_id)
        current.pop(provider_id, None)
    carried.extend(current.values())
    return carried, exclusions, unaccepted


def _hold_mass_growth(profiles, baseline_ids, baseline_eligible, baseline_present=False,
                      unaccepted=()):
    if not baseline_present:
        return 0
    threshold = max(ADMISSION["max_provider_growth_floor"],
                    int(baseline_eligible * ADMISSION["max_provider_growth_fraction"]))
    # Growth accounting counts genuinely new eligible profiles plus carried held rows
    # that remain unaccepted (prior mass-change-held / matching baseline-change-held):
    # those stay in the pool so an identical rerun holds the same rows again.
    pool = [profile for profile in profiles
            if profile["provider_id"] in unaccepted
            or (profile["provider_id"] not in baseline_ids
                and profile["eligibility"]["state"] == "eligible")]
    if len(pool) > threshold:
        for profile in pool:
            if profile["eligibility"]["state"] == "eligible":
                profile["eligibility"] = {"state": "held", "reason": "mass-change-held"}
    # The receipt counts the rows actually held as mass change, whichever branch ran: a
    # risen threshold keeps carried holds excluded, and rows held for another reason
    # (baseline-change-held) sit in the pool without being mass-held, so identical
    # reruns report identical counts.
    return sum(1 for profile in profiles
               if profile["eligibility"] == {"state": "held",
                                             "reason": "mass-change-held"})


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
    profiles, exclusions = _assemble(candidates, source_digests, as_of, keep_keys=True)
    baseline = _baseline_profiles(baseline_path)
    baseline_eligible = sum(profile["eligibility"]["state"] == "eligible" for profile in baseline)
    baseline_ids = {profile["provider_id"] for profile in baseline}
    profiles, held, unaccepted = _carry_baseline(profiles, baseline)
    exclusions.update(held)
    # Operator independence spans the baseline: current and carried profiles are unioned
    # together before mass-growth handling and sorting.
    _reconcile_operator_ids(profiles)
    mass_held = _hold_mass_growth(profiles, baseline_ids, baseline_eligible,
                                  baseline_present=baseline_path is not None,
                                  unaccepted=unaccepted)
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
    (entries / "catalog.json").write_bytes(canonical_json(catalog))
    (entries / "eligible.json").write_bytes(canonical_json(eligible))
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
