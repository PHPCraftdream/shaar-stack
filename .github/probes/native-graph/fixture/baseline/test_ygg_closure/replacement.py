# SPDX-License-Identifier: MIT OR Apache-2.0
"""Compose raw U1 and backend fixtures before running the production comparison."""
from baseline.test_control_lock import _dep, _form, _u1_parsed, _u1_units
from baseline.test_ygg_closure.test_backend import CHILDREN, CMOV, CPU, DEEP, DOWNSTREAM, GCM, SHARED


def combined(parsed, units, triple):
    existing = {k[:2] for values in parsed.values() for k in values[4]}
    for role, side, additions in zip(("approved_route", "candidate"), ("control", "candidate"), _u1_units()):
        fields, forms = parsed[role], units[role]
        packages, nodes, feats, ids = fields[1], fields[2], fields[4], fields[5]
        u1 = _u1_parsed(side)
        # U3 supplies both versions of the backend family and the historical
        # AES branch. U1 alone assumes those old identities are retained.
        family = {k[0]: k[:2] for k in feats if k[0] in ("iroh", "noq-proto", "iroh-base")}
        for key, enabled in u1[4].items():
            if key[:2] not in existing and key[0] not in family and key[0] != "argon2":
                feats[key] = enabled
        # SDK growth is inactive. Use the backend's proto edge, not U1's
        # placeholder old proto branch. Keep snow's resolved GCM edge.
        for pair, node in u1[2].items():
            if pair[0] in ("noq-proto", "aes-gcm", "argon2") or pair == ("ghash", "0.5.1"):
                continue
            if pair in DOWNSTREAM:
                continue  # Already complete, including ctutils -> cmov.
            if pair == ("cmov", "1.0.0"):
                pair = CMOV
            parent = family.get(pair[0], pair)
            packages.setdefault(parent, dict(name=parent[0], version=parent[1]))
            deps = nodes.setdefault(parent, {"deps": []})["deps"]
            for dep in node["deps"]:
                child = dep["pkg"]
                if child[0] == "argon2":
                    continue
                child = CMOV if child == ("cmov", "1.0.0") else family.get(child[0], child)
                if not any(d["pkg"] == child for d in deps):
                    deps.append(dict(dep, pkg=child, name=child[0].replace("-", "_")))
        ids.update({k: k[:2] for k in feats if k[:2] in packages})
        if side == "control":
            # ctutils is now compiled by the candidate; give its paired U1
            # replacement the corresponding control unit before U1 remapping.
            key = next(k for k in feats if k[:2] == ("ctutils", "0.4.3"))
            additions.append(dict(_form(*key[:2]), package=key))
        by_pair = {u["package"][:2]: u for u in forms if u["kind"] == ["lib"]}
        for unit in additions:
            pair = unit["package"][:2]
            if pair in DOWNSTREAM:
                continue  # Do not merge U1's synthetic AES edges a second time.
            unit["triple"] = triple
            for dep in unit["dependencies"]:
                dep["unit"]["triple"] = triple
            if pair == ("snow", "0.10.0"):
                # The historical AES library has only the proto compiler parent
                # in the U3 fixture. Keep both resolved snow edges in metadata.
                unit["dependencies"] = [d for d in unit["dependencies"] if d["alias"] != "aes-gcm"]
            elif pair == ("snow", "0.10.2"):
                unit["dependencies"] = [_dep("aes_gcm", by_pair[GCM]) if d["alias"] == "aes-gcm" else d
                                        for d in unit["dependencies"]]
            if pair not in by_pair:
                forms.append(unit)
            else:
                parent = by_pair[pair]
                for dep in unit["dependencies"]:
                    child = by_pair.get(dep["unit"]["package"][:2])
                    parent["dependencies"].append(_dep(dep["alias"], child) if child else dep)
    return parsed, units


def mutations(fields, forms):
    compiler = "U3 replacement compiler edges"
    metadata = "U3 replacement metadata edges"
    features = "U3 replacement features"
    libraries = {u["package"][:2]: u for u in forms if u["kind"] == ["lib"]}
    proto = next(pair for pair in libraries if pair[0] == "noq-proto")
    nodes = fields[2]
    yield from downstream_mutations(fields, forms)
    for pair in (GCM, *CHILDREN):
        parent = proto if pair == GCM else GCM
        unit = libraries[pair]
        deps = libraries[parent]["dependencies"]
        dep, = (d for d in deps if d["unit"]["package"][:2] == pair)
        owner = dep["unit"]
        key = unit["package"]
        original = unit["features"]
        for wrong in (["extra"], []) if original else (["extra"],):
            unit["features"] = owner["features"] = wrong
            yield features, pair, "matched compiler features", wrong
            unit["features"] = owner["features"] = original
            fields[4][key] = tuple(wrong)
            yield features, pair, "metadata features", wrong
            fields[4][key] = tuple(original)
            nodes[pair]["features"] = wrong
            yield features, pair, "node features", wrong
            nodes[pair]["features"] = list(original)
        for record, field, wrong in ((dep, "alias", "wrong"), (dep, "kind", ["build"]),
                                     (owner, "context", "host"), (owner, "features", ["wrong"]),
                                     (owner, "package", (*pair, "wrong"))):
            saved = record[field]
            record[field] = wrong
            yield compiler, pair, field
            record[field] = saved
        unit["package"] = owner["package"] = (*pair, "wrong")
        yield compiler, pair, "matched compiler source"
        unit["package"] = owner["package"] = key
        index = forms.index(unit)
        forms.pop(index)
        yield compiler, pair, "missing library"
        forms.insert(index, unit)
        pid = fields[5].pop(key)
        yield metadata, pair, "missing identity"
        fields[5][key] = pid
        deps.append(dep)
        yield compiler, pair, "duplicate"
        deps.pop()
        index = deps.index(dep)
        deps.pop(index)
        reason = "incomplete U3 compiler transitions: noq-proto -> aes-gcm" if pair == GCM else compiler
        yield reason, pair, "missing"
        deps.insert(index, dep)
        edges = nodes[parent]["deps"]
        edge, = (d for d in edges if d["pkg"] == pair)
        index = edges.index(edge)
        edges.pop(index)
        yield metadata, pair, "missing"
        edges.insert(index, edge)
        edges.append(edge)
        yield metadata, pair, "duplicate"
        edges.pop()
        for field, wrong in (("name", "wrong"), ("dep_kinds", [{"kind": "build"}])):
            saved = edge[field]
            edge[field] = wrong
            yield metadata, pair, field
            edge[field] = saved
    for record, field, reason in ((libraries[GCM], "dependencies", compiler), (nodes[GCM], "deps", metadata)):
        saved = record[field]
        record[field] = []
        yield reason, GCM, "all missing"
        record[field] = saved


def downstream_mutations(fields, forms):
    compiler = "U3 downstream compiler edges"
    metadata = "U3 downstream metadata edges"
    features = "U3 downstream features"
    libraries = {u["package"][:2]: u for u in forms if u["kind"] == ["lib"] and u["context"] == "target"}
    nodes = fields[2]
    for parent, children in DOWNSTREAM.items():
        deps = libraries[parent]["dependencies"]
        edges = nodes[parent]["deps"]
        for child in children:
            dep, = (d for d in deps if d["unit"]["package"][:2] == child)
            edge, = (d for d in edges if d["pkg"] == child)
            for records, item, reason in ((deps, dep, compiler), (edges, edge, metadata)):
                index = records.index(item)
                records.pop(index)
                yield reason, parent, child, "missing"
                records.insert(index, item)
                records.append(item)
                yield reason, parent, child, "duplicate"
                records.pop()
            owner = dep["unit"]
            for record, field, wrong, reason in (
                    (dep, "alias", "wrong", compiler), (dep, "kind", ["build"], compiler),
                    (owner, "context", "host", compiler), (owner, "package", (*child, "wrong"), compiler),
                    (edge, "name", "wrong", metadata), (edge, "dep_kinds", [{"kind": "build"}], metadata)):
                saved = record[field]
                record[field] = wrong
                yield reason, parent, child, field
                record[field] = saved
            if child == CPU:
                kind, = edge["dep_kinds"]
                gate = kind.pop("target")
                yield metadata, parent, child, "missing cfg"
                kind["target"] = gate
        if not children:
            for records, extra, reason in ((deps, libraries[GCM]["dependencies"][0], compiler),
                                           (edges, nodes[GCM]["deps"][0], metadata)):
                records.append(extra)
                yield reason, parent, "unexpected leaf edge"
                records.pop()
        if children:
            for record, field, reason in ((libraries[parent], "dependencies", compiler), (nodes[parent], "deps", metadata)):
                saved = record[field]
                record[field] = []
                yield reason, parent, "all missing"
                record[field] = saved

    # Direct GCM owners have the earlier replacement diagnostics tested above.
    for pair, enabled in (DEEP | SHARED).items():
        unit = libraries[pair]
        key = unit["package"]
        index = forms.index(unit)
        forms.pop(index)
        yield compiler, pair, "missing target owner"
        forms.insert(index, unit)
        pid = fields[5].pop(key)
        yield metadata, pair, "missing identity"
        fields[5][key] = pid
        owners = [d["unit"] for parent in DOWNSTREAM for d in libraries[parent]["dependencies"]
                  if d["unit"]["package"] == key]
        for wrong in (["extra"], []) if enabled else (["extra"],):
            for record in [unit, *owners]:
                record["features"] = wrong
            yield features, pair, "matched compiler features", wrong
            for record in [unit, *owners]:
                record["features"] = list(enabled)
            fields[4][key] = tuple(wrong)
            yield features, pair, "metadata features", wrong
            fields[4][key] = enabled
            nodes[pid]["features"] = wrong
            yield features, pair, "node features", wrong
            nodes[pid]["features"] = list(enabled)

    saved = [libraries[p]["dependencies"] for p in DOWNSTREAM]
    for parent in DOWNSTREAM:
        libraries[parent]["dependencies"] = []
    yield compiler, "all downstream edges missing"
    for parent, deps in zip(DOWNSTREAM, saved):
        libraries[parent]["dependencies"] = deps
