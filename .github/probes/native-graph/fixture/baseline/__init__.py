# SPDX-License-Identifier: MIT OR Apache-2.0
"""CI-only extraction of the pinned baseline source archive."""

import hashlib
import io
import json
import os
import tarfile
import tomllib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import graph as graph_module

BASE = "516b023ad13e7f389a4dfa8051baf26072dfb308"
APPROVED_LOCK_REVISION = "b2f1d5f82edc84d152f85534d4b550db328c159b"
APPROVED_LOCK_SHA256 = "c5b9de68e430b865378fc5d9adf3489ba87885dcfc6783d734df3365c893c030"
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_ENTRIES = 20_000
INPUTS = ("Cargo.toml", "crates/shaar/Cargo.toml", "Cargo.lock")

# Only U1 owners have outgoing contracts here. Shared libraries retain
# their strict comparison beyond these target externs.
GCM_DOWNSTREAM = {
    "aead": ("common", "inout"),
    "aes": ("cipher", "cpubits", "cpufeatures"),
    "cipher": ("block_buffer", "common", "inout"),
    "ctr": ("cipher",),
    "ctutils": ("cmov",),
    "ghash": ("polyval",),
    "inout": ("hybrid_array",),
    "cpubits": (),
    "polyval": ("cpubits", "cpufeatures", "universal_hash"),
    "universal_hash": ("common", "ctutils"),
}
GCM_CPU_TARGETS = {
    "aes": 'cfg(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "x86"))',
    "polyval": 'cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))',
}
GCM_DOWNSTREAM_PINS = (
    ("inout", "0.2.6", "3a580c13f0ffc335ef42dd3f6b1a41b726051c5e1656d9a3aa6fddb3c5dfbbf9"),
    ("cpubits", "0.1.1", "15b85f9c39137c3a891689859392b1bd49812121d0d61c9caf00d46ed5ce06ae"),
    ("polyval", "0.7.3", "f0fa31d631f2b2cb2a544d0aa321ce847a94764d701ca2becc411138b93d49cd"),
    ("universal-hash", "0.6.1", "f4987bdc12753382e0bec4a65c50738ffaabc998b9cdd1f952fb5f39b0048a96"),
    ("crypto-common", "0.2.2", "ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453"),
    ("block-buffer", "0.12.1", "d2f6c7dbe95a6ed67ad9f18e57daf93a2f034c524b99fd2b76d18fdfeb6660aa"),
    ("cmov", "0.5.4", "0c9ea0ac24bc397ab3c98583a3c9ba74fa56b09a4449bbe172b9b1ddb016027a"),
    ("cpufeatures", "0.3.1", "5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566"),
    ("hybrid-array", "0.4.15", "27f864f10dfb56725ce5ce5472bc52252c8f93a4ab86327122cebf62c5f59a17"),
)


def projection_lock(role, baseline_root, candidate_root, run):
    """Keep the accepted control lock independent of the evolving candidate."""
    if role == "baseline":
        return (Path(baseline_root) / "Cargo.lock").read_bytes()
    if role == "candidate":
        return (Path(candidate_root) / "Cargo.lock").read_bytes()
    if role != "approved_route":
        raise ValueError("unknown projection lock role")
    raw = run(["git", "show", APPROVED_LOCK_REVISION + ":Cargo.lock"])
    if not isinstance(raw, bytes) or hashlib.sha256(raw).hexdigest() != APPROVED_LOCK_SHA256:
        raise ValueError("approved-route lock identity mismatch")
    return raw


def capture_inventory(directory):
    directory = Path(directory)
    records = []
    try:
        if directory.is_symlink():
            raise OSError(f"symlink directory: {directory}")
        for path in sorted(directory.rglob("*")):
            if path.is_symlink():
                raise OSError(f"symlink entry: {path}")
            if path.is_file():
                data = path.read_bytes()
                records.append({"name": path.relative_to(directory).as_posix(),
                                "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
    except OSError as error:
        return [{"error": str(error)}]
    return records


def materialize(repo, destination, run):
    """Extract BASE via git archive; run(argv) returns stdout bytes."""
    commit = run(["git", "rev-parse", BASE]).decode("ascii").strip()
    if commit != BASE:
        raise ValueError("baseline commit does not match pin")
    archive = run(["git", "archive", "--format=tar", BASE])
    if not isinstance(archive, bytes) or len(archive) > MAX_ARCHIVE:
        raise ValueError("baseline archive is invalid or too large")

    root = os.path.abspath(os.fspath(destination))
    if os.path.exists(root):
        raise ValueError("destination must be fresh")
    os.makedirs(root)

    seen = set()
    records = []
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        members = tar.getmembers()
        if len(members) > MAX_ENTRIES:
            raise ValueError("too many archive entries")
        for member in members:
            name = member.name.rstrip("/") if member.isdir() else member.name
            parts = name.split("/")
            if (not name or name.startswith("/") or "\\" in name
                    or any(p in ("", ".", "..") or ":" in p for p in parts)):
                raise ValueError("unsafe archive path")
            key = "/".join(parts).casefold()
            if key in seen:
                raise ValueError("case-folding archive path collision")
            seen.add(key)
            if not (member.isdir() or member.isreg()):
                raise ValueError("archive contains unsupported entry type")
            records.append((member, parts))

        for member, parts in records:
            path = os.path.join(root, *parts)
            if member.isdir():
                os.makedirs(path, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            source = tar.extractfile(member)
            if source is None:
                raise ValueError("missing archive file data")
            with source, open(path, "xb") as output:
                output.write(source.read())

    input_hashes = {}
    for name in INPUTS:
        path = os.path.join(root, *name.split("/"))
        with open(path, "rb") as source:
            input_hashes[name] = hashlib.sha256(source.read()).hexdigest()
    return {
        "commit": commit,
        "source_root": root,
        "archive_sha256": hashlib.sha256(archive).hexdigest(),
        "input_hashes": input_hashes,
    }


CONTROL_DNS_FILES = {
    "prepare.py": "346e4f5cb4065f29564adb0b1c25be94965e2e2d938b6b8d8c10cd6f2b8f35b6",
    "runner.py": "2b48aaa57ce3e5d544b47a03ecbac83c8107e84465bd6b10a2cd496961401323",
    "test_source.py": "1e2a29470b72fe03df154d3ec38a836048904ad10ff192b5191afe555262bdb9",
    "graph.py": "ee39f89728a223d2513d76ac6766a13ecb046609e218b0e833dc09c1c4afcb29",
    "execution/ci.py": "2396248e89c49fe7f177291f8d49b968cbf06222e7bf60bdd4c41bb90d30ae5f",
    "execution/verify.sh": "2a54ae14a3d5c4945cce619039c8a734cb6ce9dc0eba84da871ead0a590f2722",
    "tests/publication_tests.rs": "8c77b1a4caa6f910631fd7645353400673f6834fd2a07454adafaacece7b765a",
}


def historical_archive(repo, name):
    version = "0.12.0" if name == "simple-dns" else "1.3.0"
    return Path(repo) / "target/native-graph-control-archives" / f"{name}-{version}" / f"{name}.crate"


def historical_inputs(repo, role):
    """Check before either materialization runs its own pinned archive validators."""
    from . import backend_sources
    pins = {name: backend_sources.archive(name, "old") for name in ("iroh", "noq", "noq-proto")}
    pins["simple-dns"] = "2b6f884fa9a8d48101774bfbd3aeb81e968dd22cffd19a372da69f183db22c1a"
    if role == "approved_route":
        pins["iroh-dns"] = "80276761b56e904e26ea71d0863beef0bb8d5ab6b639cbd1338e4b615209e3a1"
    elif role != "baseline":
        raise ValueError("unexpected historical role")
    for name, digest in pins.items():
        path = historical_archive(repo, name)
        limit = 16 if name == "iroh-dns" else 2
        if (path.resolve() != path or not path.is_file() or path.stat().st_size > limit * 1024 * 1024
                or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise ValueError("historical archive identity mismatch: " + name)
    return pins


_PUBLICATION = ".github/scripts/p2p/discovery/mainline/ci/publication"
_SIMPLE = ".github/scripts/p2p/discovery/simple_dns"
_GRAPH_PREPARE = ".github/probes/native-graph/prepare.py"
_GRAPH_DIGEST = "dc28f10a110816637da2773319c68e11fbf517babb67bdf1983052a31d091622"
_CANDIDATE_DNS_FILES = {
    **CONTROL_DNS_FILES,
    "prepare.py": "42f3c939fb9468d015ad552dd36e5ba17f1c427b4f899001ace778d802a47fae",
    "test_source.py": "2fa08a613b5e8f7ed4246cc59dd3be31677d0e6a0fbfdb688930757b07400ba9",
    "graph.py": "5ef53717a99138d2a1bdd5a800bb3c1556c8c8665652bbcabba1d9d11ed8b72d",
    "execution/verify.sh": "adea0df0602eb742a427d84b63194a9b52f551d8ea3cd5052473931c51e17d8d",
}
_SIMPLE_FILES = {
    "prepare.py": "831e8ac070fe065be3175d5d797acdbc94243e5cd7ae9a31e9ce648527aeb1c4",
    "checks.py": "994bf000fc8b15279d4c5a05d39dfd43ce34ae0a76fe3bff3582bb483e016292",
}
_DNS_RECIPES = {
    ("simple-dns", "old"): (BASE, _SIMPLE, _SIMPLE_FILES, "0.12.0"),
    ("simple-dns", "new"): (None, _SIMPLE, {**_SIMPLE_FILES,
        "prepare.py": "6b6d102efcb8a636a3c1565b12a63ec6892906944be0cc977885b786c8337181"}, "0.13.1"),
    ("iroh-dns", "old"): (APPROVED_LOCK_REVISION, _PUBLICATION, CONTROL_DNS_FILES, "1.3.0"),
    ("iroh-dns", "new"): (None, _PUBLICATION, _CANDIDATE_DNS_FILES, "1.7.0"),
}
_DNS_CANDIDATE_ARCHIVES = {
    "simple-dns": ("target/p2p/simple-dns-archive/simple-dns.crate",
                   "8aea2b78df6bbe38fb98d2c8140ada65fb63a314246a0c38626140dd21c69ff7"),
    "iroh-dns": ("target/native-graph-archives/iroh-dns-1.7.0.crate",
                 "1659d8230cca099eab268c83c681249f7c7d982574c4c8dbc8745ef02c9f858a"),
}


def _dns_recipe_bytes(repo, revision, relative, expected):
    import subprocess
    if revision is None:
        path = repo / relative
        if path.resolve() != path or not path.is_file():
            raise ValueError("linked or missing DNS recipe input")
        raw = path.read_bytes()
    else:
        raw = subprocess.check_output(["git", "show", revision + ":" + relative], cwd=repo)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("DNS recipe input digest mismatch: " + relative)
    return raw


def dns_binding(name, side):
    """Replay verified archive transforms, independent of the prepared roots and receipts."""
    from types import ModuleType
    repo = Path(__file__).resolve().parents[5]
    revision, directory, pins, version = _DNS_RECIPES[name, side]
    sources = {filename: _dns_recipe_bytes(repo, revision, directory + "/" + filename, digest)
               for filename, digest in pins.items()}
    recipe = dict(pins)
    if name == "iroh-dns":
        # Both publication preparations use the candidate graph wrapper.
        _dns_recipe_bytes(repo, None, _GRAPH_PREPARE, _GRAPH_DIGEST)
        recipe[_GRAPH_PREPARE] = _GRAPH_DIGEST
    if side == "old":
        archive = historical_archive(repo, name)
        digest = historical_inputs(repo, "approved_route")[name]
    else:
        relative, digest = _DNS_CANDIDATE_ARCHIVES[name]
        archive = repo / relative
    if archive.resolve() != archive or not archive.is_file():
        raise ValueError("linked or missing DNS archive: " + name)
    # Load only the exact verified bytes, never cached bytecode or a receipt-selected path.
    module = ModuleType("_verified_dns_recipe")
    module.__file__ = str(repo / directory / "prepare.py")
    exec(compile(sources["prepare.py"], module.__file__, "exec", dont_inherit=True), module.__dict__)
    if module.ARCHIVE_SHA256 != digest or module.PACKAGE != name + "-" + version:
        raise ValueError("DNS archive pin differs from verified recipe: " + name)
    original = module.archive_files(archive)
    changed = module.transform(original)  # simple-dns also checks its inverse here
    if name == "iroh-dns":
        module.reverse(original, changed)
    files = {**original, **changed}
    inventory = {path: hashlib.sha256(data).hexdigest() for path, data in files.items()}

    def commitment(values):
        return hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    return {"identity": "prepared", "package": name, "version": version,
            "archive_sha256": digest, "manifest_sha256": inventory["Cargo.toml"],
            "tree_sha256": commitment(inventory), "recipe_sha256": commitment(recipe)}


def prepare_control(repo, archives, destination, prepare_module, run):
    """Materialize only the approved publication recipe; never import the checkout's DNS code."""
    directory = destination.parent / "control-publication"
    directory.mkdir()
    for name, digest in CONTROL_DNS_FILES.items():
        spec = APPROVED_LOCK_REVISION + ":.github/scripts/p2p/discovery/mainline/ci/publication/" + name
        raw = run(["git", "show", spec])
        if not isinstance(raw, bytes) or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("control DNS recipe mismatch: " + name)
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(raw)
    control = dict(archives, dns=historical_archive(repo, "iroh-dns"))
    return prepare_module.prepare_all(control, destination, control_dns=directory / "prepare.py")


def prepare_sources(repo, root, run):
    """Prepare six fixed source archives using the supplied command runner."""
    repo = Path(repo)
    root = Path(root)
    (root / "target").mkdir(parents=True, exist_ok=True)
    (root / "target" / "p2p").mkdir(parents=True, exist_ok=True)
    scripts = root / ".github" / "scripts"
    commands = (
        [
            sys.executable,
            "-I",
            str(scripts / "backend" / "prepare.py"),
            "--noq-archive",
            str(historical_archive(repo, "noq-proto")),
            "--iroh-archive",
            str(historical_archive(repo, "iroh")),
            "--runtime-archive",
            str(historical_archive(repo, "noq")),
            "--lock",
            str(root / ".github/probes/iroh-paths/Cargo.lock"),
            "--destination",
            str(root / "target/backend"),
        ],
        [
            sys.executable,
            "-I",
            str(scripts / "p2p" / "prepare.py"),
            "--archive",
            str(repo / "target/p2p/relay-archive/relay.crate"),
            "--destination",
            str(root / "target/p2p/relay"),
            "--swarm-archive",
            str(repo / "target/p2p/swarm-archive/swarm.crate"),
            "--swarm-destination",
            str(root / "target/p2p/swarm"),
        ],
        [
            sys.executable,
            "-I",
            str(scripts / "p2p/discovery/simple_dns/prepare.py"),
            "prepare",
            "--archive",
            str(historical_archive(repo, "simple-dns")),
            "--destination",
            str(root / "target/p2p/simple-dns"),
        ],
        [
            sys.executable,
            "-I",
            str(scripts / "p2p/discovery/dns/prepare.py"),
            "prepare",
            "--archive",
            str(repo / "target/p2p/dns-archive/dns.crate"),
            "--destination",
            str(root / "target/p2p/dns"),
        ],
        [
            sys.executable,
            "-I",
            str(scripts / "p2p/discovery/resolver/prepare.py"),
            "--archive",
            str(repo / "target/p2p/resolver-archive/resolver.crate"),
            "--destination",
            str(root / "target/p2p/resolver"),
        ],
        [
            sys.executable,
            "-I",
            str(scripts / "p2p/discovery/kad/kad.py"),
            "prepare",
            "--archive",
            str(repo / "target/p2p/kad-archive/kad.crate"),
            "--destination",
            str(root / "target/p2p/kad"),
        ],
    )
    for command in commands:
        run(command)


def apply_route(root):
    """Apply the isolated adapter route and return manifest hashes."""
    root = Path(root)
    manifests = (root / "Cargo.toml", root / "crates" / "shaar" / "Cargo.toml")
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in manifests}
    cargo = manifests[0]
    text = cargo.read_text(encoding="utf-8")
    parsed = tomllib.loads(text)
    workspace = parsed.get("workspace", {})
    if "exclude" in workspace:
        raise ValueError("baseline workspace already has exclusions")
    if text.count("[workspace]\n") != 1:
        raise ValueError("expected unique workspace section")
    text = text.replace(
        "[workspace]\n",
        '[workspace]\nexclude = ["target/native-graph/adapter/iroh-mainline-address-lookup"]\n',
        1,
    )
    if tomllib.loads(text).get("workspace", {}).get("exclude") != [
        "target/native-graph/adapter/iroh-mainline-address-lookup"
    ]:
        raise ValueError("failed to set exact workspace exclusion")
    patches = (
        'n0-future = { path = "target/native-graph/n0-future-0.3.2", version = "=0.3.2" }',
        'n0-mainline = { path = "target/native-graph/n0-mainline-0.7.0", version = "=0.7.0" }',
        'serde_bencode = { path = "target/native-graph/serde_bencode-0.2.4", version = "=0.2.4" }',
        'iroh-dns = { path = "target/native-graph/iroh-dns-1.3.0", version = "=1.3.0" }',
    )
    if any(line in text for line in patches):
        raise ValueError("native graph patch already present")
    if "[patch.crates-io]" not in text:
        raise ValueError("root crates.io patch section missing")
    cargo.write_text(text.rstrip() + "\n" + "\n".join(patches) + "\n", encoding="utf-8")
    sdk = manifests[1]
    sdk_text = sdk.read_text(encoding="utf-8")
    original = 'iroh-dns = "=1.3.0"'
    replacement = original + '\niroh-mainline-address-lookup = { path = "../../target/native-graph/adapter/iroh-mainline-address-lookup", version = "=0.6.1" }\nn0-mainline = { version = "=0.7.0" }'
    if sdk_text.count(original) != 1:
        raise ValueError("expected unique SDK iroh-dns pin")
    sdk.write_text(sdk_text.replace(original, replacement, 1), encoding="utf-8")
    after = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in manifests}
    return {"before": before, "after": after}



def validate_wrapper_records(proof, wrapper):
    """Validate the five fixed compiler-wrapper probe receipts and artifacts."""
    records = wrapper.get("records") if isinstance(wrapper, dict) else None
    if not isinstance(records, list) or len(records) != 5:
        raise ValueError("wrapper must contain exactly five records")
    if not isinstance(proof, dict) or not isinstance(records[0].get("cwd"), str):
        raise ValueError("wrapper command cwd missing")
    root = Path(records[0]["cwd"])
    if not root.is_absolute():
        raise ValueError("wrapper cwd not absolute")
    evidence = root / "target" / "native-graph-evidence" / "compiler-wrapper"
    compiler = wrapper.get("compiler")
    version = wrapper.get("version")
    compile_argv = wrapper.get("test_argv")
    if not isinstance(compile_argv, list) or not compile_argv:
        raise ValueError("wrapper test compile argv missing")
    test_exe = compile_argv[-1]
    source = evidence / "wrapper.rs"
    expected_test = [compiler, "--edition=2024", "--test", str(source), "-o", test_exe]
    if compile_argv != expected_test:
        raise ValueError("wrapper test compile argv mismatch")
    if Path(test_exe).parent != evidence or Path(test_exe).name not in ("capture-tests", "capture-tests.exe"):
        raise ValueError("wrapper test executable path mismatch")
    expected = [
        ["rustup", "which", "rustc"],
        [compiler, "-vV"],
        wrapper.get("recipe"),
        compile_argv,
        [test_exe, "--test-threads=1"],
    ]
    artifacts = proof.get("artifacts")
    if not isinstance(artifacts, dict):
        raise ValueError("proof artifacts missing")
    expected_cwd = str(root)
    for index, (record, argv) in enumerate(zip(records, expected)):
        if not isinstance(record, dict) or record.get("argv") != argv or record.get("exit_code") != 0:
            raise ValueError("wrapper command record mismatch")
        if record.get("cwd") != expected_cwd:
            raise ValueError("wrapper record cwd mismatch")
        graph_module._wrapper_record_streams(record, artifacts, index, version, compiler)
    source_path = Path(wrapper.get("source_path", ""))
    if not source_path.is_absolute() or source_path != evidence / "wrapper.rs":
        raise ValueError("wrapper source path mismatch")
    return None


def native_wrapper_source():
    """Return the pinned, dependency-free Rust compiler capture wrapper."""
    import wrapper_source
    return wrapper_source.native_wrapper_source()


def collect_output_aliases(collected, build_stdout, packages, context, manifest, capture_dir):
    from cargo_aliases import collect_output_aliases as collect
    return collect(collected, build_stdout, packages, context, manifest, capture_dir)


def validate_externs(pending, unit_by_output, packages, nodes):
    """Bind rustc --extern edges to Cargo metadata and captured output owners."""
    package_index = {p.get('id'): p for p in packages}
    node_index = nodes
    units = {}
    edges = {}
    for raw, package, row, normalized in pending:
        unit_id = id(normalized)
        units[unit_id] = normalized
        aliases = set()
        args = raw.get("args")
        if not isinstance(args, list):
            raise ValueError("invalid raw compiler arguments")
        externs = []
        intrinsics = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--extern":
                i += 1
                if i >= len(args):
                    raise ValueError("missing --extern value")
                value = args[i]
            elif arg.startswith("--extern="):
                value = arg[len("--extern="):]
            else:
                i += 1
                continue
            if "=" not in value:
                if (value != "proc_macro" or value in aliases or
                        row.get("kind") != ["proc-macro"] or
                        row.get("crate_types") != ["proc-macro"] or
                        normalized.get("context") != "host"):
                    raise ValueError("invalid --extern intrinsic or compilation context")
                declared = any(
                    (d.get("rename") or d.get("name", "")).replace("-", "_") == value
                    for d in package.get("dependencies", []))
                resolved = any(
                    d.get("name", "").replace("-", "_") == value
                    for d in node_index.get(package.get("id"), {}).get("deps", []))
                if declared or resolved:
                    raise ValueError("--extern intrinsic shadows a Cargo dependency")
                aliases.add(value)
                intrinsics.append(value)
                i += 1
                continue
            alias, path = value.split("=", 1)
            owner = unit_by_output.get(path)
            if not alias or alias in aliases or owner is None:
                raise ValueError("--extern alias is duplicate or path has no captured owner")
            aliases.add(alias)
            owner_unit, target, owner_row = owner
            deps = [d for d in node_index.get(package.get("id"), {}).get("deps", [])
                    if d.get("pkg") == target.get("id") and
                    d.get("name", "").replace("-", "_") == alias]
            if len(deps) != 1:
                raise ValueError("--extern owner has ambiguous or missing Cargo dependency for this alias")
            dep = deps[0]
            expected_kind = "build" if "custom-build" in row.get("kind", []) else "normal"
            matching_kinds = [k for k in dep.get("dep_kinds", [])
                              if (k.get("kind") or "normal") == expected_kind]
            if not matching_kinds:
                raise ValueError("--extern dependency kind conflicts with compiler target")
            if dep.get("name", "").replace("-", "_") != alias:
                raise ValueError("--extern alias conflicts with dependency package name")
            expected_context = "host" if "proc-macro" in owner_row.get("kind", []) else normalized.get("context")
            if owner_unit.get("context") != expected_context:
                raise ValueError("--extern owner has conflicting compilation context")
            declarations = [d for d in package.get("dependencies", [])
                            if d.get("name") == target.get("name") and
                            (d.get("rename") or d.get("name", "")).replace("-", "_") == alias and
                            (d.get("kind") or "normal") == expected_kind and
                            any(d.get("target") == k.get("target") for k in matching_kinds)]
            if not declarations:
                raise ValueError("--extern alias absent from Cargo metadata")
            kinds = sorted({k.get("kind") or "normal" for k in dep.get("dep_kinds", [])})
            externs.append({"alias": alias,
                            "unit": {key: owner[0][key] for key in
                                     ("package", "target", "kind", "crate_types", "context", "triple", "features")},
                            "kind": kinds})
            edges.setdefault(unit_id, []).append((alias, kinds, id(owner_unit), externs[-1]))
            i += 1
        normalized["intrinsics"] = sorted(intrinsics)
        normalized["dependencies"] = sorted(externs, key=lambda x: json.dumps(x, sort_keys=True))

    state = {}
    stack = []
    for root in sorted(units):
        if state.get(root) == 2:
            continue
        stack.append((root, False))
        while stack:
            current, exiting = stack.pop()
            if exiting:
                ordered_edges = sorted(edges.get(current, []), key=lambda e: (e[0], json.dumps(e[1], sort_keys=True)))
                for alias, kinds, owner_id, dep in ordered_edges:
                    dep["unit"]["sha256"] = units[owner_id]["sha256"]
                base = {key: value for key, value in units[current].items() if key not in ("dependencies", "sha256")}
                canonical = {"unit": base, "dependencies": [
                    {"alias": alias, "kind": kinds, "unit": units[owner_id]["sha256"]}
                    for alias, kinds, owner_id, _ in ordered_edges]}
                payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                units[current]["sha256"] = hashlib.sha256(payload).hexdigest()
                state[current] = 2
                continue
            if state.get(current) == 2:
                continue
            if state.get(current) == 1:
                raise ValueError("cycle in captured unit dependencies")
            state[current] = 1
            stack.append((current, True))
            for _, _, owner_id, _ in reversed(sorted(edges.get(current, []), key=lambda e: (e[0], json.dumps(e[1], sort_keys=True)))):
                if state.get(owner_id) == 1:
                    raise ValueError("cycle in captured unit dependencies")
                if state.get(owner_id) != 2:
                    stack.append((owner_id, False))
