"""The dependency proof jobs beside checks: no lost step, gate, preparation or receipt."""

import importlib.util
from pathlib import Path
import re
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[4]
SPEC = importlib.util.spec_from_file_location("proofs_full_scope", Path(__file__).resolve().parents[1] / "test_full_scope.py")
SCOPE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SCOPE)


def text(path):
    return (ROOT / path).read_text(encoding="utf-8")


CI = text(".github/workflows/ci.yml")
ACTIONS = {name: text(f".github/actions/{name}/action.yml")
           for name in ("wire-proofs", "archive-proofs", "lifecycle-diagnostics", "native-graph-proof")}
P08 = "inputs.p08_graph == 'true'"
# Step title to (owner, whether it needs prepared sources); None marks the manual P08 graph.
WIRE = {
    "Verify real-carrier observer source contracts": ("carrier_frames", True),
    "Verify real-carrier strict and allow-all bootstrap frames": ("carrier_frames", True),
    "Verify relay operation units, wire cases and isolated counterfactuals": ("relay", True),
    "Verify Carrier protocol barrier and isolated guard counterfactual": ("carrier", True),
}
WIRE_RECEIPTS = {
    "Preserve real-carrier bootstrap frame receipts": "carrier_frames",
    "Preserve carrier observer source receipts": "carrier_frames",
    "Preserve Carrier protocol proof receipts": "carrier",
    "Preserve owned relay revocation proof receipts": "relay",
}
ARCHIVE = {
    "Verify supplied timestamp encoder against archive graph": ("publication", False),
    "Verify mainline lifecycle archive against planned revision": ("mainline", False),
    "Verify detached SDK consumer": ("sdk", True),
    "Verify resolver locking with archive features and genuine counterfactuals": ("resolver", True),
    "Verify zero-capacity cache contracts and isolated counterfactuals": ("resolver", True),
    "Verify resolver locking with product identities and host feature unions": ("resolver", True),
    "Verify no-cache contracts with the unchanged product feature union": ("resolver", True),
    "Verify owned DNS foundation and its single product graph edge": ("dns", True),
    "Verify private DNS wire input envelopes": ("dns", True),
    "Verify strict discovery address scope and complete grammar": ("discovery", True),
    "Verify owned destination role ledger boundaries": ("discovery", True),
    "Verify guarded DNS transport root pinning": ("discovery", True),
    "Verify carrier role-integration wiring": ("discovery", True),
    "Verify Kademlia internal retention with the unchanged archive lock": ("kad", True),
    "Verify DNS expansion with the unchanged archive lock": ("dns", True),
    "Verify ingress ownership and budget boundaries": ("backend", False),
    "Verify Noq fatal driver exit and cancellation": ("backend", True),
    "Verify identical driver fixture with product dependency identities": ("backend", True),
    "Verify native path retention against the reviewed protocol archive lock": ("backend", True),
    "Resolve reviewed P08 candidate graph and verify relay expiry boundary": (None, True),
}
ARCHIVE_RECEIPTS = {
    "Preserve supplied timestamp encoder evidence": "publication",
    "Preserve mainline lifecycle evidence": "mainline",
    "Preserve owned DNS foundation proof receipts": ("dns", "discovery"),
    "Preserve resolver locking and cache proof receipts": "resolver",
    "Preserve Noq driver proof receipts": "backend",
    "Preserve reviewed P08 candidate lock and provenance": None,
}
JOBS = {
    "proofs_wire": ("wire-proofs", "proofs-wire", ("relay", "carrier", "carrier_frames"), "", WIRE, WIRE_RECEIPTS,
                    "fromJSON(inputs.selection).prepare"),
    "proofs_archive": ("archive-proofs", "proofs-archive",
                       ("publication", "mainline", "sdk", "resolver", "dns", "discovery", "kad", "backend"),
                       "          p08_graph: ${{ github.event_name == 'workflow_dispatch' && inputs.p08_graph }}\n",
                       ARCHIVE, ARCHIVE_RECEIPTS,
                       "fromJSON(inputs.selection).prepare && ("
                       + " || ".join("fromJSON(inputs.selection)." + key
                                     for key in ("sdk", "resolver", "dns", "discovery", "kad", "backend")) + ")"),
}
# A step that also needs the fixture of an earlier step.
FIXTURE = {"Verify no-cache contracts with the unchanged product feature union":
           " && steps.resolver_product.outputs.fixture == 'true'"}
READY = " && !cancelled() && steps.python.outcome == 'success' && steps.toolchain.outcome != 'failure'"


def selected(owner):
    return P08 if owner is None else "fromJSON(inputs.selection)." + owner


def job_text(name, action, keys, extra):
    gate = " || ".join("fromJSON(needs.plan.outputs.selection)." + key for key in keys)
    return (
        "    if: ${{ !(github.event_name == 'workflow_dispatch' && inputs.native_graph_resolve) && (" + gate + ") }}\n"
        "    needs: plan\n"
        f"    name: {name} (${{{{ matrix.os }}}})\n"
        "    strategy:\n      fail-fast: false\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n"
        "    runs-on: ${{ matrix.os }}\n"
        "    timeout-minutes: ${{ fromJSON(needs.plan.outputs.selection).full && (matrix.os == 'windows-latest' && 170 || 110)"
        " || matrix.os == 'windows-latest' && 120 || 90 }}\n"
        '    env:\n      RUSTUP_TOOLCHAIN: "1.99.1"\n'
        "      CI_TARGETS: ${{ needs.plan.outputs.targets }}\n"
        "      CI_PLAN_JSON: ${{ needs.plan.outputs.control_metadata }}\n"
        "    steps:\n"
        "      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5\n"
        "        with:\n          fetch-depth: 0\n          persist-credentials: false\n"
        f"      - uses: ./.github/actions/{action}\n"
        "        with:\n          selection: ${{ needs.plan.outputs.selection }}\n"
        "          system: ${{ matrix.os }}\n" + extra)


def check_proof_jobs(workflow, actions):
    for job, (action, name, keys, extra, proofs, receipts, prepare) in JOBS.items():
        body = re.split(r"(?m)^  (?=\w+:$)", workflow.split(f"\n  {job}:\n", 1)[1])[0]
        if body != job_text(name, action, keys, extra):
            raise AssertionError(job + ": job wiring differs")
        steps = actions[action].split("  steps:\n", 1)[1]
        SCOPE.check_step_conditions("\n  checks:\n" + textwrap.indent(steps, "  "))
        expected = {title: selected(owner) + READY
                    + (" && steps.prepare_sources.outcome != 'failure'" if sources else "") + FIXTURE.get(title, "")
                    for title, (owner, sources) in proofs.items()}
        for title, owner in receipts.items():
            if isinstance(owner, tuple):
                expected[title] = "always() && (" + " || ".join(map(selected, owner)) + ")"
            else:
                expected[title] = "always() && " + selected(owner)
        expected["Preserve source preparation diagnostics"] = (
            "always() && steps.prepare_sources.outcome != 'skipped' && steps.prepare_sources.outcome != ''")
        expected["Install Rust 1.99.1"] = None
        found = re.findall(r"(?m)^    - name: (.+)$", steps)
        if sorted(found) != sorted(expected) or any(title in workflow for title in (*proofs, *receipts)):
            raise AssertionError(action + ": each proof step lives once, in its action")
        for title, condition in expected.items():
            block = steps.split(f"    - name: {title}\n", 1)[1].split("\n    - ", 1)[0]
            if condition is not None and f"      if: {condition}\n" not in block + "\n":
                raise AssertionError(title + ": condition differs")
            if "      run:" in block and "      shell:" not in block:
                raise AssertionError(title + ": a composite run step needs a shell")
        wait = f"      id: prepare_sources\n      if: {prepare}{READY}\n"
        if wait not in steps or "continue-on-error:" in steps:
            raise AssertionError(action + ": preparation differs")
        if {owner for owner, _ in proofs.values() if owner} != set(keys):
            raise AssertionError(job + ": the job starts exactly for its own steps")
    every = (workflow + "".join(actions.values())).replace("inputs.system", "matrix.os")
    names = re.findall(r"(?m)^ +name: ([\w-]+-\$\{\{ matrix\.os \}\})$", every)
    if len(names) != len(set(names)):
        raise AssertionError("artifact names must stay unique")


class ProofJobTests(unittest.TestCase):
    def test_every_proof_keeps_its_job_gate_condition_and_receipt(self):
        check_proof_jobs(CI, ACTIONS)

    def assert_rejected(self, workflow, actions):
        self.assertNotEqual((workflow, actions), (CI, ACTIONS), "the mutation changed nothing")
        with self.assertRaises((AssertionError, IndexError)):
            check_proof_jobs(workflow, actions)

    def test_a_removed_or_weakened_proof_is_rejected(self):
        for _, (action, _, _, _, proofs, receipts, _) in JOBS.items():
            source = ACTIONS[action]
            mutations = [(f"    - name: {title}\n", "    - name: Other\n", 1) for title in (*proofs, *receipts)]
            mutations += [(old, new, -1) for old, new in (
                ("!cancelled()", "success()"), ("      id: prepare_sources\n", ""),
                (" && steps.prepare_sources.outcome != 'failure'", ""), ("      shell: bash\n      run:", "      run:"))]
            for old, new, count in mutations:
                with self.subTest(action=action, mutation=old):
                    self.assert_rejected(CI, {**ACTIONS, action: source.replace(old, new, count)})
        for old, new in (("selection).relay ||", "selection).rust ||"), ("  proofs_wire:\n", "  other:\n"),
                         ("      - uses: ./.github/actions/archive-proofs\n", "")):
            with self.subTest(workflow=old):
                self.assert_rejected(CI.replace(old, new, 1), ACTIONS)


if __name__ == "__main__":
    unittest.main()
