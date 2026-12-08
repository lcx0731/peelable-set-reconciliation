import json
import subprocess

from peelset import Sketch, reconcile
from peelset.demo import example_sets


def test_installed_demo_exports_reproducible_example_and_figure(tmp_path):
    result = subprocess.run(["peelset-audit", "--output", str(tmp_path)], check=True, capture_output=True, text=True)
    report = json.loads(result.stdout)
    assert report["validation"]["exact_hypergraph_comparisons"] == 288
    assert report["example"]["serialized_bytes"] == 3140
    sender, receiver = example_sets()
    assert reconcile(Sketch.read(tmp_path/"example.iblt"), receiver).target == tuple(sorted(sender))
    metrics = json.loads((tmp_path/"metrics.json").read_text())
    assert metrics["tampered_commitment_status"] == "commitment-mismatch"
    assert (tmp_path/"reconciliation_audit.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert set(p.name for p in tmp_path.iterdir()) == {"metrics.json", "example.iblt", "reconciliation_audit.png"}
