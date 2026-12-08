"""Deterministic synthetic set synchronization; no network or external datasets."""

import argparse
from dataclasses import replace
import json
import math
from pathlib import Path
import random

from .core import Config, Sketch, reconcile
from .reference import peelable_oracle


def require(condition, message):
    if not condition:
        raise ArithmeticError(message)


def wilson(successes, n):
    z, p = 1.959963984540054, successes/n
    denominator = 1+z*z/n
    center = (p+z*z/(2*n))/denominator
    half = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/denominator
    return [max(0, center-half), min(1, center+half)]


def example_sets():
    common = set(range(4000))
    return common | set(range(10_000, 10_020)), common | set(range(20_000, 20_020))


def run(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    sender, receiver = example_sets()
    config = Config(32)
    sketch = Sketch.build(sender, config)
    sketch.write(output / "example.iblt")
    restored = Sketch.read(output / "example.iblt")
    require(restored == sketch, "binary round trip differs")
    result = reconcile(restored, receiver)
    require(result.success and set(result.target) == sender, "example reconciliation failed")
    require(set(result.added) == sender-receiver and set(result.removed) == receiver-sender, "signed difference differs from exact sets")

    # A width-one table cannot peel two keys sharing all three cells.
    blocked = reconcile(Sketch.build([1, 2], Config(1)), [])
    require(not blocked.success and blocked.target is None and blocked.residual_cells == 3, "collision core was falsely accepted")
    retry = reconcile(Sketch.build([1, 2], Config(16)), [])
    require(retry.success and retry.target == (1, 2), "larger retry failed")
    # Matching cells alone are not permission to accept an unrelated commitment.
    corrupt_digest = bytes([sketch.digest[0]^1]) + sketch.digest[1:]
    tampered = reconcile(replace(sketch, digest=corrupt_digest), receiver)
    require(tampered.status == "commitment-mismatch" and tampered.target is None, "altered commitment accepted")

    rng = random.Random(20261208)
    common = set(range(200))
    cases = []
    for _ in range(32):
        difference = rng.sample(range(10_000, 1_000_000_000), 60)
        cases.append((common | set(difference[:30]), common | set(difference[30:]), rng.getrandbits(128).to_bytes(16, "big")))
    loads, oracle_checks = [], 0
    for width in (12, 16, 20, 24, 28, 32, 40, 48, 64):
        outcomes = []
        for trial, (a, b, seed) in enumerate(cases):
            cfg = Config(width, seed)
            trial_result = reconcile(Sketch.build(a, cfg), b)
            can_peel, core_edges = peelable_oracle(a, b, cfg)
            require(trial_result.success == can_peel, "fingerprint decoder and exact hypergraph disagree")
            if trial_result.success:
                require(set(trial_result.target) == a and set(trial_result.added) == a-b and set(trial_result.removed) == b-a, "successful result is incorrect")
            else:
                require(trial_result.target is None and not trial_result.added and not trial_result.removed, "failure exposed a partial update")
            outcomes.append({"trial": trial, "success": trial_result.success, "status": trial_result.status,
                             "peeled_keys": trial_result.peeled_keys, "residual_cells": trial_result.residual_cells,
                             "oracle_remaining_keys": core_edges})
            oracle_checks += 1
        count = sum(row["success"] for row in outcomes)
        loads.append({"width": width, "cells": 3*width, "difference_keys": 60,
                      "cells_per_difference_key": 3*width/60, "trials": len(cases), "successes": count,
                      "success_rate": count/len(cases), "wilson_95_interval": wilson(count, len(cases)),
                      "outcomes": outcomes})
    byte_rows = []
    for common_size in (0, 50, 200, 1000, 4000):
        a = set(range(common_size)) | set(range(10_000, 10_020))
        b = set(range(common_size)) | set(range(20_000, 20_020))
        message = Sketch.build(a, config)
        recovered = reconcile(message, b)
        require(recovered.success and set(recovered.target) == a, "fixed-difference payload example failed")
        byte_rows.append({"common_keys": common_size, "sender_keys": len(a),
                          "iblt_bytes": len(message.to_bytes()), "raw_sorted_uint64_bytes": 8*len(a)})
    report = {"data": "Deterministic uint64 sets and seeded synthetic set/seed trials; no private or external data",
              "example": {"sender_count": len(sender), "receiver_count": len(receiver), "difference_keys": 40,
                          "cells": 3*config.width, "serialized_bytes": len(sketch.to_bytes()),
                          "raw_sorted_uint64_bytes": 8*len(sender), "status": result.status,
                          "added": list(result.added), "removed": list(result.removed),
                          "sender_commitment_sha256": sketch.digest.hex()},
              "blocked_case": {"sender": [1, 2], "receiver": [], "width": 1, "status": blocked.status,
                               "residual_cells": blocked.residual_cells, "retry_width": 16, "retry_status": retry.status},
              "tampered_commitment_status": tampered.status,
              "load_experiment": {"seed": 20261208, "common_keys": 200, "added_keys": 30, "removed_keys": 30,
                                  "rows": loads, "interval_scope": "Pointwise approximate Wilson intervals under independent random trial models; widths share trials; no simultaneous or adversarial guarantee"},
              "payload_experiment": byte_rows,
              "validation": {"exact_hypergraph_comparisons": oracle_checks, "all_successes_match_exact_sets": True,
                             "failed_runs_expose_no_partial_update": True, "portable_example_round_trip": True}}
    (output / "metrics.json").write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False)+"\n", encoding="utf-8")
    plot(report, output)
    return report


def plot(report, output):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.4), constrained_layout=True)
    blue, orange = "#21618c", "#c65d22"
    ax = axes[0]
    rows = report["load_experiment"]["rows"]
    rate = [r["success_rate"] for r in rows]
    errors = [[r["success_rate"]-r["wilson_95_interval"][0] for r in rows], [r["wilson_95_interval"][1]-r["success_rate"] for r in rows]]
    ax.errorbar([r["cells_per_difference_key"] for r in rows], rate, yerr=errors, fmt="o-", color=blue, capsize=3)
    ax.set(xlabel="Cells / symmetric-difference keys", ylabel="Verified recovery fraction", ylim=(-0.05, 1.05), title="32 seeded trials per table size")
    ax.text(0.03, 0.95, "Pointwise 95% Wilson intervals", transform=ax.transAxes, va="top", fontsize=8)
    ax = axes[1]
    ax.plot([r["cells_per_difference_key"] for r in rows], [sum(t["oracle_remaining_keys"] for t in r["outcomes"])/r["trials"] for r in rows], "o-", color=orange)
    ax.set(xlabel="Cells / symmetric-difference keys", ylabel="Mean unresolved difference keys", title="Known-set oracle measures the residual core")
    ax = axes[2]
    rows = report["payload_experiment"]
    sizes = [r["sender_keys"] for r in rows]
    ax.loglog(sizes, [r["raw_sorted_uint64_bytes"] for r in rows], "o-", color=orange, label="Raw full-set uint64 bytes")
    ax.loglog(sizes, [r["iblt_bytes"] for r in rows], "o-", color=blue, label="Serialized IBLT + header")
    ax.set(xlabel="Sender set size (40 difference keys fixed)", ylabel="Bytes", title="Small difference, growing common set")
    ax.legend(fontsize=8)
    fig.suptitle("Peelable set reconciliation | recovery can fail; accepted results are checked", fontsize=14)
    fig.savefig(output / "reconciliation_audit.png", dpi=160)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("results"))
    args = parser.parse_args()
    report = run(args.output)
    print(json.dumps({"example": report["example"], "successes_by_width": {str(r["width"]): r["successes"] for r in report["load_experiment"]["rows"]},
                      "validation": report["validation"], "output": str(args.output)}, indent=2))


if __name__ == "__main__":
    main()
