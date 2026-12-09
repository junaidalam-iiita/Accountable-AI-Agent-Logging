"""Paired per-call differences for the like-for-like gateway comparison: WDAL-Ed against the Rekor-v1-style gateway, HC-BLS against
WDAL-Ed, at 0 and 50 ms round trip, and the saving of a per-executor log
(WDAL-Ed with a co-located log server) against a remote log at 50 ms.
Same statistics as scripts/significance.py.

usage: python3 scripts/significance_ed.py results/gateway_ed results/significance_ed.json
"""
import json
import statistics
import sys

sys.path.insert(0, "scripts")
from scipy.stats import mannwhitneyu, rankdata, wilcoxon  # noqa: E402
import random  # noqa: E402


def boot_ci(diff, reps=10000, seed=1):
    rng = random.Random(seed)
    n = len(diff)
    meds = sorted(statistics.median(rng.choices(diff, k=n)) for _ in range(reps))
    return [meds[int(0.025 * reps)], meds[int(0.975 * reps) - 1]]


def rank_biserial(diff):
    d = [x for x in diff if x != 0]
    r = rankdata([abs(x) for x in d])
    pos = sum(ri for ri, x in zip(r, d) if x > 0); neg = sum(ri for ri, x in zip(r, d) if x < 0)
    return (pos - neg) / (pos + neg)


d = sys.argv[1]
S = {k: json.load(open(f"{d}/{k}.json"))["samples_call_ms"] for k in
     ("plain", "bls_rtt0", "ed_rtt0", "rekor_rtt0", "bls_rtt50", "ed_rtt50", "rekor_rtt50")}
out = {"medians": {k: statistics.median(v) for k, v in S.items()}}
for a, b in (("bls_rtt0", "rekor_rtt0"), ("bls_rtt50", "rekor_rtt50"), ("ed_rtt0", "rekor_rtt0"), ("ed_rtt50", "rekor_rtt50"), ("bls_rtt0", "ed_rtt0"),
             ("bls_rtt50", "ed_rtt50"), ("ed_rtt50", "ed_rtt0")):
    x, y = S[a], S[b]
    n = min(len(x), len(y))
    diff = [x[i] - y[i] for i in range(n)]
    out[f"{a}_vs_{b}"] = {"n": n, "median_paired_diff_ms": statistics.median(diff),
                          "ci95_ms": boot_ci(diff), "wilcoxon_p": float(wilcoxon(x[:n], y[:n]).pvalue),
                          "mannwhitney_p": float(mannwhitneyu(x, y, alternative="two-sided").pvalue),
                          "rank_biserial": rank_biserial(diff)}
json.dump(out, open(sys.argv[2], "w"), indent=1)
print(json.dumps(out, indent=1))
