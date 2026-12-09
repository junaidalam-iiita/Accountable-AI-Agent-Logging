"""Significance of the per-call time differences between systems.

The gateway experiment replays the same calls through each system, so the
executed calls are paired by position. We report, per pair of systems, the
median of the per-call differences, a two-sided Wilcoxon signed-rank test on
the paired differences, and a two-sided Mann-Whitney U test on the two
samples (which ignores the pairing and is the more conservative of the two).
Effect sizes: a 95% bootstrap confidence interval of the
median paired difference (10,000 resamples of the pairs, fixed seed) and the
matched-pairs rank-biserial correlation of the signed-rank test.

usage: python3 scripts/significance.py results/gateway results/significance.json   (from the repository root)
"""
import json
import statistics
import sys

import random

from scipy.stats import mannwhitneyu, rankdata, wilcoxon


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
S = {k: json.load(open(f"{d}/{f}.json"))["samples_call_ms"] for k, f in
     (("wdal", "wdal_rtt0"), ("rekor", "tlog_rekor_rtt0"), ("staticct", "tlog_staticct_rtt0"),
      ("wdal50", "wdal_rtt50"), ("rekor50", "tlog_rekor_rtt50"))}
out = {}
for a, b in (("wdal", "rekor"), ("staticct", "wdal"), ("wdal50", "rekor50")):
    x, y = S[a], S[b]
    n = min(len(x), len(y))
    diff = [x[i] - y[i] for i in range(n)]
    out[f"{a}_vs_{b}"] = {"n": n, "median_a": statistics.median(x), "median_b": statistics.median(y),
                          "median_paired_diff_ms": statistics.median(diff),
                          "median_paired_diff_ci95_ms": boot_ci(diff),
                          "rank_biserial": rank_biserial(diff),
                          "wilcoxon_p": float(wilcoxon(x[:n], y[:n]).pvalue),
                          "mannwhitney_p": float(mannwhitneyu(x, y, alternative="two-sided").pvalue)}
json.dump(out, open(sys.argv[2], "w"), indent=1)
print(json.dumps(out, indent=1))
