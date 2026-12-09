"""Cross-tenant metadata in a shared log, and per-tenant views (Sec. 7.3, 8.4).

Rebuilds the time line of replay_all (same placement rule) and reports, for
the auditor of each tenant, (a) the share of records in the epochs it audits
that belong to other tenants, and of the whole view, and (b) the download of
a per-tenant view against the shared view: in a per-tenant view the auditor
receives its own records in full, a 32-byte leaf hash for every other
record of the epochs it audits, and one 48-byte aggregate per tenant active
in each such epoch (the checkpoint commits to their list). Each action
contributes two records (statement and receipt).

(c) Residual timing leakage of per-tenant views: leaf positions still reveal,
per audited epoch, how many records other tenants logged. For every pair of
tenants (observer p, target q) we report the Pearson correlation, over the
epochs p audits, between that count and q's own count, which measures how
well p can follow q's activity over time. Padding every epoch to a fixed
size removes the leak; padding to the next power of two leaves only the
bucket. We report the storage overhead of both and the correlation left
after bucketing.
usage: python3 scripts/cross_tenant.py workloads/out/replay_all.json 60 results/replay_all_E60.json results/cross_tenant.json
"""
import json, sys, statistics
from collections import defaultdict
traces = json.load(open(sys.argv[1])); E = float(sys.argv[2])
_r = json.load(open(sys.argv[3])); RB = _r["log_record_bytes"] / _r["records"]
clock = defaultdict(float); per = defaultdict(lambda: defaultdict(int))
for t in traces:
    p = t["pipeline"]; start = clock[p]; dur = t.get("duration") or 0.0; steps = t["steps"]
    for j, st in enumerate(steps):
        at = start + dur * (j + 1) / (len(steps) + 1)
        per[int(at // E)][p] += 2 * len(st)
    clock[p] = start + dur
own_total = defaultdict(int); seen = defaultdict(int); tenant_view = defaultdict(float)
for e, d in per.items():
    s = sum(d.values())
    for p, n in d.items():
        own_total[p] += n; seen[p] += s
        tenant_view[p] += n * RB + (s - n) * 32 + len(d) * 48
allrec = sum(own_total.values())
epoch_share = {p: 1 - own_total[p] / seen[p] for p in own_total}
view_share = {p: 1 - own_total[p] / allrec for p in own_total}
# shared view of the audited epochs (records in full) against the per-tenant view
shared_epochs = {p: seen[p] * RB for p in own_total}
ratio = {p: tenant_view[p] / shared_epochs[p] for p in own_total}
q = lambda xs: statistics.quantiles(sorted(xs), n=4)
out = {"tenants": len(own_total), "records": allrec, "record_bytes": RB,
       "epoch_other_median": statistics.median(epoch_share.values()),
       "epoch_other_q": q(list(epoch_share.values())),
       "epoch_other_min": min(epoch_share.values()), "epoch_other_max": max(epoch_share.values()),
       "view_other_median": statistics.median(view_share.values()),
       "view_other_min": min(view_share.values()),
       "tenant_view_ratio_median": statistics.median(ratio.values()), "tenant_view_ratio_q": q(list(ratio.values())),
       "shared_epochs_mib_median": statistics.median(shared_epochs.values()) / 2**20,
       "tenant_view_mib_median": statistics.median(tenant_view.values()) / 2**20}

def corr(x, y):
    n = len(x)
    if n < 3: return None
    mx, my = sum(x) / n, sum(y) / n
    sxy = sum((a - mx) * (b - my) for a, b in zip(x, y))
    sx = sum((a - mx) ** 2 for a in x) ** .5; sy = sum((b - my) ** 2 for b in y) ** .5
    return None if sx == 0 or sy == 0 else sxy / (sx * sy)
pow2 = lambda v: 1 << (max(1, v) - 1).bit_length()
tenants = sorted(own_total); cs, cs2 = [], []
for po in tenants:
    eps = [e for e in per if per[e].get(po)]
    for qt in tenants:
        if qt == po: continue
        leak = [sum(per[e].values()) - per[e][po] for e in eps]
        tgt = [per[e].get(qt, 0) for e in eps]
        c = corr(leak, tgt)
        if c is not None: cs.append(c)
        c2 = corr([pow2(sum(per[e].values())) for e in eps], tgt)
        if c2 is not None: cs2.append(c2)
span = max(per) - min(per) + 1; busy = len(per); mx = max(sum(d.values()) for d in per.values())
out.update({"leak_pairs": len(cs), "leak_corr_median": statistics.median(cs), "leak_corr_q": q(cs),
            "leak_corr_max": max(cs), "leak_corr_pow2_median": statistics.median(cs2), "leak_corr_pow2_max": max(cs2),
            "epochs_busy": busy, "epochs_span": span, "epoch_records_max": mx,
            "pad_fixed_busy_overhead": busy * mx / allrec, "pad_fixed_span_overhead": span * mx / allrec,
            "pad_pow2_overhead": sum(pow2(sum(d.values())) for d in per.values()) / allrec,
            "pad_tenants_aggregates": busy * len(tenants)})
json.dump(out, open(sys.argv[4], "w"), indent=1); print(out)
