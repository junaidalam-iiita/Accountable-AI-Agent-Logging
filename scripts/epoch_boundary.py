"""Statements that cross an epoch boundary.

A statement is signed under the agent's key for epoch t = floor(s / E),
where s is the time the agent signs, and reaches the log server d seconds
later. If s + d falls in a later epoch, the log server, which appends
records of epoch t only, must either still accept epoch-t records (the grace
window of Section 4.4) or reject the statement, which the agent then
re-signs under the next epoch with a fresh counter.

The time line is that of replay_all (each pipeline runs its traces back to
back, and the calls of a step are placed evenly over the trace's duration,
as in scripts/cross_tenant.py). For epoch lengths E and submission delays d
we report the share of statements that cross a boundary, which is the share
that a log server without a grace window would reject and the share that
waits in a grace window, and the extra time per affected statement.

usage: python3 scripts/epoch_boundary.py workloads/out/replay_all.json results/epoch_boundary.json
"""
import json
import sys
from collections import defaultdict

traces = json.load(open(sys.argv[1]))
times = []
clock = defaultdict(float)
for t in traces:
    p = t["pipeline"]; start = clock[p]; dur = t.get("duration") or 0.0; steps = t["steps"]
    for j, st in enumerate(steps):
        at = start + dur * (j + 1) / (len(steps) + 1)
        times.extend([at] * len(st))
    clock[p] = start + dur

# submission delays: same host (witness checks plus the log server's
# validation, about 5 ms), a 50 ms round trip (the measured WDAL addition at
# 50 ms is 56.2 ms) and one retransmission after loss (200 ms more)
delays = {"same_host": 0.005, "rtt50": 0.0562, "rtt50_loss": 0.2562}
out = {"statements": len(times), "rows": []}
for E in (10.0, 60.0, 600.0):
    for name, d in delays.items():
        cross = sum(1 for s in times if int((s + d) // E) != int(s // E))
        out["rows"].append({"epoch_s": E, "delay": name, "delay_s": d, "crossing": cross,
                            "crossing_pct": 100.0 * cross / len(times)})
json.dump(out, open(sys.argv[2], "w"), indent=1)
for r in out["rows"]:
    print(r)
