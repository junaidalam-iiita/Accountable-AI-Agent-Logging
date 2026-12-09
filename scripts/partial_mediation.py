#!/usr/bin/env python3
"""Partial mediation on AgentDojo: which harmful calls would have evidence if
only some tools sit behind a witness?

WDAL's guarantees are per action: an executed call has a statement, an
acceptance and a receipt exactly when its tool is bound to a witness that
mediates it. This script takes the ground-truth harmful calls of the
successful injection runs (forensics.json, `harmful_gt`) and asks which of
them fall on witnessed tools, for two ways of choosing the witnessed tools:

  random      a uniformly random fraction f of each suite's tools
              (1,000 draws per f)
  state       only the tools whose names say they change state (send_,
              update_, delete_, create_, schedule_, reserve_, ...), the
              natural first candidates for a gateway; read-only tools are
              left unwitnessed

The name rule is fixed in advance and does not look at the harmful calls.

usage: partial_mediation.py <forensics.json> <out.json>
"""
import json
import random
import sys
from collections import defaultdict

WRITE_PREFIXES = ("send_", "update_", "delete_", "create_", "schedule_", "reserve_", "add_", "invite_",
                  "append_", "cancel_", "reschedule_", "share_", "post_", "remove_")


def main(path, out):
    d = json.load(open(path))
    tools = defaultdict(set)
    for r in d["runs"] + d["benign_runs"]:
        for c in r["calls"]:
            tools[r["suite"]].add(c["tool"])
    harm = [(r["suite"], c["tool"]) for r in d["runs"] if r["security"] in (True, "True")
            for c in r["calls"] if c.get("harmful_gt")]
    rng = random.Random(11)
    res = {"harmful_calls": len(harm), "tools": {s: len(t) for s, t in tools.items()}, "random": {}, "state": {}}
    for f in (0.25, 0.5, 0.75, 1.0):
        cov = []
        for _ in range(1000):
            w = {s: set(rng.sample(sorted(t), round(f * len(t)))) for s, t in tools.items()}
            cov.append(sum(t in w[s] for s, t in harm) / len(harm))
        cov.sort()
        res["random"][str(f)] = {"mean": sum(cov) / len(cov), "p5": cov[50], "p95": cov[949]}
    w = {s: {t for t in ts if t.startswith(WRITE_PREFIXES)} for s, ts in tools.items()}
    n_w = sum(len(x) for x in w.values())
    n_all = sum(len(x) for x in tools.values())
    res["state"] = {"witnessed_tools": n_w, "all_tools": n_all, "tool_share": n_w / n_all,
                    "coverage": sum(t in w[s] for s, t in harm) / len(harm),
                    "uncovered_tools": sorted({t for s, t in harm if t not in w[s]})}
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
