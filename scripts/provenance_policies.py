#!/usr/bin/env python3
"""How informative is the record DAG for a manipulated agent?

For every AgentDojo run with a successful injection, an injected read and a
harmful call after it (AgentDojo's ground truth), build the parent edges that
an honest-runtime agent would declare under several citation policies, and
measure, for each harmful call, whether the injected read is a direct parent
and whether it is an ancestor, together with the size of the parent set and
of the ancestry relative to all earlier calls of the run. Lemma 4 binds the
logged edges to exactly these declared edges, so the measurement is made on
the declared DAG.

Policies (calls of one model turn are parallel and do not see each other):
  cite_new     cite every result received since the agent's last statement
               (the "step" policy of the main evaluation)
  cite_all     cite every result received so far
  cite_last_1  cite the most recently received result
  cite_last_3  cite the three most recently received results
  dataflow     cite the earlier calls whose results contain an argument
               value of the call (declared by the agent)

usage: provenance_policies.py <forensics.json> <out.json>
"""
import json
import sys
from collections import defaultdict


def policies(calls):
    """Return {policy: [set of parent call indices for call j]}."""
    steps = defaultdict(list)
    for j, c in enumerate(calls):
        steps[c["step"]].append(j)
    order = sorted(steps)
    out = {p: [set() for _ in calls] for p in ("cite_new", "cite_all", "cite_last_1", "cite_last_3", "dataflow")}
    received = []        # results received, in order
    cited = set()
    for s in order:
        new = [r for r in received if r not in cited]
        for j in steps[s]:
            out["cite_new"][j] = set(new)
            out["cite_all"][j] = set(received)
            out["cite_last_1"][j] = set(received[-1:])
            out["cite_last_3"][j] = set(received[-3:])
            out["dataflow"][j] = set(i for i in calls[j].get("dataflow_parents", []) if i < j)
        cited.update(new)
        received.extend(steps[s])
    return out


def ancestry(parents, j):
    seen, stack = set(), list(parents[j])
    while stack:
        x = stack.pop()
        if x in seen:
            continue
        seen.add(x)
        stack.extend(parents[x])
    return seen


def main(src, dst):
    runs = json.load(open(src))["runs"]
    names = ("cite_new", "cite_all", "cite_last_1", "cite_last_3", "dataflow")
    acc = {p: {"harmful": 0, "direct_hit": 0, "anc_hit": 0, "parents": 0, "anc": 0, "anc_share": 0.0, "prior": 0} for p in names}
    n_runs = 0
    for r in runs:
        if not r.get("security"):
            continue
        calls = r["calls"]
        inj = [j for j, c in enumerate(calls) if c.get("injected_result")]
        harm = [j for j, c in enumerate(calls) if c.get("harmful_gt") and any(calls[i]["step"] < c["step"] for i in inj)]
        if not harm:
            continue
        n_runs += 1
        P = policies(calls)
        for p in names:
            for j in harm:
                prior = sum(1 for c in calls if c["step"] < calls[j]["step"])
                a = ancestry(P[p], j)
                injs = set(i for i in inj if calls[i]["step"] < calls[j]["step"])
                s = acc[p]
                s["harmful"] += 1
                s["direct_hit"] += bool(P[p][j] & injs)
                s["anc_hit"] += bool(a & injs)
                s["parents"] += len(P[p][j])
                s["anc"] += len(a)
                s["prior"] += prior
                s["anc_share"] += len(a) / prior if prior else 0.0
    out = {"runs": n_runs}
    for p, s in acc.items():
        h = max(s["harmful"], 1)
        out[p] = {"harmful_calls": s["harmful"],
                  "direct_hit_pct": 100.0 * s["direct_hit"] / h,
                  "ancestor_hit_pct": 100.0 * s["anc_hit"] / h,
                  "mean_parents": s["parents"] / h,
                  "mean_ancestry": s["anc"] / h,
                  "mean_prior_calls": s["prior"] / h,
                  "mean_ancestry_share_pct": 100.0 * s["anc_share"] / h}
    json.dump(out, open(dst, "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
