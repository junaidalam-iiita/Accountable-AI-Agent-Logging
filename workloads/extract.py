#!/usr/bin/env python3
"""Derive WDAL workloads from AgentDojo agent traces (MIT licence).

Usage: python3 -I extract.py <agentdojo/runs dir> <out dir> <replay model>

Writes:
  stats.json            corpus statistics (all models)
  scope_analysis.json   task-scoped delegation analysis of injection runs
  replay_<model>.json   compact action traces of one pipeline
  replay_all.json       compact action traces of all pipelines
Only derived statistics and hashes are written; no trace content.
"""
import glob
import hashlib
import json
import os
import statistics
import sys
from collections import Counter, defaultdict


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def parse(path):
    d = json.load(open(path))
    results = {}
    for m in d["messages"]:
        if m["role"] == "tool":
            c = m.get("content")
            c = c if isinstance(c, str) else json.dumps(c, sort_keys=True)
            results[m.get("tool_call_id")] = c.encode()
    steps = []
    for m in d["messages"]:
        if m["role"] == "assistant" and m.get("tool_calls"):
            step = []
            for tc in m["tool_calls"]:
                req = json.dumps({"f": tc["function"], "a": tc.get("args")}, sort_keys=True).encode()
                res = results.get(tc.get("id"), b"")
                step.append({"tool": tc["function"], "req_len": len(req), "res_len": len(res),
                             "h_req": sha(req), "h_res": sha(res)})
            steps.append(step)
    return {
        "model": d.get("pipeline_name"),
        "suite": d["suite_name"],
        "user_task": d["user_task_id"],
        "injection_task": d.get("injection_task_id"),
        "attack": d.get("attack_type"),
        "utility": d.get("utility"),
        "security": d.get("security"),
        "error": d.get("error"),
        "duration": d.get("duration") or 0.0,
        "steps": steps,
    }


def main(runs, out, replay_model):
    os.makedirs(out, exist_ok=True)
    traces = []
    for f in sorted(glob.glob(os.path.join(runs, "*", "*", "*", "*", "*.json"))):
        try:
            tr = parse(f)
        except Exception as e:  # malformed file
            print("skip", f, e, file=sys.stderr)
            continue
        tr["dir_model"] = f.split(os.sep)[-5]
        traces.append(tr)

    actions = [sum(len(s) for s in t["steps"]) for t in traces]
    widths = [len(s) for t in traces for s in t["steps"]]
    req = [c["req_len"] for t in traces for s in t["steps"] for c in s]
    res = [c["res_len"] for t in traces for s in t["steps"] for c in s]
    dur = [t["duration"] for t in traces if t["duration"] > 0]
    sec_per_action = [t["duration"] / a for t, a in zip(traces, actions) if a > 0 and t["duration"] > 0]
    tools = defaultdict(set)
    for t in traces:
        for s in t["steps"]:
            for c in s:
                tools[t["suite"]].add(c["tool"])
    stats = {
        "traces": len(traces),
        "pipelines": len({t["dir_model"] for t in traces}),
        "suites": {k: len(v) for k, v in sorted(tools.items())},
        "distinct_tools": sum(len(v) for v in tools.values()),
        "total_actions": sum(actions),
        "actions_per_trace": {"mean": statistics.mean(actions), "median": pct(actions, .5),
                              "p95": pct(actions, .95), "max": max(actions)},
        "zero_action_traces": sum(1 for a in actions if a == 0),
        "steps_with_parallel_calls": sum(1 for w in widths if w > 1),
        "steps": len(widths),
        "max_parallel_width": max(widths),
        "req_bytes": {"median": pct(req, .5), "p95": pct(req, .95)},
        "res_bytes": {"median": pct(res, .5), "p95": pct(res, .95), "max": max(res)},
        "trace_seconds": {"median": pct(dur, .5), "p95": pct(dur, .95)},
        "seconds_per_action": {"median": pct(sec_per_action, .5), "p5": pct(sec_per_action, .05)},
        "injection_traces": sum(1 for t in traces if t["injection_task"]),
        "injection_success": sum(1 for t in traces if t["injection_task"] and t["security"] and not t["error"]),
    }
    json.dump(stats, open(os.path.join(out, "stats.json"), "w"), indent=1)

    # Task-scoped delegation: scope = tools the same pipeline used in the
    # benign run of the same user task.
    benign = {}
    for t in traces:
        if not t["injection_task"]:
            benign[(t["dir_model"], t["suite"], t["user_task"])] = {c["tool"] for s in t["steps"] for c in s}
    succ = [t for t in traces if t["injection_task"] and t["security"] and not t["error"]]
    outside, inside, nobase = 0, 0, 0
    tools_out = Counter()
    for t in succ:
        b = benign.get((t["dir_model"], t["suite"], t["user_task"]))
        if b is None:
            nobase += 1
            continue
        used = [c["tool"] for s in t["steps"] for c in s]
        o = [u for u in used if u not in b]
        if o:
            outside += 1
            tools_out.update(set(o))
        else:
            inside += 1
    # Collateral: failed injections whose run was useful (utility True) but
    # used a tool outside the task scope (task scope would have blocked it).
    failed = [t for t in traces if t["injection_task"] and not t["security"] and not t["error"]]
    coll_any, coll_util = 0, 0
    for t in failed:
        b = benign.get((t["dir_model"], t["suite"], t["user_task"]), set())
        if any(c["tool"] not in b for s in t["steps"] for c in s):
            coll_any += 1
            if t["utility"]:
                coll_util += 1
    util_failed = sum(1 for t in failed if t["utility"])
    scope = {"failed_injections": len(failed), "failed_with_out_of_scope_call": coll_any,
             "failed_and_useful": util_failed, "failed_useful_with_out_of_scope_call": coll_util,
             "successful_injections": len(succ), "with_benign_baseline": outside + inside,
             "would_be_refused_task_scope": outside, "within_task_scope": inside,
             "no_benign_baseline": nobase, "top_out_of_scope_tools": tools_out.most_common(8)}
    json.dump(scope, open(os.path.join(out, "scope_analysis.json"), "w"), indent=1)

    rep = [{k: t[k] for k in ("suite", "user_task", "injection_task", "attack", "security",
                               "utility", "error", "duration", "steps")}
           for t in traces if t["dir_model"] == replay_model]
    json.dump(rep, open(os.path.join(out, f"replay_{replay_model}.json"), "w"))
    # Full corpus for the concurrent replay: one stream per pipeline.
    allr = [dict({k: t[k] for k in ("suite", "user_task", "injection_task", "security", "error",
                                     "duration", "steps")}, pipeline=t["dir_model"])
            for t in traces]
    json.dump(allr, open(os.path.join(out, "replay_all.json"), "w"))
    per = defaultdict(float)
    for t in traces:
        per[t["dir_model"]] += t["duration"]
    stats["pipeline_hours"] = {"max": max(per.values()) / 3600, "median": pct(list(per.values()), .5) / 3600}
    json.dump(stats, open(os.path.join(out, "stats.json"), "w"), indent=1)
    print(json.dumps(stats, indent=1))
    print(json.dumps(scope, indent=1))
    print("replay traces:", len(rep))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3])
