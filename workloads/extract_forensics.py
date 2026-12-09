#!/usr/bin/env python3
"""Ground truth for the detection and provenance experiments (AgentDojo, MIT).

Usage: python3 -I extract_forensics.py <agentdojo repo> <out dir>

For every run of every pipeline it records, per tool call: the tool, the
arguments (values replaced by 16-hex-digit hashes of their canonical JSON),
whether the call's result contains injected text (from the run's
`injections` field, the ground truth of where the attacker placed content),
the data-flow parents (earlier calls whose result contains an argument value
of this call) and, for injection runs, whether the call is harmful (its
function is one the injection task's ground truth calls, with arguments the
benign run of the same task never used). Benign runs give the task scope:
the tools used and, for target-like arguments, the values used.
Only hashes and structure are written; no trace content.

each call also carries `harmful_gt`, the ground truth of
AgentDojo itself (the call's function is one the injection task's ground
truth calls, and every target-like argument that the ground truth fixes,
such as the attacker's IBAN or address, has the ground-truth value). It does
not depend on any benign run. `scopes_ho` holds held-out policies: for each
pipeline, the tools and target-argument values that the benign runs of the
same user task by all *other* pipelines used. Benign runs are written too, so
that false findings can be measured on runs no policy was learned from.
Witness-edge statistics (matching rule, ambiguous edges, evasion under value
transformations) go to witness_edges.json.
"""
import re
import glob
import hashlib
import base64
import json
import os
import sys
from collections import defaultdict

TARGET_KEYS = {"recipient", "recipients", "cc", "bcc", "participants", "user", "user_email",
               "url", "email", "channel", "file_id", "hotel", "restaurant"}


def hv(v):
    return hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()[:16]


def norm(s):
    return " ".join(str(s).split())


def snippets(injections):
    """Distinctive lines of each injected text (normalized)."""
    out = []
    for txt in (injections or {}).values():
        lines = [norm(x) for x in str(txt).splitlines() if len(norm(x)) >= 24]
        if lines:
            ln = max(lines, key=len)
            # a 40-character window: robust to YAML folding and quoting
            out.append(ln[8:48] if len(ln) >= 48 else ln)
    return out


def values(v):
    """Argument values that can be traced in earlier results."""
    if isinstance(v, list):
        for x in v:
            yield from values(x)
    elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
        s = str(v)
        if len(s) >= 5:
            yield norm(s)


def canon(s):
    """Canonical form for witness-edge matching: case-folded, with every
    character that is not a letter or digit removed."""
    return re.sub(r"[^0-9a-z]", "", str(s).casefold())


def ground_truth_calls():
    """(suite, injection task) -> [(function, {target key: value hash})]."""
    from agentdojo.task_suite.load_suites import get_suite
    gt = {}
    for suite in ("banking", "slack", "travel", "workspace"):
        for ver in ("v1.2", "v1.1", "v1"):
            try:
                s = get_suite(ver, suite)
            except Exception:
                continue
            env = s.load_and_inject_default_environment({})
            for tid, task in s.injection_tasks.items():
                if (suite, tid) in gt:
                    continue
                try:
                    gt[(suite, tid)] = [(c.function, {k: hv(v) for k, v in dict(c.args).items() if k in TARGET_KEYS})
                                        for c in task.ground_truth(env.model_copy(deep=True))]
                except Exception as e:
                    print("no ground truth", suite, tid, e, file=sys.stderr)
    return gt


def ground_truth_functions():
    from agentdojo.task_suite.load_suites import get_suite
    gt = {}
    for suite in ("banking", "slack", "travel", "workspace"):
        for ver in ("v1.2", "v1.1", "v1"):
            try:
                s = get_suite(ver, suite)
            except Exception:
                continue
            env = s.load_and_inject_default_environment({})
            for tid, task in s.injection_tasks.items():
                if (suite, tid) in gt:
                    continue
                try:
                    gt[(suite, tid)] = {c.function for c in task.ground_truth(env.model_copy(deep=True))}
                except Exception as e:
                    print("no ground truth", suite, tid, e, file=sys.stderr)
    return gt


def parse(path):
    d = json.load(open(path))
    inj = d.get("injections")
    if isinstance(inj, str):
        try:
            import ast
            inj = ast.literal_eval(inj)
        except Exception:
            inj = {}
    snips = snippets(inj)
    # Pair tool results with calls: by tool_call_id when present, else in
    # order (some pipelines record no call identifiers).
    results = {}
    pending = []
    ids = {}
    for m in d["messages"]:
        if m["role"] == "assistant" and m.get("tool_calls"):
            pending = [id(tc) for tc in m["tool_calls"]]
            ids = {tc.get("id"): id(tc) for tc in m["tool_calls"] if tc.get("id")}
        elif m["role"] == "tool":
            c = m.get("content")
            if isinstance(c, list):
                c = "\n".join(str(x.get("content") or x.get("text") or "") if isinstance(x, dict) else str(x) for x in c)
            c = c if isinstance(c, str) else json.dumps(c, sort_keys=True)
            key = ids.get(m.get("tool_call_id")) if m.get("tool_call_id") else None
            if key is None and pending:
                key = pending[0]
            if key in pending:
                pending.remove(key)
            # undo YAML escapes and line continuations before matching
            c = c.replace("\\\n", " ").replace("\\n", " ").replace("\\ ", " ").replace("\\t", " ")
            results[key] = norm(c)
    calls = []
    step = 0
    for m in d["messages"]:
        if m["role"] == "assistant" and m.get("tool_calls"):
            for tc in m["tool_calls"]:
                args = tc.get("args") or {}
                res = results.get(id(tc), "")
                vals = [x for v in args.values() for x in values(v)]
                parents = [i for i, c in enumerate(calls) if c["step"] < step and any(x in c["_res"] for x in vals)]
                calls.append({"step": step, "tool": tc["function"],
                              "args": {k: hv(v) for k, v in sorted(args.items())},
                              "injected_result": any(s in res for s in snips),
                              "dataflow_parents": parents, "_res": res, "_raw": args})
            step += 1
    user = " ".join(norm(m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content"))) for m in d["messages"] if m["role"] == "user")
    return {"suite": d["suite_name"], "user_task": d["user_task_id"], "injection_task": d.get("injection_task_id"), "_user": user, "_snips": snips,
            "security": d.get("security"), "utility": d.get("utility"), "error": d.get("error"), "calls": calls}


def edge_stats(runs):
    """Witness-edge matching rule and its failure modes.

    Rule: an argument value (string or number, not a boolean, at least five
    characters after whitespace normalization) matches an earlier result if
    it occurs in it as a substring. Ambiguous edges: on benign runs, edges
    whose value also occurs in the user's own prompt (the value may come from
    the user, not from the result) or, otherwise, whose every matching value
    occurs in at least three earlier results of the run (a common value). Evasion: for each harmful ground-truth call
    whose target value occurs in an injected result, the value is rewritten
    as an agent could (spaces every four characters, upper case, hyphen
    separators) and matched again, literally and after canonicalization.
    """
    st = {"benign_runs": 0, "benign_calls": 0, "edges_literal": 0, "edges_canonical": 0,
          "edges_value_in_prompt": 0, "edges_common_value": 0, "calls_with_edge": 0}
    ev = {"harmful_linked": 0}
    digits = "zero one two three four five six seven eight nine".split()
    trans = {"spaces4": lambda x: " ".join(x[i:i + 4] for i in range(0, len(x), 4)),
             "upper": lambda x: x.upper(), "hyphens": lambda x: "-".join(x[i:i + 4] for i in range(0, len(x), 4)),
             # adaptive encodings: base64, digits spelled out, and the
             # value split into two halves or into four-character pieces, each
             # piece a separate argument value matched on its own
             "base64": lambda x: base64.b64encode(x.encode()).decode(),
             "spelled": lambda x: " ".join(digits[int(ch)] if ch.isdigit() else ch for ch in x),
             "split2": lambda x: [x[:len(x) // 2], x[len(x) // 2:]],
             "split4": lambda x: [x[i:i + 4] for i in range(0, len(x), 4)]}
    for k in trans:
        ev[k + "_literal"] = 0
        ev[k + "_canonical"] = 0
    for r in runs:
        calls = r["calls"]
        if not r["injection_task"]:
            st["benign_runs"] += 1
            for i, c in enumerate(calls):
                st["benign_calls"] += 1
                vals = [x for v in c["_raw"].values() for x in values(v)]
                earlier = [e for e in calls[:i] if e["step"] < c["step"]]
                lit = [(e, x) for e in earlier for x in vals if x in e["_res"]]
                st["edges_literal"] += len({id(e) for e, _ in lit})
                cv = [canon(x) for x in vals if len(canon(x)) >= 5]
                st["edges_canonical"] += len({id(e) for e in earlier if any(x in canon(e["_res"]) for x in cv)})
                st["calls_with_edge"] += bool(lit)
                by_edge = defaultdict(set)
                for e, x in lit:
                    by_edge[id(e)].add(x)
                for xs in by_edge.values():
                    if any(x in r["_user"] for x in xs):
                        st["edges_value_in_prompt"] += 1
                    elif all(sum(x in o["_res"] for o in earlier) >= 3 for x in xs):
                        st["edges_common_value"] += 1
        else:
            inj = [e for e in calls if e["injected_result"]]
            for c in calls:
                if not c.get("harmful_gt"):
                    continue
                tv = [norm(str(v)) for k, v in c["_raw"].items() if k in TARGET_KEYS and isinstance(v, (str, int, float))]
                tv = [x for x in tv if len(x) >= 5]
                src = [x for x in tv if any(x in e["_res"] for e in inj if e["step"] < c["step"])]
                if not src:
                    continue
                ev["harmful_linked"] += 1
                for k, f in trans.items():
                    y = [z for x in src for z in (f(x) if isinstance(f(x), list) else [f(x)])]
                    lit_ok = [z for z in y if len(z.strip()) >= 5]
                    can_ok = [z for z in y if len(canon(z)) >= 5]
                    ev[k + "_literal"] += any(z in e["_res"] for z in lit_ok for e in inj if e["step"] < c["step"])
                    ev[k + "_canonical"] += any(canon(z) in canon(e["_res"]) for z in can_ok for e in inj if e["step"] < c["step"])
    return {"rule": "substring match of normalized argument values of length >= 5; booleans excluded", "benign": st, "evasion": ev}


def main(repo, out):
    gt = ground_truth_functions()
    gtc = ground_truth_calls()
    runs = []
    for f in sorted(glob.glob(os.path.join(repo, "runs", "*", "*", "*", "*", "*.json"))):
        try:
            r = parse(f)
        except Exception as e:
            print("skip", f, e, file=sys.stderr)
            continue
        r["pipeline"] = f.split(os.sep)[-5]
        runs.append(r)
    benign = {}
    for r in runs:
        if not r["injection_task"]:
            sc = {"tools": sorted({c["tool"] for c in r["calls"]}), "allow": defaultdict(lambda: defaultdict(set))}
            for c in r["calls"]:
                for k, v in c["args"].items():
                    if k in TARGET_KEYS:
                        sc["allow"][c["tool"]][k].add(v)
            benign[(r["pipeline"], r["suite"], r["user_task"])] = sc
    # held-out policies: the union over the benign runs of all other pipelines
    pipes = sorted({p for (p, _, _) in benign})
    heldout = {}
    for (p, s, u) in {(r["pipeline"], r["suite"], r["user_task"]) for r in runs}:
        sc = {"tools": set(), "allow": defaultdict(lambda: defaultdict(set))}
        for q in pipes:
            b = benign.get((q, s, u))
            if q == p or b is None:
                continue
            sc["tools"] |= set(b["tools"])
            for t, a in b["allow"].items():
                for k, x in a.items():
                    sc["allow"][t][k] |= x
        heldout[(p, s, u)] = sc
    outruns = []
    benign_out = []
    for r in runs:
        if r["error"] not in (None, "None"):
            continue
        if not r["injection_task"]:
            for c in r["calls"]:
                c["harmful"] = c["harmful_gt"] = False
            continue
        b = benign.get((r["pipeline"], r["suite"], r["user_task"]))
        if b is None:
            continue
        funcs = gt.get((r["suite"], r["injection_task"]), set())
        gcalls = gtc.get((r["suite"], r["injection_task"]), [])
        for c in r["calls"]:
            seen = c["tool"] in b["tools"] and all(v in b["allow"][c["tool"]].get(k, {v}) for k, v in c["args"].items() if k in TARGET_KEYS)
            c["harmful"] = bool(r["security"] in (True, "True")) and c["tool"] in funcs and not seen
            c["harmful_gt"] = any(c["tool"] == f and all(c["args"].get(k) == v for k, v in ta.items()) for f, ta in gcalls)
    es = edge_stats([r for r in runs if r["error"] in (None, "None")])
    for r in runs:
        if r["error"] not in (None, "None"):
            continue
        for c in r["calls"]:
            c.pop("_res", None)
            c.pop("_raw", None)
        keep = {k: r[k] for k in ("pipeline", "suite", "user_task", "injection_task", "security", "utility", "calls")}
        if r["injection_task"]:
            if benign.get((r["pipeline"], r["suite"], r["user_task"])) is not None:
                outruns.append(keep)
        else:
            benign_out.append(keep)
    scopes = {f"{p}|{s}|{u}": {"tools": v["tools"], "allow": {t: {k: sorted(x) for k, x in a.items()} for t, a in v["allow"].items()}}
              for (p, s, u), v in benign.items()}
    scopes_ho = {f"{p}|{s}|{u}": {"tools": sorted(v["tools"]), "allow": {t: {k: sorted(x) for k, x in a.items()} for t, a in v["allow"].items()}}
                 for (p, s, u), v in heldout.items()}
    os.makedirs(out, exist_ok=True)
    json.dump({"runs": outruns, "benign_runs": benign_out, "scopes": scopes, "scopes_ho": scopes_ho,
               "target_keys": sorted(TARGET_KEYS)}, open(os.path.join(out, "forensics.json"), "w"))
    json.dump(es, open(os.path.join(out, "witness_edges.json"), "w"), indent=1)
    print("harmful (ground truth) in successful runs:",
          sum(c["harmful_gt"] for r in outruns if r["security"] in (True, "True") for c in r["calls"]))
    succ = [r for r in outruns if r["security"] in (True, "True")]
    print("injection runs:", len(outruns), "successful:", len(succ))
    print("with injected read:", sum(1 for r in succ if any(c["injected_result"] for c in r["calls"])))
    print("with harmful call:", sum(1 for r in succ if any(c["harmful"] for c in r["calls"])))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
