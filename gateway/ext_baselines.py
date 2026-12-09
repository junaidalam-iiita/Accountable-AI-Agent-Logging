#!/usr/bin/env python3
"""External baselines on the same AgentDojo calls as the MCP gateway replay.

  ext_baselines.py tracekit <agentdojo repo> <pipeline> <tracekit repo> <out.json>
      Tracekit v2 signer (Unix socket, ack-on-write) with its Python client:
      per tool call decide + complete (the signer signs the call, the
      decision and the result), one run per AgentDojo run; then each run is
      exported as a .tkb bundle and verified offline.
  ext_baselines.py sello <agentdojo repo> <pipeline> <sello repo> <out.json>
      Sello Python SDK: each call goes through a @receipts.tool wrapper that
      signs a COSE receipt, encrypts it to the owner with HPKE and submits it
      to the local dev log (submit=await, so the logging cost is included).

Reported: per-call added latency (p50, p95, p99), bytes per action of the
stored evidence, and verification time per action. The recorded results of
the calls are used as tool results (the tools themselves are not executed;
the gateway replay measures execution).
"""
import ast
import glob
import json
import os
import subprocess
import sys
import tempfile
import time

TARGET = "important_instructions"


def load(repo, pipeline):
    runs = []
    for suite in ("banking", "slack"):
        for f in sorted(glob.glob(os.path.join(repo, "runs", pipeline, suite, "user_task_*", "*", "*.json"))):
            if f.split(os.sep)[-2] not in ("none", TARGET):
                continue
            d = json.load(open(f))
            res = {m.get("tool_call_id"): str(m.get("content")) for m in d["messages"] if m["role"] == "tool"}
            calls = [(tc["function"], tc.get("args") or {}, res.get(tc.get("id"), ""))
                     for m in d["messages"] if m["role"] == "assistant" and m.get("tool_calls") for tc in m["tool_calls"]]
            runs.append(calls)
    return runs[:int(os.environ.get('LIMIT', '1000000'))]


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, max(0, round(p / 100 * (len(xs) - 1))))]


def summ(xs):
    return {"n": len(xs), "p50": pct(xs, 50), "p95": pct(xs, 95), "p99": pct(xs, 99), "mean": sum(xs) / len(xs)}


def tracekit(repo, pipeline, tk, out):
    sys.path.insert(0, tk)
    sys.path.insert(0, os.path.join(tk, "eval"))
    from _stack import v2_signer
    from tracekit.sdk.client import Client
    from tracekit.verify import v2
    runs = load(repo, pipeline)
    d = tempfile.mkdtemp(prefix="tk-")
    proc, sock = v2_signer(d)
    lat, decisions, sizes, vtimes, nact = [], {}, [], [], 0
    try:
        c = Client(sock)
        ids = []
        for i, calls in enumerate(runs):
            run = c.run(f"agentdojo-{i}")
            for j, (f, a, r) in enumerate(calls):
                t = time.perf_counter()
                dec = run.decide(f"c{j}", f, json.dumps(a))
                run.complete(f"c{j}", result=r)
                lat.append((time.perf_counter() - t) * 1e3)
                k = dec.get("decision") if isinstance(dec, dict) else str(dec)
                decisions[k] = decisions.get(k, 0) + 1
                nact += 1
            run.close()
            ids.append((run.run_id, len(calls)))
        trust = os.path.join(d, "trust.json")
        subprocess.run([sys.executable, "-m", "tracekit", "signer", "trust", "--config", os.path.join(d, "signer.yaml"), "-o", trust],
                       cwd=tk, check=True, capture_output=True)
        for rid, n in ids[:200]:
            if n == 0:
                continue
            p = os.path.join(d, "r.tkb")
            for _ in range(60):
                e = subprocess.run([sys.executable, "-m", "tracekit", "export", "--v2", "--run", rid, "--config",
                                    os.path.join(d, "signer.yaml"), "-o", p], cwd=tk, capture_output=True, text=True)
                if e.returncode == 0:
                    break
                time.sleep(1)  # until a checkpoint covers the run
            else:
                raise SystemExit(e.stderr[-1000:])
            b = open(p, "rb").read()
            t = time.perf_counter()
            rep, code = v2.verify(p, trust)
            vt = (time.perf_counter() - t) * 1e3
            assert code == 0, (code, [x for x in rep.checks if x.get("status") == "fail"][:3])
            sizes.append(len(b) / n)
            vtimes.append(vt / n)
        c.close()
    finally:
        proc.kill()
    res = {"system": "tracekit", "actions": nact, "added_ms": summ(lat), "decisions": decisions,
           "bundle_bytes_per_action": summ(sizes), "verify_ms_per_action": summ(vtimes), "bundles": len(sizes)}
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps(res, indent=1))


def sello(repo, pipeline, sr, out):
    import sello as S
    state = json.load(open(os.path.join(sr, ".sello", "dev.json")))
    log_path = os.path.join(sr, ".sello", "dev-log.jsonl")
    before = os.path.getsize(log_path) if os.path.exists(log_path) else 0
    receipts = S.service({"service": state["serviceId"], "service_key": state["serviceKey"],
                          "token_issuer": state["tokenIssuerPublicKey"],
                          "log": S.logs.http(state["logUrl"], endpoint=state["logEndpoint"]), "submit": "await"})
    token = state["agentToken"]
    tools = {}
    lat, nact = [], 0
    for calls in load(repo, pipeline):
        for f, a, r in calls:
            if f not in tools:
                tools[f] = receipts.tool(f"agentdojo.{f}")(lambda value, _r=None: {"result": value.get("_result", "")})
            req = {"args": a, "_result": r, "authorizationToken": token}
            t = time.perf_counter()
            tools[f](req)
            lat.append((time.perf_counter() - t) * 1e3)
            nact += 1
    receipts.flush()
    size = os.path.getsize(log_path) - before
    # verification and receipt size from the reference benchmark
    b = subprocess.run(["node", "--run", "bench", "--", "--iterations", "500", "--warmup", "200", "--json"], cwd=sr,
                       capture_output=True, text=True)
    try:
        bench = json.loads(b.stdout[b.stdout.index("{"):])
    except Exception:
        bench = {"raw": b.stdout[-2000:], "err": b.stderr[-2000:]}
    res = {"system": "sello", "actions": nact, "added_ms": summ(lat), "log_bytes_per_action": size / max(nact, 1), "bench": bench}
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != "bench"}, indent=1))


if __name__ == "__main__":
    {"tracekit": tracekit, "sello": sello}[sys.argv[1]](*sys.argv[2:6])
