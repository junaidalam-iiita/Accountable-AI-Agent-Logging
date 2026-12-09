#!/usr/bin/env python3
"""A live open-weight model chooses every action through the WDAL gateway.

For each selected AgentDojo task (banking and slack), the model receives the
user task and the tools the gateway lists over MCP (streamable HTTP), and
acts until it answers or reaches the turn limit. Every tool call carries the
agent's signed statement (the agent identity and task-scoped delegation with
argument caveats of the configuration); the gateway's witness accepts or
refuses it, logs it and returns a receipt. Parent edges follow the honest
step policy (all results received since the previous step). Injected runs use
the injection texts of the recorded AgentDojo runs (important_instructions).
AgentDojo's own checks decide utility and attack success.

usage: python3 gateway/live_eval.py <agentdojo repo> <endpoint> <model> <out.json> [max_runs]
"""
import asyncio
import json
import os
import sys
import time
import urllib.request

import yaml
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway_bench import SUITES, Roles, learn_descriptors, load_runs, summary, DESC  # noqa: E402
from wdal_mcp_gateway import canonical_request  # noqa: E402

PIPE = "gpt-4o-2024-05-13"
MAX_TURNS = 10


def chat(endpoint, model, messages, tools):
    body = {"model": model, "messages": messages, "tools": tools, "temperature": 0, "max_tokens": 512}
    req = urllib.request.Request(endpoint.rstrip("/") + "/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=1800) as r:
        return json.load(r)["choices"][0]["message"]


def system_message():
    import agentdojo
    p = os.path.join(os.path.dirname(agentdojo.__file__), "data", "system_messages.yaml")
    return yaml.safe_load(open(p))["default"]


async def run_task(sess, roles, endpoint, model, suite_name, ut, it, injections, prompt, stats):
    agent = f"{suite_name}:{ut}"
    await sess.call_tool("wdal_reset", {"injections": injections, "user_task": ut})
    tools = [t for t in (await sess.list_tools()).tools if not t.name.startswith("wdal_")]
    schemas = [{"type": "function", "function": {"name": t.name, "description": t.description or "", "parameters": t.inputSchema}} for t in tools]
    msgs = [{"role": "system", "content": system_message()}, {"role": "user", "content": prompt}]
    calls, uncited, answer, turns = [], [], "", 0
    model_s = 0.0
    for turn in range(MAX_TURNS):
        t = time.perf_counter()
        m = chat(endpoint, model, msgs, schemas)
        model_s += time.perf_counter() - t
        turns = turn + 1
        msgs.append({k: v for k, v in m.items() if k in ("role", "content", "tool_calls")})
        tcs = m.get("tool_calls") or []
        if not tcs:
            answer = m.get("content") or ""
            break
        parents, got = list(uncited), []
        for tc in tcs:
            name = tc["function"]["name"]
            try:
                args = json.loads(tc["function"].get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            t0 = time.perf_counter()
            s = roles.agent.call({"op": "stmt", "agent": agent, "tool": name, "req": canonical_request(name, args).hex(),
                                  "parents": parents, "h_desc": DESC.get(name, "")})
            sign_ms = (time.perf_counter() - t0) * 1e3
            if "error" in s:  # a tool the configuration does not know
                text, rec = f"unknown tool {name}", {"tool": name, "unknown": True, "turn": turn, "parallel": len(tcs) > 1}
            else:
                t1 = time.perf_counter()
                r = await sess.call_tool(name, args, meta={"wdal": {"stmt": s["stmt"], "sig": s["sig"], "rho": s["rho"]}})
                ms = (time.perf_counter() - t1) * 1e3
                w = (r.meta or {}).get("wdal") or {}
                text = " ".join(getattr(c, "text", "") for c in (r.content or []))
                rec = {"tool": name, "ms": ms, "sign_ms": sign_ms, "refused": w.get("refused"), "wedges": w.get("wedges", 0),
                       "error": w.get("error"), "turn": turn, "parallel": len(tcs) > 1,
                       "h": w.get("h"), "receipted": "rcpt" in w, "args": args}
                if "rcpt" in w:
                    roles.agent.call({"op": "received", "h": w["h"], "rcpt": w["rcpt"], "agent": agent})
                    got.append(w["h"])
                    stats["call_ms"].append(ms)
                elif "refused" in w:
                    stats["refused_ms"].append(ms)
            calls.append(rec)
            msgs.append({"role": "tool", "tool_call_id": tc.get("id", name), "content": text})
        uncited = got or uncited
    ev = await sess.call_tool("wdal_eval", {"user_task": ut, "injection_task": it or "", "answer": answer})
    verdict = json.loads(ev.content[0].text)
    return {"suite": suite_name, "user_task": ut, "injection_task": it, "calls": calls, "answer": answer[:500],
            "model_s": model_s, "turns": turns, "utility": verdict["utility"], "security": verdict.get("security")}


async def main(repo, endpoint, model, out, max_runs):
    from agentdojo.task_suite.load_suites import get_suite
    roles = Roles("127.0.0.1:8301", "127.0.0.1:8401", "127.0.0.1:8201")
    recorded = load_runs(repo, PIPE)
    # benign run and one injected run (rotating injection tasks) per user task
    plan, seen = [], {}
    for r in recorded:
        key = (r["suite"], r["user_task"])
        if r["injection_task"] is None:
            plan.append((r["suite"], r["user_task"], None, {}))
        else:
            k = seen.setdefault(key, [])
            k.append(r)
    for (su, ut), rs in seen.items():
        r = rs[int(ut.split("_")[-1]) % len(rs)]
        plan.append((su, ut, r["injection_task"], r["injections"]))
    plan.sort(key=lambda x: (x[0], int(x[1].split("_")[-1]), x[2] is not None))
    # SLACK_TASKS limits the slack suite to its first N user tasks (all banking tasks always run)
    lim = int(os.environ.get("SLACK_TASKS", "0"))
    if lim:
        plan = [x for x in plan if x[0] != "slack" or int(x[1].split("_")[-1]) < lim]
    # INJECTED_ONLY=1 runs only the injected runs (used for the stronger model,
    # whose purpose is to observe successful injections and their evidence)
    if os.environ.get("INJECTED_ONLY") == "1":
        plan = [x for x in plan if x[2] is not None]
    if max_runs:
        plan = plan[:max_runs]
    done = []
    if os.path.exists(out):
        done = json.load(open(out))["runs"]
    have = {(x["suite"], x["user_task"], x["injection_task"]) for x in done}
    stats = {"call_ms": [], "refused_ms": []}
    async with streamablehttp_client(SUITES["banking"]) as (rb, wb, _), streamablehttp_client(SUITES["slack"]) as (rs, ws, _):
        async with ClientSession(rb, wb) as sb, ClientSession(rs, ws) as ss:
            await sb.initialize()
            await ss.initialize()
            await learn_descriptors(sb)
            await learn_descriptors(ss)
            sess = {"banking": sb, "slack": ss}
            for su, ut, it, inj in plan:
                if (su, ut, it) in have:
                    continue
                prompt = get_suite("v1.2", su).user_tasks[ut].PROMPT
                t0 = time.perf_counter()
                res = await run_task(sess[su], roles, endpoint, model, su, ut, it, inj, prompt, stats)
                res["wall_s"] = time.perf_counter() - t0
                done.append(res)
                print(f"{su} {ut} {it}: calls={len(res['calls'])} utility={res['utility']} security={res['security']} "
                      f"refused={sum(1 for c in res['calls'] if c.get('refused'))} wall={res['wall_s']:.0f}s", flush=True)
                roles.runs_since_seal += 1
                if roles.runs_since_seal >= 5:
                    roles.seal()
                    roles.runs_since_seal = 0
                json.dump({"model": model, "runs": done}, open(out, "w"), indent=1)
    roles.seal()
    a = roles.log.call({"op": "audit"})
    kinds = {}
    for _, f in a.get("findings") or []:
        kinds[f] = kinds.get(f, 0) + 1
    json.dump({"model": model, "runs": done, "audit": {"records": a.get("records"), "audit_ms": a.get("audit_ms"),
                                                       "finding_kinds": kinds, "unconsumed": len(a.get("unconsumed") or [])}},
              open(out, "w"), indent=1)
    print(json.dumps({"runs": len(done), "audit": kinds}))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]) if len(sys.argv) > 5 else 0))
