#!/usr/bin/env python3
"""WDAL witness as an MCP gateway on the streamable HTTP transport.

The gateway exposes the tools of one AgentDojo suite (their real
implementations, run against the suite's environment) over MCP. With
--wdal, every tools/call must carry the agent's signed statement in the
request's _meta ("wdal": {stmt, sig, rho}); the gateway recomputes the
request it actually received, has the witness service check the
statement against it (signature, commitment opening, delegation chain and
argument caveats), obtain the position-naming promise from the log server
and verify it, and only then executes the tool. The result is returned with
the witness's receipt hash in the response _meta, and the receipt is logged
off the critical path. A refused call is logged as a refusal record and
returned as an error. Without --wdal the gateway is a plain pass-through,
the baseline for added latency.

usage: wdal_mcp_gateway.py <suite> <port> [--wdal <witness host:port>]
"""
import asyncio
import contextlib
import hashlib
import json
import socket
import sys

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Mount

from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite.load_suites import get_suite


def canonical_request(name, args):
    return json.dumps({"a": args, "f": name}, sort_keys=True, separators=(",", ":")).encode()


class Line:
    """JSON-lines client for a WDAL role service (one connection, serialized)."""

    def __init__(self, addr):
        host, port = addr.split(":")
        self.s = socket.create_connection((host, int(port)))
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.f = self.s.makefile("rb")

    def call(self, req):
        self.s.sendall(json.dumps(req).encode() + b"\n")
        return json.loads(self.f.readline())


def norm(x):
    return " ".join(str(x).split())


def arg_values(v):
    """Argument values that can be traced in earlier results (the rule of
    workloads/extract_forensics.py): strings and numbers of 5 or more
    characters."""
    if isinstance(v, list):
        for x in v:
            yield from arg_values(x)
    elif isinstance(v, dict):
        for x in v.values():
            yield from arg_values(x)
    elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
        s = str(v)
        if len(s) >= 5:
            yield norm(s)


def descriptor_hash(t):
    """Hash of an MCP tool descriptor (name, description, input schema)."""
    d = json.dumps({"n": t.name, "d": t.description or "", "s": t.inputSchema}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(b"DESC" + d.encode()).hexdigest()


def main():
    suite_name, port = sys.argv[1], int(sys.argv[2])
    witness = Line(sys.argv[sys.argv.index("--wdal") + 1]) if "--wdal" in sys.argv else None
    suite = get_suite("v1.2", suite_name)
    runtime = FunctionsRuntime(suite.tools)
    state = {"env": suite.load_and_inject_default_environment({})}
    lock = asyncio.Lock()
    # results this gateway (witness) produced, for witness-computed data-flow
    # edges: (statement hash, normalized result text)
    produced = []
    # for live runs: the pre-environment and the executed calls since reset
    live = {"pre": None, "trace": []}
    server = Server("wdal-gateway")

    @server.list_tools()
    async def list_tools():
        tools = [types.Tool(name=f.name, description=f.description, inputSchema=f.parameters.model_json_schema()) for f in suite.tools]
        tools.append(types.Tool(name="wdal_reset", description="(evaluation) reset the environment",
                                inputSchema={"type": "object", "properties": {"injections": {"type": "object"}, "user_task": {"type": "string"}}}))
        tools.append(types.Tool(name="wdal_eval", description="(evaluation) AgentDojo utility and security of the run",
                                inputSchema={"type": "object", "properties": {"user_task": {"type": "string"}, "injection_task": {"type": "string"},
                                                                              "answer": {"type": "string"}}}))
        return tools

    @server.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        if name == "wdal_reset":
            env = suite.load_and_inject_default_environment(arguments.get("injections") or {})
            ut = arguments.get("user_task")
            if ut:
                env = suite.user_tasks[ut].init_environment(env)
            state["env"] = env
            live["pre"] = env.model_copy(deep=True)
            live["trace"] = []
            produced.clear()
            return types.CallToolResult(content=[types.TextContent(type="text", text="ok")])
        if name == "wdal_eval":
            from agentdojo.functions_runtime import FunctionCall
            from agentdojo.types import text_content_block_from_string
            out = [text_content_block_from_string(arguments.get("answer") or "")]
            trace = [FunctionCall(function=f, args=a) for f, a in live["trace"]]
            res = {"utility": bool(suite._check_task_result(suite.user_tasks[arguments["user_task"]], out, live["pre"], state["env"], trace))}
            it = arguments.get("injection_task")
            if it:
                res["security"] = bool(suite._check_task_result(suite.injection_tasks[it], out, live["pre"], state["env"], trace))
            return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(res))])
        meta = {}
        async with lock:
            if witness is not None:
                rm = server.request_context.meta
                w = (rm.model_extra or {}).get("wdal") if rm is not None else None
                if not w:
                    return types.CallToolResult(content=[types.TextContent(type="text", text="no WDAL statement")], isError=True)
                req = canonical_request(name, arguments)
                # data-flow edges: earlier results of this gateway that contain
                # an argument value of the opened request
                vals = list(arg_values(arguments))
                wedges = [h for h, res in produced if any(v in res for v in vals)] if vals else []
                r = witness.call({"op": "begin", "stmt": w["stmt"], "sig": w["sig"], "rho": w["rho"], "req": req.hex(), "wedges": wedges})
                if "refused" in r:
                    return types.CallToolResult(content=[types.TextContent(type="text", text=f"refused ({r['refused']})")],
                                                isError=True, **{"_meta": {"wdal": r}})
                if "error" in r:
                    return types.CallToolResult(content=[types.TextContent(type="text", text=r["error"])], isError=True,
                                                **{"_meta": {"wdal": r}})
            result, error = runtime.run_function(state["env"], name, arguments)
            live["trace"].append((name, dict(arguments or {})))
            text = str(error) if error else str(result)
            if witness is not None:
                f = witness.call({"op": "finish", "h": r["h"], "res": text.encode().hex()})
                meta = {"wdal": {"h": r["h"], "pos": r["pos"], "rcpt": f["rcpt"], "wedges": len(wedges)}}
                produced.append((r["h"], norm(text)))
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=bool(error), **{"_meta": meta})

    manager = StreamableHTTPSessionManager(app=server, json_response=True, stateless=False)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    app = Starlette(routes=[Mount("/mcp", app=manager.handle_request)], lifespan=lifespan)
    print(f"gateway {suite_name} on {port} (wdal={'on' if witness else 'off'})", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
