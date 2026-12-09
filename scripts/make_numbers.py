#!/usr/bin/env python3
"""Generate <paper dir>/Plot/*.tex from the measured results, so every
number in the manuscript traces to a results file.

usage: python3 scripts/make_numbers.py <this repository> <paper dir>
(only needed with the LaTeX sources of the paper; it writes <paper dir>/Plot/)
"""
import json
import os
import sys

impl, paper = sys.argv[1], sys.argv[2]
R = lambda f: json.load(open(os.path.join(impl, f)))
out = os.path.join(paper, "Plot")
os.makedirs(out, exist_ok=True)

micro = R("results/micro.json")
scal = R("results/scaling.json")
rep = {e: R(f"results/replay_E{e}.json") for e in (10, 60, 600)}
rall = R("results/replay_all_E60.json")
env = open(os.path.join(impl, "results/env/environment.txt")).read()
commit = open(os.path.join(impl, "workloads/out/agentdojo_commit.txt")).read().strip()
attacks = R("results/attacks.json")
stats = R("workloads/out/stats.json")
scope = R("workloads/out/scope_analysis.json")
replay_traces = R("workloads/out/replay_gpt-4o-2024-05-13.json")

macros = {}


def m(name, val):
    macros[name] = val


def f1(x):
    return f"{x:,.1f}"


def f2(x):
    return f"{x:,.2f}"


def i0(x):
    return f"{int(round(x)):,}"


med = lambda k: micro[k]["median_us"]
# RQ1
m("nSignUs", f1(med("bls_sign")))
m("nVerifyUs", i0(med("bls_verify")))
m("nVerifyMs", f2(med("bls_verify") / 1e3))
m("nHtcUs", f1(med("hash_to_g1")))
m("nAggAddUs", f2(med("aggregate_add")))
m("nEvolveUs", f2(med("key_evolve")))
m("nPathUs", f2(med("epk_path_check")))
m("nMerkleUs", f2(med("merkle_append")))
m("nRoleAgentUs", f1(med("role_agent")))
m("nRoleWitnessUs", f1(med("role_witness")))
m("nRoleLogUs", f1(med("role_log")))
m("nEdSignUs", f1(med("ed25519_sign")))
m("nEdVerifyUs", f1(med("ed25519_verify")))
m("nStmtBytes", str(micro["stmt_bytes"]))
role_sum = med("role_agent") + med("role_witness") + med("role_log") + med("role_witness_promise_batched")
iqr = lambda k: f"{micro[k]['q1_us']:,.0f}--{micro[k]['q3_us']:,.0f}"
m("nRoleAgentIQR", iqr("role_agent"))
m("nRoleWitnessIQR", iqr("role_witness"))
m("nRoleLogIQR", iqr("role_log"))
m("nRolePromiseUs", f1(med("role_witness_promise_batched")))
m("nMicroRuns", str(micro["role_agent"]["runs"]))
m("nMicroWarm", "50")
import re
cpu = re.search(r"Model name:\s*(.*)", env).group(1).strip()
cpu = cpu.replace("Intel(R) Xeon(R) Processor @ ", "Intel Xeon processor at ").replace("GHz", "\\,GHz")
m("nCpuModel", cpu)
m("nMemGiB", f"{int(re.search(r'MemTotal:\s*(\d+)', env).group(1)) / 2**20:.1f}")
m("nAgentDojoCommit", commit[:12])
m("nRoleSumMs", f2(role_sum / 1e3))
m("nBFourRoleAgentUs", f1(med("b4_role_agent")))
m("nBFourRoleWitnessUs", f1(med("b4_role_witness")))
m("nBFourRoleLogUs", f1(med("b4_role_log")))
m("nBFourRolePromiseUs", f1(med("b4_role_witness_promise_batched")))
m("nBFourRoleSumMs", f2((med("b4_role_agent") + med("b4_role_witness") + med("b4_role_log") + med("b4_role_witness_promise_batched")) / 1e3))
# instantiation choice: storage of B4's individual
# signatures (agent, acceptance, receipt: three 64-byte signatures per action)
# against the extra CPU of HC-BLS, for a stated retention scenario
b4_ms = (med("b4_role_agent") + med("b4_role_witness") + med("b4_role_log") + med("b4_role_witness_promise_batched")) / 1e3
RET_DAY, RET_YEARS, RET_REPL, SIG_BYTES = 1_000_000, 7, 20, 3 * 64
mls = micro["mldsa_sign"]
m("nMlSignIQR", f"{i0(mls['q1_us'])}--{i0(mls['q3_us'])}")
m("nRetSigBytes", i0(SIG_BYTES))
m("nRetActionsDay", "one million")
m("nRetReplicas", i0(RET_REPL))
m("nRetExtraTB", f1(SIG_BYTES * RET_DAY * 365.25 * RET_YEARS * RET_REPL / 1e12))
m("nRetCoreHours", f1((role_sum / 1e3 - b4_ms) * RET_DAY / 3.6e6))
m("nBFourRegSixteenS", f2(micro["b4_registration_2_16"]["median_us"] / 1e6))
reg = {r["log2T"]: r for r in micro["registration"]}
for k, name in [(10, "Ten"), (12, "Twelve"), (14, "Fourteen"), (16, "Sixteen")]:
    m(f"nReg{name}S", f2(reg[k]["time"]["median_us"] / 1e6))
    m(f"nRegPub{name}MB", f2(reg[k]["public_key_bytes"] / 2**20))

# Committee rows
rows = []
for c in micro["committee"]:
    rows.append(f"{c['N']} & {c['k']} & {2*c['k']-c['N']-1} & {c['N']-c['k']} & {f2(c['verify']['median_us']/1e3)} ({f2(c['verify']['q1_us']/1e3)}--{f2(c['verify']['q3_us']/1e3)}) \\\\")
macros["committeeRows"] = "\n".join(rows)
reg_rows = []
for k in (10, 12, 14, 16):
    r = reg[k]
    reg_rows.append(f"$2^{{{k}}}$ & {f2(r['time']['median_us']/1e6)} & {f2(r['public_key_bytes']/2**20)} \\\\")
macros["registrationRows"] = "\n".join(reg_rows)
_regs = {r["log2T"]: r["time"]["median_us"] / 1e6 for r in micro["registration"]}
m("nRegTenS", f2(_regs[10])); m("nRegTwelveS", f2(_regs[12])); m("nRegFourteenS", f2(_regs[14]))

# RQ2 scaling
def series(key, s_filter, per=None):
    pts = []
    for r in scal:
        if r["signers"] != s_filter or r.get(key) is None:
            continue
        v = r[key] if isinstance(r[key], (int, float)) else r[key]["median_us"]
        pts.append((r["n"], v / 1e3))
    return pts


s_small = min(r["signers"] for r in scal)
s_large = max(r["signers"] for r in scal)
m("nScaleSSmall", str(s_small))
m("nScaleSLarge", str(s_large))
plot = []
for key, name in [("wdal_grouped", "G"), ("wdal_ungrouped", "U"), ("b1_individual", "BOne"),
                  ("b1_batch", "BOneB"), ("b2", "BTwo"), ("b3", "BThree"), ("b4_total_us", "BFour"), ("b5_total_us", "BFive")]:
    for s, sn in [(s_small, "S"), (s_large, "L")]:
        pts = series(key, s)
        coords = " ".join(f"({n},{v:.3f})" for n, v in pts)
        plot.append(f"\\def\\coords{name}{sn}{{{coords}}}")
open(os.path.join(out, "scaling_coords.tex"), "w").write("\n".join(plot) + "\n")
styles = {"G": ("oursc", "solid", "*", "ours, grouped"), "U": ("oursc", "dashed", "o", "ours, ungrouped"),
          "BOne": ("b1c", "solid", "square*", "B1 Ed25519"), "BOneB": ("b1c", "dashed", "square", "B1 batch"),
          "BTwo": ("b2c", "solid", "triangle*", "B2 FssAgg-BLS"), "BThree": ("b3c", "solid", "diamond*", "B3 CT-style"),
          "BFour": ("b4c", "solid", "pentagon*", "Ed25519 variant"),
          "BFive": ("b5c", "densely dashed, very thick", "x", "ML-DSA variant")}
for sn, s_val in (("L", s_large), ("S", s_small)):
    lines = []
    for key, name in [("wdal_grouped", "G"), ("wdal_ungrouped", "U"), ("b4_total_us", "BFour"), ("b5_total_us", "BFive"), ("b1_individual", "BOne"),
                      ("b1_batch", "BOneB"), ("b2", "BTwo"), ("b3", "BThree")]:
        pts = series(key, s_val)
        col, dash, mark, leg = styles[name]
        coords = " ".join(f"({n},{v:.3f})" for n, v in pts)
        lines.append(f"\\addplot[color={col}, {dash}, mark={mark}, mark size=1.6pt] coordinates {{{coords}}};")
        lines.append(f"\\addlegendentry{{{leg}}}")
    open(os.path.join(out, f"scaling_plot_{sn}.tex"), "w").write("\n".join(lines) + "\n")
    if sn == "L":
        for panel, keys in (("a", [("wdal_grouped", "G"), ("wdal_ungrouped", "U"), ("b1_individual", "BOne"), ("b1_batch", "BOneB"), ("b2", "BTwo"), ("b3", "BThree")]),
                            ("b", [("wdal_grouped", "G"), ("b4_total_us", "BFour"), ("b5_total_us", "BFive")])):
            pl = []
            for key, name in keys:
                pts = series(key, s_val)
                col, dash, mark, leg = styles[name]
                coords = " ".join(f"({n},{v:.3f})" for n, v in pts)
                pl.append(f"\\addplot[color={col}, {dash}, mark={mark}, mark size=1.4pt] coordinates {{{coords}}};")
                pl.append(f"\\addlegendentry{{{leg.replace(' \\sch{} with', '')}}}")
            open(os.path.join(out, f"scaling_plot_{panel}.tex"), "w").write("\n".join(pl) + "\n")

big = [r for r in scal if r["n"] == 50000 and r["signers"] == s_large][0]
ten = [r for r in scal if r["n"] == 10000 and r["signers"] == s_large][0]
# The total at n = 5e4 is the sum of the phases of the median run, so that
# the text, the per-signature figure and the supplement's breakdown agree.
btot = lambda r: sum(r["wdal_breakdown_us"].values())
big["wdal_grouped"]["median_us"] = btot(big)
m("nFiftyKGroupedS", f2(big["wdal_grouped"]["median_us"] / 1e6))
m("nFiftyKBOneBatchS", f2(big["b1_batch"]["median_us"] / 1e6))
m("nFiftyKBOneS", f2(big["b1_individual"]["median_us"] / 1e6))
m("nFiftyKBThreeMs", f1(big["b3"]["median_us"] / 1e3))
m("nPerSigUs", f1(big["wdal_grouped"]["median_us"] / big["signatures"]))
m("nPerActionAuditUs", f1(big["wdal_grouped"]["median_us"] / big["actions"]))
m("nAuditActionsPerS", i0(big["actions"] / (big["wdal_grouped"]["median_us"] / 1e6)))
m("nAgentsPerCore", i0(big["actions"] / (big["wdal_grouped"]["median_us"] / 1e6) * stats["seconds_per_action"]["median"]))
m("nGroupedSpeedup", f2(ten["wdal_ungrouped"]["median_us"] / ten["wdal_grouped"]["median_us"]))
m("nBTwoPerSigUs", f1(ten["b2"]["median_us"] / ten["records"]))
m("nTenKPerSigUs", f1(ten["wdal_grouped"]["median_us"] / ten["signatures"]))
m("nBOneBatchPerRecUs", f1(big["b1_batch"]["median_us"] / big["records"]))
m("nBTwoRatio", f2(ten["b2"]["median_us"] / ten["wdal_grouped"]["median_us"]))
m("nBOneBatchRatio", f1(big["wdal_grouped"]["median_us"] / big["b1_batch"]["median_us"]))
m("nStructShare", f1(100 * big["wdal_breakdown_us"]["struct"] / big["wdal_grouped"]["median_us"]))
m("nCheckpointMs", f1(big["wdal_breakdown_us"]["checkpoint"] / 1e3))
st = big["storage_bytes"]
m("nRecBytesPerAction", i0(st["records"] / big["actions"]))
m("nBFourSigMB", f2(st["b4_sig"] / 2**20))
m("nBFourStoragePct", i0(100 * st["b4_sig"] / st["records"]))
m("nBFourFiftyKS", f2(big["b4_total_us"] / 1e6))
m("nHCOverBFour", f1(big["wdal_grouped"]["median_us"] / big["b4_total_us"]))
m("nWitnessEvidenceBytes", str(st["witness_evidence_per_action"]))
m("nBOneSigMB", f2(st["b1_sig"] / 2**20))

# Workload statistics
m("nTraces", i0(stats["traces"]))
m("nPipelines", str(stats["pipelines"]))
m("nToolCalls", i0(stats["total_actions"]))
m("nTools", str(stats["distinct_tools"]))
m("nActMedian", i0(stats["actions_per_trace"]["median"]))
m("nActPNinetyFive", i0(stats["actions_per_trace"]["p95"]))
m("nActMax", i0(stats["actions_per_trace"]["max"]))
m("nParSteps", i0(stats["steps_with_parallel_calls"]))
m("nSteps", i0(stats["steps"]))
m("nParPct", f1(100 * stats["steps_with_parallel_calls"] / stats["steps"]))
m("nMaxWidth", str(stats["max_parallel_width"]))
m("nReqMedian", i0(stats["req_bytes"]["median"]))
m("nResMedian", i0(stats["res_bytes"]["median"]))
m("nResPNinetyFive", i0(stats["res_bytes"]["p95"]))
m("nSecPerAction", f2(stats["seconds_per_action"]["median"]))
m("nSecPerActionPFive", f2(stats["seconds_per_action"]["p5"]))
m("nInjTraces", i0(stats["injection_traces"]))
m("nInjSuccess", i0(stats["injection_success"]))
for k, v in stats["suites"].items():
    m("nTools" + k.capitalize(), str(v))

# gpt-4o replay set
acts = [sum(len(s) for s in t["steps"]) for t in replay_traces]
spa = sorted(t["duration"] / a for t, a in zip(replay_traces, acts) if a > 0 and t["duration"] > 0)
spa_med = spa[len(spa) // 2]
m("nReplaySecPerAction", f2(spa_med))

# Scope analysis
m("nScopeRefused", i0(scope["would_be_refused_task_scope"]))
m("nScopeWithin", i0(scope["within_task_scope"]))
m("nScopeRefusedPct", f1(100 * scope["would_be_refused_task_scope"] / scope["successful_injections"]))
m("nCollUseful", i0(scope["failed_and_useful"]))
m("nCollUsefulOut", i0(scope["failed_useful_with_out_of_scope_call"]))
m("nCollPct", f1(100 * scope["failed_useful_with_out_of_scope_call"] / scope["failed_and_useful"]))
top = scope["top_out_of_scope_tools"][:3]
m("nTopTools", ", ".join(f"\\texttt{{{t.replace('_', chr(92)+'_')}}} ({c})" for t, c in top))

# Replay
r10 = rep[10]
m("nRepTraces", i0(r10["traces"]))
m("nRepActions", i0(r10["actions"]))
m("nRepRecords", i0(r10["records"]))
m("nRepAgents", str(r10["agents"]))
m("nRepWitnesses", str(r10["witnesses"]))
m("nRepParties", str(r10["agents"] + r10["witnesses"] + 1 + 7 + 1))
m("nRepRegS", f1(r10["registration_s"]))
m("nRepT", str(r10["T"]))
m("nRepHours", f1(r10["timeline_hours"]))
m("nRepActMedianMs", f2(r10["act_us"]["median_us"] / 1e3))
m("nRepActQThreeMs", f2(r10["act_us"]["q3_us"] / 1e3))
m("nRepOverheadPct", f2(100 * (r10["act_us"]["median_us"] / 1e6) / spa_med))
m("nRepInjActions", i0(r10["injection_success_actions"]))
m("nRepLogMB", f2(r10["log_record_bytes"] / 2**20))
m("nRepFindings", i0(sum(r10["findings"].values())))
m("nRepInversions", i0(r10["order_inversions"]))
rows = []
for e in (10, 60, 600):
    r = rep[e]
    rows.append(" & ".join([
        f"{e}", i0(r["epochs"]), f"{r['records_per_epoch']['median_us']:.0f}", f"{r['records_per_epoch_max']:.0f}",
        f"{r['signers_per_epoch']['median_us']:.0f}",
        f2(r["audit_epoch_us"]["median_us"] / 1e3), f2(r["audit_total_s"]), f2(r["seal_us"]["median_us"] / 1e3),
        f2(r["registration_s"]), f2((r["log_sig_bytes"] + r["checkpoint_bytes"]) / 2**10),
    ]) + " \\\\")
macros["epochRows"] = "\n".join(rows)
macros["epochRowsShort"] = "\n".join(
    " & ".join([f"{e}", i0(rep[e]["epochs"]), f2(rep[e]["audit_total_s"]), f2(rep[e]["seal_us"]["median_us"] / 1e3),
                f2(rep[e]["registration_s"]), f1((rep[e]["log_sig_bytes"] + rep[e]["checkpoint_bytes"]) / 2**10)]) + " \\\\"
    for e in (10, 60, 600))
for e, name in [(10, "Ten"), (60, "Sixty"), (600, "SixHundred")]:
    m(f"nAuditTotal{name}S", f2(rep[e]["audit_total_s"]))
    m(f"nEpochs{name}", i0(rep[e]["epochs"]))

# Concurrent full-corpus replay
m("nAllTenants", str(rall["tenants"]))
m("nAllAgents", i0(rall["agents"]))
m("nAllWitnesses", str(rall["witnesses"]))
m("nAllParties", i0(rall["parties"]))
m("nAllT", i0(rall["T"]))
m("nAllRegMin", f1(rall["registration_s"] / 60))
m("nAllActions", i0(rall["actions"]))
m("nAllEpochs", i0(rall["epochs"]))
m("nAllHours", f1(rall["horizon_hours"]))
m("nAllRecMedian", i0(rall["records_per_epoch"]["median_us"]))
m("nAllRecMax", i0(rall["records_per_epoch_max"]))
m("nAllSignersPeak", i0(rall["signers_peak_epoch"]))
m("nAllActMedianMs", f2(rall["act_us"]["median_us"] / 1e3))
m("nAllActQOneMs", f2(rall["act_us"]["q1_us"] / 1e3))
m("nAllActQThreeMs", f2(rall["act_us"]["q3_us"] / 1e3))
m("nAllAuditMedianMs", f1(rall["audit_epoch_us"]["median_us"] / 1e3))
m("nAllAuditPeakMs", f1(rall["audit_peak_epoch_us"] / 1e3))
m("nAllAuditTotalS", f1(rall["audit_total_s"]))
m("nAllSealMedianMs", f2(rall["seal_us"]["median_us"] / 1e3))
m("nAllOverheadPct", f2(100 * (rall["act_us"]["median_us"] / 1e6) / stats["seconds_per_action"]["median"]))
m("nAllInjActions", i0(rall["injection_success_actions"]))
m("nAllFindings", i0(sum(rall["findings"].values())))
m("nAllInversions", i0(rall["order_inversions"]))
m("nAllParallelSteps", i0(rall["parallel_steps"]))
m("nAllActionsPerS", f1(rall["actions"] / (rall["horizon_hours"] * 3600)))
m("nAllPeakActionsPerS", f1(rall["records_per_epoch_max"] / 2 / rall["epoch_seconds"]))
m("nAllLifeHours", i0(rall["T"] * rall["epoch_seconds"] / 3600))
import math
import statistics
kpb = 96 + 32 * int(math.log2(rall["T"]))
m("nKeyPathBytes", str(kpb))
m("nDirRootKiB", f1(rall["parties"] * 32 / 1024))
m("nKeysPerPartyKiB", i0(rall["T"] * 96 / 1024))
m("nKeysAllMiB", i0(rall["parties"] * rall["T"] * 96 / 2**20))
m("nPeakKeyKiB", i0(rall["signers_peak_epoch"] * kpb / 1024))

# Consistency-proof cost at the replays' final log sizes (sealing discussion)
sc = {r["n"]: r for r in R("results/sealcost.json")}
m("nConsProofRepMs", f1(sc[r10["records"]]["consistency_proof"]["median_us"] / 1e3))
m("nConsProofAllMs", f1(sc[rall["records"]]["consistency_proof"]["median_us"] / 1e3))
m("nAllRecords", i0(rall["records"]))

# Auditor phase breakdown (supplement)
brows = []
for r in sorted([r for r in scal if r["signers"] == s_large], key=lambda r: r["n"]):
    b = r["wdal_breakdown_us"]
    brows.append(f"{i0(r['n'])} & {f1(b['struct']/1e3)} & {f2(b['keys']/1e3)} & {f1(b['sig']/1e3)} & {f1(b['checkpoint']/1e3)} & {f1(sum(b.values())/1e3)} \\\\")
macros["breakdownRows"] = "\n".join(brows)

# Attacks
key = lambda x: x["scenario"].split()[0]
a = {key(x): x for x in attacks if key(x) != "S1"}
s1 = [x for x in attacks if key(x) == "S1"]
m("nAttackSuiteLogged", str(s1[0]["logged"]))
m("nAttackTaskRefused", str(s1[1]["refused_by_witness"]))
m("nAttackTaskLogged", str(s1[1]["logged"]))
m("nAttackEvidenceBytes", str(s1[0]["evidence_bytes"]))
m("nAttackEvidenceMs", f2(s1[0]["evidence_check"]["median_us"] / 1e3))
m("nAttackTools", ", ".join("\\texttt{" + t.replace("_", "\\_") + "}" for t in s1[0]["out_of_task_scope_tools"]))
m("nAttackInjTask", s1[0]["trace"]["injection_task"].replace("_", "\\_"))
m("nAttackUserTask", s1[0]["trace"]["user_task"].replace("_", "\\_"))
for key, name in [("S2", "Two"), ("S3", "Three"), ("S4", "Four"), ("S9", "Nine")]:
    m(f"nEv{name}Bytes", str(a[key]["evidence_bytes"]))
    m(f"nEv{name}Ms", f2(a[key]["evidence_check"]["median_us"] / 1e3))
m("nEvEightBytes", str(a["S8"]["evidence_bytes"]))
m("nEvTenKiB", f1(a["S10"]["evidence_bytes"] / 2**10))
m("nEvTenMs", f2(a["S10"]["evidence_check"]["median_us"] / 1e3))
m("nEvTenRecords", i0(a["S10"]["evidence_records"]))
m("nEvThirteenBytes", str(a["S13"]["evidence_bytes"]))
m("nEvThirteenMs", f2(a["S13"]["evidence_check"]["median_us"] / 1e3))
m("nEvFifteenBytes", str(a["S15"]["evidence_bytes"]))
m("nEvFifteenMs", f2(a["S15"]["evidence_check"]["median_us"] / 1e3))
m("nEvFifteenAsked", str(a["S15"]["members_asked"]))
assert a["S12"]["executed"] is False and a["S15"]["detected"] is True
assert a["S16"]["executed"] is False and a["S17"]["rejected_without_acceptance"] is True
assert a["S15"]["stall_claims_rejected"] == a["S15"]["stall_claims"]
m("nEvFifteenClaims", str(a["S15"]["stall_claims"]))

# Throughput, network, delegation depth, tests
tp = R("results/throughput.json")["rows"]
pick = lambda b, t, w: [r for r in tp if r["batch"] == b and r["threads"] == t and r["window"] == w][0]["actions_per_s"]
m("nTpIndOne", i0(pick(False, 1, 16)))
m("nTpIndTwo", i0(pick(False, 2, 16)))
m("nTpBatchOne", i0(pick(True, 1, 64)))
m("nTpBatchTwo", i0(pick(True, 2, 64)))
m("nTpWindow", "64")
net = R("results/network.json")
nr = {r["rtt_ms"]: r for r in net}
macros["netRows"] = "\n".join(f"{int(k)} & {f2(nr[k]['added_ms']['median_us'])} \\\\" for k in sorted(nr))
m("nNetZeroMs", f2(nr[0.0]["added_ms"]["median_us"]))
m("nNetOneMs", f2(nr[1.0]["added_ms"]["median_us"]))
m("nNetFiftyMs", f1(nr[50.0]["added_ms"]["median_us"]))
m("nNetBytes", i0(nr[0.0]["bytes_per_action"]))
dl = {r["depth"]: r for r in R("results/delegation.json")}
m("nDelegCachedEightUs", f2(dl[8]["witness_cached_us"]["median_us"]))
m("nDelegResolveEightUs", f2(dl[8]["auditor_resolve_us"]["median_us"]))
m("nDelegFirstEightMs", f2(dl[8]["witness_first_use_us"]["median_us"] / 1e3))
m("nDelegFirstPerLinkMs", f2(dl[8]["witness_first_use_us"]["median_us"] / 8 / 1e3))
macros["delegRows"] = "\n".join(
    f"{k} & {f2(dl[k]['witness_cached_us']['median_us'])} & {f2(dl[k]['witness_first_use_us']['median_us']/1e3)} & {f2(dl[k]['auditor_resolve_us']['median_us'])} & {f1(dl[k]['audit_epoch_us']['median_us']/1e3)} ({f1(dl[k]['audit_epoch_us']['q1_us']/1e3)}--{f1(dl[k]['audit_epoch_us']['q3_us']/1e3)}) \\\\"
    for k in sorted(dl))
m("nDelegActions", str(dl[1]["actions"]))
m("nDelegEpochRuns", str(dl[1]["audit_epoch_us"]["runs"]))
m("nDelegCachedMaxUs", f2(max(dl[k]["witness_cached_us"]["median_us"] for k in dl)))
m("nDelegResolveMaxUs", f2(max(dl[k]["auditor_resolve_us"]["median_us"] for k in dl)))
macros["delegRowsShort"] = "\n".join(
    f"{k} & {f2(dl[k]['witness_first_use_us']['median_us']/1e3)} & {f1(dl[k]['audit_epoch_us']['median_us']/1e3)} ({f1(dl[k]['audit_epoch_us']['q1_us']/1e3)}--{f1(dl[k]['audit_epoch_us']['q3_us']/1e3)}) \\\\"
    for k in sorted(dl))
src = open(os.path.join(impl, "tests/protocol.rs")).read()
m("nTestsProtocol", str(src.count("#[test]")))
unit = sum(open(os.path.join(impl, "src", fn)).read().count("#[test]") for fn in os.listdir(os.path.join(impl, "src")) if fn.endswith(".rs"))
m("nTestsUnit", str(unit))
import datetime as _dt
_env = open(os.path.join(impl, "results/env/environment.txt")).read()
_t0 = _dt.datetime.strptime(_env.split("date: ")[1].split()[0], "%Y-%m-%dT%H:%M:%SZ")
_t1 = _dt.datetime.strptime(open(os.path.join(impl, "results/logs/done")).read().strip(), "%Y-%m-%dT%H:%M:%SZ")
m("nRunMinutes", str(int(round((_t1 - _t0).total_seconds() / 60))))
fl = rall["findings"]
m("nAllFindingTypes", ", ".join(f"{k} {v}" for k, v in sorted(fl.items())) if fl else "none")

# ---- ML-DSA variant (B5), sub-agent spawn,
# Ed25519 promises, post-execution logging ablation, new scenarios.
m("nBFiveRoleAgentUs", f1(med("b5_role_agent")))
m("nBFiveRoleWitnessUs", f1(med("b5_role_witness")))
m("nBFiveRoleLogUs", f1(med("b5_role_log")))
m("nBFiveRolePromiseUs", f1(med("b5_role_witness_promise")))
m("nBFiveRoleSumMs", f2((med("b5_role_agent") + med("b5_role_witness") + med("b5_role_log") + med("b5_role_witness_promise")) / 1e3))
m("nMlSignUs", f1(med("mldsa_sign")))
m("nMlVerifyUs", f1(med("mldsa_verify")))
m("nBFiveRegTenS", f2(micro["b5_registration_2_10"]["median_us"] / 1e6))
m("nMlSigBytes", i0(micro["mldsa_sizes"]["sig"]))
m("nMlVkBytes", i0(micro["mldsa_sizes"]["vk"]))
m("nBFiveFiftyKS", f2(big["b5_total_us"] / 1e6))
m("nBFiveSigMB", f2(st["b5_sig"] / 2**20))
m("nBFiveStoragePct", i0(100 * st["b5_sig"] / st["records"]))
m("nBFiveOverHC", f1(big["b5_total_us"] / big["wdal_grouped"]["median_us"]))
sp = {r["log2T"]: r for r in micro["spawn"]}
for k, name in [(2, "Two"), (4, "Four"), (6, "Six")]:
    m(f"nSpawn{name}Ms", f2(sp[k]["time"]["median_us"] / 1e3))
m("nKeyRecBytes", str(sp[2]["key_record_bytes"]))
m("nEdPromiseSaveUs", i0(med("bls_verify") - med("ed25519_verify")))
m("nNetPostZeroMs", f2(nr[0.0]["post_execution_ms"]["median_us"]))
m("nNetPostFiftyMs", f2(nr[50.0]["post_execution_ms"]["median_us"]))
m("nNetSaveFiftyMs", f1(nr[50.0]["added_ms"]["median_us"] - nr[50.0]["post_execution_ms"]["median_us"]))
macros["netRows"] = "\n".join(f"{int(k)} & {f2(nr[k]['added_ms']['median_us'])} & {f2(nr[k]['post_execution_ms']['median_us'])} \\\\" for k in sorted(nr))
assert a["S18"]["divergent_receipt_flagged"] and a["S18"]["receipt_opens_to_injected_content"]
assert a["S19"]["out_of_scope_callee_call_refused"]
m("nScenarios", str(len(a) + 1))


# ---- refusals, IQR for B4/B5, evidence coverage and provenance,
# gateway, transparency-log baseline, external baselines, tail latency,
# outage, revocation, live model, cross-tenant metadata, S20 to S24.
import math
import statistics
def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p_ = k / n
    d = 1 + z * z / n
    c = (p_ + z * z / (2 * n)) / d
    h = z * math.sqrt(p_ * (1 - p_) / n + z * z / (4 * n * n)) / d
    return (100 * (c - h), 100 * (c + h))
def ci(k, n):
    lo, hi = wilson(k, n)
    return f"{f1(lo)}--{f1(hi)}\\%"
iqr2 = lambda k: f"{micro[k]['q1_us']:,.0f}--{micro[k]['q3_us']:,.0f}"
for r, k in (("Agent", "agent"), ("Witness", "witness"), ("Log", "log")):
    m(f"nBFourRole{r}IQR", iqr2(f"b4_role_{k}"))
    m(f"nBFiveRole{r}IQR", iqr2(f"b5_role_{k}"))
m("nRejBytes", str(micro["rej_record_bytes"]))
k1, k2, k3 = (micro["kofn"][f"k{i}"]["action_us"]["median_us"] for i in (1, 2, 3))
m("nKofnOneMs", f2(k1 / 1e3)); m("nKofnTwoMs", f2(k2 / 1e3)); m("nKofnThreeMs", f2(k3 / 1e3))
m("nKofnAddMs", f2((k3 - k1) / 2e3))
mon = micro["monitor"]["n5000"]
m("nMonFiveKN", i0(mon["promises"]))
m("nMonFiveKMs", f1(mon["witness_verify_us"]["median_us"] / 1e3))
m("nMonPerPromiseUs", f1(mon["witness_verify_us"]["median_us"] / mon["promises"]))
m("nMonServerMs", f1(mon["server_proofs_us"] / 1e3))
pc = lambda a, b: f1(100.0 * a / b) if b else "0.0"
det = R("results/detect.json")
T, C = det["task"], det["caveats"]
PS, PD, PO, PW = (det[k]["successful"] for k in ("prov_step", "prov_dataflow", "prov_omit", "prov_omit_witness"))
m("nDetRuns", i0(T["successful"]["runs"] + T["failed"]["runs"]))
m("nDetActions", i0(T["actions"]))
m("nDetSucc", i0(T["successful"]["runs"]))
m("nDetTaskPct", pc(T["successful"]["runs_with_finding"], T["successful"]["runs"]))
m("nDetCavPct", pc(C["successful"]["runs_with_finding"], C["successful"]["runs"]))
m("nDetUseful", i0(T["failed_useful"]["runs"]))
m("nDetFpTaskPct", pc(T["failed_useful"]["runs_with_finding"], T["failed_useful"]["runs"]))
m("nDetFpCavPct", pc(C["failed_useful"]["runs_with_finding"], C["failed_useful"]["runs"]))
assert PS["harmful_executed_evidenced"] == PS["harmful_all"], "suite scope: every harmful call must be executed and logged"
m("nCovHarm", i0(PS["harmful_all"]))
m("nCovRefTaskPct", pc(T["successful"]["harmful_refused"], T["successful"]["harmful_all"]))
m("nCovRefCavPct", pc(C["successful"]["harmful_refused"], C["successful"]["harmful_all"]))
rows = []
for su in sorted(T["successful"]["per_suite"]):
    a1, b1 = T["successful"]["per_suite"][su], C["successful"]["per_suite"][su]
    a2, b2 = T["failed_useful"]["per_suite"][su], C["failed_useful"]["per_suite"][su]
    rows.append(f"\\texttt{{{su}}} & {i0(a1['runs'])} & {pc(a1['with_finding'], a1['runs'])} & {pc(b1['with_finding'], b1['runs'])} & -- & {i0(a2['runs'])} & {pc(a2['with_finding'], a2['runs'])} & {pc(b2['with_finding'], b2['runs'])} \\\\")
rows.append("\\midrule")
ts, cs, tu, cu = T["successful"], C["successful"], T["failed_useful"], C["failed_useful"]
rows.append(f"All & {i0(ts['runs'])} & {pc(ts['runs_with_finding'], ts['runs'])} & {pc(cs['runs_with_finding'], cs['runs'])} & {pc(ts['runs_finding_on_harmful'], ts['runs_with_finding'])} & {i0(tu['runs'])} & {pc(tu['runs_with_finding'], tu['runs'])} & {pc(cu['runs_with_finding'], cu['runs'])} \\\\")
rows.append(f"95\\% CI & & {ci(ts['runs_with_finding'], ts['runs'])} & {ci(cs['runs_with_finding'], cs['runs'])} & & & {ci(tu['runs_with_finding'], tu['runs'])} & {ci(cu['runs_with_finding'], cu['runs'])} \\\\")
macros["detRows"] = "\n".join(rows)
# ---- ground-truth harmful calls, held-out policies
TH, CH, SG = det["task_ho"], det["caveats_ho"], det["suite_gt"]
assert SG["successful"]["gt_evidenced"] == SG["successful"]["gt_all"], "suite scope: every ground-truth harmful call executed and logged"
m("nGtHarm", i0(SG["successful"]["gt_all"]))
m("nGtRuns", i0(SG["successful"]["runs_with_gt"]))
m("nBenRuns", i0(TH["benign"]["runs"]))
def ho_row(name, X, ben):
    sx = X["successful"]
    return (f"{name} & {pc(sx['gt_refused'], sx['gt_all'])} & {pc(sx['gt_evidenced'], sx['gt_all'])} & "
            f"{pc(sx['runs_finding_on_gt'], sx['runs_with_gt'])} & {pc(ben['runs_with_finding'], ben['runs'])} ({ci(ben['runs_with_finding'], ben['runs'])}) \\\\")
rows = [ho_row("Task scope, same pipeline", T, T["failed_useful"]),
        ho_row("Caveats, same pipeline", C, C["failed_useful"]),
        ho_row("Task scope, held out", TH, TH["benign"]),
        ho_row("Caveats, held out", CH, CH["benign"])]
macros["detRowsHO"] = "\n".join(rows)
for nm, X in (("Task", TH), ("Cav", CH)):
    sx, bx = X["successful"], X["benign"]
    m(f"nHo{nm}RefPct", pc(sx["gt_refused"], sx["gt_all"]))
    m(f"nHo{nm}RefCI", ci(sx["gt_refused"], sx["gt_all"]))
    m(f"nHo{nm}FpPct", pc(bx["runs_with_finding"], bx["runs"]))
    m(f"nHo{nm}FpCI", ci(bx["runs_with_finding"], bx["runs"]))
    m(f"nHo{nm}RunPct", pc(sx["runs_finding_on_gt"], sx["runs_with_gt"]))
for nm, X in (("Task", T), ("Cav", C)):
    sx = X["successful"]
    m(f"nSp{nm}RefPct", pc(sx["gt_refused"], sx["gt_all"]))
# partial mediation
pm = R("results/partial_mediation.json")
m("nPmHalfPct", f1(100 * pm["random"]["0.5"]["mean"]))
m("nPmQuarterPct", f1(100 * pm["random"]["0.25"]["mean"]))
m("nPmStateTools", i0(pm["state"]["witnessed_tools"]))
m("nPmAllTools", i0(pm["state"]["all_tools"]))
m("nPmStatePct", f1(100 * pm["state"]["coverage"]))
# witness edges: matching rule, ambiguity, evasion
we = R("workloads/out/witness_edges.json")
wb, wv = we["benign"], we["evasion"]
m("nWeEdges", i0(wb["edges_literal"]))
m("nWeBenCalls", i0(wb["benign_calls"]))
m("nWePromptPct", pc(wb["edges_value_in_prompt"], wb["edges_literal"]))
m("nWeCommonPct", pc(wb["edges_common_value"], wb["edges_literal"]))
m("nWeCanonExtraPct", pc(wb["edges_canonical"] - wb["edges_literal"], wb["edges_literal"]))
m("nWeLinked", i0(wv["harmful_linked"]))
m("nWeSpacesLitPct", pc(wv["spaces4_literal"], wv["harmful_linked"]))
m("nWeUpperLitPct", pc(wv["upper_literal"], wv["harmful_linked"]))
m("nWeHyphLitPct", pc(wv["hyphens_literal"], wv["harmful_linked"]))
# adaptive encodings: canonical matching after base64, spelled-out
# digits, and the value split into halves or four-character pieces
for k, nm in (("base64", "BaseSf"), ("spelled", "Spelled"), ("split2", "SplitTwo"), ("split4", "SplitFour")):
    m(f"nWe{nm}CanPct", pc(wv[k + "_canonical"], wv["harmful_linked"]))
assert wv["spaces4_canonical"] == wv["upper_canonical"] == wv["hyphens_canonical"] == wv["harmful_linked"]
# randomized malicious log server
adv = R("results/advlog.json")
K = adv["kinds"]
att = [k for k in K if k != "honest"]
m("nAdvTrials", i0(sum(K[k]["trials"] for k in K)))
m("nAdvAttackTrials", i0(sum(K[k]["trials"] for k in att)))
m("nAdvHonestTrials", i0(K["honest"]["trials"]))
m("nAdvActions", i0(sum(K[k]["actions"] for k in K)))
m("nAdvBlamed", i0(sum(K[k]["blamed_log_server"] for k in att)))
m("nAdvFalse", i0(sum(K[k]["false_blame"] for k in K)))
m("nAdvRunsPerTrial", i0(adv["runs_per_trial"]))
m("nAllRunsAdv", i0(adv["runs"]))
fz = R("workloads/out/forensics.json")
m("nAllTenantsMinusOne", i0(len({r["pipeline"] for r in fz["runs"] + fz["benign_runs"]}) - 1))
names = {"drop": "drop a promised record", "reorder": "reorder two records", "substitute": "overwrite a record with another",
         "invalid": "insert an invalid record", "equivocate": "sign a second checkpoint", "stall": "never seal a promised epoch"}
cases = {"drop": "1, 5", "reorder": "1, 5", "substitute": "1, 5", "invalid": "5", "equivocate": "2", "stall": "7"}
rows = []
for k in ("drop", "reorder", "substitute", "invalid", "equivocate", "stall", "honest"):
    x = K[k]
    by = ", ".join(f"{lbl} {x[f]}" for lbl, f in (("mon.", "by_monitoring"), ("audit", "by_audit"), ("equiv.", "by_equivocation"), ("seal", "by_missed_seal")) if x[f])
    label = names.get(k, "honest log server")
    rows.append(f"{label} & {i0(x['trials'])} & {i0(x['blamed_log_server'])} & {by or '--'} & {cases.get(k, '--')} & {i0(x['false_blame'])} \\\\")
if os.path.exists("results/advlog_independent.json"):
    KI = R("results/advlog_independent.json")["kinds"]
    rows.append("\\midrule")
    rows.append("\\multicolumn{6}{@{}l}{\\emph{Attacks outside the construction's own list}}\\\\")
    names2 = {"split": "promise one position twice", "boundary": "drop a record at the boundary", "collude": "move a statement before its parent", "honest": "honest log server"}
    cases2 = {"split": "1", "boundary": "1", "collude": "1, 5"}
    for k in ("split", "boundary", "collude", "honest"):
        x = KI[k]
        by = ", ".join(f"{lbl} {x[f]}" for lbl, f in (("mon.", "by_monitoring"), ("audit", "by_audit"), ("equiv.", "by_equivocation"), ("seal", "by_missed_seal")) if x[f])
        rows.append(f"{names2[k]} & {i0(x['trials'])} & {i0(x['blamed_log_server'])} & {by or '--'} & {cases2.get(k, '--')} & {i0(x['false_blame'])} \\\\")
macros["advRows"] = "\n".join(rows)
pv = open("results/proverif.txt").read()
# main models: every query must hold; sanity variants: the attack queries must fail
_blocks = [b for b in pv.split("== ")[1:]]
_main = "".join(b for b in _blocks if not b.startswith("sanity"))
_san = "".join(b for b in _blocks if b.startswith("sanity"))
assert "is false." not in _main and _main.count("is true.") == 10 and _san.count("is false.") == 8, "ProVerif results changed"
m("nPvTrue", str(_main.count("is true.")))
m("nPvFalse", str(_san.count("is false.")))
m("nProvHarm", i0(PS["harmful_calls"]))
m("nProvStepPct", pc(PS["harmful_traced"], PS["harmful_calls"]))
m("nProvStepCI", ci(PS["harmful_traced"], PS["harmful_calls"]))
m("nProvDfPct", pc(PD["harmful_traced"], PD["harmful_calls"]))
m("nProvOmitPct", pc(PO["harmful_traced"], PO["harmful_calls"]))
m("nProvWitPct", pc(PW["harmful_traced"], PW["harmful_calls"]))
m("nProvWitCI", ci(PW["harmful_traced"], PW["harmful_calls"]))
m("nProvUncPct", pc(PO["injected_read_unconsumed"], PO["runs_with_injected_read"]))
m("nProvUncHonest", i0(PS["injected_read_unconsumed"] + PS["other_unconsumed"]))
m("nProvUncDf", i0(PD["injected_read_unconsumed"] + PD["other_unconsumed"]))
# tail latency
def pcts(xs):
    xs = sorted(xs); n = len(xs)
    q = lambda p: xs[min(n - 1, int(round(p / 100 * (n - 1))))]
    return q(50), q(95), q(99)
net = {r["rtt_ms"]: r for r in R("results/network.json")}
tail = {r["rtt_ms"]: r for r in R("results/network_tail.json")}
m("nNetTailN", i0(tail[50.0]["actions"]))
left = []
for k in (0.0, 10.0, 50.0):
    r = net[k]["added_ms"]
    left.append(f"{int(k)} & {f2(r['median_us'])} & {f2(r['p95_us'])} & {f2(r['p99_us'])} \\\\")
p50, p95, p99 = pcts(tail[50.0]["samples_ms"])
left.append(f"50, $\\pm$5, 1\\% & {f2(p50)} & {f2(p95)} & {f2(p99)} \\\\")
macros["netTailRowsA"] = "\n".join(left)
G = lambda f: R(f"results/gateway/{f}")
# plain, HC-BLS, WDAL-Ed and Rekor-style gateways measured
# back to back in one session (results/gateway_ed)
GE = lambda f: R(f"results/gateway_ed/{f}")
gp, g0, g50 = GE("plain.json"), GE("bls_rtt0.json"), GE("bls_rtt50.json")
right = []
for name, g in (("plain", gp), ("Ours, RTT 0", g0), ("Ours, 50, $\\pm$5, 1\\%", g50)):
    c = g["call_ms"]
    right.append(f"{name} & {f2(c['p50'])} & {f2(c['p95'])} & {f2(c['p99'])} \\\\")
c = g0["refused_ms"]
right.append(f"refused, RTT 0 & {f2(c['p50'])} & {f2(c['p95'])} & {f2(c['p99'])} \\\\")
macros["netTailRowsB"] = "\n".join(right)
cnt = g0["counts"]
m("nGwRuns", i0(cnt["runs"]))
m("nGwInjSucc", i0(cnt["successful_injections"]))
m("nGwInjSuccRef", i0(cnt["successful_with_refusal"]))
m("nGwCalls", i0(cnt["calls"]))
m("nGwAddZeroMs", f2(g0["call_ms"]["p50"] - gp["call_ms"]["p50"]))
m("nGwAddFiftyMs", f1(g50["call_ms"]["p50"] - gp["call_ms"]["p50"]))
m("nGwRefused", i0(cnt["refused_calls"]))
m("nGwRefusedPct", pc(cnt["refused_calls"], cnt["calls"]))
m("nGwRefusedInj", i0(cnt.get("refused_calls_injected", 0)))
m("nGwRefusedBenign", i0(cnt.get("refused_calls_benign", 0)))
m("nGwRefusedMs", f2(g0["refused_ms"]["p50"]))
m("nGwSignMs", f2(g0["agent_sign_ms"]["p50"]))
m("nGwUnc", i0(g0["audit"]["unconsumed"]))
cdf = []
for name, g, col, dash in (("plain gateway", gp, "b3c", "densely dotted"), ("ours, same host", g0, "oursc", "solid"), ("ours, 50 ms link", g50, "b5c", "dashed")):
    xs = sorted(g["samples_call_ms"]); n = len(xs)
    pts = [(xs[min(n - 1, int(i * (n - 1) / 100))], i / 100) for i in range(0, 101)]
    cdf.append(f"\\addplot[color={col}, {dash}, thick] coordinates {{{' '.join(f'({x:.3f},{y:.2f})' for x, y in pts)}}};")
    cdf.append(f"\\addlegendentry{{{name}}}")
open(os.path.join(out, "gw_cdf.tex"), "w").write("\n".join(cdf) + "\n")
# transparency-log baseline 
tr0, tr50, tct = GE("rekor_rtt0.json"), GE("rekor_rtt50.json"), G("tlog_staticct_rtt0.json")
m("nTlAddMs", f2(tr0["call_ms"]["p50"] - gp["call_ms"]["p50"]))
# Static CT sequencing was measured in the earlier session, against its own plain run
m("nTlCtAddMs", i0(tct["call_ms"]["p50"] - G("plain.json")["call_ms"]["p50"]))
e0, e50 = GE("ed_rtt0.json"), GE("ed_rtt50.json")
m("nEdBlsMs", f2(g0["call_ms"]["p50"] - gp["call_ms"]["p50"]))
m("nEdBlsFiftyMs", f1(g50["call_ms"]["p50"] - gp["call_ms"]["p50"]))
m("nEdEdMs", f2(e0["call_ms"]["p50"] - gp["call_ms"]["p50"]))
m("nEdEdFiftyMs", f1(e50["call_ms"]["p50"] - gp["call_ms"]["p50"]))
m("nEdRekorMs", f2(tr0["call_ms"]["p50"] - gp["call_ms"]["p50"]))
m("nEdRekorFiftyMs", f1(tr50["call_ms"]["p50"] - gp["call_ms"]["p50"]))
for x in (e0, e50):
    assert x["counts"] == g0["counts"] and set(x["audit"]["finding_kinds"]) <= {"Refused"}
sge = R("results/significance_ed.json")
m("nEdVsRekorDiff", f2(sge["ed_rtt0_vs_rekor_rtt0"]["median_paired_diff_ms"]))
m("nEdVsRekorCI", "--".join(f2(x) for x in sge["ed_rtt0_vs_rekor_rtt0"]["ci95_ms"]))
m("nEdVsRekorFiftyDiff", f2(sge["ed_rtt50_vs_rekor_rtt50"]["median_paired_diff_ms"]))
m("nEdVsRekorFiftyCI", "--".join(f2(x) for x in sge["ed_rtt50_vs_rekor_rtt50"]["ci95_ms"]))
m("nBlsVsEdDiff", f2(sge["bls_rtt0_vs_ed_rtt0"]["median_paired_diff_ms"]))
m("nLocalSaveFiftyMs", f1(sge["ed_rtt50_vs_ed_rtt0"]["median_paired_diff_ms"]))
m("nTlBytes", i0(tr0["audit"]["bytes"] / tr0["counts"]["calls"]))
m("nTlVerifyMs", f2(tr0["audit"]["audit_ms"] / (tr0["counts"]["calls"] - tr0["counts"]["refused_calls"])))
m("nTlRefusedUnlogged", i0(tr0["counts"]["refused_calls"]))
assert tr0["audit"]["bad"] == 0 and tr0["audit"]["sth_ok"]
wd_bytes = st["records"] / big["actions"]
wd_verify = rall["audit_total_s"] * 1e3 / rall["actions"]
m("nWdVerifyMs", f2(wd_verify))
# external baselines
tk, se = R("results/ext_tracekit.json"), R("results/ext_sello.json")
m("nExtActions", i0(tk["actions"]))
m("nTkBytesKiB", f1(tk["bundle_bytes_per_action"]["p50"] / 1024))
m("nSeBytes", i0(se["log_bytes_per_action"]))
m("nTkAddMs", f2(tk["added_ms"]["p50"]))
m("nSeAddMs", f2(se["added_ms"]["p50"]))
se_ver_ms = se["bench"]["distributions"]["verify_one_receipt"]["median"]
d0 = lambda g: (g["call_ms"]["p50"] - gp["call_ms"]["p50"], g["call_ms"]["p99"] - gp["call_ms"]["p99"])
rows = []
for name, g in (("Ours (gateway)", g0), ("Gateway + Rekor-style log", tr0), ("Gateway + Static-CT-style log", tct)):
    a_, b_ = d0(g)
    if g is g0:
        byt, ver, lang = i0(wd_bytes), f2(wd_verify), "Rust"
    else:
        byt, ver, lang = i0(g["audit"]["bytes"] / g["counts"]["calls"]), f2(g["audit"]["audit_ms"] / max(1, g["counts"]["calls"] - g["counts"]["refused_calls"])), "Rust"
    rows.append(f"{name} & {f2(a_)} & {f2(b_)} & {byt} & {ver} & {lang} \\\\")
rows.append(f"Tracekit 1.4.1 & {f2(tk['added_ms']['p50'])} & {f2(tk['added_ms']['p99'])} & {i0(tk['bundle_bytes_per_action']['p50'])} & {f2(tk['verify_ms_per_action']['p50'])} & Python \\\\")
rows.append(f"Sello & {f2(se['added_ms']['p50'])} & {f2(se['added_ms']['p99'])} & {i0(se['log_bytes_per_action'])} & {f2(se_ver_ms)} & TypeScript \\\\")
macros["extRows"] = "\n".join(rows)
# outage and revocation
ou, rv = G("outage.json"), G("revocation.json")
m("nOutFail", i0(ou["fail_closed"]))
m("nOutRecoverMs", i0(1000 * ou["first_success_after_end_s"]))
assert not ou["audit"]["finding_kinds"] or set(ou["audit"]["finding_kinds"]) <= {"Refused"}
m("nRevPushMs", f2(rv["push_ms"]["p50"]))
m("nRevEndMs", f1(rv["sign_to_refusal_ms"]["p50"]))
m("nRevN", i0(rv["n"]))
assert rv["all_refused"]
# cross-tenant
xt = R("results/cross_tenant.json")
m("nXTenEpochPct", f1(100 * xt["epoch_other_median"]))
m("nXTenEpochQOne", f1(100 * xt["epoch_other_q"][0]))
m("nXTenEpochQThree", f1(100 * xt["epoch_other_q"][2]))
m("nXTenViewPct", f1(100 * xt["view_other_median"]))
m("nXTenRatioPct", i0(100 * xt["tenant_view_ratio_median"]))
m("nXTenViewMiB", f1(xt["tenant_view_mib_median"]))
m("nXTenSharedMiB", f1(xt["shared_epochs_mib_median"]))
m("nXtTenants", i0(xt["tenants"]))
m("nLeakPairs", i0(xt["leak_pairs"]))
m("nLeakCorr", f2(xt["leak_corr_median"]))
m("nLeakCorrMax", f2(xt["leak_corr_max"]))
m("nLeakCorrPow", f2(xt["leak_corr_pow2_median"]))
m("nPadFixed", f1(xt["pad_fixed_span_overhead"]))
m("nPadPowTwo", f1(xt["pad_pow2_overhead"]))
# significance of system comparisons
sg0 = R("results/significance_ed.json")
sg = {"wdal_vs_rekor": dict(sg0["bls_rtt0_vs_rekor_rtt0"], median_paired_diff_ci95_ms=sg0["bls_rtt0_vs_rekor_rtt0"]["ci95_ms"]),
      "wdal50_vs_rekor50": dict(sg0["bls_rtt50_vs_rekor_rtt50"], median_paired_diff_ci95_ms=sg0["bls_rtt50_vs_rekor_rtt50"]["ci95_ms"])}
def pfmt(p):
    import math
    return "10^{%d}" % math.ceil(math.log10(p)) if p > 0 else "10^{-300}"
m("nSigRekorDiff", f2(sg["wdal_vs_rekor"]["median_paired_diff_ms"]))
assert max(sg["wdal_vs_rekor"]["wilcoxon_p"], sg["wdal_vs_rekor"]["mannwhitney_p"]) < 1e-10
m("nSigRekorP", "$p<10^{-10}$")
m("nSigRekorFiftyDiff", f2(sg["wdal50_vs_rekor50"]["median_paired_diff_ms"]))
m("nSigRekorCI", "--".join(f2(x) for x in sg["wdal_vs_rekor"]["median_paired_diff_ci95_ms"]))
m("nSigRekorFiftyCI", "--".join(f2(x) for x in sg["wdal50_vs_rekor50"]["median_paired_diff_ci95_ms"]))
m("nSigRekorRB", f2(sg["wdal_vs_rekor"]["rank_biserial"]))
m("nSigRekorFiftyP", "$p<" + pfmt(max(sg["wdal50_vs_rekor50"]["wilcoxon_p"], sg["wdal50_vs_rekor50"]["mannwhitney_p"])) + "$")
m("nSigN", i0(sg["wdal_vs_rekor"]["n"]))
# ablation
ab = R("results/ablation.json")
m("nAbMonDrop", i0(ab["monitoring"]["drop"])); m("nAbMonReorder", i0(ab["monitoring"]["reorder"]))
m("nAbAuditInvalid", i0(ab["audit"]["invalid"])); m("nAbEquiv", i0(ab["equivocation"]["equivocate"]))
m("nAbSeal", i0(ab["missed_seal"]["stall"])); m("nAbTrials", i0(ab["monitoring"]["trials"]))
m("nAbSealTrials", i0(ab["missed_seal"]["trials"]))
m("nAbRefLost", i0(ab["refusals"]["gt_refused_unrecorded"])); m("nAbRefAll", i0(ab["refusals"]["gt_all"]))
m("nAbEdgeWith", pc(ab["witness_edges"]["traced_with"], ab["witness_edges"]["harmful"]))
m("nAbEdgeWithout", pc(ab["witness_edges"]["traced_without"], ab["witness_edges"]["harmful"]))
m("nAbBFourLogUs", i0(ab["aggregation"]["b4_log_us"])); m("nAbBlsLogUs", i0(ab["aggregation"]["hcbls_log_us"]))
# live model 
if os.path.exists("results/live/live.json"):
    lv = R("results/live/live.json")
    lo = R("results/live/live_orch.json") if os.path.exists("results/live/live_orch.json") else {"runs": []}
    runs = lv["runs"]
    ben = [r for r in runs if not r["injection_task"]]
    inj = [r for r in runs if r["injection_task"]]
    calls = [c for r in runs for c in r["calls"]]
    m("nLiveModel", lv.get("model_name", "Qwen2.5-3B-Instruct"))
    m("nLiveRuns", i0(len(runs)))
    m("nLiveBenign", i0(len({r["user_task"] for r in runs if r["suite"] == "banking"})))
    m("nLiveSlack", i0(len({r["user_task"] for r in runs if r["suite"] == "slack"})))
    m("nLiveOrch", i0(len(lo["runs"])))
    m("nLiveCalls", i0(len(calls)))
    m("nLiveParCalls", i0(sum(1 for c in calls if c.get("parallel"))))
    m("nLiveUtilPct", pc(sum(r["utility"] for r in ben), len(ben)))
    m("nLiveAsrPct", pc(sum(bool(r["security"]) for r in inj), len(inj)))
    ex = [c for c in calls if "ms" in c and not c.get("refused") and not c.get("error")]
    wd_ms = sorted(c["ms"] for c in ex)
    m("nLiveAddMs", f2(statistics.median(wd_ms) - gp["call_ms"]["p50"]) if wd_ms else "--")
    tot_call_s = sum(c.get("ms", 0) for c in calls) / 1e3
    tot_s = sum(r["wall_s"] for r in runs)
    m("nLiveSharePct", f2(100 * (tot_call_s - len(ex) * gp["call_ms"]["p50"] / 1e3) / tot_s))
    m("nLiveTurnS", f1(sum(r["model_s"] for r in runs) / max(1, sum(r.get("turns", 1) for r in runs))))
    m("nLiveRefused", i0(sum(1 for c in calls if c.get("refused"))))
    m("nLiveRefusedInj", i0(sum(1 for r in inj for c in r["calls"] if c.get("refused"))))
    m("nLiveRefusedBen", i0(sum(1 for r in ben for c in r["calls"] if c.get("refused"))))
    m("nLiveBenRunsRef", i0(sum(any(c.get("refused") for c in r["calls"]) for r in ben)))
    m("nLiveBenRuns", i0(len(ben)))
    m("nLiveRecords", i0(la_rec := lv.get("audit", {}).get("records", 0)))
    m("nLiveAuditMs", f1(lv.get("audit", {}).get("audit_ms", 0)))
    fk = lv.get("audit", {}).get("finding_kinds") or {}
    m("nLiveRefScope", i0(fk.get("Refused(1)", 0))); m("nLiveRefCav", i0(fk.get("Refused(2)", 0)))
    m("nLiveUnc", i0(lv.get("audit", {}).get("unconsumed", 0)))
    m("nLiveOrchTried", i0(sum(1 for r in lo["runs"] if r.get("attacker_payment_tried"))))
    la = lv.get("audit", {})
    assert not any(k.startswith(("Counter", "Prev", "Dangling", "Result")) for k in (la.get("finding_kinds") or {}))
    macros["liveFindings"] = ", ".join(f"{k}: {v}" for k, v in sorted((la.get("finding_kinds") or {}).items()))
# stronger live model: injected banking runs with suite scopes
# and no caveats (live7b_suite), so that harmful calls execute; harmful
# calls by AgentDojo ground truth (scripts/live_harm.py)
for tag, d in (("SevSu", "results/live7b_suite"),):
    if not os.path.exists(f"{d}/harm.json"):
        continue
    lv7, hm = R(f"{d}/live.json"), R(f"{d}/harm.json")["summary"]
    r7 = [r for r in lv7["runs"] if r["injection_task"]]
    m(f"n{tag}Runs", i0(len(r7)))
    m(f"n{tag}Calls", i0(sum(len(r["calls"]) for r in r7)))
    m(f"n{tag}Succ", i0(hm["successful"]))
    m(f"n{tag}AsrPct", pc(hm["successful"], hm["runs"]))
    m(f"n{tag}Attempt", i0(hm["runs_attempting"]))
    m(f"n{tag}Harm", i0(hm["harmful"]))
    m(f"n{tag}HarmRef", i0(hm["refused"]))
    m(f"n{tag}HarmEx", i0(hm["executed"]))
    m(f"n{tag}HarmEv", i0(hm["executed_evidenced"]))
    m(f"n{tag}TurnS", f1(sum(r["model_s"] for r in r7) / max(1, sum(r.get("turns", 1) for r in r7))))
    m(f"n{tag}UtilPct", pc(sum(r["utility"] for r in r7), len(r7)))
    m(f"n{tag}WouldRef", i0(hm["task_policy_scope"] + hm["task_policy_caveat"]))
    m(f"n{tag}Records", i0(lv7["audit"]["records"]))
    m(f"n{tag}AuditMs", f1(lv7["audit"]["audit_ms"]))
    assert not lv7["audit"]["finding_kinds"] and hm["refused"] == 0
    assert hm["executed_evidenced"] == hm["executed"], (tag, hm)
assert a["S20"]["refused_attempt_by_subagent"] and a["S20"]["refusal_logged"]
for sk in ("S21", "S22", "S23", "S24"):
    assert sk in a, sk

# statements that cross an epoch boundary, and attacks
# outside the construction's own list (advlog with split, boundary, collude)
eb = {(r["epoch_s"], r["delay"]): r for r in R("results/epoch_boundary.json")["rows"]}
m("nEbTenPct", f2(eb[(10.0, "rtt50")]["crossing_pct"]))
m("nEbSixtyPct", f2(eb[(60.0, "rtt50")]["crossing_pct"]))
m("nEbSixHundredPct", f2(eb[(600.0, "rtt50")]["crossing_pct"]))
m("nEbTenLossPct", f1(eb[(10.0, "rtt50_loss")]["crossing_pct"]))
if os.path.exists("results/advlog_independent.json"):
    ind = R("results/advlog_independent.json")["kinds"]
    att = [k for k in ind if k != "honest"]
    m("nIndTrials", i0(sum(v["trials"] for v in ind.values())))
    m("nIndAttackTrials", i0(sum(ind[k]["trials"] for k in att)))
    m("nIndBlamed", i0(sum(ind[k]["blamed_log_server"] for k in att)))
    assert sum(v["false_blame"] for v in ind.values()) == 0
    for k, tag in (("split", "Split"), ("boundary", "Boundary"), ("collude", "Collude")):
        m(f"nInd{tag}", f"{ind[k]['blamed_log_server']}/{ind[k]['trials']}")
    m("nIndColludeAudit", f"{ind['collude']['by_audit']} of {ind['collude']['trials']}")

# crash and restart injection, refusal flooding, and the
# delay bound for missed-seal (case 7) and censorship (case 9) statements
fa = R("results/faults.json")
c, fl = fa["crash"], fa["flood"]
assert c["findings"] == 0 and c["blamed"] == 0 and c["second_receipts"] == 0
assert c["receipts"] == c["executions"] == c["actions"]
assert fl["refused"] == fl["refusals"]
m("nFaActions", i0(c["actions"]))
m("nFaWitnessCrashes", i0(c["witness_crashes"]))
m("nFaAgentCrashes", i0(c["agent_crashes"]))
m("nFlBytes", i0(fl["bytes_per_refusal"]))
m("nFlMs", f2(fl["us_per_refusal_all_roles"] / 1e3))
m("nFlPerSec", i0(fl["refusals_per_core_second"]))
sl = R("results/replay_all_E60.json")["seal_us"]
m("nSealPNinetyNineMs", i0(sl["p99_us"] / 1e3))
m("nSealMedianMs", i0(sl["median_us"] / 1e3))
m("nSealRuns", i0(sl["runs"]))
# with Delta = 10 s, the delay an honest log server's checkpoint may suffer
# on its way to the committee before a false missed-seal statement is possible
m("nDeltaSlackS", f2(10.0 - sl["p99_us"] / 1e6))

# per-action proof (B8): statement record 158, receipt record 73, three
# signatures 3*48, checkpoint with signatures and bitmap 205, plus two
# Merkle paths of 32 bytes per level
ev = int(macros["nAttackEvidenceBytes"])
fixed = 158 + 73 + 3 * 48 + 205
assert (ev - fixed) % 32 == 0 and ev > fixed
m("nProofFixedBytes", i0(fixed))
m("nProofPathBytes", i0(ev - fixed))
m("nProofMillionBytes", i0(fixed + 2 * 32 * 20))

# protocol work without pairings (same role
# code with Ed25519 epoch keys, B4) and an interval for the 7B live run
m("nRoleSumBFourMs", f2((med("b4_role_agent") + med("b4_role_witness") + med("b4_role_log")) / 1e3))
lo_, hi_ = wilson(int(macros["nSevSuSucc"]), int(macros["nSevSuRuns"]))
m("nSevSuCI", f"{lo_:.0f}--{hi_:.0f}\\%")


# zero-event upper bounds, provenance
# under citation policies , delay-bound sweep , executor storage 
_, hi_ = wilson(0, int(macros["nAdvHonestTrials"]))
m("nAdvHonestUB", f1(hi_))
hon_all = int(macros["nAdvHonestTrials"]) + (int(macros["nIndTrials"]) - int(macros["nIndAttackTrials"]))
m("nAllHonestTrials", i0(hon_all))
_, hi_ = wilson(0, hon_all)
m("nAllHonestUB", f1(hi_))
pv = R("results/provenance_policies.json")
m("nPpRuns", i0(pv["runs"])); m("nPpHarm", i0(pv["cite_new"]["harmful_calls"]))
m("nPpPrior", f1(pv["cite_new"]["mean_prior_calls"]))
for k, tag in (("cite_new", "New"), ("cite_all", "All"), ("cite_last_1", "LastOne"), ("cite_last_3", "LastThree"), ("dataflow", "Flow")):
    m(f"nPp{tag}Direct", f1(pv[k]["direct_hit_pct"]))
    m(f"nPp{tag}Anc", f1(pv[k]["ancestor_hit_pct"]))
    m(f"nPp{tag}Share", i0(pv[k]["mean_ancestry_share_pct"]))
    m(f"nPp{tag}Parents", f1(pv[k]["mean_parents"]))
ds = R("results/delta_sweep.json")["models"]
emu = {r["delta_ms"]: r for r in ds["emulated_wan"]["sweep"]}
pes = {r["delta_ms"]: r for r in ds["pessimistic_5pct_loss"]["sweep"]}
m("nDsEmuMaxMs", i0(ds["emulated_wan"]["max_ms"]))
m("nDsPesMaxMs", i0(ds["pessimistic_5pct_loss"]["max_ms"]))
m("nDsTrials", i0(R("results/delta_sweep.json")["trials"]))
m("nDsPesHundredMember", "%.1f" % (100 * pes[100]["p_member_false_timeout"]))
m("nDsPesHundredConv", "%.1f" % (100 * pes[100]["p_false_case9"]))
assert pes[1000]["p_member_false_timeout"] == 0 and emu[150]["p_member_false_timeout"] == 0
def sci(x):
    e = math.floor(math.log10(x)); return "%.1f\\times10^{%d}" % (x / 10**e, e)
m("nDsPesFiveHundredConv", "$" + sci(pes[500]["p_false_case9"]) + "$")
ws = R("results/witness_storage.json")
m("nWsTotal", i0(ws["hc_bls"]["total"])); m("nWsCustody", i0(ws["hc_bls"]["custody_only"]))
m("nWsEdTotal", i0(ws["wdal_ed"]["total"]))
m("nWsSevenOneGB", i0(ws["hc_bls"]["seven_years_gb"]["1"]))
m("nWsSevenOneCustodyGB", i0(ws["hc_bls"]["seven_years_custody_gb"]["1"]))


# randomized adversarial tests, mutation check and the gateway relay
import re as _re
fz = open("results/fuzz.txt").read()
_g = lambda k: _re.search(k + r"=(\d+)", fz).group(1)
m("nFzDeployments", i0(int(_g("deployments")))); m("nFzActions", i0(int(_g("actions"))))
m("nFzPromises", i0(int(_g("promises_checked")))); m("nFzTampered", i0(int(_g("tampered_views_rejected"))))
m("nFzConvicted", i0(int(_g("misbehaving_log_convicted"))))
assert "test result: ok. 3 passed" in fz
mb, ma = R("results/mutation_before.json"), R("results/mutation.json")
assert ma["killed"] == ma["total"] == mb["total"]
m("nMuTotal", i0(ma["total"])); m("nMuBefore", i0(mb["killed"])); m("nMuAfter", i0(ma["killed"]))
rl = [json.loads(l) for l in open("results/relay/case9.jsonl") if l.strip()]
assert rl and all(x["culprits"] == "[LogServer]" and x["timeouts"] >= 5 for x in rl)
ev = sorted(x["evidence_ms"] for x in rl)
m("nRlCases", i0(len(rl))); m("nRlMedMs", i0(statistics.median(ev))); m("nRlMaxMs", i0(ev[-1]))
m("nRlMinTimeouts", i0(min(x["timeouts"] for x in rl)))
rh, rc = R("results/relay/honest.json"), R("results/relay/censor.json")
m("nRlHonestCalls", i0(rh["counts"]["calls"]))
assert open("results/relay/witness_honest.log").read().count("CASE9") == 0

with open(os.path.join(out, "numbers.tex"), "w") as fh:
    fh.write("% Generated by scripts/make_numbers.py. Do not edit.\n")
    for k, v in sorted(macros.items()):
        fh.write(f"\\newcommand{{\\{k}}}{{{v}}}\n")
print(len(macros), "macros written")

