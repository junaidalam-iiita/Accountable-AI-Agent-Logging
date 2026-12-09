"""Draw the record DAG of the multi-agent gateway scenario (Fig. dag) from
the audited log dump in results/gateway/multi.json.
usage: python3 scripts/make_dag.py results/gateway/multi.json ../paper/Plot/dag_multi.tex
"""
import json, sys
v = json.load(open(sys.argv[1]))
summ, agents, tools = v["summary"], v["agents"], v["tools"]
names = {"orch": "orchestrator", "sub_read": "reader", "sub_pay": "payer"}
aid = {agents[k]: k for k in names}
tname = {i: t for t, i in tools.items()}
lane = {"orch": 0, "sub_read": 1, "sub_pay": 2}
nodes, edges, col = [], [], 0
pos_of = {}
rcpt_pos = {}
for p, r in enumerate(summ):
    if r["kind"] == "rcpt":
        rcpt_pos[r["h_stmt"]] = p
for p, r in enumerate(summ):
    if r["kind"] == "key" and r["party"] in aid:
        k = aid[r["party"]]
        nodes.append((f"k{p}", col, lane[k], f"{p}: \\texttt{{KEY}}", "key"))
        edges.append(("key", f"k{p}", r["party"]))
        col += 1
    elif r["kind"] == "dlg" and r["subject"] in aid and aid[r["subject"]] != "orch":
        k = aid[r["subject"]]
        nodes.append((f"d{p}", col, lane[k], f"{p}: \\texttt{{DLG}}\\\\[-1pt]{{\\fontsize{{6}}{{7}}\\selectfont {r['caveats']} caveat{'s' if r['caveats'] != 1 else ''}}}", "key"))
        edges.append(("key", f"d{p}", r["subject"]))
        col += 1
    elif r["kind"] in ("stmt", "rej") and r["s"]["agent"] in aid:
        s = r["s"]; k = aid[s["agent"]]
        short = {"get_most_recent_transactions": "transactions", "get_balance": "balance", "send_money": "send\\_money", "read_file": "read\\_file"}
        t = short.get(tname.get(s["tool"]), tname.get(s["tool"], str(s["tool"])).replace("_", "\\_"))
        rp = rcpt_pos.get(s["h"])
        lab = f"{p}: \\texttt{{{t}}}" + (f"\\\\[-1pt]{{\\fontsize{{6}}{{7}}\\selectfont receipt {rp}}}" if rp is not None else ("\\\\[-1pt]{\\fontsize{6}{7}\\selectfont refused: " + {1: "scope", 2: "caveat", 3: "binding"}.get(r["reason"], "?") + "}" if r["kind"] == "rej" else ""))
        nodes.append((f"n{p}", col, lane[k], lab, r["kind"]))
        pos_of[s["h"]] = f"n{p}"
        for ph in s["parents"]:
            edges.append(("par", f"n{p}", ph))
        if s["prev"] != "0" * 64:
            edges.append(("prev", f"n{p}", s["prev"]))
        col += 1
first = {}
for n in nodes:
    if n[4] in ("stmt", "rej"):
        first.setdefault(n[2], n[0])
L = []
L.append("\\begin{tikzpicture}[x=2.75cm, y=-0.82cm, font=\\scriptsize,")
L.append("  rec/.style={draw, rounded corners=1.5pt, fill=gray!8, align=center, inner sep=1.5pt, minimum height=6mm, minimum width=19mm},")
L.append("  rej/.style={rec, draw=red!70!black, fill=red!8}, keyr/.style={rec, fill=white, densely dotted},")
L.append("  par/.style={-{Stealth[length=1.4mm]}, semithick}, prv/.style={-{Stealth[length=1.6mm]}, very thick, dashed, black!70}, kye/.style={par, dotted}]")
for i, k in enumerate(["orch", "sub_read", "sub_pay"]):
    L.append(f"\\node[font=\\footnotesize\\itshape] at ({i},-0.9) {{{names[k]}}};")
for nid, c, ln, lab, kind in nodes:
    st = {"stmt": "rec", "rej": "rej", "key": "keyr"}[kind]
    L.append(f"\\node[{st}] ({nid}) at ({ln},{c}) {{{lab}}};")
for kind, a, b in edges:
    if kind == "key":
        tgt = first.get(lane[aid[b]])
        if tgt:
            L.append(f"\\draw[kye] ({tgt}) -- ({a});")
    elif b in pos_of:
        L.append(f"\\draw[{'par' if kind == 'par' else 'prv'}] ({a}) to[bend {'left' if kind == 'par' else 'right'}={14 if kind == 'par' else 40}] ({pos_of[b]});")
L.append("\\end{tikzpicture}")
open(sys.argv[2], "w").write("\n".join(L) + "\n")
print(len(nodes), "nodes", len(edges), "edges")
