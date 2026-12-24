#!/usr/bin/env python3
"""Hand-written mutation check of Audit, Blame and the log server.

Each mutant changes one condition in src/audit.rs, src/blame.rs or
src/log.rs; the protocol tests and the randomized tests (tests/fuzz.rs,
WDAL_FUZZ_ITERS=40) are run against it, and the mutant counts as killed
if any test fails. The source is restored after each mutant.

usage: python3 scripts/mutation_check.py results/mutation.json   (from the repository root)
"""
import json, os, subprocess, sys

MUTANTS = [
    ("audit: accept records of another epoch", "src/audit.rs", "    if r.epoch() != t {\n        return Err(AuditError::Structure(\"record epoch\".into()));", "    if false && r.epoch() != t {\n        return Err(AuditError::Structure(\"record epoch\".into()));"),
    ("audit: accept duplicate records", "src/audit.rs", "    if st.epoch_leaves.contains(&r.leaf()) {", "    if false && st.epoch_leaves.contains(&r.leaf()) {"),
    ("audit: accept receipt by another executor", "src/audit.rs", "            Some((_, _, w, _)) if *w != rc.witness => {", "            Some((_, _, w, _)) if false && *w != rc.witness => {"),
    ("audit: accept a second receipt", "src/audit.rs", "            _ if st.receipted.contains(&rc.h_stmt) => return Err", "            _ if false && st.receipted.contains(&rc.h_stmt) => return Err"),
    ("audit: no counter-reuse finding", "src/audit.rs", "            if st.counters.get(&stmt.agent).is_some_and(|c| c.contains(&stmt.ctr)) {\n                return Some(Finding::CounterReuse);", "            if false && st.counters.get(&stmt.agent).is_some_and(|c| c.contains(&stmt.ctr)) {\n                return Some(Finding::CounterReuse);"),
    ("blame 1: no conviction when the log is too short", "src/blame.rs", "            if promise.pos >= scp.cp.size {\n                return vec![Culprit::LogServer];", "            if promise.pos > scp.cp.size {\n                return vec![Culprit::LogServer];"),
    ("blame 1: convict even if the leaf matches", "src/blame.rs", "                    if leaf != &promise.leaf\n", "                    if true\n"),
    ("blame 1: skip the inclusion proof", "src/blame.rs", "                        && verify_inclusion(promise.pos, scp.cp.size, leaf, proof, &scp.cp.root) =>", "                        && true =>"),
    ("blame 2: convict on identical checkpoints", "src/blame.rs", "                && a.0 != b.0\n", "                && true\n"),
    ("blame 3: convict on one statement twice", "src/blame.rs", "                && s1 != s2\n", "                && true\n"),
    ("blame 6: convict on one receipt twice", "src/blame.rs", "                && r1 != r2\n", "                && true\n"),
    ("blame 7: one statement short of the threshold", "src/blame.rs", "            if members.len() >= dir.threshold {\n                vec![Culprit::LogServer]", "            if members.len() + 1 >= dir.threshold {\n                vec![Culprit::LogServer]"),
    ("blame 9: accept timeouts not signed by members", "src/blame.rs", "                if dir.committee.contains(m) && *t_sig >= *epoch && party_sig_ok(dir, keys, *m, *t_sig, tag::TMO, &timeout_body(h, *epoch), s) {", "                if dir.committee.contains(m) && *t_sig >= *epoch {"),
    ("blame 8: accept an unopened request", "src/blame.rs", "            if crate::sim::commit(b\"REQ\", req, rho) != stmt.h_req {\n                return vec![];", "            if false && crate::sim::commit(b\"REQ\", req, rho) != stmt.h_req {\n                return vec![];"),
]

def run():
    env = dict(os.environ, WDAL_FUZZ_ITERS="40")
    r = subprocess.run(["cargo", "test", "--release", "--test", "protocol", "--test", "fuzz", "--test", "frame"], capture_output=True, text=True, env=env)
    return r.returncode, r.stdout + r.stderr

out = []
for name, f, a, b in MUTANTS:
    src = open(f).read()
    assert src.count(a) >= 1, name
    open(f, "w").write(src.replace(a, b, 1))
    try:
        rc, log = run()
    finally:
        open(f, "w").write(src)
    if "error[" in log and rc != 0 and "test result" not in log:
        status = "compile error"
    else:
        status = "killed" if rc != 0 else "survived"
    failing = [l.split()[1] for l in log.splitlines() if l.startswith("test ") and l.endswith("FAILED")]
    print(f"{status:9s} {name}  {failing[:3]}", flush=True)
    out.append({"mutant": name, "status": status, "failing_tests": failing})
rc, _ = run()
assert rc == 0, "source not restored"
json.dump({"mutants": out, "killed": sum(m["status"] == "killed" for m in out), "total": len(out)}, open(sys.argv[1], "w"), indent=1)
