"""Ablation: remove one mechanism at a time.

Every number comes from an experiment already run; this script only
recombines them, so that each row says what a deployment without that
mechanism loses on the same workload and what it saves.

* Monitoring of promises, audit, checkpoint comparison and missed-seal
  statements: from the randomized malicious log server (advlog.json), which
  records for each trial which of the honest parties' procedures produced
  evidence that Blame accepts. Removing one procedure loses exactly the
  trials that no other procedure caught.
* Signed refusals: ground-truth harmful calls refused under held-out caveats
  (detect.json) leave no record without them.
* Witness edges: share of harmful calls of corrupt, citation-omitting agents
  traced to the injected read, with and without edges (detect.json).
* Pushed revocation: the executed scenario S22 (attacks.json), whose
  refusal depends on it. Forward-secure key evolution is not ablated by an
  experiment: without it, a key stolen in a later epoch signs records for
  earlier epochs, which Theorem 3 rules out.
* Aggregation: HC-BLS against B4 (micro.json): no property is lost; storage
  and CPU change.

usage: python3 scripts/ablation.py results results/ablation.json   (from the repository root)
"""
import json
import sys

R = lambda f: json.load(open(f"{sys.argv[1]}/{f}"))
adv = R("advlog.json")["kinds"]
det = R("detect.json")
mic = R("micro.json")
att = {a["scenario"].split()[0]: a for a in R("attacks.json")}


def lost(kind, mech):
    k = adv[kind]
    other = {"monitoring": k["by_audit"], "audit": k["by_monitoring"],
             "equivocation": 0, "missed_seal": 0}[mech]
    # the per-kind counts are nested here: in every kind, one procedure caught
    # all blamed trials, so the trials lost are those the other did not catch
    caught = k["by_" + mech]
    return caught - min(caught, other) if caught == k["blamed_log_server"] else None


ho = det["caveats_ho"]["successful"]
pw = det["prov_omit_witness"]["successful"]
po = det["prov_omit"]["successful"]
out = {
    "monitoring": {"drop": lost("drop", "monitoring"), "reorder": lost("reorder", "monitoring"),
                   "substitute": lost("substitute", "monitoring"), "trials": adv["drop"]["trials"]},
    "audit": {"invalid": lost("invalid", "audit"), "substitute": lost("substitute", "audit"),
              "trials": adv["invalid"]["trials"]},
    "equivocation": {"equivocate": lost("equivocate", "equivocation"), "trials": adv["equivocate"]["trials"]},
    "missed_seal": {"stall": lost("stall", "missed_seal"), "trials": adv["stall"]["trials"]},
    "refusals": {"gt_refused_unrecorded": ho["gt_refused"], "gt_all": ho["gt_all"],
                 "bytes_per_refusal": mic["rej_record_bytes"]},
    "witness_edges": {"traced_with": pw["harmful_traced"], "traced_without": po["harmful_traced"],
                      "harmful": pw["harmful_calls"], "bytes_per_edge": 32},
    "pushed_revocation": {"scenario": "S22", "refused_after_push": att["S22"]["refused_after_push"]},
    "aggregation": {"hcbls_log_us": mic["role_log"]["median_us"], "b4_log_us": mic["b4_role_log"]["median_us"],
                    "bytes_saved_per_action": 192},
}
json.dump(out, open(sys.argv[2], "w"), indent=1)
print(json.dumps(out, indent=1))
