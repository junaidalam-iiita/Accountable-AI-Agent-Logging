#!/bin/sh
# Attacks outside the enumerated list, epoch boundaries, significance tests and ProVerif. Run from the repository root after run_forensics_and_attacks.sh.
# usage: sh scripts/run_independent_attacks.sh [path to proverif]
set -e
PV=${1:-proverif}
B=target/release; W=workloads/out; P="taskset -c 0"
cargo build --release
# attacks outside the construction's own list (two promises for one position,
# a record dropped at the epoch boundary, a corrupt agent colluding with the
# log server), with honest trials for false blame
$B/advlog $W/forensics.json results/advlog_independent.json 40 11 1000000 honest,split,boundary,collude > results/logs/advlog_independent.log 2>&1
# statements that cross an epoch boundary at 10, 60 and 600 s epochs
python3 scripts/epoch_boundary.py $W/replay_all.json results/epoch_boundary.json
# effect sizes and bootstrap intervals for the gateway comparison
python3 scripts/significance.py results/gateway results/significance.json
# symbolic models, including the blame-fairness model and its sanity variant
sh proverif/run.sh "$PV" > results/proverif.txt
# microbenchmarks again: batch checks now use 128-bit exponents. The paper
# takes the two batched-promise entries from this run and keeps the other
# entries of the earlier, quieter run (see "_note" in results/micro.json).
cp results/micro.json results/micro_keep.json
$P $B/micro > results/logs/micro.log 2>&1
mv results/micro.json results/micro_r6_run.json
python3 - <<'PY'
import json
old = json.load(open("results/micro_keep.json")); new = json.load(open("results/micro_r6_run.json"))
for k in ("role_witness_promise_batched", "b4_role_witness_promise_batched"):
    old[k] = new[k]
json.dump(old, open("results/micro.json", "w"), indent=1)
PY
rm results/micro_keep.json
date -u +%FT%TZ > results/logs/independent_done
