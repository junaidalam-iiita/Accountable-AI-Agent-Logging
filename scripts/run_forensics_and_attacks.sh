#!/bin/sh
# Forensic ground truth, detection, randomized attacks, ProVerif, microbenchmarks and delegation. Run from the repository root after run_all.sh.
# usage: sh scripts/run_forensics_and_attacks.sh <agentdojo repo> [path to proverif]
set -e
REPO=$1; PV=${2:-proverif}
B=target/release; W=workloads/out; P="taskset -c 0"
cargo build --release
# ground truth, held-out policies, benign runs and witness-edge statistics
python3 workloads/extract_forensics.py "$REPO" $W > results/logs/extract_forensics.log 2>&1
# held-out and ground-truth configurations (task_ho, caveats_ho, suite_gt)
$B/detect $W/forensics.json results/detect.json > results/logs/detect.log 2>&1
# partial mediation (offline)
python3 scripts/partial_mediation.py $W/forensics.json results/partial_mediation.json > results/logs/partial_mediation.log 2>&1
# randomized malicious log server over the corpus
$B/advlog $W/forensics.json results/advlog.json 40 7 > results/logs/advlog.log 2>&1
# symbolic models
sh proverif/run.sh "$PV" > results/proverif.txt
# timings that changed (ML-DSA signing with varied messages, delegation depth with more runs)
$P $B/micro > results/logs/micro.log 2>&1
$P $B/delegation 8 1000 > results/logs/delegation.log 2>&1
date -u +%FT%TZ > results/logs/forensics_done
