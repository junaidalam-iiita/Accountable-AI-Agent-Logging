#!/bin/sh
# Gateway, external baselines, microbenchmarks, network and attack experiments, run one at a time after detect.
# usage: sh scripts/run_gateway_and_network.sh <agentdojo repo> <tracekit repo> <sello repo>  (from the repository root)
set -e
REPO=$1; TK=$2; SR=$3
B=target/release; W=workloads/out
P="taskset -c 0"; P2="taskset -c 0,1"
mkdir -p results/logs
sh gateway/run_gateway.sh "$REPO" > results/logs/gateway.log 2>&1
python3 gateway/ext_baselines.py tracekit "$REPO" gpt-4o-2024-05-13 "$TK" results/ext_tracekit.json > results/logs/ext_tracekit.log 2>&1
(cd "$SR" && nohup node --run dev > /tmp/sello_dev.log 2>&1 &) ; sleep 8
python3 gateway/ext_baselines.py sello "$REPO" gpt-4o-2024-05-13 "$SR" results/ext_sello.json > results/logs/ext_sello.log 2>&1
pkill -f "node --run dev" || true
$P  $B/micro                                   > results/logs/micro.log 2>&1
$P2 $B/network 500 0,1,10,50                   > results/logs/network.log 2>&1
$P2 $B/network 2000 0,50 5 0.01 results/network_tail.json > results/logs/network_tail.log 2>&1
$P  $B/attacks $W/replay_gpt-4o-2024-05-13.json > results/logs/attacks.log 2>&1
python3 scripts/cross_tenant.py $W/replay_all.json 60 results/replay_all_E60.json results/cross_tenant.json > results/logs/cross_tenant.log 2>&1
date -u +%FT%TZ > results/logs/gateway_and_network_done
