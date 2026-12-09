#!/bin/sh
# Resumes run_all.sh after an interruption following the delegation experiment.
# network, network_tail and attacks were run by run_gateway_and_network.sh in the same session.
set -e
B=target/release; W=workloads/out; P="taskset -c 0"; P2="taskset -c 0,1"
$P2 $B/throughput 3000                         > results/logs/throughput.log 2>&1
$P  $B/replay  $W/replay_gpt-4o-2024-05-13.json 10  8192 > results/logs/replay10.log 2>&1
$P  $B/replay  $W/replay_gpt-4o-2024-05-13.json 60  1024 > results/logs/replay60.log 2>&1
$P  $B/replay  $W/replay_gpt-4o-2024-05-13.json 600 128  > results/logs/replay600.log 2>&1
$P  $B/replay_all $W/replay_all.json 60        > results/logs/replay_all60.log 2>&1
$P  $B/sealcost                                > results/logs/sealcost.log 2>&1
python3 scripts/cross_tenant.py $W/replay_all.json 60 results/replay_all_E60.json results/cross_tenant.json > results/logs/cross_tenant.log 2>&1
date -u +%FT%TZ > results/logs/done
