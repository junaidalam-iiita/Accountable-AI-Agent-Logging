#!/bin/sh
# Re-runs every experiment in the paper, one at a time, and records the
# environment and logs. Single-core experiments are pinned to CPU 0; the
# throughput and network experiments use both CPUs.
# usage: sh scripts/run_all.sh   (from the repository root, after cargo build --release)
set -e
B=target/release
W=workloads/out
P="taskset -c 0"
P2="taskset -c 0,1"
mkdir -p results/logs results/env
{
  echo "date: $(date -u +%FT%TZ)"
  lscpu | grep -E "^CPU\(s\)|Model name|Thread|MHz"
  grep -q adx /proc/cpuinfo && echo "Flags: (adx present)"
  grep MemTotal /proc/meminfo
  uname -sr
  rustc --version; cargo --version
  grep -A1 -E '^name = "(blst|ed25519-dalek|sha2)"' Cargo.lock | grep -v -- --
  echo "pinning: single-core experiments on CPU 0 (taskset -c 0); throughput and network on CPUs 0-1"
  echo "governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo not exposed)"
} > results/env/environment.txt
$P  $B/micro                                   > results/logs/micro.log 2>&1
$P  $B/scaling 100,1000,10000,50000            > results/logs/scaling.log 2>&1
$P  $B/delegation 8 1000                       > results/logs/delegation.log 2>&1
$P2 $B/throughput 3000                         > results/logs/throughput.log 2>&1
$P2 $B/network 500 0,1,10,50                   > results/logs/network.log 2>&1
$P2 $B/network 2000 0,50 5 0.01 results/network_tail.json > results/logs/network_tail.log 2>&1
$P  $B/attacks $W/replay_gpt-4o-2024-05-13.json > results/logs/attacks.log 2>&1
$P  $B/replay  $W/replay_gpt-4o-2024-05-13.json 10  8192 > results/logs/replay10.log 2>&1
$P  $B/replay  $W/replay_gpt-4o-2024-05-13.json 60  1024 > results/logs/replay60.log 2>&1
$P  $B/replay  $W/replay_gpt-4o-2024-05-13.json 600 128  > results/logs/replay600.log 2>&1
$P  $B/replay_all $W/replay_all.json 60        > results/logs/replay_all60.log 2>&1
$P  $B/sealcost                                > results/logs/sealcost.log 2>&1
date -u +%FT%TZ > results/logs/done
