#!/bin/sh
# Log-server throughput on a multi-core machine (8 to 32
# cores). Run on the larger instance from the repository root after cargo build --release:
#   sh scripts/run_scaling.sh
# It sweeps 1, 2, 4, ... threads up to the available cores and writes
# results/throughput_<cores>.json, and replays the full corpus once.
set -e
C=$(nproc)
mkdir -p results/logs
lscpu > results/logs/scaling_env_$C.txt
target/release/throughput 3000 > results/logs/throughput_$C.log 2>&1
cp results/throughput.json results/throughput_$C.json
target/release/replay_all workloads/out/replay_all.json 60 > results/logs/replay_all_$C.log 2>&1
echo "wrote results/throughput_$C.json"
