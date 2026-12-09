#!/bin/sh
# Like-for-like gateway comparison: WDAL with HC-BLS,
# WDAL-Ed (the same protocol with Ed25519 epoch keys) and the Rekor-v1-style
# gateway baseline, at 0 and 50 ms round trip, run back to back on the
# same host. A per-executor log is emulated by WDAL-Ed with the log server
# co-located with the executor (round trip 0) in both network settings.
# usage: sh gateway/run_gateway_ed.sh <agentdojo repo> [pipeline]   (from the repository root)
set -e
REPO=$1
PIPE=${2:-gpt-4o-2024-05-13}
OUT=results/gateway_ed
mkdir -p $OUT
BIN=target/release/wdal_service
CFG=results/gateway/config.json
PIDS=""
cleanup() { for p in $PIDS; do kill $p 2>/dev/null || true; done; PIDS=""; sleep 1; }
trap cleanup EXIT
wait_port() { for i in $(seq 1 600); do nc -z 127.0.0.1 $1 2>/dev/null && return 0; sleep 0.5; done; echo "port $1 not up"; exit 1; }
start_gateways() {
  python3 gateway/wdal_mcp_gateway.py banking 8101 --wdal 127.0.0.1:8201 > $OUT/gw_banking.log 2>&1 & PIDS="$PIDS $!"
  python3 gateway/wdal_mcp_gateway.py slack 8102 --wdal 127.0.0.1:8201 > $OUT/gw_slack.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8101; wait_port 8102
}
start() { # $1 log role, $2 witness role, $3 rtt, $4 jitter, $5 loss
  $BIN $1 $CFG 8301 $3 $4 $5 > $OUT/log.log 2>&1 & PIDS="$PIDS $!"
  $BIN agent $CFG 8401 > $OUT/agent.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8301; wait_port 8401
  $BIN $2 $CFG 8201 127.0.0.1:8301 > $OUT/witness.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8201
}
start_tlog() { # $1 rtt
  $BIN tlog $CFG 8301 0 $1 > $OUT/tlog.log 2>&1 & PIDS="$PIDS $!"
  $BIN agent $CFG 8401 > $OUT/agent.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8301; wait_port 8401
  $BIN twitness $CFG 8201 127.0.0.1:8301 > $OUT/twitness.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8201
}
ROLES="127.0.0.1:8301 127.0.0.1:8401 127.0.0.1:8201"
for rtt in 0 50; do
  if [ $rtt = 0 ]; then J=0; L=0; else J=5; L=0.01; fi
  start log witness $rtt $J $L; start_gateways
  python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/bls_rtt$rtt.json wdal $ROLES; cleanup
  start edlog edwitness $rtt $J $L; start_gateways
  python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/ed_rtt$rtt.json wdal_ed $ROLES; cleanup
  start_tlog $rtt; start_gateways
  python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/rekor_rtt$rtt.json tlog $ROLES; cleanup
done
echo done
