#!/bin/sh
# MCP gateway experiments: plain gateway, WDAL gateway (log server on the
# same host and across an emulated WAN), the gateway-plus-transparency-log
# baseline (Rekor v1 semantics, and Static CT API semantics with 1 s
# sequencing), the multi-agent scenario, a log-server outage and revocation
# pushed to the witness.
# usage: sh gateway/run_gateway.sh <agentdojo repo> [pipeline]   (from the repository root)
set -e
REPO=$1
PIPE=${2:-gpt-4o-2024-05-13}
OUT=results/gateway
mkdir -p $OUT
BIN=target/release/wdal_service
CFG=$OUT/config.json
python3 gateway/gateway_bench.py config "$REPO" "$PIPE" $CFG
PIDS=""
cleanup() { for p in $PIDS; do kill $p 2>/dev/null || true; done; PIDS=""; sleep 1; }
trap cleanup EXIT
wait_port() { for i in $(seq 1 600); do nc -z 127.0.0.1 $1 2>/dev/null && return 0; sleep 0.5; done; echo "port $1 not up"; exit 1; }

start_gateways() { # $1 = plain | wdal
  if [ "$1" = wdal ]; then W="--wdal 127.0.0.1:8201"; else W=""; fi
  python3 gateway/wdal_mcp_gateway.py banking 8101 $W > $OUT/gw_banking.log 2>&1 & PIDS="$PIDS $!"
  python3 gateway/wdal_mcp_gateway.py slack 8102 $W > $OUT/gw_slack.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8101; wait_port 8102
}
start_roles() { # $1 rtt, $2 jitter, $3 loss
  $BIN log $CFG 8301 $1 $2 $3 > $OUT/log.log 2>&1 & PIDS="$PIDS $!"
  $BIN agent $CFG 8401 > $OUT/agent.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8301; wait_port 8401
  $BIN witness $CFG 8201 127.0.0.1:8301 > $OUT/witness.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8201
}
start_tlog() { # $1 batch_ms, $2 rtt
  $BIN tlog $CFG 8301 $1 $2 > $OUT/tlog.log 2>&1 & PIDS="$PIDS $!"
  $BIN agent $CFG 8401 > $OUT/agent.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8301; wait_port 8401
  $BIN twitness $CFG 8201 127.0.0.1:8301 > $OUT/twitness.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8201
}
ROLES="127.0.0.1:8301 127.0.0.1:8401 127.0.0.1:8201"

# 1. pass-through gateway (baseline)
start_gateways plain
python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/plain.json plain
cleanup
# 2. WDAL gateway, log server on the same host, and across regions
for net in "0 0 0" "50 5 0.01"; do
  set -- $net
  start_roles $1 $2 $3
  start_gateways wdal
  python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/wdal_rtt$1.json wdal $ROLES
  cleanup
done
# 3. gateway plus transparency log: Rekor-like at RTT 0 and 50 ms,
#    Static-CT-like with 1 s sequencing at RTT 0
for cfg in "0 0 rekor_rtt0" "0 50 rekor_rtt50" "1000 0 staticct_rtt0"; do
  set -- $cfg
  start_tlog $1 $2
  start_gateways wdal
  python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/tlog_$3.json tlog $ROLES
  cleanup
done
# 4. multi-agent scenario
start_roles 0 0 0
start_gateways wdal
python3 gateway/gateway_bench.py multi $OUT/multi.json $ROLES 1
cleanup
# 5. availability: a 5 s outage of the log server during 20 s of calls every 50 ms
start_roles 0 0 0
start_gateways wdal
python3 gateway/gateway_bench.py outage $OUT/outage.json $ROLES 50 20 5 5000
cleanup
# 6. revocation pushed to the witness, for 30 agents
start_roles 0 0 0
start_gateways wdal
python3 gateway/gateway_bench.py revocation $OUT/revocation.json $ROLES 30
cleanup
echo done
