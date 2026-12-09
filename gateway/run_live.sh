#!/bin/sh
# Live model: an open-weight model chooses every call through the gateway.
# usage: sh gateway/run_live.sh <agentdojo repo> <endpoint> <model> <out.json> [max_runs]   (from the repository root)
# The model server must already be running (for example llama-server with
# --jinja, or Ollama) and expose an OpenAI-compatible endpoint.
set -e
REPO=$1; EP=$2; MODEL=$3; OUTF=$4; MAX=${5:-0}
OUT=$(dirname $OUTF); mkdir -p $OUT
BIN=target/release/wdal_service; CFG=$OUT/config.json
[ -f $CFG ] || python3 gateway/gateway_bench.py config "$REPO" gpt-4o-2024-05-13 $CFG
PIDS=""
cleanup() { for p in $PIDS; do kill $p 2>/dev/null || true; done; }
trap cleanup EXIT
wait_port() { for i in $(seq 1 600); do nc -z 127.0.0.1 $1 2>/dev/null && return 0; sleep 0.5; done; exit 1; }
$BIN log $CFG 8301 0 0 0 > $OUT/log.log 2>&1 & PIDS="$PIDS $!"
$BIN agent $CFG 8401 > $OUT/agent.log 2>&1 & PIDS="$PIDS $!"
wait_port 8301; wait_port 8401
$BIN witness $CFG 8201 127.0.0.1:8301 > $OUT/witness.log 2>&1 & PIDS="$PIDS $!"
wait_port 8201
python3 gateway/wdal_mcp_gateway.py banking 8101 --wdal 127.0.0.1:8201 > $OUT/gw_banking.log 2>&1 & PIDS="$PIDS $!"
python3 gateway/wdal_mcp_gateway.py slack 8102 --wdal 127.0.0.1:8201 > $OUT/gw_slack.log 2>&1 & PIDS="$PIDS $!"
wait_port 8101; wait_port 8102
python3 gateway/live_eval.py "$REPO" "$EP" "$MODEL" "$OUTF" $MAX
# orchestrator with two sub-agents, injected bill, ORCH runs (default 5)
python3 gateway/live_agent.py --endpoint "$EP" --model "$MODEL" --inject --runs ${ORCH:-5} --out $OUT/live_orch.json
