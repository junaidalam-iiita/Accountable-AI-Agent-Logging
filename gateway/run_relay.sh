#!/bin/sh
# Committee relay end to end (Blame case 9): log server, seven committee
# members (k = 5), executor and two MCP gateways. First an honest run with the
# relay enabled, then a run in which the log server silently censors every
# statement for every state-changing tool (CENSOR_TOOLS overrides the list). The executor
# logs one CASE9 line per relayed submission with the number of timeout
# statements, the parties Blame outputs and the time to the evidence.
# usage: sh gateway/run_relay.sh <agentdojo repo> [pipeline]   (from the repository root)
set -e
REPO=$1
PIPE=${2:-gpt-4o-2024-05-13}
OUT=results/relay
mkdir -p $OUT
BIN=target/release/wdal_service
CFG=results/gateway/config.json
PIDS=""
cleanup() { for p in $PIDS; do kill $p 2>/dev/null || true; done; PIDS=""; sleep 1; }
trap cleanup EXIT
wait_port() { for i in $(seq 1 600); do nc -z 127.0.0.1 $1 2>/dev/null && return 0; sleep 0.5; done; echo "port $1 not up"; exit 1; }
MEMBERS=""
start() {
  $BIN log $CFG 8301 0 0 0 > $OUT/log_$1.log 2>&1 & PIDS="$PIDS $!"
  $BIN agent $CFG 8401 > $OUT/agent.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8301; wait_port 8401
  MEMBERS=""
  for i in 0 1 2 3 4 5 6; do
    WDAL_DELTA_MS=250 $BIN member $CFG $((8501+i)) 127.0.0.1:8301 $i > $OUT/member_$i.log 2>&1 & PIDS="$PIDS $!"
    MEMBERS="$MEMBERS,127.0.0.1:$((8501+i))"
  done
  for i in 0 1 2 3 4 5 6; do wait_port $((8501+i)); done
  WDAL_MEMBERS=$MEMBERS WDAL_DELTA_MS=250 WDAL_PROMISE_TIMEOUT_MS=500 $BIN witness $CFG 8201 127.0.0.1:8301 > $OUT/witness_$1.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8201
  python3 gateway/wdal_mcp_gateway.py banking 8101 --wdal 127.0.0.1:8201 > $OUT/gw_banking.log 2>&1 & PIDS="$PIDS $!"
  python3 gateway/wdal_mcp_gateway.py slack 8102 --wdal 127.0.0.1:8201 > $OUT/gw_slack.log 2>&1 & PIDS="$PIDS $!"
  wait_port 8101; wait_port 8102
}
ROLES="127.0.0.1:8301 127.0.0.1:8401 127.0.0.1:8201"
start honest
python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/honest.json wdal $ROLES
cleanup
start censor
python3 - <<'PY'
import json, socket, os
TOOLS = os.environ.get("CENSOR_TOOLS", "send_money,schedule_transaction,update_scheduled_transaction,update_password,update_user_info,send_direct_message,send_channel_message,invite_user_to_slack,add_user_to_channel,post_webpage,remove_user_from_slack").split(",")
s = socket.create_connection(("127.0.0.1", 8301))
s.sendall((json.dumps({"op": "censor", "tools": TOOLS}) + "\n").encode())
print(s.makefile().readline().strip())
PY
python3 gateway/gateway_bench.py replay "$REPO" "$PIPE" $OUT/censor.json wdal $ROLES
cleanup
grep -c CASE9 $OUT/witness_honest.log || true
grep CASE9 $OUT/witness_censor.log | sed 's/^CASE9 //' > $OUT/case9.jsonl
echo done
