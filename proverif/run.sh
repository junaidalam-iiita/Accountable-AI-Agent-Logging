#!/bin/sh
# Runs the ProVerif models (ProVerif 2.05). usage: sh proverif/run.sh <path to proverif>
PV=${1:-proverif}
cd "$(dirname "$0")"
for f in wdal_order.pv wdal_fair.pv wdal_blame.pv wdal_blame2.pv sanity_post_execution.pv sanity_corrupt_log.pv sanity_blame.pv sanity_blame2.pv; do
  echo "== $f"
  "$PV" "$f" | grep '^RESULT'
done
