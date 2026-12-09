#!/bin/sh
# Like-for-like gateways, provenance policies, delay-bound sweep, executor
# storage, randomized and mutation tests, ProVerif and the committee relay.
# usage: sh scripts/run_additional_experiments.sh <agentdojo repo> [path to proverif]   (from the repository root)
set -e
REPO=$1; PV=${2:-proverif}
cargo build --release
sh gateway/run_gateway_ed.sh "$REPO"
python3 scripts/significance_ed.py results/gateway_ed results/significance_ed.json
python3 scripts/provenance_policies.py workloads/out/forensics.json results/provenance_policies.json
python3 scripts/delta_sweep.py results/network_tail.json results/delta_sweep.json
python3 scripts/witness_storage.py results/witness_storage.json
WDAL_FUZZ_ITERS=500 cargo test --release --test fuzz -- --nocapture 2>&1 | grep -E "FUZZ|test result" > results/fuzz.txt
python3 scripts/mutation_check.py results/mutation.json
sh proverif/run.sh "$PV" > results/proverif.txt
sh gateway/run_relay.sh "$REPO"
# Regenerate the paper's numbers only when its LaTeX sources sit next to this repository.
if [ -d ../paper ]; then python3 scripts/make_numbers.py . ../paper; fi
