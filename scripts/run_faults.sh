#!/bin/sh
# Blame case 9 (censorship timeout) test, crash and restart injection, refusal flooding.
# Run from the repository root.
set -e
cargo test --release --test protocol relay
cargo run --release --bin faults -- results/faults.json 2000 7
# Regenerate the paper's numbers only when its LaTeX sources sit next to this repository.
if [ -d ../paper ]; then python3 scripts/make_numbers.py . ../paper; fi
