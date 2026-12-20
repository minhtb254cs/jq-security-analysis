#!/usr/bin/env bash
# Bounded model checking of two abstract jq bug models (buggy vs patched) with ESBMC.
# These are hand-written models of the invariant (tokenadd/8863, array_write/23337).
# For CVE-2023-50246 we instead verify the REAL decNumber.c: see scripts/run_esbmc_50246.sh.
# Output -> results/esbmc/
set -u
R=/work/results/esbmc; mkdir -p "$R"
H=/work/harness/esbmc
run() { # label file extra-flags
  local label=$1 file=$2; shift 2
  echo "===== $label ====="
  esbmc "$file" --unwind 66 --no-unwinding-assertions "$@" > "$R/$label.log" 2>&1
  grep -E "VERIFICATION (SUCCESSFUL|FAILED)|Violated property|dereference failure|arithmetic overflow|array bounds" "$R/$label.log" | head -6 | tee -a "$R/summary.txt"
  echo "" | tee -a "$R/summary.txt"
}
: > "$R/summary.txt"
# tokenadd (CVE-2015-8863): bounds + pointer safety
run tokenadd_buggy "$H/tokenadd_model.c" --memory-leak-check --overflow-check
run tokenadd_fixed "$H/tokenadd_model.c" -DFIXED --memory-leak-check --overflow-check
# array_write (CVE-2024-23337): signed overflow
run arraywrite_buggy "$H/array_write_model.c" --overflow-check
run arraywrite_fixed "$H/array_write_model.c" -DFIXED --overflow-check
echo "=== ESBMC summary ==="; cat "$R/summary.txt"
