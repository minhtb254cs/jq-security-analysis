#!/usr/bin/env bash
# Edge-coverage of the CVE-2023-50246 path: how many AFL++ edge tuples each number lights up on
# jq-1.7-afl, for the crashing input vs near-misses. Shows grey-box *can* see the path once hit.
# Output -> results/walkthrough/showmap.csv
set -u
export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0 AFL_QUIET=1
W=/tmp/sm50246; rm -rf $W; mkdir -p $W; cd $W
OUT=/work/results/walkthrough/showmap.csv
echo "label,input,exit_code,edge_tuples,note" > "$OUT"

row() {  # label input note
  printf '%s' "$2" > in.json
  afl-showmap -q -m none -t 5000 -o map -- /build/jq-1.7-afl/jq . in.json >/dev/null 2>&1
  echo "$1,$2,$?,$(wc -l < map),$3" | tee -a "$OUT"
}

row crash_neg_10digit  "-10E-1000010001" "the CVE trigger"
row nearmiss_neg_9digit "-10E-999999990"  "negative but only 9-digit exponent"
row nearmiss_pos_10digit "10E-1000010001" "10-digit exponent but positive"
row nearmiss_pos_9digit  "10E-999999990"  "neither sign nor 10 digits"
row safe_neg_1digit     "-1E-1000010001"  "10-digit + negative but single digit (no '.')"
