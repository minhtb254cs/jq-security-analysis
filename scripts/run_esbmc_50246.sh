#!/usr/bin/env bash
# CVE-2023-50246 with ESBMC on the real jq 1.7 decNumber code (harness/esbmc/dectostring_50246.c):
#   1. digits+14 (jq 1.7)                         -> expected FAILED, with a counterexample
#   2. digits+15 (jq 1.7.1)                       -> expected SUCCESSFUL
#   3. digits+14 under ONE of three restrictions  -> expected SUCCESSFUL: each condition is necessary
#      and digits+13 under the same restriction   -> expected FAILED: the proofs are not vacuous
#   4. counterexample -> JSON literal -> replayed on jq 1.7 / 1.7.1 with ASan
#   5. the two main checks for larger bounds (39 = the longest seed number) -> how the cost grows
# Output -> results/esbmc/cve-2023-50246/
set -u
D=/build/jq-1.7-plain/src/decNumber
H=/work/harness/esbmc/dectostring_50246.c
R=/work/results/esbmc/cve-2023-50246; mkdir -p "$R"
echo "check,maxdigits,flags,verdict,violated_at,seconds" > "$R/summary.csv"

run() {  # label maxdigits flags...
  local n=$1 m=$2; shift 2
  local t0=$EPOCHREALTIME v at
  # unwinding assertions stay ON, so SUCCESSFUL means "no violation up to MAXDIGITS", not "not found yet"
  timeout ${BUDGET:-1800} esbmc "$H" "$D/decContext.c" -I "$D" --unwind $((m > 10 ? m + 2 : 12)) \
    -DMAXDIGITS=$m "$@" > "$R/$n.log" 2>&1
  local rc=$?
  v=$(grep -oE "^VERIFICATION (SUCCESSFUL|FAILED)" "$R/$n.log" | tail -1 | cut -d' ' -f2)
  [ $rc -eq 124 ] && v=TIMEOUT
  at=$(grep -A1 "^Violated property" "$R/$n.log" | grep -oE "[A-Za-z]+\.c line [0-9]+" | head -1 | sed 's/ line /:/')
  echo "$n,$m,$*,${v:-ERROR_rc$rc},${at:--},$(echo "$EPOCHREALTIME - $t0" | bc | xargs printf %.1f)" | tee -a "$R/summary.csv"
}

run jq17_digits+14          4 -DSLACK=14
run jq171_digits+15         4 -DSLACK=15
run only_9digit_exponent    4 -DSLACK=14 -DNORMAL_ONLY
run only_nonnegative        4 -DSLACK=14 -DNONNEG_ONLY
run only_one_digit          4 -DSLACK=14 -DONE_DIGIT
# Guard against vacuous proofs: one byte less must fail under every restriction.
run tight_9digit_exponent   4 -DSLACK=13 -DNORMAL_ONLY
run tight_nonnegative       4 -DSLACK=13 -DNONNEG_ONLY
run tight_one_digit         4 -DSLACK=13 -DONE_DIGIT

# --- counterexample -> concrete input ---
python3 - "$R/jq17_digits+14.log" > "$R/counterexample.json" <<'PY'
import re, sys
log = open(sys.argv[1]).read()
val = lambda n: int(re.findall(r"^  %s = (-?\d+)" % n, log, re.M)[0])
digits, exponent, negative = val("digits"), val("exponent"), val("negative")
main = log.split("literal_data =")[0]                         # units are chosen before malloc()
units = [int(u) for u in re.findall(r"^  u = (\d+)", main, re.M)]
need = (digits + 2) // 3
coef = "".join("%03d" % u for u in reversed(units[:need])).lstrip("0") or "0"
assert len(coef) == digits, (coef, digits)
print("%s%sE%d" % ("-" if negative else "", coef, exponent))
PY
echo "counterexample as JSON: $(cat "$R/counterexample.json")"
for v in jq-1.7 jq-1.7.1; do
  ASAN_OPTIONS=detect_leaks=0 /build/$v-asan/jq . "$R/counterexample.json" > "$R/replay-$v.log" 2>&1
  echo "replay $v: $(grep -m1 SUMMARY "$R/replay-$v.log" || cat "$R/replay-$v.log")" | tee -a "$R/replay.txt.tmp"
done
mv "$R/replay.txt.tmp" "$R/replay.txt"

for m in 9 18 39; do
  run jq17_digits+14_max$m  $m -DSLACK=14
  run jq171_digits+15_max$m $m -DSLACK=15
done
