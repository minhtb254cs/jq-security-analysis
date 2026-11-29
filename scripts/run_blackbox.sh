#!/usr/bin/env bash
# Black-box mutational fuzzing loop (no coverage feedback).
#   usage: run_blackbox.sh <name> <asan-build-dir> <radamsa|zzuf> <json|filter> <seconds> <seed-dir>
# Each iteration: pick a random seed, mutate it, run the ASan/UBSan jq, keep inputs that
# produce a sanitizer report or a fatal signal.
set -uo pipefail
NAME=$1; B=$2; MUT=$3; MODE=$4; SECS=$5; SEEDS=$6
OUT=/fuzz/$NAME; R=/work/results/fuzz/$NAME
rm -rf "$OUT"; mkdir -p "$OUT" "$R/crashes"
cp /work/seeds/input.json /fuzz/input.json 2>/dev/null || true
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:malloc_limit_mb=1024:max_allocation_size_mb=1024
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
mapfile -t S < <(ls "$SEEDS"/*)
end=$(( $(date +%s) + SECS )); n=0; hangs=0; crashes=0
echo "[$(date -u +%FT%TZ)] start $NAME mutator=$MUT mode=$MODE" > "$R/cmd.txt"
while [ "$(date +%s)" -lt "$end" ]; do
  seed=${S[$((RANDOM % ${#S[@]}))]}
  if [ "$MUT" = radamsa ]; then radamsa -s $RANDOM$RANDOM "$seed" > "$OUT/cur" 2>/dev/null
  else zzuf -s $RANDOM$RANDOM -r 0.001:0.05 < "$seed" > "$OUT/cur" 2>/dev/null; fi
  if [ "$MODE" = json ]; then timeout 3 "$B/jq" . "$OUT/cur" >/dev/null 2>"$OUT/err"
  else timeout 3 "$B/jq" -f "$OUT/cur" /fuzz/input.json >/dev/null 2>"$OUT/err"; fi
  rc=$?; n=$((n+1))
  if [ $rc -eq 124 ]; then hangs=$((hangs+1))
  elif [ $rc -ge 128 ] || grep -qE "AddressSanitizer|runtime error|LeakSanitizer" "$OUT/err"; then
    crashes=$((crashes+1)); id=$(printf %06d $crashes)
    cp "$OUT/cur" "$R/crashes/id_$id"; cp "$OUT/err" "$R/crashes/id_$id.stderr"
  fi
done
{ echo "execs=$n"; echo "secs=$SECS"; echo "execs_per_sec=$(echo "scale=1; $n/$SECS" | bc)";
  echo "crashing_inputs=$crashes"; echo "hangs=$hangs"; } | tee "$R/stats.txt"
