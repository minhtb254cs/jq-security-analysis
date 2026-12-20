#!/usr/bin/env bash
# Black-box mutational fuzzing loop (no coverage feedback).
#   usage: run_blackbox.sh <name> <asan-build-dir> <radamsa|zzuf> <json|filter> <seconds> <seed-dir> [timeout_s] [rng-seed]
# Each iteration: pick a random seed file, mutate it, run the ASan/UBSan jq once.
# Keeps EVERY generated input in /fuzz/<name>/queue (so coverage can be replayed), every
# timeout and every sanitizer report. Out-of-memory aborts are counted separately: they are a
# resource limit, not a memory-safety bug.
set -uo pipefail
NAME=$1; B=$2; MUT=$3; MODE=$4; SECS=$5; SEEDS=$6; TMO=${7:-1}; SEED=${8:-1}
RES=${RESDIR:-/work/results/fuzz}
OUT=/fuzz/$NAME; R=$RES/$NAME
rm -rf "$OUT" "$R"; mkdir -p "$OUT"/{queue,crashes,hangs,seeds} "$R"

# --- sanity checks: fail loudly instead of running a meaningless experiment ---
[ "$(head -c4 "$B/jq" | tail -c3)" = ELF ] || { echo "ERROR: $B/jq is not an ELF binary" >&2; exit 1; }
# work on container-local copies: reading from the /work bind mount is ~2x slower
# (results/fuzz/blackbox_overhead.txt)
cp "$SEEDS"/* "$OUT/seeds/" || { echo "ERROR: no seeds in $SEEDS" >&2; exit 1; }
cp /work/seeds/input.json "$OUT/input.json" || { echo "ERROR: missing input.json" >&2; exit 1; }

export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=1024
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
RANDOM=$SEED
S=("$OUT"/seeds/*)
echo "[$(date -u +%FT%TZ)] start $NAME mutator=$MUT mode=$MODE timeout=${TMO}s rng=$SEED secs=$SECS seeds=$SEEDS build=$B" > "$R/cmd.txt"
echo "exec,seconds,kind" > "$R/events.csv"
start=$SECONDS; n=0; hangs=0; crashes=0; oom=0; first=-
while [ $((SECONDS - start)) -lt "$SECS" ]; do
  n=$((n+1)); f=$OUT/queue/id_$(printf %07d $n)
  seed=${S[$((RANDOM % ${#S[@]}))]}
  if [ "$MUT" = radamsa ]; then radamsa -s $RANDOM$RANDOM "$seed" > "$f" 2>/dev/null
  else zzuf -s $RANDOM$RANDOM -r 0.001:0.05 < "$seed" > "$f" 2>/dev/null; fi
  if [ "$MODE" = json ]; then timeout "$TMO" "$B/jq" . "$f" >/dev/null 2>"$OUT/err"
  else timeout "$TMO" "$B/jq" -f "$f" "$OUT/input.json" >/dev/null 2>"$OUT/err"; fi
  rc=$?; t=$((SECONDS - start))
  if [ $rc -eq 124 ]; then
    hangs=$((hangs+1)); cp "$f" "$OUT/hangs/"; echo "$n,$t,hang" >> "$R/events.csv"
  elif grep -qE "cannot allocate memory|failed to allocate|exceeds maximum supported size|out-of-memory" "$OUT/err"; then
    oom=$((oom+1))
  elif [ $rc -ge 128 ] || grep -qE "ERROR: AddressSanitizer|runtime error" "$OUT/err"; then
    crashes=$((crashes+1)); [ "$first" = - ] && first=$t
    cp "$f" "$OUT/crashes/"; cp "$OUT/err" "$OUT/crashes/${f##*/}.stderr"
    echo "$n,$t,crash" >> "$R/events.csv"
  fi
done
cp -r "$OUT/crashes" "$OUT/hangs" "$R/"
{ echo "execs=$n"; echo "secs=$SECS"; echo "timeout_s=$TMO"; echo "rng_seed=$SEED"
  echo "execs_per_sec=$(echo "scale=1; $n/$SECS" | bc)"
  echo "crashing_inputs=$crashes"; echo "first_crash_s=$first"
  echo "hangs=$hangs"; echo "oom=$oom"; } | tee "$R/stats.txt"
