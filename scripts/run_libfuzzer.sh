#!/usr/bin/env bash
# One libFuzzer campaign with one of jq's OSS-Fuzz harnesses (in-process, ASan+UBSan).
#   usage: run_libfuzzer.sh <name> <build-dir> <harness> <seconds> <seed-dir> [dict|-]
set -uo pipefail
NAME=$1; B=$2; H=$3; SECS=$4; SEEDS=$5; DICT=${6:--}
OUT=/fuzz/$NAME; R=/work/results/fuzz/$NAME
rm -rf "$OUT"; mkdir -p "$OUT/corpus" "$OUT/artifacts" "$R"
cp "$SEEDS"/* "$OUT/corpus/" 2>/dev/null
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
ARGS=(-max_total_time="$SECS" -timeout=10 -rss_limit_mb=1536 -malloc_limit_mb=1024 -print_final_stats=1
      -fork=1 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 -artifact_prefix="$OUT/artifacts/")
[ "$DICT" != - ] && ARGS+=(-dict="$DICT")
echo "[$(date -u +%FT%TZ)] start $NAME: $B/$H ${ARGS[*]}" | tee "$R/cmd.txt"
"$B/$H" "${ARGS[@]}" "$OUT/corpus" > "$R/libfuzzer.log" 2>&1
echo "[$(date -u +%FT%TZ)] end $NAME" >> "$R/cmd.txt"
mkdir -p "$R/artifacts" "$R/queue"
cp "$OUT"/artifacts/* "$R/artifacts/" 2>/dev/null
cp "$OUT"/corpus/* "$R/queue/" 2>/dev/null
echo done
