#!/usr/bin/env bash
# One AFL++ campaign (single core, fixed time budget).
#   usage: run_afl.sh <name> <build-dir> <json|filter> <seconds> <seed-dir> [dict|-] [cmplog-build-dir|-]
# Fuzz target:
#   json   : jq . <file>                       (JSON parser + printer)
#   filter : jq -f <file> /fuzz/input.json     (jq lexer/parser/compiler/bytecode interpreter)
set -uo pipefail
NAME=$1; B=$2; MODE=$3; SECS=$4; SEEDS=$5; DICT=${6:--}; CMPLOG=${7:--}
OUT=/fuzz/$NAME; R=/work/results/fuzz/$NAME
rm -rf "$OUT"; mkdir -p "$OUT" "$R"
cp /work/seeds/input.json /fuzz/input.json 2>/dev/null || true

export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_UI=1 AFL_NO_AFFINITY=1
# leaks are not security bugs for a CLI tool; cap memory so OOM inputs become clean aborts
export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1:malloc_limit_mb=1024:max_allocation_size_mb=1024
export UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:print_stacktrace=1

ARGS=(-i "$SEEDS" -o "$OUT" -m none -t 2000 -V "$SECS")
[ "$DICT" != - ] && ARGS+=(-x "$DICT")
[ "$CMPLOG" != - ] && ARGS+=(-c "$CMPLOG/jq")
if [ "$MODE" = json ]; then TGT=("$B/jq" . @@); else TGT=("$B/jq" -f @@ /fuzz/input.json); fi

echo "[$(date -u +%FT%TZ)] start $NAME: afl-fuzz ${ARGS[*]} -- ${TGT[*]}" | tee "$R/cmd.txt"
afl-fuzz "${ARGS[@]}" -- "${TGT[@]}" > "$R/afl.log" 2>&1
echo "[$(date -u +%FT%TZ)] end $NAME rc=$?" >> "$R/cmd.txt"

# keep the evidence: stats, plot data, crashes, hangs, final corpus (for coverage)
cp "$OUT"/default/fuzzer_stats "$OUT"/default/plot_data "$R/" 2>/dev/null
for d in crashes hangs queue; do
  mkdir -p "$R/$d"; cp "$OUT"/default/$d/* "$R/$d/" 2>/dev/null
done
echo done
