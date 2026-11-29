#!/usr/bin/env bash
# Real line coverage (gcov-11, matching the gcc-11 cov build) reached by a corpus.
#   usage: cov_fast.sh <label> <corpus-dir> <filter|json>
set -u
LABEL=$1; CORP=$2; MODE=$3
B=/build/jq-1.8.2-cov
O=/work/results/fuzz/coverage.csv
[ -f "$O" ] || echo "label,mode,inputs,lines_pct,lines_covered,lines_total" > "$O"
cd "$B"
find . -name '*.gcda' -delete 2>/dev/null
cp /work/seeds/input.json /tmp/input.json 2>/dev/null
i=0
for f in "$CORP"/*; do
  [ -f "$f" ] || continue; case "$f" in *.stderr|*.trace) continue;; esac
  if [ "$MODE" = filter ]; then timeout 5 ./jq -f "$f" /tmp/input.json >/dev/null 2>&1
  else timeout 5 ./jq . "$f" >/dev/null 2>&1; fi
  i=$((i+1))
done
# sum "Lines executed:P% of N" over jq's own src/*.c (skip vendored decNumber/oniguruma)
sum=$(gcov-11 -n -o src src/*.c 2>/dev/null | awk '
  /Lines executed:/ { gsub(/.*:/,""); split($0,a,"% of "); pct=a[1]; tot=a[2]; cov+=pct/100*tot; total+=tot }
  END { printf "%d %d %.1f", cov, total, (total? cov/total*100 : 0) }')
read c t p <<<"$sum"
echo "$LABEL,$MODE,$i,${p},${c},${t}" | tee -a "$O"
