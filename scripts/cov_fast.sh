#!/usr/bin/env bash
# Real line coverage (gcov-11, matching the gcc-11 cov build) reached by a corpus.
#   usage: cov_fast.sh <label> <corpus-dir> <filter|json> [cov-build=/build/jq-1.8.2-cov] [csv] [max-execs]
#   max-execs: only replay AFL queue entries found within the first N executions (taken from
#   the execs:N field of the file name) -> coverage at equal number of executions.
# Counter files go to a private directory (GCOV_PREFIX), so several replays can run in parallel.
set -u
LABEL=$1; CORP=$2; MODE=$3; B=${4:-/build/jq-1.8.2-cov}
O=${5:-/work/results/fuzz/coverage.csv}; MAXE=${6:-}
[ -f "$O" ] || echo "label,mode,inputs,lines_pct,lines_covered,lines_total" > "$O"
P=$(mktemp -d /tmp/cov.XXXXXX); export GCOV_PREFIX=$P
cp /work/seeds/input.json "$P/input.json"
cd "$B" || exit 1
i=0
while IFS= read -r f; do
  case "$f" in *.stderr|*.trace) continue;; esac
  if [ -n "$MAXE" ]; then
    e=$(grep -oE 'execs:[0-9]+' <<<"$f" | cut -d: -f2); [ "${e:-0}" -gt "$MAXE" ] && continue
  fi
  if [ "$MODE" = filter ]; then timeout 5 ./jq -f "$f" "$P/input.json" >/dev/null 2>&1
  else timeout 5 ./jq . "$f" >/dev/null 2>&1; fi
  i=$((i+1))
done < <(find "$CORP" -maxdepth 1 -type f)
# gcov wants notes (.gcno) and counters (.gcda) side by side, and sources relative to the cwd
D=$P$B; tar -C . --exclude='*.gcda' -cf - src | tar -C "$D" -xf -; cd "$D" || exit 1
# gcov's last line is the total over jq's own src/*.c (vendored decNumber/oniguruma excluded).
# (An earlier version summed all per-file lines AND this total, doubling the absolute counts.)
sum=$(gcov-11 -n -o src src/*.c 2>/dev/null | tail -1 |
      sed -nE 's/Lines executed:([0-9.]+)% of ([0-9]+).*/\1 \2/p')
read -r p t <<<"$sum"
echo "$LABEL,$MODE,$i,${p},$(awk -v p="$p" -v t="$t" 'BEGIN{printf "%.0f", p*t/100}'),${t}" | tee -a "$O"
rm -rf "$P"
