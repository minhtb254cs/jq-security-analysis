#!/usr/bin/env bash
# Deduplicate and classify fuzzer-found crashes by replaying each under the ASan build
# of its target version, bucketing by (sanitizer error, top non-libc frame).
#   usage: triage.sh <campaign-name> <asan-build-dir> <json|filter>
# Output -> results/fuzz/<campaign>/triage.txt and unique_<n>.{input,trace}
set -u
NAME=$1; B=$2; MODE=$3
R=/work/results/fuzz/$NAME
CR=$R/crashes; [ -d "$CR" ] || CR=$R/artifacts
T=$R/triage; rm -rf "$T"; mkdir -p "$T"
cp /work/seeds/input.json /tmp/input.json 2>/dev/null
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:symbolize=1
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0
declare -A seen; n=0
echo "crash triage for $NAME ($(ls "$CR"/* 2>/dev/null | grep -vc '\.stderr')) raw inputs" > "$T/triage.txt"
for f in "$CR"/*; do
  [ -f "$f" ] || continue; case "$f" in *.stderr) continue;; esac
  if [ "$MODE" = json ]; then timeout 10 "$B/jq" . "$f" >/dev/null 2>"$T/e";
  elif [ "$MODE" = filter ]; then timeout 10 "$B/jq" -f "$f" /tmp/input.json >/dev/null 2>"$T/e";
  else timeout 10 "$B/jq" "$(cat "$f")" >/dev/null 2>"$T/e"; fi
  kind=$(grep -m1 -oE "AddressSanitizer: [a-z-]+|runtime error: [a-zA-Z ]+|SEGV|stack-overflow|FPE|abort" "$T/e")
  [ -z "$kind" ] && continue
  frame=$(grep -m1 -oE "in [a-zA-Z_][a-zA-Z0-9_]* " "$T/e" | head -1 | sed 's/^in //;s/ $//')
  [ -z "$frame" ] && frame=$(grep -m1 -oE "#1 .*in [a-zA-Z_][a-zA-Z0-9_]*" "$T/e" | grep -oE "[a-zA-Z_][a-zA-Z0-9_]*$")
  key="$kind|$frame"
  if [ -z "${seen[$key]+x}" ]; then
    seen[$key]=1; n=$((n+1))
    cp "$f" "$T/unique_${n}.input"; cp "$T/e" "$T/unique_${n}.trace"
    echo "[$n] $key   (first seen: $(basename "$f"))" >> "$T/triage.txt"
  fi
done
echo "unique buckets: $n" | tee -a "$T/triage.txt"
cat "$T/triage.txt"
