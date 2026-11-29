#!/usr/bin/env bash
# Aggregate all tool outputs into compact tables the report cites. Output -> results/summary/
set -u
R=/work/results; O=$R/summary; mkdir -p "$O"

# ---- static analysis counts per tool per version ----
echo "version,loc,cppcheck_warnings,clang_sa_bugs,flawfinder_hits,semgrep_findings" > "$O/static.csv"
for v in jq-1.5 jq-1.6 jq-1.7 jq-1.7.1 jq-1.8.2; do
  S=$R/static/$v
  loc=$(grep -oE "loc: [0-9]+" "$S/timing.txt" 2>/dev/null | grep -oE "[0-9]+")
  cc=$(grep -c "<error " "$S/cppcheck.xml" 2>/dev/null)
  cs=$(find "$S/scan-build" -name "report-*.html" 2>/dev/null | wc -l)
  ff=$(grep -oE "Hits = [0-9]+" "$S/flawfinder.csv" 2>/dev/null | grep -oE "[0-9]+" | tail -1)
  [ -z "$ff" ] && ff=$(( $(wc -l < "$S/flawfinder.csv" 2>/dev/null || echo 1) - 1 ))
  sg=$(python3 -c "import json,sys; print(len(json.load(open('$S/semgrep.json'))['results']))" 2>/dev/null || echo 0)
  echo "$v,${loc:-?},${cc:-0},${cs:-0},${ff:-0},${sg:-0}" >> "$O/static.csv"
done

# cppcheck severity/id breakdown for latest
python3 - "$R/static/jq-1.8.2/cppcheck.xml" > "$O/cppcheck_ids_latest.txt" 2>/dev/null <<'PY'
import sys,xml.etree.ElementTree as ET,collections
try:
    r=ET.parse(sys.argv[1]).getroot()
except Exception as e:
    print("parse error",e); sys.exit()
c=collections.Counter()
for e in r.iter('error'):
    c[(e.get('severity'),e.get('id'))]+=1
for (sev,i),n in c.most_common():
    print(f"{n:3d}  {sev:12s} {i}")
PY

# ---- fuzzing campaign stats ----
echo "campaign,fuzzer,target,version,execs,execs_per_sec,corpus,cov_pct,unique_crashes,hangs" > "$O/fuzz.csv"
for d in $R/fuzz/*/; do
  n=$(basename "$d"); [ "$n" = summary ] && continue
  st=$d/fuzzer_stats
  if [ -f "$st" ]; then           # AFL++
    ex=$(awk -F': *' '/execs_done/{print $2}' "$st"|tr -d ' ')
    eps=$(awk -F': *' '/execs_per_sec/{print $2}' "$st"|tr -d ' ')
    cov=$(awk -F': *' '/bitmap_cvg/{print $2}' "$st"|tr -d ' %')
    cc=$(ls "$d/crashes"/id* 2>/dev/null|wc -l)
    hh=$(ls "$d/hangs"/id* 2>/dev/null|wc -l)
    cp=$(ls "$d/queue"/* 2>/dev/null|wc -l)
    echo "$n,AFL++,-,-,${ex:-0},${eps:-0},${cp:-0},${cov:-0},${cc:-0},${hh:-0}" >> "$O/fuzz.csv"
  elif [ -f "$d/libfuzzer.log" ]; then   # libFuzzer
    # NOTE: in fork mode each log line's "exec/s" is the LAST CHILD JOB's instantaneous
    # rate (it swings wildly, e.g. 4506 -> 6074 -> 12123 at the end), NOT the campaign
    # average. Reporting the last value overstates throughput ~3-5x. Compute the true
    # average as total executions / elapsed seconds, both read from the final "#<n> ...
    # time: <s>s" progress line.
    ex=$(grep -oE "^#[0-9]+" "$d/libfuzzer.log"|tail -1|tr -d '#')
    secs=$(grep -oE "time: [0-9]+s" "$d/libfuzzer.log"|tail -1|grep -oE "[0-9]+")
    eps=$(awk -v e="${ex:-0}" -v s="${secs:-0}" 'BEGIN{ if (s>0) printf "%.0f", e/s; else print 0 }')
    cov=$(grep -oE "cov: [0-9]+" "$d/libfuzzer.log"|tail -1|grep -oE "[0-9]+")
    cc=$(ls "$d/artifacts"/crash-* 2>/dev/null|wc -l)
    oom=$(ls "$d/artifacts"/oom-* "$d/artifacts"/timeout-* 2>/dev/null|wc -l)
    cp=$(ls "$d/queue"/* 2>/dev/null|wc -l)
    echo "$n,libFuzzer,-,-,${ex:-0},${eps:-0},${cp:-0},${cov:-0}edges,${cc:-0},${oom:-0}" >> "$O/fuzz.csv"
  elif [ -f "$d/stats.txt" ]; then       # black-box
    ex=$(awk -F= '/^execs=/{print $2}' "$d/stats.txt")
    eps=$(awk -F= '/execs_per_sec/{print $2}' "$d/stats.txt")
    cc=$(awk -F= '/crashing_inputs/{print $2}' "$d/stats.txt")
    hh=$(awk -F= '/hangs/{print $2}' "$d/stats.txt")
    echo "$n,blackbox,-,-,${ex:-0},${eps:-0},-,n/a,${cc:-0},${hh:-0}" >> "$O/fuzz.csv"
  fi
done

echo "=== static.csv ==="; column -s, -t "$O/static.csv"
echo; echo "=== fuzz.csv ==="; column -s, -t "$O/fuzz.csv"
echo; echo "=== cppcheck ids (latest) ==="; cat "$O/cppcheck_ids_latest.txt"
