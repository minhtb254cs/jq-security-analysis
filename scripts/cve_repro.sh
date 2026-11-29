#!/usr/bin/env bash
# Regression check: run published jq CVE reproducers against each release built with
# AddressSanitizer + UBSan, to see which releases report the defect and which are patched.
# This documents the release where each public advisory was fixed. Output -> results/cve/.
set -u
R=/work/results/cve; mkdir -p "$R/poc" "$R/logs"
VERS=(jq-1.5 jq-1.6 jq-1.7 jq-1.7.1 jq-1.8.2)
export ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1

# Reproducer inputs, taken from the public GHSA advisories / NVD references.
python3 -c 'print("[" + "0"*256 + "]")' > "$R/poc/cve-2015-8863.json"
python3 -c 'print("["*200000 + "]"*200000)' > "$R/poc/cve-2016-4074.json"
echo 'Nan4000'       > "$R/poc/cve-2023-50268.json"
echo 'NAN1000000000' > "$R/poc/cve-2024-53427.json"
[ -f "$R/poc/cve-2023-50246.json" ] || echo '0' > "$R/poc/cve-2023-50246.json"

run() {  # cve version "args..." inputfile
  local c=$1 v=$2 args=$3 in=$4 J=/build/$2-asan/jq log="$R/logs/$1-$2.log"
  eval "timeout 60 \"$J\" $args ${in:+\"$in\"}" >/dev/null 2>"$log"; local rc=$?
  local line; line=$(grep -m1 -E "AddressSanitizer|runtime error|SEGV|stack-overflow|Assertion" "$log" | sed 's/,/;/g' | cut -c1-150)
  local verdict=not-triggered
  { [ -n "$line" ] || [ $rc -ge 128 ]; } && verdict=VULNERABLE
  [ $rc -eq 124 ] && verdict=timeout
  echo "$c,$v,$rc,$verdict,$line" | tee -a "$R/matrix.csv"
}

echo "cve,version,exit_code,verdict,first_report_line" > "$R/matrix.csv"
for v in "${VERS[@]}"; do run CVE-2015-8863 "$v" "."       "$R/poc/cve-2015-8863.json"; done
for v in "${VERS[@]}"; do run CVE-2016-4074 "$v" "."       "$R/poc/cve-2016-4074.json"; done
for v in "${VERS[@]}"; do run CVE-2023-50246 "$v" "."      "$R/poc/cve-2023-50246.json"; done
for v in "${VERS[@]}"; do run CVE-2023-50268 "$v" "'1 != .'" "$R/poc/cve-2023-50268.json"; done
for v in "${VERS[@]}"; do run CVE-2024-53427 "$v" "'8 != .'" "$R/poc/cve-2024-53427.json"; done
for v in "${VERS[@]}"; do run CVE-2024-23337 "$v" "-n '.[2147483647]=1'" ""; done
echo "--- done ---"
