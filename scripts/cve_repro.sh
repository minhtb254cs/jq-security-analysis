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
# GHSA-686w-5m7m-54vc: a literal with a 10-digit negative exponent needs digits+15 bytes once
# printed ("-1.0E-1000010000" + NUL) but jq 1.7 allocates digits+14 -> 1-byte heap overflow.
echo '-10E-1000010001' > "$R/poc/cve-2023-50246.json"

run() {  # cve version "args..." inputfile
  local c=$1 v=$2 args=$3 in=$4 J=/build/$2-asan/jq log="$R/logs/$1-$2.log"
  eval "timeout 60 \"$J\" $args ${in:+\"$in\"}" >/dev/null 2>"$log"; local rc=$?
  local line; line=$(grep -m1 -E "AddressSanitizer|runtime error|SEGV|stack-overflow|Assertion" "$log" | sed 's/,/;/g' | cut -c1-150)
  local verdict=clean
  # The decNumber CVEs cannot exist before jq 1.7: the vendored library was only added there.
  # That is "vulnerable code not present", which is different from "patched".
  case $c in CVE-2023-50246|CVE-2023-50268|CVE-2024-53427)
    [ "$(git -C /src/jq-git ls-tree -r --name-only "$v" | grep -c decNumber/)" = 0 ] && verdict=code-not-present ;;
  esac
  { [ -n "$line" ] || [ $rc -ge 128 ]; } && verdict=VULNERABLE
  [ $rc -eq 124 ] && verdict=timeout
  # first frame with a source location in jq or decNumber
  local frame; frame=$(grep -m1 -oE "#[0-9]+ 0x[0-9a-f]+ in [A-Za-z_0-9]+ /build[^ ]*" "$log" | sed -E 's/.* in ([^ ]+) .*\/([^/]+)$/\1 \2/')
  echo "$c,$v,$rc,$verdict,$line,$frame" | tee -a "$R/matrix.csv"
}

echo "cve,version,exit_code,verdict,first_report_line,crash_frame" > "$R/matrix.csv"
for v in "${VERS[@]}"; do run CVE-2015-8863 "$v" "."       "$R/poc/cve-2015-8863.json"; done
for v in "${VERS[@]}"; do run CVE-2016-4074 "$v" "."       "$R/poc/cve-2016-4074.json"; done
for v in "${VERS[@]}"; do run CVE-2023-50246 "$v" "."      "$R/poc/cve-2023-50246.json"; done
for v in "${VERS[@]}"; do run CVE-2023-50268 "$v" "'1 != .'" "$R/poc/cve-2023-50268.json"; done
for v in "${VERS[@]}"; do run CVE-2024-53427 "$v" "'8 != .'" "$R/poc/cve-2024-53427.json"; done
for v in "${VERS[@]}"; do run CVE-2024-23337 "$v" "-n '.[2147483647]=1'" ""; done
mkdir -p /work/results/summary; cp "$R/matrix.csv" /work/results/summary/cve_matrix.csv
echo "--- done ---"
