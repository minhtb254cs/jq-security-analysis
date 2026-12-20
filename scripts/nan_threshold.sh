#!/usr/bin/env bash
# CVE-2023-50268 vs CVE-2024-53427: same decNumber buffer, different payload threshold?
# Evaluates `1 != NaN<payload>` for payload lengths 0..16 on jq 1.7, 1.7.1 and 1.8.2 (ASan) and
# records whether the stack buffer in jvp_number_cmp() overflows, and which variable.
# This is the code-level evidence that 50268 and 53427 are the same root cause (the fixed-size
# decNumber result on the stack), partially narrowed in 1.7.1 and only closed in 1.8.
# Output: results/cve/nan_threshold.csv
set -u
export ASAN_OPTIONS=detect_leaks=0
O=/work/results/cve/nan_threshold.csv
echo "payload_digits,version,result,detail" > "$O"
for v in jq-1.7 jq-1.7.1 jq-1.8.2; do
  for n in $(seq 0 16); do
    pay=""
    [ "$n" -gt 0 ] && pay=$(printf '1%.0s' $(seq "$n"))
    printf 'NaN%s\n' "$pay" | /build/"$v"-asan/jq '1 != .' >/dev/null 2>/tmp/nt
    rc=$?
    if grep -q "stack-buffer-overflow" /tmp/nt; then
      line=$(grep -m1 "overflows this variable" /tmp/nt |
             sed -E "s/^ *\[[0-9]+, [0-9]+\) '([a-z]+)' \(line ([0-9]+)\).*/\1 at jvp_number_cmp jv.c:\2/")
      echo "$n,$v,overflow,$line"
    elif [ "$rc" -eq 0 ]; then
      echo "$n,$v,ok,-"
    else
      echo "$n,$v,rejected,-"
    fi
  done
done | tee -a "$O"
