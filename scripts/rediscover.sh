#!/usr/bin/env bash
# Seed/dict sensitivity experiment: show that coverage-guided fuzzing rediscovers
# CVE-2024-53427 on jq 1.7.1 when the corpus starts from a non-crashing near-miss
# (a short NaN payload) and the dictionary nudges the mutator toward NaN tokens.
#   usage: rediscover.sh <seconds>
set -u
SECS=${1:-300}
R=/work/results/fuzz; mkdir -p "$R"
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0
H=/build/jq-1.7.1-libfuzzer/jq_fuzz_execute

# FDP ConsumeRandomLengthString splits fields on a backslash followed by a non-backslash
# byte. Fields: program, first input value, second input value (must be valid JSON).
mkdir -p /tmp/nanart /tmp/nancorpus; rm -f /tmp/nancorpus/* /tmp/nanart/*
printf '1 < .\x5cnNaN12\x5cn0'  > /tmp/nancorpus/near1   # payload 2 digits -> no crash
printf '. != .\x5cnNaN\x5cn0'   > /tmp/nancorpus/near2   # no payload       -> no crash

cat > /tmp/nan.dict <<'EOF'
nan_kw="NaN"
nan_up="NAN"
pay1="1000000000"
pay2="0000000000"
ne=" != "
lt=" < "
sep="\x5cn"
EOF

echo "[$(date -u +%FT%TZ)] rediscovery start, ${SECS}s" | tee "$R/rediscover_171.cmd"
timeout $((SECS+30)) "$H" -max_total_time="$SECS" -timeout=10 -rss_limit_mb=1536 -max_len=64 \
    -dict=/tmp/nan.dict -artifact_prefix=/tmp/nanart/ /tmp/nancorpus \
    > "$R/lf_rediscover_171.log" 2>&1
n=$(ls /tmp/nanart/crash-* 2>/dev/null | wc -l)
echo "crashes found: $n"
if [ "$n" -gt 0 ]; then
  cp /tmp/nanart/crash-* "$R/" 2>/dev/null
  grep -m1 -E "AddressSanitizer: [a-z-]+" "$R/lf_rediscover_171.log"
  grep -m1 "in decNaNs" "$R/lf_rediscover_171.log"
  grep -E "Test unit written" "$R/lf_rediscover_171.log" | tail -1
fi
grep -E "cov: [0-9]+" "$R/lf_rediscover_171.log" | tail -1
