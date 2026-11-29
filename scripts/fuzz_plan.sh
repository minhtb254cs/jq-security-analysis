#!/usr/bin/env bash
# Orchestrate the fuzzing comparison. Each campaign gets the SAME time budget and seeds
# so execs/s, coverage and crashes are comparable across fuzzers/configs.
#   usage: fuzz_plan.sh <seconds>   (default 1200 = 20 min per campaign)
set -u
SECS=${1:-1200}
S=/work/scripts
JSEED=/work/seeds/json
FSEED=/work/seeds/filter
JDICT=/AFLplusplus/dictionaries/json.dict
FDICT=/work/dict/jq_filter.dict
cp /work/seeds/input.json /work/seeds/input.json 2>/dev/null

echo "=== fuzzing plan: ${SECS}s per campaign, $(date -u +%FT%TZ) ==="

# Grey-box AFL++ (coverage-guided). The core of the comparison.
#   A: latest jq, JSON parser target
#   B: latest jq, filter-language target
#   C: latest jq, filter target + CMPLOG (input-to-state)  -> measures the value of redqueen
#   D: old jq 1.7.1, JSON target (should rediscover the decNumber NaN crash)
#   E: latest jq, filter target, AFL WITHOUT sanitizers    -> measures ASan speed cost
bash $S/run_afl.sh afl_json_latest   /build/jq-1.8.2-afl      json   $SECS $JSEED $JDICT - &
bash $S/run_afl.sh afl_filter_latest /build/jq-1.8.2-afl      filter $SECS $FSEED $FDICT - &
bash $S/run_afl.sh afl_filter_cmplog /build/jq-1.8.2-afl      filter $SECS $FSEED $FDICT /build/jq-1.8.2-cmplog &
bash $S/run_afl.sh afl_json_171      /build/jq-1.7.1-afl      json   $SECS $JSEED $JDICT - &
bash $S/run_afl.sh afl_filter_nosan  /build/jq-1.8.2-aflplain filter $SECS $FSEED $FDICT - &
wait
echo "=== AFL++ campaigns done ==="

# In-process libFuzzer with jq's own OSS-Fuzz harnesses (latest + old release)
bash $S/run_libfuzzer.sh lf_execute_latest /build/jq-1.8.2-libfuzzer jq_fuzz_execute      $SECS $FSEED $FDICT &
bash $S/run_libfuzzer.sh lf_parse_latest   /build/jq-1.8.2-libfuzzer jq_fuzz_parse        $SECS $JSEED $JDICT &
bash $S/run_libfuzzer.sh lf_execute_171    /build/jq-1.7.1-libfuzzer jq_fuzz_execute      $SECS $FSEED $FDICT &
# Black-box mutational (no coverage feedback) for contrast
bash $S/run_blackbox.sh  bb_radamsa_171    /build/jq-1.7.1-asan     radamsa json   $SECS $JSEED &
bash $S/run_blackbox.sh  bb_zzuf_171       /build/jq-1.7.1-asan     zzuf    json   $SECS $JSEED &
wait
echo "=== libFuzzer + black-box campaigns done, $(date -u +%FT%TZ) ==="
