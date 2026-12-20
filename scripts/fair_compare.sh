#!/usr/bin/env bash
# Controlled fuzzer comparison, repeated REPS times per configuration.
#   usage: fair_compare.sh <A|B|C> [seconds] [reps]
# Everything except the variable under test is held constant inside a batch.
#
#  A  grey-box vs black-box. SAME binary (jq-1.7.1-afl: ASan+UBSan), SAME target (jq . FILE),
#     SAME seeds, SAME 1 s timeout, one process each, all running concurrently. AFL++ gets no
#     dictionary, because the black-box mutators have none.
#  B  sanitizer cost. AFL++ on the filter target of jq 1.8.2, with vs without ASan+UBSan.
#  C  CVE rediscovery on jq 1.7 (jq . FILE, the target on which CVE-2023-50246 was originally
#     found). AFL++ with all seeds, AFL++ without bignum.json (which already contains a 9-digit
#     exponent, i.e. a near miss), and both black-box mutators with all seeds.
set -u
BATCH=$1; SECS=${2:-900}; REPS=${3:-3}
S=/work/scripts; J=/work/seeds/json; F=/work/seeds/filter
export RESDIR=/work/results/fuzz_fair AFL_TMO_MS=1000 KEEP_QUEUE=0
mkdir -p "$RESDIR"
echo "=== batch $BATCH: ${SECS}s x $REPS, $(date -u +%FT%TZ) ===" | tee -a "$RESDIR/plan.log"
for r in $(seq "$REPS"); do
  case $BATCH in
  A) AFL_RNG=$r bash $S/run_afl.sh A_afl_r$r /build/jq-1.7.1-afl json "$SECS" $J &
     bash $S/run_blackbox.sh A_radamsa_r$r /build/jq-1.7.1-afl radamsa json "$SECS" $J 1 $r &
     bash $S/run_blackbox.sh A_zzuf_r$r    /build/jq-1.7.1-afl zzuf    json "$SECS" $J 1 $r & ;;
  B) AFL_RNG=$r bash $S/run_afl.sh B_asan_r$r  /build/jq-1.8.2-afl      filter "$SECS" $F /work/dict/jq_filter.dict &
     AFL_RNG=$r bash $S/run_afl.sh B_nosan_r$r /build/jq-1.8.2-aflplain filter "$SECS" $F /work/dict/jq_filter.dict & ;;
  C) mkdir -p /fuzz/seeds_nobignum; cp $J/* /fuzz/seeds_nobignum/; rm -f /fuzz/seeds_nobignum/bignum.json
     AFL_RNG=$r bash $S/run_afl.sh C_afl_r$r          /build/jq-1.7-afl json "$SECS" $J &
     AFL_RNG=$r bash $S/run_afl.sh C_afl_nobignum_r$r /build/jq-1.7-afl json "$SECS" /fuzz/seeds_nobignum &
     bash $S/run_blackbox.sh C_radamsa_r$r /build/jq-1.7-afl radamsa json "$SECS" $J 1 $r &
     bash $S/run_blackbox.sh C_zzuf_r$r    /build/jq-1.7-afl zzuf    json "$SECS" $J 1 $r & ;;
  esac
done
wait
echo "=== batch $BATCH done, $(date -u +%FT%TZ) ===" | tee -a "$RESDIR/plan.log"
