#!/usr/bin/env bash
# End-to-end pipeline: build every jq variant the experiments need, run all analyses,
# and aggregate the result tables. Reproduces the whole project from a clean image.
#
#   docker build -t jq-sec docker
#   docker run -d --name jqsec --shm-size=1g --cap-add=SYS_PTRACE \
#     --security-opt seccomp=unconfined -v "$PWD:/work" jq-sec sleep infinity
#   docker exec jqsec bash /work/scripts/run_all.sh [fuzz_seconds]
#
# fuzz_seconds defaults to 900 (15 min/campaign). Full run takes a few hours
# (most of it is compiling the variants); the fuzzing stage is ~fuzz_seconds*2.
set -u
S=/work/scripts
SECS=${1:-900}
VERS="jq-1.5 jq-1.6 jq-1.7 jq-1.7.1 jq-1.8.2"

echo "###### 1/7  Build jq variants ######"
# baseline (plain) + ASan for every release -> CVE reproduction, black-box fuzzing, triage
for v in $VERS; do
  bash "$S/build_jq.sh" "$v" plain
  bash "$S/build_jq.sh" "$v" asan
done
# instrumentation variants needed by the fuzzing + coverage stage
#   latest: afl (grey-box+ASan), aflplain (speed), cmplog (redqueen), libfuzzer, cov (gcov)
#   1.7.1 : afl + libfuzzer (the decNumber-NaN regression target)
for pair in "jq-1.8.2 afl" "jq-1.8.2 aflplain" "jq-1.8.2 cmplog" "jq-1.8.2 libfuzzer" \
            "jq-1.8.2 cov" "jq-1.7.1 afl" "jq-1.7.1 libfuzzer"; do
  bash "$S/build_jq.sh" $pair
done

echo "###### 2/7  Static analysis (cppcheck/Clang SA/flawfinder/semgrep) per release ######"
for v in $VERS; do bash "$S/static_analysis.sh" "$v"; done

echo "###### 3/7  CVE reproduction (6 CVEs x 5 releases, ASan+UBSan) ######"
bash "$S/cve_repro.sh"

echo "###### 4/7  Fuzzing campaigns (${SECS}s each; AFL++ / libFuzzer / black-box) ######"
bash "$S/fuzz_plan.sh" "$SECS"

echo "###### 5/7  Real line coverage (gcov) of the saved corpora ######"
bash "$S/cov_fast.sh" seeds_only        /work/seeds/filter                          filter || true
bash "$S/cov_fast.sh" afl_filter_nosan  /work/results/fuzz/afl_filter_nosan/queue   filter || true
bash "$S/cov_fast.sh" afl_filter_latest /work/results/fuzz/afl_filter_latest/queue  filter || true
bash "$S/cov_fast.sh" afl_json_latest   /work/results/fuzz/afl_json_latest/queue    json   || true

echo "###### 6/7  Crash/hang triage (non-fatal) ######"
bash "$S/triage.sh" afl_filter_nosan /build/jq-1.8.2-asan filter || true
bash "$S/triage.sh" afl_json_latest  /build/jq-1.8.2-asan json   || true

echo "###### 7/7  Bug-injection matrix + ESBMC + aggregate ######"
bash "$S/injection.sh"
bash "$S/run_esbmc.sh"
bash "$S/collect.sh"

echo
echo "###### DONE. Summary tables are in results/summary/ :"
echo "   static.csv  fuzz.csv  cve_matrix.csv  injection_matrix.csv  static_scored.csv  esbmc_summary.txt"
echo "   (optional extra: bash $S/rediscover.sh  for the CVE-2024-53427 fuzzing-rediscovery study)"
