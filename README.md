# Static and Dynamic Security Analysis of `jq`

Software Security final project. We analyze the **jq** JSON processor (C) with static analysis,
dynamic analysis (fuzzing + sanitizers), and bounded model checking across releases 1.5–1.8.2.
Full write-up: [`report/report.md`](report/report.md). Slides outline: [`report/slides.md`](report/slides.md).

## Layout

```
docker/Dockerfile      analysis environment (AFL++ base + cppcheck, clang, flawfinder,
                       semgrep, valgrind, radamsa, zzuf, esbmc)
scripts/               all experiment drivers (bash, LF line endings)
  build_jq.sh          build one jq release in one instrumentation variant
  static_analysis.sh   cppcheck + Clang SA + flawfinder + semgrep on a release
  cve_repro.sh         reproduce 6 known CVEs across releases (ASan+UBSan)
  fuzz_plan.sh         AFL++ / libFuzzer / black-box campaigns (fixed budget + seeds)
  run_afl.sh run_libfuzzer.sh run_blackbox.sh   individual fuzzers
  rediscover.sh        seed/dict-guided CVE-2024-53427 rediscovery study
  triage.sh            deduplicate & classify crashes/hangs under ASan
  cov_fast.sh          real line coverage (gcov-11) of a corpus
  injection.sh         seeded-bug detection matrix (static + dynamic)
  run_esbmc.sh         bounded model checking of two jq bug models
  collect.sh           aggregate everything into results/summary/
harness/
  inject_bugs.py       4 reachable CWE bugs injected into jq 1.8.2
  esbmc/*.c            BMC models of CVE-2015-8863 and CVE-2024-23337
seeds/                 JSON documents + jq filter programs (fuzzing corpus)
dict/                  jq filter AFL dictionary
results/               raw tool output + results/summary/ tables
report/                report.md, slides.md
```

## Reproduce

Requires Docker. From the project root:

```bash
docker build -t jq-sec docker
docker run -d --name jqsec --shm-size=1g --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined -v "$PWD:/work" jq-sec sleep infinity

# full pipeline: builds EVERY variant each stage needs, runs all tools,
# writes the summary tables under results/summary/
docker exec jqsec bash /work/scripts/run_all.sh 900
```

`run_all.sh` is the single entry point (the fuzzing/coverage stages need the `afl`,
`aflplain`, `cmplog`, `libfuzzer` and `cov` builds, not just `plain`/`asan`). To run a
stage on its own instead:

```bash
docker exec jqsec bash /work/scripts/build_jq.sh jq-1.8.2 asan   # one release + variant
docker exec jqsec bash /work/scripts/static_analysis.sh jq-1.8.2
docker exec jqsec bash /work/scripts/cve_repro.sh                # CVE matrix
docker exec jqsec bash /work/scripts/fuzz_plan.sh 900            # fuzzing (≈30 min)
docker exec jqsec bash /work/scripts/injection.sh               # seeded-bug matrix
docker exec jqsec bash /work/scripts/run_esbmc.sh               # model checking
docker exec jqsec bash /work/scripts/collect.sh                 # summary tables
```

Tool versions: AFL++ 4.x, clang 20, gcc 11.5, cppcheck 2.13, Flawfinder 2.0.20, Semgrep 1.x,
Valgrind 3.22, Radamsa 0.8, zzuf 0.15, ESBMC 8.8.0.

## Note on scope

This is authorized coursework analyzing an open-source project. The injected bugs
(`harness/inject_bugs.py`) exist only in throwaway build copies to measure tool detection power;
they are clearly commented and never committed into a real jq build.
