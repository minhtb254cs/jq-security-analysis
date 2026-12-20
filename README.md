# Static and Dynamic Security Analysis of `jq`

Software Security course project (Group 10 — HUST, School of Information and Communication Technology).
We analyse the **jq** JSON processor (C, https://github.com/jqlang/jq) with static analysis, bounded
model checking, fuzzing and runtime sanitizers across releases 1.5 → 1.8.2.

**Members:** Trần Bình Minh (20235607), Vũ Văn Nam (20235610), Nguyễn Công Sơn (20235619),
Nguyễn Đức Kiên (20235597).

---

## 0. Start here (reading order for the team)

1. **This README** — the map of the whole repo and how to reproduce everything.
2. **[`report/report_DAMH.md`](report/report_DAMH.md)** — the main report (English, submission version;
   also as `report_DAMH.docx`). This is the primary thing to read: it explains jq, every technique and
   tool, and walks one real bug (**CVE-2023-50246**) through all of them.
3. **[`results/walkthrough/README.md`](results/walkthrough/README.md)** — the evidence index for that
   bug: every claim in the report points to a file here, with the command to regenerate it.
4. **[`report/slides_content.md`](report/slides_content.md)** — slide-by-slide content for the
   presentation.
5. **[`report/report.md`](report/report.md)** — the older, broad survey of all ten tools across all
   five releases, kept as a technical appendix.

### The idea in one paragraph
Instead of a wide, shallow table of warning counts for ten tools, the project is organised around **one
concrete, intuitive vulnerability — CVE-2023-50246**, a one-byte heap buffer overflow in jq 1.7 (jq
allocates `digits+14` instead of `digits+15` bytes when printing a decimal number, so the terminating
NUL is written one byte past the end). We follow this single bug through every technique and ask of each
tool: *did it find the bug, and why or why not?* Controlled experiments (repeated fuzzing campaigns, a
seeded-bug detection matrix, a six-CVE reproduction matrix) then show the conclusions generalise. **Every
number in the report is backed by a file under `results/`**, and every experiment lists its command.

### Headline findings
- CVE-2023-50246 reproduces on jq 1.7; the fix (`digits+15`) is one character. Same class as
  CVE-2015-8863 (2015).
- **Static tools miss it.** Flawfinder (lexical) has no values; Clang SA (path-sensitive) raises a
  *near miss* in the right function but the wrong line — the off-by-one spans two files.
- **ESBMC proves it** on the real `decNumber.c`: `digits+14` fails, `digits+15` verifies, and it
  synthesises its own crashing input `-32E-1004011106`.
- **Fuzzing:** the *black-box* structure-aware mutator **Radamsa found it 3/3**, while grey-box
  **AFL++ found it 0/6** — AFL++ came within a single `-` insertion. It is the mutation operator's
  number-awareness, not coverage feedback, that decides.
- **ASan and Valgrind** locate and explain the crash but do not discover it.
- Generalisation: controlled runs put the grey-vs-black throughput gap at ~1.5–1.8× (not orders of
  magnitude), the ASan tax at ~22×, and an injected off-by-one (same class as the CVE) is missed by
  every static tool and caught only dynamically — the exact mirror of the case study.

---

## 1. Layout

```
docker/Dockerfile          analysis environment (AFL++ base + cppcheck, clang/scan-build,
                           flawfinder, semgrep, valgrind, radamsa, zzuf, esbmc)

scripts/                   all experiment drivers (bash/python, LF line endings)
  build_jq.sh              build one jq release in one instrumentation variant
  static_analysis.sh       cppcheck + Clang SA + Flawfinder + Semgrep on a release
  static_cve_sites.py      did any static tool report within +/-4 lines of a known CVE site?
  triage_sample.py         reproducible random sample of Flawfinder warnings, hand-verdicted
  cve_repro.sh             reproduce 6 known CVEs across releases (ASan+UBSan) -> cve/matrix.csv
  nan_threshold.sh         NaN-payload-length sweep: CVE-2023-50268 vs -2024-53427 share one root cause
  fuzz_plan.sh             AFL++ / libFuzzer / black-box campaigns (fixed budget + seeds)
  run_afl.sh / run_libfuzzer.sh / run_blackbox.sh   individual fuzzers
  fair_compare.sh          controlled fuzzer comparison, 3 runs/config, one variable at a time
                           (A grey-vs-black, B sanitizer cost, C CVE-2023-50246 rediscovery)
  rediscover.sh            seed/dict-guided CVE rediscovery study
  cov_fast.sh              real line coverage (gcov-11) of a corpus
  triage.sh                deduplicate & classify crashes/hangs under ASan
  hang_replay.py           replay saved hangs on the plain build (non-termination vs mere slowness)
  injection.sh             seeded-bug detection: build + run the four bugs + raw tool output
  injection_score.py       line-accurate scorer -> injection/{static_scored.csv, matrix.csv}
  run_esbmc.sh             bounded model checking of the abstract 8863 / 23337 bug models
  --- CVE-2023-50246 deep dive (the spine of the report) ---
  run_esbmc_50246.sh       BMC of the REAL decNumber.c: digits+14 fails, digits+15 verifies,
                           each trigger condition proven necessary; emits a counterexample
  funnel_50246.py          why Radamsa beat AFL++: counts the 3 trigger conditions across every
                           generated input; replays "all-three" inputs; AFL "one byte away" test
  showmap_50246.sh         AFL++ edge coverage of the crash path vs near-misses
  --- document build (run on the HOST, needs pandoc; not in the container) ---
  build_report_damh.sh     report_DAMH.md -> report_DAMH.docx (HUST cover template + TOC)
  export_docs.sh           report_focused.md -> .docx, slides_focused.md -> .pptx
  slides_to_pptx.py        helper used by export_docs.sh
  make_submission.sh       package the instructor submission zip
  collect.sh               aggregate everything into results/summary/
  run_all.sh               single entry point: runs the whole pipeline in order

harness/
  inject_bugs.py           4 reachable CWE bugs injected into throwaway copies of jq 1.8.2
  esbmc/tokenadd_model.c   abstract BMC model of CVE-2015-8863 (off-by-one in the token parser)
  esbmc/array_write_model.c abstract BMC model of CVE-2024-23337 (signed overflow in jvp_array_write)
  esbmc/dectostring_50246.c BMC harness that #includes the REAL decNumber.c (CVE-2023-50246)

seeds/                     JSON documents + jq filter programs (fuzzing corpus)
dict/                      jq filter AFL dictionary

results/                   raw tool output (never invented; the report cites these)
  static/<release>/        cppcheck.xml, flawfinder.csv, semgrep.json, scan-build/ (Clang SA HTML)
  cve/                     matrix.csv (6 CVEs x 5 releases), nan_threshold.csv, static_sites.csv, logs/, poc/
  fuzz/                    original campaigns, coverage.csv, valgrind_50246/, lf_harness_poc/
  fuzz_fair/               controlled comparison (summary.csv + per-run data)
  injection/               seeded-bug matrix (static_scored.csv is authoritative; matrix.csv adds ASan)
  esbmc/                   BMC logs; esbmc/cve-2023-50246/ = the CVE-2023-50246 proof + counterexample
  walkthrough/             CVE-2023-50246 evidence index (README.md) + funnel.csv, showmap.csv,
                           afl_one_byte_away.csv, tool_matrix.csv  <-- read this with the report
  summary/                 aggregated tables produced by collect.sh

report/
  report_DAMH.md / .docx   MAIN report (submission; HUST cover template)
  report.md                full breadth survey (appendix)
  slides_content.md        slide-by-slide content for the deck
  assets/logo_hust.png     faculty logo used on the report cover
Mau-Bia-DAMH.docx          the HUST course-project cover template this report follows
```

---

## 2. Reproduce

Requires Docker on the host. From the project root:

```bash
docker build -t jq-sec docker
docker run -d --name jqsec --shm-size=1g --cap-add=SYS_PTRACE \
  --security-opt seccomp=unconfined -v "$PWD:/work" jq-sec sleep infinity

# full pipeline: builds every variant each stage needs, runs all tools,
# writes the summary tables under results/summary/
docker exec jqsec bash /work/scripts/run_all.sh 900
```

`run_all.sh` is the single entry point (fuzzing/coverage need the `afl`, `aflplain`, `cmplog`,
`libfuzzer` and `cov` builds, not just `plain`/`asan`). To run individual stages:

```bash
docker exec jqsec bash /work/scripts/build_jq.sh jq-1.8.2 asan      # one release + variant
docker exec jqsec bash /work/scripts/static_analysis.sh jq-1.8.2
docker exec jqsec bash /work/scripts/cve_repro.sh                   # 6-CVE matrix
docker exec jqsec bash /work/scripts/fuzz_plan.sh 900               # fuzzing (~30 min)
docker exec jqsec bash /work/scripts/injection.sh                  # seeded-bug matrix
docker exec jqsec bash /work/scripts/run_esbmc.sh                  # abstract BMC models
docker exec jqsec bash /work/scripts/collect.sh                    # summary tables
```

### Reproduce the CVE-2023-50246 case study (the report's core)

```bash
# 1. bounded model checking on the real decNumber.c
docker exec jqsec bash /work/scripts/run_esbmc_50246.sh
# 2. controlled fuzzing contest (AFL++ vs Radamsa vs zzuf), 1800 s x 3
docker exec jqsec bash /work/scripts/fair_compare.sh C 1800 3
# 3. why Radamsa won + AFL "one byte away" + edge coverage
docker exec jqsec python3 /work/scripts/funnel_50246.py
docker exec jqsec bash /work/scripts/showmap_50246.sh
# 4. ASan + Valgrind confirmation
docker exec jqsec /build/jq-1.7-asan/jq . /work/results/cve/poc/cve-2023-50246.json
docker exec jqsec valgrind /build/jq-1.7-plain/jq . /work/results/cve/poc/cve-2023-50246.json
```

### Build the documents (on the HOST, needs pandoc >= 3)

```bash
bash scripts/build_report_damh.sh     # -> report/report_DAMH.docx
bash scripts/make_submission.sh       # -> jq-sec-submission.zip (not committed)
```

Tool versions: AFL++ 5.04a, clang 20.1.2, gcc 11.5, cppcheck 2.13.0, Flawfinder 2.0.20, Semgrep 1.187.0,
Valgrind 3.22.0, Radamsa 0.8a, zzuf 0.15, ESBMC 8.8.0.

---

## 3. Conventions and scope

- **Every number in the report comes from a file in `results/`** — nothing is invented. Tool versions,
  commands and time budgets are recorded for reproducibility.
- jq sources are cloned *inside* the Docker image (`/src/jq-git`) and built under `/build/<tag>-<variant>`,
  not in this repo, to avoid CRLF/Windows-path issues. All scripts use LF line endings.
- This is authorised coursework analysing an open-source project. The injected bugs
  (`harness/inject_bugs.py`) exist only in throwaway build copies to measure tool detection power; they
  are clearly commented and never committed into a real jq build.
