# Static and Dynamic Security Analysis of `jq` — Midterm Progress Report

**Software Security — Midterm Checkpoint**
*Target:* `jq` (jqlang/jq), a C command-line JSON processor · *Releases:* 1.5 → 1.8.2 · *Platform:* Docker on Windows 11

> **Scope of this checkpoint.** This report covers the **mandatory** part of the assignment —
> an open-source C target with a complex input format, analysed with **≥ 3 static/dynamic tools**,
> and a **comparison of their pros, cons and effectiveness**. The *optional* extensions
> (known-CVE reproduction, seeded-bug injection, and bounded model checking with ESBMC) are
> implemented but **reported in full at the end of term** — see §6. Numbers here come from files
> in `results/`; the full write-up is `report/report.md`.

---

## 1. Target and attack surface

`jq` fits the assignment precisely: it is written in **C**, open source, widely deployed (most
Linux distros, CI pipelines, cloud tooling), and takes **a single file on the command line** in a
**complex input format (JSON)**. Beyond parsing, it compiles and runs its own **filter language**
(lexer → parser → bytecode → VM), so the attack surface is larger than a plain parser:

```
JSON file → jv_parse.c → jv values (jv.c, numbers via decNumber, UTF-8 strings)
jq filter → lexer/parser/compiler → bytecode VM (execute.c) → builtins (builtin.c)
```

Security-relevant modules: `jv_parse.c` (tokenizer), `jv.c` (value/array growth),
`jv_print.c`/`jv_dtoa.c` (serialization), `decNumber/` (arbitrary-precision numbers),
`builtin.c`/`execute.c` (filter VM). Two command-line fuzz targets drive the two stages:
`jq . FILE` (parser/printer) and `jq -f FILE input.json` (lexer/compiler/VM).

## 2. Reproducible environment

All tooling runs in one Docker image (`docker/Dockerfile`, based on `aflplusplus/aflplusplus`,
adding cppcheck, Clang/scan-build, Flawfinder, Semgrep, Valgrind, Radamsa, zzuf, ESBMC). The
project is mounted at `/work`; `scripts/run_all.sh` builds every variant and runs every stage
end-to-end. The **same `jq` source** is compiled in **seven variants**, each feeding a tool:

| variant | build | serves |
|---|---|---|
| plain | `gcc -O2` | baseline, black-box fuzzing |
| asan | `clang` + ASan/UBSan | memory-bug detection, triage |
| afl / aflplain | `afl-clang-fast` (±sanitizer) | grey-box fuzzing / speed baseline |
| cmplog | `afl-clang-fast` + CMPLOG | input-to-state (redqueen) |
| cov | `gcc --coverage` | real line coverage (gcov) |
| libfuzzer | `clang -fsanitize=fuzzer` + OSS-Fuzz harnesses | in-process fuzzing |

Evidence that instrumentation is really compiled in (jq-1.8.2): the plain binary has **0** ASan
symbols, the ASan build has **702**; file sizes 1.4 MB (plain) → 4.2 MB (ASan) → 6.7 MB (libFuzzer).

## 3. Static analysis (Table 1)

Four tools run on every release (`scripts/static_analysis.sh`); generated files
(`lexer.c`, `parser.c`) are excluded. Raw counts (`results/summary/static.csv`):

| release | LoC | cppcheck | Clang SA | Flawfinder | Semgrep |
|---|---:|---:|---:|---:|---:|
| jq-1.5   | 13 931 | 13 | 57  | 79  | 0 |
| jq-1.6   | 14 579 | 12 | 69  | 90  | 0 |
| jq-1.7   | 16 764 | 12 | 105 | 100 | 0 |
| jq-1.7.1 | 16 736 | 11 | 98  | 95  | 0 |
| jq-1.8.2 | 17 623 | 9  | 104 | 99  | 0 |

**Triage (what the counts mean).** Counts are raw reports, not confirmed bugs:
- **Flawfinder (~80–100)** flags every `strcpy`/`getenv`/`memcpy` *by name*; we sampled 20 and
  found **no real vulnerabilities** — the expected high false-positive rate of a lexical scanner.
- **Clang SA (57–105)** in default config is dominated by name-based `insecureAPI` warnings
  (`memcpy`/`snprintf` → "use the `_s` variant").
- **cppcheck (9–13)** is the most precise but still mixes tool noise (e.g. `syntaxError ×2` =
  cppcheck failing to parse a macro, not a jq bug).
- **Semgrep = 0** everywhere: the community C ruleset is too weak for low-level C memory safety.

**Cost:** Flawfinder 1 s, Semgrep 3 s (no build); Clang SA ~176 s, cppcheck ~185 s.

## 4. Dynamic analysis: fuzzing (Tables 2 / 2b)

Each campaign gets the **same 900 s budget and seeds** (`scripts/fuzz_plan.sh`). Results
(`results/summary/fuzz.csv`):

| campaign | fuzzer | target | build | total execs | execs/s | coverage | hangs |
|---|---|---|---|---:|---:|---|---:|
| afl_json_latest   | AFL++ | `jq . F`      | 1.8.2 +ASan | 79 568 | 87 | 11.1% map | 1 |
| afl_filter_latest | AFL++ | `jq -f F in`  | 1.8.2 +ASan | 180 763 | 197 | 18.6% map | 3 |
| afl_filter_cmplog | AFL++ | `jq -f F in`  | 1.8.2 +ASan +CMPLOG | 172 891 | 189 | 18.1% map | 3 |
| **afl_filter_nosan** | AFL++ | `jq -f F in` | 1.8.2 **no san** | **1 082 833** | **1 180** | **37.3% map** | 8 |
| lf_parse_latest   | libFuzzer | `jv_parse` | 1.8.2 | 3 898 380 | 4 308 | 1 426 edges | 2 |
| lf_execute_latest | libFuzzer | `jq_fuzz_execute` | 1.8.2 | 242 113 | 260 | 6 511 edges | 3 |
| bb_radamsa_171    | Radamsa (black-box) | `jq . F` | 1.7.1 +ASan | 3 653 | 4.0 | n/a | 41 |
| bb_zzuf_171       | zzuf (black-box)    | `jq . F` | 1.7.1 +ASan | 3 918 | 4.3 | n/a | 55 |

*libFuzzer runs in fork mode; `exec/s` is reported as total executions ÷ elapsed (the per-line
rate is a last-child instantaneous value that swings to ~12 k).* Real line coverage via a gcov
build (`results/fuzz/coverage.csv`, 19 866 lines):

| corpus | inputs | line coverage |
|---|---:|---:|
| hand-written seeds only | 17 | 45.8% |
| afl_filter_latest (ASan) | 763 | 60.1% |
| **afl_filter_nosan** | 2 063 | **64.7%** |

**Three findings (all consistent with the lectures):**
1. **Coverage feedback dominates.** Grey-box AFL++ ran 10²–10³× more inputs than the black-box
   mutators (1.08 M vs ~3.9 k) and the black-box runs saved **no** new-coverage inputs — without
   instrumentation they cannot tell a useful mutation from a wasted one.
2. **The sanitizer tax is real.** The same AFL++ filter campaign ran **1 180 exec/s @ 64.7%
   lines without** sanitizers vs **197 exec/s @ 60.1% with** ASan+UBSan — ~6× slower and ~5 pp
   less coverage in a fixed budget. The practical answer is to run both: a fast build for
   coverage, a sanitized build for detection.
3. **Harness design sets throughput.** The in-process libFuzzer `jv_parse` harness averaged
   ~4 300 exec/s (≈50× the JSON-target CLI) because it skips process startup and file I/O.

**What fuzzing found so far:** `0` memory-corruption crashes within the budget, only **hangs /
timeouts** (liveness / DoS). Their security weight depends on the threat model: a non-terminating
*filter* (`repeat(1)`) is expected for a Turing-complete language, whereas the **data-driven**
hangs (deep-nesting / super-linear parse on the JSON target) matter under an untrusted-data model.

## 5. Comparison so far (Table 6, mandatory techniques)

| technique | tool(s) | needs input? | needs build? | speed | found on jq |
|---|---|:-:|:-:|---|---|
| Lexical static | Flawfinder | no | no | ~1 s | ~80–100 style hits, 0 real bugs |
| Pattern static | Semgrep | no | no | ~3 s | 0 findings (weak C support) |
| Data-flow static | cppcheck | no | no | ~3 min | 9–13 quality warnings |
| Symbolic static | Clang SA | no | yes | ~3 min | 57–105 reports, 0 CVE sites |
| Black-box fuzzing | Radamsa, zzuf | seeds | no | ~4 exec/s | 0 new coverage, DoS timeouts |
| Grey-box fuzzing | AFL++ | seeds | yes | 87–1 180 exec/s | DoS/non-termination inputs |
| In-process fuzzing | libFuzzer | seeds | yes | 260–4 300 exec/s | highest throughput, DoS |
| Sanitizers | ASan/UBSan | (run) | yes | 2–6× slower | makes memory bugs observable |

**Early conclusion.** No single technique dominates. Static analysis is the **cheapest** way to
flag suspicious code with no input, but drowns in false positives and flagged **no** real defect.
Grey-box fuzzing with sanitizers reaches **60–65 %** of the code and finds real runtime (liveness)
issues, at a throughput cost. Static and dynamic analysis are **complementary**, not
interchangeable.

## 6. Status and plan for the final report

**Done and reported here (mandatory):** target analysis, reproducible Docker environment,
static analysis of 5 releases, fuzzing comparison (AFL++ / libFuzzer / black-box + sanitizers),
line-coverage measurement, and the technique comparison.

**Done, to be presented at the end of term (optional extensions):**
- **Known-CVE reproduction** across releases 1.5–1.8.2 (6 CVEs under ASan/UBSan), including the
  finding that the CVE-2023-50268 fix was **incomplete** in 1.7.1 (CVE-2024-53427).
- **Seeded-bug injection** detection matrix (4 CWE classes), measuring which tools catch which.
- **Bounded model checking (ESBMC)** proving two `jq` defects and verifying their fixes — kept
  with the CVE section because the ESBMC models *are* the CVE bugs.

*(All numbers above trace to `results/`; see `report/report.md` for the complete study.)*
