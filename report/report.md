# Static and Dynamic Security Analysis of the `jq` JSON Processor

**Software Security — Final Project Report**

*Target:* `jq` (jqlang/jq), a C command-line JSON processor
*Analysis period:* releases 1.5 → 1.8.2 · *Platform:* Docker on Windows 11 (12 vCPU, ~6 GB RAM)

---

## Abstract

`jq` is a widely deployed command-line tool that parses an untrusted, complex input
format (JSON) and executes a small Turing-powerful filter language over it. That makes it a
realistic target for memory-safety analysis. In this project we applied **three families of
security-analysis techniques — static analysis, dynamic analysis (fuzzing + sanitizers), and
bounded model checking — using nine analysis tools** (cppcheck, Clang Static Analyzer,
Flawfinder, Semgrep, AFL++, libFuzzer, Radamsa, zzuf, ESBMC), driven by ASan/UBSan sanitizers,
with Valgrind Memcheck used to confirm a fuzzer-found crash on an uninstrumented build. We ran every tool
across five `jq` releases, **reproduced all six public CVEs** we studied (each as a sanitizer
report on the affected release, patched on the fixed release), measured the detection power of each
technique against four deliberately injected bugs, and compared the tools on setup effort,
speed, coverage, and effectiveness. We measured the fuzzer comparison **three times per
configuration** with every variable held constant (`scripts/fair_compare.sh`), which overturned
two conclusions we had first drawn from single runs. Our headline findings: (1) **sanitizers are
what make memory bugs observable at all**, but cost **~17–22× throughput** (and ~5 pp of line
coverage) in a fixed budget — a larger tax than a single, CPU-contended run (6×, 1 180→197 exec/s) had suggested; (2) with the binary, target, timeout and seeds held
equal, **coverage-guided (AFL++) and black-box (Radamsa/zzuf) fuzzing were comparable** on the
JSON target — grey-box ran only ~1.5–1.8× more inputs and reached *the same* ~38% line coverage;
grey-box's real advantage appears on the deeper *filter* target (45.8→60–65% line coverage), not
on throughput (our earlier "no black-box coverage / ~290×" gap was a measurement artifact, not a
property of the technique); (3) **static and dynamic tools find *complementary* bug classes** —
neither subsumes the other, and no static tool flagged any of the six CVE sites in default
configuration; and (4) most strikingly, **black-box Radamsa rediscovered a real memory-corruption
CVE (2023-50246) on jq 1.7 in 3/3 runs that coverage-guided AFL++ missed in 6/6** — the bug is
numeric, and Radamsa mutates a near-miss seed number past the overflow threshold while keeping it
parseable; the other memory-corruption CVEs were caught by targeted reproduction + sanitizers and
*proven* (with their fixes) by ESBMC.

---

## 1. Introduction

### 1.1 Why `jq`

The assignment asks for an **open-source C/C++ program that takes a single file on the command
line and consumes a complex input format**. `jq` fits precisely:

- It is written in C, open source, and widely used (shipped in most Linux distributions, CI
  pipelines, and cloud tooling), so bugs have real security impact.
- Its input is **JSON**, a recursive, deeply nestable format with Unicode strings, arbitrary-
  precision numbers, and streaming — a rich attack surface for a parser.
- Beyond parsing, `jq` compiles and executes a **filter program** (its own language with a
  lexer, parser, bytecode compiler, and VM), so the attack surface is far larger than a plain
  parser: string formatting, regex (Oniguruma), arithmetic (decNumber), path expressions, and
  built-in functions.
- It has a real, ongoing stream of **CVEs**, which lets us check our tools against ground truth.

### 1.2 Goals

1. Become familiar with static and dynamic security analysis by applying ≥ 3 tools/systems.
2. Compare the **pros, cons, and effectiveness** of the approaches on a single real target.
3. Exercise the optional directions from the brief: reproduce known CVEs, test older releases,
   inject bugs and see which tools find them, and vary tool settings/seeds.

### 1.3 Contributions

- A reproducible Docker harness that builds five `jq` releases in seven instrumentation
  variants and runs eight analysis tools (`scripts/`, `docker/`).
- A **CVE reproduction matrix** over releases 1.5–1.8.2 locating where all six public
  advisories are introduced, present, and fixed — including code-level evidence (a payload-length
  sweep, `results/cve/nan_threshold.csv`) that the 1.7.1 fix for CVE-2023-50268 only *widened* the
  overflowing stack buffer rather than removing the write, so the same root cause still fires on
  1.7.1 with a longer payload (CVE-2024-53427) and is closed only in 1.8 by rejecting the input.
- A **fuzzer comparison** (AFL++ vs libFuzzer vs Radamsa/zzuf; ASan vs none; CMPLOG on/off)
  with identical time budgets and seeds, reporting throughput, coverage, and crashes.
- A **bug-injection detection matrix** measuring which static and dynamic tools catch four
  seeded bugs of distinct CWE classes.
- A **bounded-model-checking** study (ESBMC) proving two real `jq` defects and verifying their
  patched versions safe.

---

## 2. Background (course concepts applied)

This project is organized around the static-vs-dynamic distinction from the lectures.

| | **Static analysis** | **Dynamic analysis** |
|---|---|---|
| Executes code? | No — reasons over source/IR | Yes — observes real runs |
| Input coverage | *All* inputs (abstractly) | Only the inputs actually run |
| Can prove absence of bugs? | Yes, in principle (sound tools) | No — only presence |
| Typical errors | false positives | false negatives |
| Tools here | cppcheck, Clang SA, Flawfinder, Semgrep, ESBMC | AFL++, libFuzzer, Radamsa, zzuf, Valgrind, ASan |

Rice's theorem guarantees every static analysis is incomplete, unsound, or undecidable, so
practical tools *approximate*: Flawfinder/Semgrep are lexical/pattern matchers (fast, many
false positives), cppcheck adds light data-flow, the Clang Static Analyzer is **path-sensitive
symbolic execution**, and ESBMC is **bounded model checking** that compiles a program plus
safety assertions into an **SMT** formula and asks a solver (Z3/Boolector) for a counter-example
— the "verification" end of the lecture's cost/confidence curve.

On the dynamic side we use **fuzzing**. The lectures classify fuzzers as (1) dumb random, (2)
mutation-based black-box (Radamsa, zzuf), (3) grammar/generation-based, (4) coverage-guided
evolutionary / grey-box (AFL++), and (5) white-box with symbolic execution. Grey-box fuzzing
instruments every branch so that inputs producing *new* edge coverage are kept and evolved.
Because "a flaw is only detected if the flawed code is executed", we pair fuzzing with
**sanitizers** (ASan for spatial+temporal memory errors, UBSan for undefined behaviour) so that
latent corruption becomes an observable crash.

---

## 3. Target analysis: `jq` attack surface

`jq` processing has two stages, both reachable from a single file on the command line:

```
            ┌───────────── jq filter program (‑f file.jq or argv) ─────────────┐
            │  lexer → parser → bytecode compiler → bytecode VM (execute.c)     │
JSON file → │                                           ↑  calls builtins:      │
 (‑ input)  │  jv_parse.c  → jv values (jv.c)            │  string fmt, regex,   │
            │  (numbers via decNumber, strings via UTF‑8)│  math, paths, @base64 │
            └──────────────────────────────────────────────────────────────────┘
```

Security-relevant modules we targeted:

- `src/jv_parse.c` — the JSON tokenizer/parser (historically the source of CVE-2015-8863).
- `src/jv_print.c` / `jv_dtoa.c` — number/string serialization.
- `src/decNumber/` — arbitrary-precision decimals (CVE-2023-50268, CVE-2024-53427).
- `src/jv.c` — the value representation, array/object growth (CVE-2024-23337).
- `src/builtin.c`, `src/execute.c` — the filter VM and built-ins.

The two command-line fuzzing targets we drive are:
- **JSON target:** `jq . FILE` — stresses the parser and printer.
- **Filter target:** `jq -f FILE input.json` — stresses the lexer/compiler/VM.

---

## 4. Experimental setup

All work runs in one Docker image (`docker/Dockerfile`, based on `aflplusplus/aflplusplus`)
so results are reproducible regardless of host. The project directory is mounted at `/work`;
`jq` sources are checked out in-image and built into `/build/<tag>-<variant>`.

**Releases analysed:** jq-1.5, 1.6, 1.7, 1.7.1, 1.8.2 (latest at time of writing).

**Build variants** (`scripts/build_jq.sh`):

| variant | compiler / flags | used for |
|---|---|---|
| `plain` | gcc ‑O2 ‑g | baseline, Valgrind |
| `asan` | clang ‑O1 + ASan + UBSan | crash triage, CVE repro, black-box fuzzing |
| `afl` | afl-clang-fast + ASan + UBSan | AFL++ grey-box |
| `aflplain` | afl-clang-fast, no sanitizer | AFL++ speed baseline |
| `cmplog` | afl-clang-fast + CMPLOG | input-to-state (redqueen) |
| `cov` | gcc `--coverage` | coverage measurement |
| `libfuzzer` | clang `-fsanitize=fuzzer,address,undefined` | jq's 7 OSS-Fuzz harnesses |

**Tools & versions:** AFL++ 5.04a, clang 20.1.2, gcc 11.5, cppcheck 2.13.0, Flawfinder 2.0.20,
Semgrep 1.187.0, Valgrind 3.22.0, Radamsa 0.8a, zzuf 0.15, ESBMC 8.8.0.

**Seeds:** 11 hand-written JSON documents (`seeds/json/`, exercising nesting, Unicode,
big numbers, NaN/Infinity, JSON-seq, BOM, streams) and 17 jq filter programs
(`seeds/filter/`, covering reduce/foreach, path expressions, `@base64`/regex, `?//`,
labels/break, SQL-style builtins). AFL dictionaries: the stock `json.dict` and a hand-written
`jq_filter.dict` (79 tokens).

**Fairness:** every fuzzing campaign (`scripts/fuzz_plan.sh`) gets the **same 900 s budget and
the same seeds**; throughput and coverage are read from `fuzzer_stats`/libFuzzer logs.

---

## 5. Static analysis results

Each tool was run on every release (`scripts/static_analysis.sh`); generated files
(`lexer.c`, `parser.c`) are excluded so counts describe jq's own code. Raw outputs are in
`results/static/`.

**Table 1 — static findings per release (count of raw reports).**

| release | LoC | cppcheck | Clang SA | Flawfinder | Semgrep |
|---|---:|---:|---:|---:|---:|
| jq-1.5   | 13 931 | 13 | 57  | 79  | 0 |
| jq-1.6   | 14 579 | 12 | 69  | 90  | 0 |
| jq-1.7   | 16 764 | 12 | 105 | 100 | 0 |
| jq-1.7.1 | 16 736 | 11 | 98  | 95  | 0 |
| jq-1.8.2 | 17 623 | 9  | 104 | 99  | 0 |

**Setup/run cost (jq-1.8.2, 19 files):** Flawfinder 1 s, Semgrep 3 s, Clang SA (scan-build,
recompiles the project) 176 s, cppcheck 185 s. Flawfinder and Semgrep need no build; the Clang
Static Analyzer and cppcheck are far slower but far more precise.

### 5.1 Observations

- **Counts are raw reports, not confirmed bugs.** Flawfinder's ~80–100 "hits" are almost all
  low-severity style warnings on `memcpy`/`char[]`/`strlen`. We drew a **reproducible simple
  random sample of 20** of the 99 jq-1.8.2 warnings (fixed RNG seed, `scripts/triage_sample.py` →
  `results/static/triage_sample.csv`) and read the surrounding source for each: **20/20 were false
  positives** (e.g. `char errbuf[30]` written only by `jv_dump_string_trunc(…, sizeof errbuf)`;
  `strcpy(tname, matchname)` into a buffer sized `strlen+matchlen+1` lines above) — the expected
  high false-positive rate of a lexical scanner.
- **cppcheck is the most precise/compact** (9–13 reports). On jq-1.8.2 its findings break down
  as: `allocaCalled` ×4 (portability/stack-use warning), `syntaxError` ×2 (parser limitation on
  a macro, a false positive), `arithOperationsOnVoidPointer`, `nullPointerRedundantCheck`, and
  `shiftTooManyBitsSigned` ×1 each — real code-quality signals, none a memory-safety bug.
- **Clang Static Analyzer reports the most (57→105).** On jq-1.8.2, 75 of its 104 reports are
  the name-based `security.insecureAPI` checker ("potential insecure buffer bounds restriction in
  call `fprintf`/`memcpy`/`memset`/`strcpy`…" — the same lexical signal Flawfinder uses); the
  remaining 29 are path-sensitive (13 out-of-bound access, 7 uninitialized argument, 3 garbage
  value, 3 dead assignment, 1 null dereference, …), about half of them inside the vendored
  `decNumber` library. These path-sensitive warnings are the ones worth manual review, but none
  falls on a historical CVE site (§5.1 below).
- **Semgrep produced 0 findings** on every release: its C/C++ front-end hit parse errors on
  several jq files (1–5 per release) and the community C ruleset matched nothing. Semgrep is
  strong for web languages and taint rules, but weak for low-level C memory safety here.
- **Trend:** counts stay roughly flat as the codebase grows 13.9k→17.6k LoC, i.e. the tools'
  *warning density* falls slightly across releases. These are tool warnings, not confirmed
  defects, so this is weak evidence of code-quality trends rather than a true defect-density
  measurement.
- **Crucially, none of the static tools flagged the lines behind the six CVEs** in their
  default configuration. We checked this with the same line-accurate criterion used for the
  injected bugs (`scripts/static_cve_sites.py` → `results/cve/static_sites.csv`): a tool gets
  credit only for a finding within **±4 lines** of a CVE site — either the statement changed by
  the upstream fix or the frame where the sanitizer fired — *in the same file and in a release
  ASan shows to be vulnerable*. Across all 16 (CVE × vulnerable-release) sites the only hit was
  Flawfinder's generic `char buf[]` warning one line from the `jv_dump_term` recursion of
  CVE-2016-4074 — right line, wrong reason (it flags a stack array by name, not the unbounded
  recursion). These bugs depend on run-time values (buffer lengths, NaN payloads, `INT_MAX`
  indices) that pattern/data-flow tools do not track — motivating dynamic analysis.

### 5.2 Tool-by-tool

- **Flawfinder (lexical):** grep-style CWE hints keyed on dangerous API names (`strcpy`,
  `memcpy`, `sprintf`). Near-zero setup, runs in < 1 s, but it reasons only about tokens, so
  it cannot see whether a call is actually unsafe — high false-positive rate, no path context.
- **Semgrep (pattern/rule-based):** the community C ruleset; richer syntactic patterns than
  Flawfinder with metavariables, still essentially syntactic.
- **cppcheck (data-flow):** light inter-procedural data-flow and value-range analysis; finds
  real issues (uninitialized values, leaks, null checks) with a moderate false-positive rate.
- **Clang Static Analyzer (path-sensitive symbolic):** builds per-path constraints and solves
  reachability; the strongest of the four at memory/null defects, but the slowest (it compiles
  the project) and still bounded/heuristic.

---

## 6. Dynamic analysis: fuzzing

### 6.1 Campaign results (900 s each, identical seeds)

**Table 2 — fuzzing campaigns, 900 s each, identical seeds (`results/summary/fuzz.csv`).**

| campaign | fuzzer | target | build | total execs | execs/s | coverage | crashes | hangs/timeouts |
|---|---|---|---|---:|---:|---|---:|---:|
| afl_json_171      | AFL++ | `jq . F`      | 1.7.1 +ASan | 82 003 | 89 | 11.3% map | 0 | 1 |
| afl_json_latest   | AFL++ | `jq . F`      | 1.8.2 +ASan | 79 568 | 87 | 11.1% map | 0 | 1 |
| afl_filter_latest | AFL++ | `jq -f F in`  | 1.8.2 +ASan | 180 763 | 197 | 18.6% map | 0 | 3 |
| afl_filter_cmplog | AFL++ | `jq -f F in`  | 1.8.2 +ASan +CMPLOG | 172 891 | 189 | 18.1% map | 0 | 3 |
| **afl_filter_nosan** | AFL++ | `jq -f F in` | 1.8.2 **no san** | **1 082 833** | **1 180** | **37.3% map** | 0 | 8 |
| lf_parse_latest   | libFuzzer | `jv_parse`   | 1.8.2 | 3 898 380 | 4 308 | 1 426 edges | 0 | 2 |
| lf_execute_latest | libFuzzer | `jq_fuzz_execute` | 1.8.2 | 242 113 | 260 | 6 511 edges | 0 | 3 |
| lf_execute_171    | libFuzzer | `jq_fuzz_execute` | 1.7.1 | 317 136 | 342 | 6 358 edges | 0 | 3 |
| bb_radamsa_171    | Radamsa (black-box) | `jq . F` | 1.7.1 +ASan | 3 653 | 4.0 | n/a | 0 | 41 |
| bb_zzuf_171       | zzuf (black-box)    | `jq . F` | 1.7.1 +ASan | 3 918 | 4.3 | n/a | 0 | 55 |

*"map" = AFL edge-coverage bitmap fill; "edges" = libFuzzer covered edges; the two metrics are
not directly comparable, so we also measured real line coverage (Table 2b). Map percentages are
not comparable across AFL builds either: the ASan build instruments 14 446 edges and the
no-sanitizer build 9 085 (`fuzzer_stats: total_edges`), so 37.3% vs 18.6% is **not** "twice the
coverage" — in absolute terms it is 3 390 vs 2 692 edges found (+26%). libFuzzer runs in
fork mode, where each progress line's `exec/s` is the last child job's instantaneous rate (it
swings to ~12 k at the end); we therefore report the campaign average, total executions ÷ elapsed
seconds, which is ~4 300 exec/s for the parse harness.*

**Table 2b — real source-line coverage** of `jq`'s own `src/*.c` (9 933 executable lines on the
1.8.2 `gcov` build; vendored `decNumber`/`oniguruma` excluded), measured by replaying each
campaign's saved corpus through a `gcov`-instrumented build (`scripts/cov_fast.sh`). This is an
apples-to-apples metric across fuzzers.

| corpus (filter target unless noted) | inputs | lines covered | line coverage |
|---|---:|---:|---:|
| hand-written seeds only | 17 | 4 550 | 45.8% |
| afl_json_latest (JSON target) | 338 | 3 643 | 36.7% |
| afl_filter_latest (ASan) | 763 | 5 970 | 60.1% |
| **afl_filter_nosan** | 2 063 | 6 426 | **64.7%** |

On the *filter* target, grey-box fuzzing lifts line coverage from 45.8% (seeds alone) to ~60–65%;
the faster no-sanitizer build reaches ~5 percentage points more of the code than the ASan build in
the same 900 s. (On the shallower *JSON* target the picture is different — see the controlled
experiment below, where black-box mutation matches grey-box coverage.)

### 6.2 A controlled re-run — what survives when every variable is held equal

The single-run campaigns in Table 2 are **not** a fair tool comparison: they differ in binary
(ASan vs not), target (JSON vs filter), release and per-execution timeout. Our first draft read a
"~290× throughput gap" and "black-box reaches no new coverage" straight off them — both of which
turned out to be artifacts. To isolate each variable we re-ran the comparison **three times per
configuration** holding everything else constant (`scripts/fair_compare.sh`,
`results/fuzz_fair/summary.csv`), and additionally measured real line coverage of each resulting
corpus on one `gcov` build.

**Table 2c — controlled fuzzer comparison (3 runs each; mean, with range where it is wide).**

| experiment (held constant) | configuration | exec/s | line cov. (same build/target) | crashes |
|---|---|---:|---:|---:|
| **A** grey vs black: jq-1.7.1 **+ASan**, `jq . F`, 1 s timeout, same seeds | AFL++ | 61 | **38.1%** | 0 / 3 |
| | Radamsa | 34 | 37.9% | 0 / 3 |
| | zzuf | 40 | 37.8% | 0 / 3 |
| | *(seeds only, baseline)* | — | 36.8% | — |
| **B** sanitizer tax: jq-1.8.2, `jq -f F in`, same seeds | AFL++ **+ASan** | 83 | — | 0 / 3 |
| | AFL++ **no san** | 1 399 *(394–1 958)* | — | 0 / 3 |

Two revisions to our earlier reading follow:

1. **At equal conditions, coverage feedback did *not* dominate throughput or JSON coverage.**
   On the same ASan binary, JSON target and 1 s timeout, grey-box AFL++ ran only **~1.5–1.8× more
   inputs** than the black-box mutators (61 vs 34–40 exec/s) — not 290×. The 290× in Table 2 was
   almost entirely an *unfair* comparison: an ASan-off AFL build against an ASan-on black-box run
   with a 3× longer timeout (41 timeouts × 3 s ≈ 123 s of its 900 s lost), run alongside three
   fork-mode libFuzzer jobs, and reading seeds over a bind mount that is ~2× slower than local
   disk (`results/fuzz/blackbox_overhead.txt`; the same loop alone, fixed, does ~47 exec/s). More tellingly, all three
   fuzzers reached the **same ~38% line coverage** on the JSON target, barely above the 36.8% seed
   baseline: the JSON grammar is shallow and the seeds already exercise most of the parser, so
   coverage feedback buys almost nothing there. Grey-box's clear win is on the **filter** target
   (Table 2b: 45.8→64.7%), where the state space is deep enough for feedback to matter — *which
   target you fuzz, not which algorithm, is the dominant factor here.*
2. **The sanitizer tax is larger than the single run showed — and concurrency-dependent.** With
   only two jobs competing, the no-sanitizer filter build ran **~17× faster on average** (and
   ~22× in two of three runs; one run dipped to 5×, 394 exec/s). The single-run 6× in Table 2 was
   measured with *five* AFL jobs contending for memory bandwidth, which throttled the fast build
   and compressed the ratio. Either way the trade-off is the same: the no-sanitizer build only
   sees crashes that segfault on their own, while ASan turns silent corruption into a report — so
   the practical answer (and OSS-Fuzz's) is to run *both*.
3. **CMPLOG (input-to-state) gave no measurable edge here** (18.1% vs 18.6%): jq's hot paths are
   driven by the *structure* of the filter grammar rather than by magic-byte comparisons, which
   is what CMPLOG/redqueen is designed to defeat. The dictionary already supplies jq's keywords,
   so the extra instrumentation mostly cost throughput.
4. **Harness design dominates reach.** The in-process libFuzzer `jv_parse` harness averaged
   **≈4 300 exec/s** (total executions ÷ elapsed; see the Table 2 note on fork-mode rates) — about
   **50× the JSON-target CLI fuzzer** (≈87 exec/s) and **~4× the fastest grey-box build** — because
   it skips process startup and JSON file I/O. In-process harnesses reach far more executions per
   second and can target internal APIs the CLI never exposes.

### 6.3 Crash triage

No campaign in Table 2 produced a **memory-corruption crash** on either the latest (1.8.2) or the
1.7.1 binaries within the 900 s budget (the one case where longer fuzzing of an *older* release
*did* crash — CVE-2023-50246 on 1.7 — is the §6.4 rediscovery). This is *absence of a finding in a
fixed budget*, not proof of hardening. Every saved artifact was a **hang / timeout**, never a sanitizer report. But a fuzzer's "hang" is
just *exceeded the per-execution timeout* — under ASan (≈6× slower) and heavy parallel load that
can mean "slow", not "never terminates". So before calling any of them a denial-of-service, we
**replayed each one on the uninstrumented `plain` build, one at a time on an idle machine, with a
30 s ceiling** (`scripts/hang_replay.py` → `results/fuzz/hang_replay.csv`). The result sharply
separates two groups:

| saved "hang" | replayed on plain build (30 s ceiling) | verdict |
|---|---|---|
| filter: `repeat(1)`, `limit(…; repeat(1))` | still running at 30 s | **genuine non-termination** |
| filter: `def f(x): x*2; [recurse(.)]` | still running at 30 s | **genuine non-termination** |
| filter: `.[878888888…]=4`, `range(0; huge)` | still running at 30 s | **genuine non-termination** |
| JSON doc: `[NaN, nan, Infinity, -Infinity, 1e1000, -0]` mutations (AFL json) | terminates in <0.05 s (parse error) | ASan-slowness / load artifact |
| libFuzzer `jq_fuzz_*` timeouts | terminate in <0.2 s on the harness | timeout-under-load artifact |

This overturns a claim in our first draft. The genuine non-terminations are **all driven by an
attacker-supplied *filter*** (`repeat(1)`, `recurse`, an unbounded `range`/array index) — which is
**expected** for a Turing-complete language: a caller who can supply an arbitrary program can
always write a non-terminating one, so this is a robustness concern, not a vulnerability per se.
The JSON-*document* "hangs" we had tentatively flagged as a data-only DoS **did not reproduce** as
hangs on the plain build; they were artifacts of ASan plus CPU contention. So under a strict
untrusted-*data* threat model, these campaigns found **no** confirmed denial-of-service on jq —
an honestly weaker, and more accurate, conclusion than counting raw timeouts would give.

### 6.4 Rediscovering a memory-corruption CVE by fuzzing

To test whether fuzzing can rediscover a known memory bug, we targeted **CVE-2024-53427** (the
`decNumber` NaN-payload stack overflow) on the 1.7.1 `jq_fuzz_execute` harness
(`scripts/rediscover.sh`). We first confirmed the harness *can* observe the bug: a hand-crafted,
`FuzzedDataProvider`-encoded input (program `8 != .`, value `NAN`+10 digits, valid tail;
`results/fuzz/lf_harness_poc/poc_53427.fdp`) triggers an instant `stack-buffer-overflow` in
`decNumberCopy` (called from `decNaNs`) on 1.7.1 and runs clean on 1.8.2 — proving reachability
and the fix. We then seeded libFuzzer with **non-crashing near-misses** (NaN with a 2-digit and
with no payload, as in `scripts/rediscover.sh`) plus a NaN-token dictionary, and ran it twice for
~200 s each (`results/fuzz/lf_rediscover_171.log`, `lf_rediscover2_171.log`; the second run's
exact flags were not recorded). It reached 6 080 and 6 557 edges — the `decNumber` comparison
code — but **did not synthesize the crash** in either run.

This is an instructive negative result: the crash requires a *tri-field* structured input
(valid program · NaN-with-long-payload · valid JSON tail) split by the harness's backslash
convention, so the overwhelming majority of mutations break the structure before the payload can
grow. Such structurally-constrained bugs are why the original was found by OSS-Fuzz over
**CPU-days**.

But a different CVE tells the opposite — and more surprising — story. As the *C* experiment of our
controlled re-run (`scripts/fair_compare.sh C`), we fuzzed **jq 1.7 on the plain JSON target**
(`jq . FILE`, the surface on which CVE-2023-50246 was originally found) for **1 800 s × 3 runs**
with AFL++, Radamsa and zzuf, all from the same seeds. The outcome (`results/fuzz_fair/summary.csv`):

| fuzzer (jq-1.7, `jq . F`, 1 800 s, ×3) | runs that found CVE-2023-50246 | first crash |
|---|:-:|---|
| AFL++ (grey-box, +ASan) | **0 / 3** | — |
| AFL++, with `bignum.json` seed removed | 0 / 3 | — |
| **Radamsa (black-box)** | **3 / 3** | 106 s, 522 s, 834 s |
| zzuf (black-box) | 0 / 3 | — |

Every Radamsa crash is the exact CVE-2023-50246 overflow (`heap-buffer-overflow WRITE` in
`decToString`, confirmed by the traces in `results/fuzz_fair/C_radamsa_r*/crashes/`). The
mechanism is the point: the seed `bignum.json` contains the literal `…E-999999999`, a *near miss*
for the bug, and Radamsa is number-aware — it mutates that exponent into e.g. `E-1000295883`,
crossing the `digits+14`-byte allocation threshold **while keeping the literal parseable as a
number**. AFL++'s byte-level havoc rarely yields a still-valid giant-exponent number, and zzuf's
bit-flips never do, so neither reached the bug in twice the wall-clock budget. This is a concrete
case where **black-box mutation beats coverage-guided fuzzing** — a useful counterweight to the
usual "grey-box dominates" narrative, and the reason **targeted CVE reproduction** (§7) and
**sanitizer-backed testing** (§8) remained our most reliable routes to memory-corruption bugs
rather than any single fuzzer.

---

## 7. Known-CVE reproduction (older releases)

Using `scripts/cve_repro.sh`, a reproducer for each advisory is run against every release built
with ASan+UBSan. Each cell records the sanitizer verdict and, when it fires, the faulting frame
(`results/cve/matrix.csv`, with the full traces in `results/cve/logs/`).

**Table 3 — CVE reproduction matrix.** ● = sanitizer report / fatal signal (reproduced);
· = clean exit (patched); ∅ = the vulnerable code is not present in that release (so there is
nothing to trigger — distinct from "patched"). (`results/cve/matrix.csv`.)

| CVE | class / faulting frame | 1.5 | 1.6 | 1.7 | 1.7.1 | 1.8.2 |
|---|---|:-:|:-:|:-:|:-:|:-:|
| CVE-2015-8863 | heap overflow, `check_literal` (`jv_parse.c`) | ● | · | · | · | · |
| CVE-2016-4074 | stack exhaustion, recursive `jv_dump_term` | ● | · | · | · | · |
| CVE-2023-50246 | heap overflow, `decToString` (`decNumber.c:3764`) | ∅ | ∅ | ● | · | · |
| CVE-2023-50268 | stack overflow, `decNumberCopy` (`decNumber.c:3375`) | ∅ | ∅ | ● | · | · |
| CVE-2024-53427 | stack overflow, `decNumberCopy` (`decNumber.c:3375`) | ∅ | ∅ | ● | ● | · |
| CVE-2024-23337 | signed int overflow, `jvp_array_write` (`jv.c`) | ● | ● | ● | ● | · |

Observed sanitizer evidence (excerpt, `results/cve/logs/`): CVE-2015-8863 → `heap-buffer-overflow`
writing the NUL terminator in `check_literal` on 1.5; CVE-2016-4074 → `SEGV` from unbounded
recursion in `jv_dump_term` on 1.5; CVE-2023-50246 → `heap-buffer-overflow WRITE of size 1` in
`decToString` on 1.7 (trigger `-10E-1000010001`: the literal needs `digits+15` bytes once printed
but 1.7 allocates `digits+14`); CVE-2023-50268 / CVE-2024-53427 → `stack-buffer-overflow` in
`decNumberCopy` reached through `jvp_number_cmp`; CVE-2024-23337 → UBSan `signed integer overflow:
2147483647 + 1` at `jv.c` (line 244 in 1.5 → 860 in 1.7.1). The three `decNumber` CVEs show `∅`
on 1.5/1.6 because the vendored `decNumber` library was only added in 1.7.

The matrix matches the public advisories and surfaces one subtlety worth stating precisely.
CVE-2023-50268 and CVE-2024-53427 are **the same root cause**: comparing a NaN literal copies a
`decNumber` of attacker-controlled width into a *fixed-size* struct on `jvp_number_cmp`'s stack.
A payload-length sweep (`scripts/nan_threshold.sh` → `results/cve/nan_threshold.csv`) makes the
relationship exact — `1 != NaN⟨k digits⟩` overflows that struct at:

| release | smallest overflowing payload | overflowed stack object | status |
|---|:-:|---|---|
| jq-1.7   | **≥ 4 digits** | `res` (12 B) at `jvp_number_cmp` `jv.c:752` | both CVEs fire |
| jq-1.7.1 | **≥ 10 digits** | `res` (now `decNumber`+1 unit) at `jv.c:743` | 50268 payloads (4–9 digits) no longer reach it; 53427 (≥10) still does |
| jq-1.8.2 | — (NaN-with-payload rejected at parse) | — | closed |

So the 1.7.1 patch for CVE-2023-50268 did not remove the unbounded copy; it merely enlarged the
destination by one `decNumberUnit`, which lifts the overflow threshold from 4 to 10 payload
digits. A longer payload still overflows — that gap *is* CVE-2024-53427. The defect is only
actually closed in the 1.8 line, and by a different mechanism: commit `a09a4df` rejects
NaN-with-payload during JSON parsing, so the oversized literal never reaches the comparison.

---

## 8. Bug-injection experiment

To measure detection power on *known-ground-truth* bugs, we injected four reachable defects of
distinct CWE classes into a copy of jq-1.8.2 (`harness/inject_bugs.py`) and ran every static
tool on the patched file plus the ASan build on a trigger input
(`scripts/injection.sh`).

**Table 4 — seeded-bug detection matrix.** We distinguish three outcomes: **✓ true detection**
(the tool identifies the actual bug class); **◐ location-only** (a warning lands within ±4 lines of
the defect — `scripts/injection_score.py` — but for the *wrong reason*, e.g. flagging a dangerous
API *name* rather than recognising the defect); **✗ missed**. Unrelated warnings elsewhere in the
file do not count. (`results/injection/`.)

| injected bug | CWE | site | ASan + trigger | Flawfinder | Clang SA | cppcheck |
|---|---|---|:-:|:-:|:-:|:-:|
| B1 unsafe `strcpy` | 121 | `jv_print.c:153` | ✓ stack-buffer-overflow | ◐* | ◐* | ✗ |
| B2 off-by-one heap (reverted bounds check) | 193 | `jv_parse.c:425` | ✓ heap-buffer-overflow | ✗ | ✗ | ✗ |
| B3 unbounded `sprintf` | 787 | `jv_print.c:202` | ✓ stack-buffer-overflow | ◐* | ◐* | ✗ |
| B4 use-after-free | 416 | `jv_print.c:272` | ✓ heap-use-after-free | ◐† | ◐† | ✗ |
| **true detection** | | | **4 / 4** | 0 / 4 | 0 / 4 | 0 / 4 |
| **location-only** | | | — | 3 / 4 | 3 / 4 | 0 / 4 |

\* In the fast single-file mode we used for this matrix, the Clang Static Analyzer fired **only
its `security.insecureAPI` checker**, i.e. it flagged `strcpy`/`sprintf` *by name* — the same
lexical signal Flawfinder uses — rather than a path-sensitive overflow proof.
† Both tools "detect" B4 only because the injected code happens to call `memcpy`/`strlen`; neither
reasons about the **use-after-free** itself — they point at the right line for the wrong reason.

**What this shows:**

- **Dynamic analysis (ASan) detected all four bugs**, each with a precise error class and stack
  trace, but only because a *trigger input* reached the code.
- **B2 is the decisive case.** It is a real memory-corruption bug (it reproduces the historical
  CVE-2015-8863) introduced by *reverting a bounds comparison* — there is no dangerous API call,
  no suspicious token, nothing for a pattern/lexical tool to match. **Every static tool missed
  it; only the sanitizer (and ESBMC, §9) caught it.**
- The static tools *truly* detected **0 / 4**: they only "see" B1/B3/B4 as location-only hits
  because those lines happen to contain a flagged library call, and they miss B2 entirely. This
  confirms the lecture point concretely: **static and dynamic analysis are complementary** — their
  reliable findings do not overlap here — and a pipeline needs both: static for breadth without
  inputs, dynamic (sanitizers) for the logic-level memory bugs that have no syntactic signature.

---

## 9. Bounded model checking with ESBMC

ESBMC compiles a C function plus safety assertions into an SMT formula and searches for a
counter-example within a bounded loop-unwinding — the "verification" technique from the course
(SAT/SMT, Z3). We modelled two real `jq` defects faithfully and checked the buggy and patched
logic (`harness/esbmc/`, `scripts/run_esbmc.sh`):

**Table 5 — ESBMC verdicts.**

| Model | Property | Buggy guard | Patched guard |
|---|---|---|---|
| `tokenadd` (CVE-2015-8863) | terminator write `pos < len` | **VERIFICATION FAILED** (counter-example found) | VERIFICATION SUCCESSFUL |
| `jvp_array_write` (CVE-2024-23337) | no signed overflow on `idx+1` | **VERIFICATION FAILED** (overflow on add) | VERIFICATION SUCCESSFUL |

ESBMC both **finds** the defect in the unpatched logic (with a concrete witness) and **proves**
the patched logic safe over the bounded domain — something no fuzzer can do. Its limitation is
scale: run directly on `jq`'s `realloc`-based buffers the solver did not terminate, so BMC is
best applied to small, extracted, safety-critical functions.

---

## 10. Comparison and discussion

**Table 6 — technique comparison (as observed on jq in this project).**

| technique | tool(s) | needs input? | needs build? | speed | proves absence? | found on jq |
|---|---|:-:|:-:|---|:-:|---|
| Lexical static | Flawfinder | no | no | ~1 s | no | ~80–100 style hits, 0 real bugs |
| Pattern static | Semgrep | no | no | ~3 s | no | 0 findings (weak C support) |
| Data-flow static | cppcheck | no | no | ~3 min | no | 9–13 quality warnings, 0 CVE sites |
| Symbolic static | Clang SA | no | yes (compiles) | ~3 min | no (bounded) | 57–105 reports, 0 CVE sites |
| Black-box fuzzing | Radamsa, zzuf | seeds | no | 34–40 exec/s* | no | matched grey-box JSON coverage; **Radamsa rediscovered CVE-2023-50246** |
| Grey-box fuzzing | AFL++ | seeds | yes (instrument) | 60–83 exec/s* | no | best filter-target coverage; non-terminating filters |
| In-process fuzzing | libFuzzer + OSS-Fuzz | seeds | yes (harness) | 260–4 300 exec/s | no | highest throughput, reaches internal APIs |
| Sanitizers | ASan/UBSan | (run) | yes | 17–22× slower* | no | makes all injected bugs observable |
| Dynamic instrumentation | Valgrind Memcheck | input | no (any binary) | ~70–90× slower† | no | confirmed CVE-2023-50246 on the *plain* 1.7 build (`Invalid write of size 1` in `decToString`) |
| Bounded model checking | ESBMC | no | no (SMT) | small funcs only | **yes (bounded)** | proved 2 bugs + both fixes |

\* Fuzzing speeds and the sanitizer slowdown are from the controlled re-run (§6.2, Table 2c:
same binary/target/timeout/seeds, 3 runs each), not the uncontrolled single campaigns of Table 2.
† One-shot wall time, 690–913 ms under Memcheck vs 10 ms native, on tiny inputs where start-up
dominates (`results/fuzz/valgrind_50246/`). The point of the experiment: the same uninstrumented
binary exits **silently with status 0** on the PoC, Memcheck flags the 1-byte heap overflow
without any recompilation, and reports 0 errors on the patched 1.7.1 — the trade-off against ASan
(needs a rebuild, ~2–6× slower per run, but practical inside a fuzzing loop).

### 10.1 Effectiveness

- **Memory-corruption bugs** (the six CVEs): found by **targeted CVE reproduction + ASan** and
  provable by **ESBMC**, and no static tool flagged any CVE site in default configuration. Fuzzing
  was a *mixed* story in a short budget: the structured NaN crash (53427) was **not** synthesized
  even with helpful seeds, yet the numeric heap overflow (CVE-2023-50246) **was** rediscovered —
  by black-box Radamsa, not grey-box AFL++ (§6.4). Lesson: these value-dependent bugs need
  run-time evidence (sanitizers) or semantic reasoning (BMC), and *which* fuzzer finds a given one
  depends on how well its mutation operators match the bug's trigger shape.
- **Denial-of-service / liveness bugs:** the only confirmed non-terminations (verified on the
  plain build, §6.3) were **attacker-supplied filters** — a Turing-complete-language robustness
  issue, found by grey-box/in-process fuzzing. No data-only JSON DoS survived replay. Static
  analysis does not model termination at all.
- **Code-quality / API-misuse issues:** the exclusive domain of **static analysis**, found with
  no input and no execution — but at a high false-positive cost for the lexical tools.
- **Injected ground-truth bugs:** see §8 — static and dynamic tools are **complementary** (the
  static tools' reliable detections do not overlap ASan's; they truly detected none of the four),
  confirming that a real pipeline must combine them.

### 10.2 Pros and cons

- **Lexical/pattern static (Flawfinder, Semgrep):** + instant, zero build, good for audit
  checklists; − syntactic only, many false positives, blind to logic bugs.
- **Data-flow / symbolic static (cppcheck, Clang SA):** + no input needed, reason about many
  paths, point at the exact line; − false positives, bounded depth, miss bugs that need
  concrete values.
- **Black-box fuzzing (Radamsa, zzuf):** + trivial setup, language-agnostic, no source,
  and a well-matched mutator can beat grey-box on a specific bug class (Radamsa's numeric
  mutation found CVE-2023-50246 that AFL++ missed); − no coverage feedback, so it wastes effort
  on rejected inputs and does not improve on seeds for deep state spaces.
- **Grey-box fuzzing (AFL++):** + coverage feedback reaches deep states, finds real crashes,
  CMPLOG defeats magic-byte checks; − needs instrumented build, crash ≠ root cause.
- **In-process fuzzing (libFuzzer + OSS-Fuzz harness):** + highest throughput, reaches API
  surface the CLI cannot; − needs a harness, per-target.
- **Sanitizers (ASan/UBSan):** + turn silent corruption into crashes, precise reports; − ~2–6×
  slowdown, memory overhead.
- **Bounded model checking (ESBMC):** + can *prove* absence of a bug class and give a witness;
  − state explosion, doesn't scale to whole programs, needs modelling effort.

### 10.3 Threats to validity

Fixed 900–1 800 s budget and a single machine (results are CPU-contended across parallel
campaigns). Fuzzing is inherently random, so the **single-campaign numbers in Table 2 are
indicative only** — they differ in binary, target, release and timeout and must not be read as a
tool ranking (an early draft did exactly that and reported a spurious ~290× gap). The comparative
claims we stand behind come from the **controlled re-run of §6.2/§6.4** (Table 2c: one variable at
a time, **3 runs each**): the ~1.5–1.8× grey/black throughput ratio, the equal ~38% JSON-target
coverage, the 17–22× sanitizer tax, and the 3/3-vs-0/6 Radamsa rediscovery. Even there, variance
is real (the no-sanitizer build ranged 394–1 958 exec/s), budgets are short, three runs is a
modest sample, and the hang replay (§6.3) used a 30 s ceiling rather than an unbounded wait. Seeds
and dictionaries bias coverage; the injected bugs are representative but synthetic; ESBMC models
are hand-extracted abstractions of the real functions.

---

## 11. Conclusion

No single technique dominates — and, as our controlled re-run showed, neither does any single
*fuzzer*: coverage-guided AFL++ gave the best coverage on the deep filter target, yet black-box
Radamsa was the only fuzzer to rediscover a real memory-corruption CVE, because its mutation
operators happened to match the bug. **Sanitizers** are what make any of these memory bugs
observable (at a 17–22× throughput cost); **static analysis** was the cheapest way to flag
suspicious code without input but confirmed no real defect and missed every CVE site; and
**bounded model checking** was the only technique that could *verify a safety property* of a fix —
over a bounded domain, on a hand-extracted model — rather than merely test it. A real security
process layers them: static analysis in CI for breadth, continuous sanitized fuzzing (in *both* a
fast and a sanitized build, and ideally with more than one mutation engine) for depth, and model
checking for the few safety-critical routines. Our CVE matrix, injection matrix, and the
controlled fuzzing experiments quantify exactly where each technique pays off — and where our own
first-pass numbers did not survive a fair re-run.

---

## Appendix A. Reproduction

```
docker build -t jq-sec docker
docker run -d --name jqsec --shm-size=1g -v "$PWD:/work" jq-sec sleep infinity
docker exec jqsec bash -c 'for v in jq-1.5 jq-1.6 jq-1.7 jq-1.7.1 jq-1.8.2; do \
    scripts/build_jq.sh $v plain; scripts/build_jq.sh $v asan; done'
docker exec jqsec bash /work/scripts/static_analysis.sh jq-1.8.2
docker exec jqsec bash /work/scripts/cve_repro.sh
docker exec jqsec bash /work/scripts/fuzz_plan.sh 900
docker exec jqsec bash /work/scripts/injection.sh
docker exec jqsec bash /work/scripts/run_esbmc.sh
docker exec jqsec bash /work/scripts/collect.sh
```

## Appendix B. Work division

*(to be completed by the group — each member presents their own part: static analysis /
fuzzing / CVE+injection / model checking.)*

## References

- jq security advisories: https://github.com/jqlang/jq/security/advisories
- CVE-2015-8863, CVE-2016-4074, CVE-2023-50268, CVE-2024-53427, CVE-2024-23337, CVE-2023-50246
- Course slides: static analysis, verification/ESBMC, testing & fuzzing (`inclass_slide_ss/`)
- AFL++ (aflplusplus.github.io), libFuzzer (llvm.org), ESBMC (esbmc.org), cppcheck, Clang SA
