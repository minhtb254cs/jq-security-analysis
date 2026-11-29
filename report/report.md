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
Flawfinder, Semgrep, AFL++, libFuzzer, Radamsa, zzuf, ESBMC), driven by ASan/UBSan sanitizers;
Valgrind was available for crash triage but no memory crash arose to triage. We ran every tool
across five `jq` releases, **investigated six public CVEs and reproduced five** (the sixth, CVE-2023-50246,
has no public reproducer), measured the detection power of each
technique against four deliberately injected bugs, and compared the tools on setup effort,
speed, coverage, and effectiveness. Our headline findings: (1) **sanitizers are what make
memory bugs observable at all**, but cost ~6× throughput and ~5 pp of line coverage in a fixed
budget (1 180→197 exec/s, 64.7%→60.1%); (2) **coverage-guided fuzzing executed 25–250× more
inputs than black-box mutation** and reached 60–65% line coverage, while black-box fuzzing saved
*no* new-coverage inputs; (3) **static and dynamic tools find *complementary* bug classes** — neither
subsumes the other, and no static tool flagged any of the six CVE sites in default configuration;
and (4) short-budget fuzzing found only **denial-of-service** inputs, while the memory-corruption
CVEs were caught by targeted reproduction + sanitizers and *proven* (with their fixes) by ESBMC.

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
- A **CVE reproduction matrix** over releases 1.5–1.8.2 locating where five of six public
  advisories are present and fixed (the sixth, CVE-2023-50246, has no public reproducer) —
  including confirmation that the fix for CVE-2023-50268 was *incomplete* and the bug persisted
  in 1.7.1 (CVE-2024-53427).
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

**Tools & versions:** AFL++ 4.x, clang 20, gcc 11.5, cppcheck 2.13, Flawfinder 2.0.20,
Semgrep 1.x, Valgrind 3.22, Radamsa 0.8, zzuf 0.15, ESBMC 8.8.0.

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
  low-severity style warnings on `memcpy`/`char[]`/`strlen`; we sampled 20 and none were real
  vulnerabilities — the expected high false-positive rate of a lexical scanner.
- **cppcheck is the most precise/compact** (9–13 reports). On jq-1.8.2 its findings break down
  as: `allocaCalled` ×4 (portability/stack-use warning), `syntaxError` ×2 (parser limitation on
  a macro, a false positive), `arithOperationsOnVoidPointer`, `nullPointerRedundantCheck`, and
  `shiftTooManyBitsSigned` ×1 each — real code-quality signals, none a memory-safety bug.
- **Clang Static Analyzer reports the most (57→105)**, dominated by dead-store and logic
  checkers; its memory/null checkers fire a handful of path-sensitive warnings worth manual
  review, but it did **not** flag any of the historical CVE sites in default configuration.
- **Semgrep produced 0 findings** on every release: its C/C++ front-end hit parse errors on
  several jq files (1–5 per release) and the community C ruleset matched nothing. Semgrep is
  strong for web languages and taint rules, but weak for low-level C memory safety here.
- **Trend:** counts stay roughly flat as the codebase grows 13.9k→17.6k LoC, i.e. the tools'
  *warning density* falls slightly across releases. These are tool warnings, not confirmed
  defects, so this is weak evidence of code-quality trends rather than a true defect-density
  measurement.
- **Crucially, none of the static tools flagged the lines behind the six CVEs** in their
  default configuration: those bugs depend on run-time values (buffer lengths, NaN payloads,
  INT_MAX indices) that pattern/data-flow tools do not track — motivating dynamic analysis.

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
not directly comparable, so we also measured real line coverage (Table 2b). libFuzzer runs in
fork mode, where each progress line's `exec/s` is the last child job's instantaneous rate (it
swings to ~12 k at the end); we therefore report the campaign average, total executions ÷ elapsed
seconds, which is ~4 300 exec/s for the parse harness.*

**Table 2b — real source-line coverage** of `jq`'s own `src/*.c` (19 866 lines), measured by
replaying each campaign's saved corpus through a `gcov`-instrumented build
(`scripts/cov_fast.sh`). This is an apples-to-apples metric across fuzzers.

| corpus (filter target unless noted) | inputs | lines covered | line coverage |
|---|---:|---:|---:|
| hand-written seeds only | 17 | 9 100 | 45.8% |
| afl_json_latest (JSON target) | 338 | 7 286 | 36.7% |
| afl_filter_latest (ASan) | 763 | 11 939 | 60.1% |
| **afl_filter_nosan** | 2 063 | 12 851 | **64.7%** |

Grey-box fuzzing lifts line coverage from 45.8% (seeds alone) to ~60–65%; the faster
no-sanitizer build reaches ~5 percentage points more of the code than the ASan build in the same
900 s — the line-coverage view of the same throughput trade-off seen in the edge bitmap.

### 6.2 Grey-box vs black-box, and the sanitizer trade-off

Three effects stand out, all consistent with the lecture material:

1. **Coverage feedback matters enormously.** Grey-box AFL++ executed 180k–1.08M inputs and
   filled 18–37% of its edge map; the black-box mutators (Radamsa, zzuf) managed only ~3.9k
   executions and saved **no** new-coverage inputs, because without instrumentation they cannot
   tell an interesting mutation from a wasted one. Per-execution process spawn plus ASan plus
   3 s hang timeouts drove black-box throughput down to ~4 exec/s.
2. **The sanitizer tax is real and large.** The *same* AFL++ filter campaign ran at **1 180
   exec/s and reached 37.3%** of the map **without** sanitizers, versus **197 exec/s and 18.6%
   with** ASan+UBSan — roughly **6× slower and half the coverage** for the instrumented build in
   a fixed time budget. The trade-off: the no-sanitizer build can only observe crashes that
   segfault on their own, while the ASan build turns silent corruption into a detectable report.
   The practical answer (and OSS-Fuzz's) is to run *both*: a fast no-san build for coverage and
   a sanitized build for detection.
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

No campaign produced a **memory-corruption crash** on either the latest (1.8.2) or the 1.7.1
binaries within the 900 s budget. This is *absence of a finding in a fixed budget*, not proof of
hardening — the structured CVEs in §6.4/§7 show the reachable surface still has latent bugs that
short-budget mutation does not synthesize. Every saved artifact was a **hang / timeout**, i.e. a
*liveness* (denial-of-service) finding rather than a memory-safety one. Replaying them under the
ASan build (`scripts/triage.sh`) classified them as:

| bucket | example input (triaged) | cause |
|---|---|---|
| non-terminating filter | `repeat(1)` · `limit(5555555555555555555; repeat(1))` | infinite generator — jq loops forever |
| unbounded recursion | `[recurse(.)]` on self-referential data | runaway recursion / deep stack |
| pathological parse/eval | `path(..) \| getpath …` on adversarial JSON (libFuzzer) | super-linear slow-down |
| deep JSON nesting | 40–43-byte `[[[…` documents (AFL json) | slow recursive parse (near the 1.6 `jv_dump` DoS class) |

Their security weight depends on the threat model. Non-termination from an attacker-supplied
*filter* (e.g. `repeat(1)`) is largely **expected** for a Turing-complete language — a caller who
can supply an arbitrary program can always write a non-terminating one — so it is a robustness
concern, not a vulnerability per se. The ones that matter under an **untrusted-data** threat model
are the hangs driven by the JSON *document* alone (the deep-nesting / super-linear parse cases),
where the attacker controls only data and can still wedge the process. Either way, these are
exactly the kind of bug a *coverage-guided* fuzzer surfaces quickly while a black-box one,
bottlenecked on throughput, does not.

### 6.4 Rediscovering a memory-corruption CVE by fuzzing

To test whether fuzzing can rediscover a known memory bug, we targeted **CVE-2024-53427** (the
`decNumber` NaN-payload stack overflow) on the 1.7.1 `jq_fuzz_execute` harness
(`scripts/rediscover.sh`). We first confirmed the harness *can* observe the bug: a hand-crafted,
`FuzzedDataProvider`-encoded input (program `8 != .`, value `NAN`+10 digits, valid tail) triggers
an instant `stack-buffer-overflow in decNaNs` on 1.7.1 and runs clean on 1.8.2 — proving
reachability and the fix. We then seeded libFuzzer with **non-crashing near-misses** (a 9-digit
NaN payload, one insertion from the ≥10-digit threshold) plus a NaN-token dictionary, and let it
run. Across several configurations (`-max_len=64`, `-len_control=0`, 200–300 s) it covered
6 557 edges — reaching the `decNumber` comparison code — but **did not synthesize the crash**.

This is an instructive negative result: the crash requires a *tri-field* structured input
(valid program · NaN-with-long-payload · valid JSON tail) split by the harness's backslash
convention, so the overwhelming majority of mutations break the structure before the payload can
grow. Such structurally-constrained bugs are why the original was found by OSS-Fuzz over
**CPU-days**, and why **targeted CVE reproduction** (§7) and **sanitizer-backed testing** (§8)
were our effective routes to memory-corruption bugs, not short-budget fuzzing.

---

## 7. Known-CVE reproduction (older releases)

Using `scripts/cve_repro.sh`, each public reproducer is run against every release built with
ASan+UBSan. VULNERABLE = sanitizer report or fatal signal; blank = clean exit.

**Table 3 — CVE reproduction matrix.** ● = sanitizer report / fatal signal (reproduced);
· = clean exit (not triggered — patched or not present); – = no valid public reproducer, so the
cell is untested (not evidence of absence). (`results/cve/matrix.csv`.)

| CVE | class / site | 1.5 | 1.6 | 1.7 | 1.7.1 | 1.8.2 |
|---|---|:-:|:-:|:-:|:-:|:-:|
| CVE-2015-8863 | heap overflow, `tokenadd`/`check_literal` | ● | · | · | · | · |
| CVE-2016-4074 | stack exhaustion, `jv_dump_term` | ● | · | · | · | · |
| CVE-2023-50268 | stack overflow, `decNaNs` (NaN cmp) | · | · | ● | · | · |
| CVE-2024-53427 | stack overflow, `decNaNs` (NaN ≥10-digit) | · | · | ● | ● | · |
| CVE-2024-23337 | signed int overflow, `jv.c` array/object | ● | ● | ● | ● | · |
| CVE-2023-50246 | heap overflow, `decToString` | – | – | – | – | – |

Observed sanitizer evidence (excerpt): CVE-2015-8863 → `heap-buffer-overflow` on 1.5;
CVE-2023-50268/53427 → `stack-buffer-overflow` in `decNaNs`; CVE-2024-23337 → UBSan
`signed integer overflow: 2147483647 + 1` at `jv.c` (line 244 in 1.5 → 860 in 1.7.1).
CVE-2023-50246's published reproducer is an unpublished fuzzer artifact we do not have, so it
shows `–` everywhere (untested — not evidence of absence).

The matrix matches the public advisories and surfaces one subtlety: **CVE-2024-53427 shows the
fix for CVE-2023-50268 in 1.7.1 was incomplete** — comparing a NaN with a ≥ 10-digit payload
still overflows the `decNumber` comparison buffer in 1.7.1; it is only fixed in the 1.8 line.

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
| Black-box fuzzing | Radamsa, zzuf | seeds | no | ~4 exec/s | no | 0 new coverage, DoS timeouts only |
| Grey-box fuzzing | AFL++ | seeds | yes (instrument) | 90–1 180 exec/s | no | DoS/non-termination inputs |
| In-process fuzzing | libFuzzer + OSS-Fuzz | seeds | yes (harness) | 260–4 300 exec/s | no | highest throughput, DoS timeouts |
| Sanitizers | ASan/UBSan | (run) | yes | 2–6× slower | no | makes all injected bugs observable |
| Dynamic verification | Valgrind Memcheck | input | no (any binary) | ~20–50× slower | no | available for triage; not exercised (no memory crash arose) |
| Bounded model checking | ESBMC | no | no (SMT) | small funcs only | **yes (bounded)** | proved 2 bugs + both fixes |

### 10.1 Effectiveness

- **Memory-corruption bugs** (the six CVEs): found by **targeted CVE reproduction + ASan** and
  provable by **ESBMC**; *not* rediscovered by short-budget fuzzing (structural inputs) and
  *not* flagged by the static tools in default configuration. Lesson: these value-dependent
  bugs need either run-time evidence (sanitizers) or semantic reasoning (BMC).
- **Denial-of-service / liveness bugs:** found almost exclusively by **grey-box/in-process
  fuzzing**; black-box fuzzing was too slow to reach them and static analysis does not model
  termination.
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
- **Black-box fuzzing (Radamsa, zzuf):** + trivial setup, language-agnostic, no source; − no
  feedback, shallow coverage, wastes effort on rejected inputs.
- **Grey-box fuzzing (AFL++):** + coverage feedback reaches deep states, finds real crashes,
  CMPLOG defeats magic-byte checks; − needs instrumented build, crash ≠ root cause.
- **In-process fuzzing (libFuzzer + OSS-Fuzz harness):** + highest throughput, reaches API
  surface the CLI cannot; − needs a harness, per-target.
- **Sanitizers (ASan/UBSan):** + turn silent corruption into crashes, precise reports; − ~2–6×
  slowdown, memory overhead.
- **Bounded model checking (ESBMC):** + can *prove* absence of a bug class and give a witness;
  − state explosion, doesn't scale to whole programs, needs modelling effort.

### 10.3 Threats to validity

Fixed 900 s budget and a single machine (results are CPU-contended across parallel campaigns);
fuzzing is inherently random and we ran **one run per configuration** (no variance estimate — a
hardening run would repeat each ≥3×). Not every campaign is perfectly controlled: per-execution
timeouts differ across fuzzers (AFL `-t` 2 s, libFuzzer `-timeout` 10 s, black-box 3 s), so the
**hang counts are not directly comparable**, and some campaigns use different releases or targets
(JSON parser vs filter VM). Cross-fuzzer throughput ratios (e.g. grey-box vs black-box) are
therefore *indicative and scoped to the tested configuration* rather than exact tool rankings; the
well-controlled claim is the sanitizer cost (same 1.8.2 build, same filter target, same seeds:
1 180→197 exec/s). Seeds and dictionaries bias coverage; the injected bugs are representative but
synthetic; ESBMC models are hand-extracted abstractions of the real functions.

---

## 11. Conclusion

No single technique dominates. On `jq`, **grey-box fuzzing with sanitizers** was the most
productive at finding memory-safety bugs in reachable code, **static analysis** was the cheapest
way to flag suspicious code without any input and caught classes fuzzing cannot easily reach,
and **bounded model checking** was the only technique that could *verify a safety property* of a
fix — over a bounded input/loop domain, on a hand-extracted model — rather than merely test it. A
real security process layers them: static analysis in CI for breadth, continuous sanitized
fuzzing for depth, and model checking for the few safety-critical routines. Our CVE matrix,
injection matrix, and fuzzing numbers quantify exactly where each technique pays off.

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
