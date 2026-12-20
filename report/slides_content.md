# Slide content brief — jq security analysis

**Purpose.** This file is the *content* for the presentation, written for another agent (or a person)
to turn into actual slides. It is not a deck itself. Build the visuals however you like; just keep the
content, numbers and order below. Every number is backed by a file under `results/` (cited per slide)
and matches `report/report_DAMH.md`.

**Deck meta**
- Title: *Following One Bug Through Every Lens — Static & Dynamic Security Analysis of the jq JSON Processor*
- Course: Software Security · Hanoi University of Science and Technology · School of Information and Communication Technology
- Authors: Trần Bình Minh (20235607), Vũ Văn Nam (20235610), Nguyễn Công Sơn (20235619), Nguyễn Đức Kiên (20235597)
- Language: English. Audience: course instructor + classmates. Length: ~16–18 content slides, ~15–18 min.
- Through-line (important): the whole talk follows ONE bug, **CVE-2023-50246**, through every technique.
  Do NOT make a "tour of 10 tools"; each tool appears to answer *"did it find this bug, and why?"*
- Suggested speaker split: A = static (slides 6–7) · B = fuzzing (slides 10–12) · C = CVE + runtime
  (slides 4–5, 13) · D = ESBMC + comparison (slides 8–9, 14–17).

Formatting conventions below: **Title:** = slide heading · **Body:** = what appears on the slide ·
**Visual:** = suggested diagram/figure · **Notes:** = speaker notes · **Source:** = evidence file.

---

## Slide 1 — Title
- **Body:** Deck title; subtitle "A focused static & dynamic security analysis"; the four author names
  + IDs; course + university/school; year 2026. Optionally the HUST logo (`report/assets/logo_hust.png`).
- **Notes:** jq = command-line JSON tool in C; complex input; real CVE history — a good security target.

## Slide 2 — The method: depth, not breadth
- **Body (bullets):**
  - Assignment: compare ≥3 static/dynamic tools — strengths, weaknesses, effectiveness.
  - A wide table of "warnings / execs-per-sec / crashes" hides *why* a tool wins or loses, and the
    campaigns aren't even comparable.
  - Our approach: **follow one real bug through every technique.** Each tool answers the same question:
    *did it find this bug — and why?*
  - Generalisation checked separately (controlled experiments + injected bugs).
- **Visual:** a spine graphic — one bug in the centre, arrows out to Static / Verification / Fuzzing / Runtime.
- **Notes:** This framing is the whole point of the project; state it clearly.

## Slide 3 — What is jq, and the tools we use
- **Body:**
  - jq pipeline: JSON lexer/parser → filter lexer/parser → compiler → bytecode VM → printer. Two parsers,
    a compiler and an interpreter in one run.
  - JSON numbers since jq 1.7 are kept as exact decimals via the bundled **decNumber** library — this is
    where our bug lives.
  - Tools, by family (table):

  | Family | In depth | Appendix only |
  |---|---|---|
  | Static | Clang SA, Flawfinder | cppcheck, Semgrep |
  | Verification | ESBMC | — |
  | Fuzzing | AFL++ (grey-box), Radamsa (black-box) | libFuzzer, zzuf, CMPLOG |
  | Runtime | AddressSanitizer, Valgrind | — |
- **Notes:** 10 tools total, 8 explained in depth. Four families — keep this grouping consistent.

## Slide 4 — The bug: CVE-2023-50246 (one line)
- **Body:** show the code and the fix.
  ```c
  int len = jvp_dec_number_ptr(n)->digits + 14;   // jv.c:647  (jq 1.7)  -> needs +15
  plit->literal_data = jv_mem_alloc(len);          // jv.c:648  allocates one byte too few
  decNumberToString(pdec, plit->literal_data);     // jv.c:653  writes the NUL one byte past the end
  ```
  - Fix (commit `71c2ab5`): `digits + 15 /* 14 + NUL */`.
  - Same class as **CVE-2015-8863** (2015): a NUL one byte past a jq buffer. The lesson moved functions.
- **Visual:** a 16-byte box with one red cell hanging off the right end (the overflowing NUL).
- **Notes:** `decNumberToString` needs digits+14 chars PLUS a NUL; jq read it as the total size.
- **Source:** `results/walkthrough/README.md`; upstream commit 71c2ab5.

## Slide 5 — Trigger: one number, three conditions
- **Body:**
  - Trigger: **`-10E-1000010001`** → printed as `-1.0E-1000010000` = digits+15 chars incl. NUL.
  - Three properties must hold **together** in one literal that still parses (each adds one character):
    1. **negative** → prints `-`
    2. **≥ 2 significant digits** → prints `.`
    3. **adjusted exponent ≤ −10⁹** → a 10-digit `E-…`
- **Visual:** a Venn / 3-condition funnel converging on "crash".
- **Notes:** These three conditions are the spine — every tool's pass/fail reduces to reaching or
  reasoning about a number with all three.

## Slide 6 — Static #1: Flawfinder (lexical) — misses
- **Body:**
  - Mechanism: matches dangerous API names (`strcpy`, `sprintf`, fixed buffers); **no model of values**.
  - On jq 1.7: 100 hits, **none** at the bug site (jv.c:647–648 or decNumber.c:3764).
  - Hand-triaged 20-hit sample → **20/20 false positives** for memory safety.
- **Notes:** Structurally blind to a size-arithmetic bug. Fast, zero setup — good only as a first pass.
- **Source:** `results/summary/static.csv`, `results/static/triage_sample.csv`.

## Slide 7 — Static #2: Clang SA (path-sensitive) — a near miss
- **Body:**
  - Mechanism: symbolic execution per path, tracks a value/constraint model → much stronger.
  - On jq 1.7: flags an out-of-bounds **inside `decToString`** … but at **line 3724** (digit-layout
    loop), NOT the real terminator write at **3764**.
  - Never connects the caller's `digits+14` alloc (`jv.c`) to the write (`decNumber.c`).
  - No static tool hit the true cause/crash line on any release.
- **Visual:** two files side by side (jv.c, decNumber.c) with the fatal fact in the gap between them.
- **Notes:** The bug is inter-procedural; even path-sensitive analysis didn't carry the size across files.
- **Source:** `results/cve/static_sites.csv`, `results/static/jq-1.7/scan-build/…/report-bdb8d2.html`.

## Slide 8 — Verification: ESBMC on the real code
- **Body:**
  - Mechanism: bounded model checking — unroll loops, encode program + negated property as SMT, solve.
    Non-deterministic input ⇒ reasons about **all** inputs in range at once.
  - Our harness `#include`s jq's **real** `decNumber.c`; we only play jq's caller with a non-det number.
  - Results table:

  | Buffer | Restriction | Verdict |
  |:-:|---|---|
  | digits+14 | none | **FAILED** @ decNumber.c:3764 |
  | digits+15 | none | SUCCESSFUL |
  | digits+14 | drop any 1 of the 3 conditions | SUCCESSFUL |
  | digits+13 | each restriction | FAILED |
- **Notes:** "SUCCESSFUL" = no overflow exists up to the bound (unwinding assertions on), not "not found yet".
- **Source:** `results/esbmc/cve-2023-50246/summary.csv`.

## Slide 9 — ESBMC: what it proved
- **Body (bullets):**
  - ✅ Bug is real; the one-character fix is **verified** correct.
  - ✅ **It invented its own trigger** `-32E-1004011106` → crashes jq 1.7, clean on 1.7.1.
  - ✅ The three conditions are **jointly necessary**, and the bound is off by **exactly one**.
  - ⚠️ Cost: one function + a hand-written caller; seconds–minutes. A scalpel, not a whole-program tool.
- **Visual:** highlight the counterexample number as "found by the solver, from the code alone".
- **Notes:** The counterexample is the showpiece.
- **Source:** `results/esbmc/cve-2023-50246/{summary.csv,replay.txt}`.

## Slide 10 — Fuzzing: the contest
- **Body:** same jq 1.7 ASan binary, same `jq . FILE`, same seeds, **1800 s × 3**:

  | Fuzzer | Found CVE-2023-50246 | First crash |
  |---|:-:|---|
  | AFL++ grey-box (all seeds) | **0 / 3** | — |
  | AFL++ (no big-number seed) | 0 / 3 | — |
  | **Radamsa** black-box | **3 / 3** | 106 / 522 / 834 s |
  | zzuf black-box | 0 / 3 | — |
- **Visual:** scoreboard; highlight that the black-box tool won.
- **Notes:** Surprise result — decisive and repeatable. Mechanisms: AFL++ = grey-box, coverage-guided,
  instrumentation + forkserver + bitmap + queue + mutation stages; Radamsa = black-box but
  structure/number-aware; zzuf = blind bit-flips.
- **Source:** `results/fuzz_fair/summary.csv`.

## Slide 11 — Fuzzing: *why* Radamsa won
- **Body:** inputs containing a literal with the three conditions:

  | Fuzzer | 10-digit exponent | all three at once |
  |---|:-:|:-:|
  | Radamsa | ~100 / run | 1–9 → crash |
  | AFL++ (kept corpus) | 2–4 | **0** |
  | zzuf | **0** / ~62k | 0 |
  - zzuf: bit-flips almost never build a valid long exponent.
  - AFL++: reached 10-digit exps & negatives, rarely both — **4 inputs crash if one `-` is prepended**
    (one byte away!).
  - Radamsa: number-aware → grows `E-999999999` → `E-1000295883`, still valid.
- **Visual:** funnel: generated inputs → meet cond.3 → meet all 3 → crash, per fuzzer.
- **Notes:** The decisive factor is the mutation operator's number-awareness.
- **Source:** `results/walkthrough/funnel.csv`, `results/walkthrough/afl_one_byte_away.csv`.

## Slide 12 — Fuzzing: it isn't the coverage feedback
- **Body:**
  - `afl-showmap` edge tuples: crash input `-10E-1000010001` → **968**; near-misses → 1019–1026.
  - Once reached, the path is clearly visible to instrumentation.
  - Bottleneck = **reaching** the trigger by byte mutation, not recognising it.
  - ⇒ Decisive factor = mutation operator's number-awareness, **not** grey-box vs black-box.
- **Notes:** This kills the easy "grey-box is always better" story.
- **Source:** `results/walkthrough/showmap.csv`.

## Slide 13 — Runtime: ASan & Valgrind confirm
- **Body:**
  - **ASan** (compiled-in; shadow memory + red-zones) on the trigger:
    ```
    WRITE of size 1 — heap-buffer-overflow
      decToString decNumber.c:3764  <-  jvp_literal_number_literal jv.c:653
    0 bytes after 16-byte region, alloc'd at jv.c:648
    ```
  - **Valgrind** (no rebuild; instruments the stock binary): same "Invalid write of size 1" at decNumber.c:3764.
  - Neither *finds* the bug — they **locate & explain** a triggering input. ASan ~22× slowdown but exact;
    Valgrind any-binary but slower.
- **Notes:** Sanitizers are the indispensable back-end to a fuzzer.
- **Source:** `results/cve/logs/CVE-2023-50246-jq-1.7.log`, `results/fuzz/valgrind_50246/`.

## Slide 14 — Does it generalise? (1) controlled fuzzing
- **Body:** `fair_compare.sh`, one variable per batch, RNG fixed, ×3:
  - Grey vs black throughput: AFL++ 61 / zzuf 40 / Radamsa 34 execs/s → **~1.5–1.8×**, not orders of
    magnitude. (An early draft claimed 290× — refuted.)
  - Same ~38 % line coverage on the JSON target for all three.
  - Sanitizer tax: **typically ~22×** (per-run 22×, 5×, 22×; the 5× is a load outlier that drags the
    mean to ~17×).
- **Notes:** Controlled, repeated measurement; we corrected our own earlier numbers.
- **Source:** `results/fuzz_fair/summary.csv`.

## Slide 15 — Does it generalise? (2) injected bugs
- **Body:** four seeded defects in jq 1.8.2; "detected" = finding within ±4 lines (static) / crash (ASan):

  | Bug | Class | cppcheck | Flawfinder | Clang SA | ASan |
  |---|---|:-:|:-:|:-:|:-:|
  | 1 | CWE-121 stack `strcpy` | ✗ | ✔ | ✔ | ✔ |
  | 2 | **CWE-193 off-by-one** | ✗ | ✗ | ✗ | ✔ |
  | 3 | CWE-787 `sprintf` | ✔ | ✔ | ✔ | ✔ |
  | 4 | CWE-416 use-after-free | ✗ | ✔ | ✔ | ✔ |
  - **bug2 = same class as our CVE → missed by every static tool, caught only dynamically.** Exact mirror.
- **Notes:** Static handles blatant sinks; dynamic catches the memory error regardless of class.
- **Source:** `results/injection/static_scored.csv`, `matrix.csv`.

## Slide 16 — The central table
- **Body:** what each tool did with CVE-2023-50246:

  | Tool | Found it? | One-liner |
  |---|:-:|---|
  | Flawfinder / cppcheck | ✗ | no values → blind to size bugs |
  | Clang SA | ~ | near-miss, wrong line |
  | **ESBMC** | ✓ | proves it; own counterexample; 1 function |
  | AFL++ (grey) | ✗ | one byte away |
  | **Radamsa** (black) | ✓ | number-aware mutation |
  | zzuf | ✗ | bit-flips can't build the exponent |
  | **ASan / Valgrind** | ✓ | confirm & locate, don't explore |
- **Source:** `results/walkthrough/tool_matrix.csv`.

## Slide 17 — Conclusions
- **Body (bullets):**
  1. **No single tool suffices** — winners were (structure-aware fuzzer + sanitizer) or (model checker
     on the right function).
  2. **Static analysis is blind to inter-procedural size arithmetic** — confirmed by injected bug2.
  3. **Grey-box ≠ automatically better** — structure-aware black-box won 3/3 vs 0/6; feedback wasn't the
     bottleneck.
  4. **Verification is a scalpel** — settled bug, fix, and necessity of each condition, on one function.
  5. **Sanitizers confirm, not discover** — but catch every memory-bug class.
  - **Recommendation:** layer them — structure-aware corpus to *reach*, sanitizer to *detect/locate*,
    model checker to *prove* the hot routines.

## Slide 18 — (optional) Appendix / backup
- **Body:** pointers only, shown if asked:
  - Full 10-tool breadth survey, jq 1.5–1.8.2: `report/report.md`.
  - 6-CVE × 5-release matrix (all 6 reproduce): `results/cve/matrix.csv`. CVE-2024-23337 = integer-overflow
    DoS in `jvp_array_write`, affects ≤ 1.7.1 (low severity).
  - CVE-2023-50268 / 2024-53427 share a root cause: `results/cve/nan_threshold.csv`.
  - Environment & versions: `docker/Dockerfile`; AFL++ 5.04a, clang 20.1.2, ESBMC 8.8.0, Valgrind 3.22.0,
    Radamsa 0.8a, zzuf 0.15, cppcheck 2.13.0, Flawfinder 2.0.20.
