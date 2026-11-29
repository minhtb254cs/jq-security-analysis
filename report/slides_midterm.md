# Midterm checkpoint — Static & Dynamic Security Analysis of `jq`

*~10 slides. Scope = the MANDATORY part only (target + ≥3 tools + comparison). The optional
extensions (CVE reproduction, bug injection, ESBMC) are done but presented at the final — see the
last slide. Full deck: `report/slides.md`.*

---

### 1. Title
Static and Dynamic Security Analysis of the `jq` JSON Processor — **Midterm checkpoint** · group members · course.

### 2. Why jq? (motivation)
- Open-source **C**, takes a **file on the CLI**, complex recursive input (**JSON**) **and** a
  filter language → large attack surface, bigger than a plain parser.
- Widely deployed (distros, CI, cloud) → bugs have real impact.

### 3. Goals & scope of this checkpoint
- Apply **≥ 3 analysis tools** and compare pros/cons/effectiveness ← *mandatory, shown today*.
- We already use **6+ tools** today (4 static + fuzzers + sanitizers).
- *Optional extensions (CVE repro, bug injection, ESBMC) → final report* (last slide).
- Pipeline: **5 releases × 7 build variants**, all in **Docker** (reproducible).

### 4. Background: static vs dynamic (course tie-in)
- Static = reason over code, all inputs, can prove absence, **false positives**.
- Dynamic = run code, real inputs, finds presence, **false negatives**.
- Rice's theorem → every tool approximates.

### 5. The jq attack surface
- Pipeline: JSON file → `jv_parse` → values (`jv.c`, decNumber) → filter compile → bytecode VM
  (`execute.c`) → builtins.
- Two fuzz targets: `jq . F` (parser) and `jq -f F in.json` (filter VM).

### 6. Experimental setup
- Docker image (AFL++ base + cppcheck / clang / flawfinder / semgrep / valgrind …), one entry
  point `run_all.sh`.
- **Same source → 7 build variants** (plain/asan/afl/aflplain/cmplog/cov/libfuzzer); proof:
  plain binary = 0 ASan symbols, asan build = 702.
- Fairness: identical seeds, identical **900 s** budget per fuzzing campaign.

### 7. Static analysis results  ⟶ **[Presenter A]**
- **Table 1** (counts per release): cppcheck 9–13, Clang SA 57–105, Flawfinder 79–100, **Semgrep 0**.
- Cost: Flawfinder 1 s, Semgrep 3 s (no build) vs Clang SA ~176 s, cppcheck ~185 s.
- **Triage message:** counts ≠ bugs. Flawfinder flags `strcpy`/`getenv` *by name* (sampled 20 → 0
  real bugs); Clang SA default = name-based `insecureAPI`; Semgrep weak on C. **No confirmed
  defect** from static tools.

### 8. Dynamic analysis — the fuzzing comparison  ⟶ **[Presenter B]**
- **Table 2 / 2b.** Headline numbers:
  - **no-san AFL: 1.08 M execs / 64.7 % lines** vs **ASan: 180 k / 60.1 %** → ~6× speed, ~5 pp
    coverage = the **sanitizer trade-off**.
  - grey-box ≫ black-box: Radamsa/zzuf ~**4 exec/s, 0 new-coverage inputs**.
  - libFuzzer in-process **~4.3 k exec/s avg** (fork-mode last-job rate ≠ campaign average);
    CMPLOG gave no measurable gain here.
- Coverage: seeds alone 45.8 % → grey-box fuzzing **64.7 %**.

### 9. Dynamic analysis — what we found  ⟶ **[Presenter B]**
- **0 memory-corruption crashes** in the budget; only **hangs / timeouts (liveness/DoS)**.
- Threat-model nuance: a non-terminating *filter* (`repeat(1)`) is expected for a Turing-complete
  language; the **data-driven** hangs (deep JSON nesting) are the real DoS concern.
- Live demo: `echo 1 | jq 'repeat(1)'` hangs.

### 10. Comparison so far & early conclusion  ⟶ **[Presenter C/D]**
- **Table 6** (static + fuzzers + sanitizers). Cost-vs-confidence curve (course slide).
- Static = cheapest, breadth, **0 real bugs, high FP**. Grey-box + sanitizers = 60–65 % coverage,
  finds real runtime issues, slower. → **complementary, not interchangeable.**

### 11. Status & what's coming at the final  ⟶ **[Presenter C/D]**
- **Done & reported today (mandatory):** target, Docker env, static analysis, fuzzing comparison,
  coverage, technique comparison.
- **Done, presented at final (optional):** 6-CVE reproduction matrix (incl. **CVE-2024-53427 =
  incomplete 1.7.1 fix**), 4-bug injection detection matrix, **ESBMC** proofs of two defects + fixes.

### 12. Q&A

---

## Suggested presenter split (keeps all members active at the checkpoint)
- **A — Static analysis:** slide 7 (+ help on 4/5).
- **B — Fuzzing & dynamic:** slides 8–9 (+ setup 6).
- **C & D — Intro, setup, comparison & roadmap:** slides 2–3, 10–11 (they own CVE/injection/ESBMC
  at the final, so they preview it here).
