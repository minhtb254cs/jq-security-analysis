# Presentation outline — Static & Dynamic Security Analysis of `jq`

*~15–18 slides, 4 presenters. Each member presents their own part (see split at the end).*

---

### 1. Title
Static and Dynamic Security Analysis of the `jq` JSON Processor · group members · course.

### 2. Why jq? (motivation)
- Open-source C, takes a file on the CLI, complex recursive input (JSON) **and** a filter
  language → large attack surface.
- Widely deployed; real, ongoing CVE stream = ground truth to test tools against.

### 3. Goals & what we did
- Apply ≥ 3 analysis tools (we used 9), compare pros/cons/effectiveness.
- Reproduce CVEs, test old releases, inject bugs, vary settings/seeds.
- One-line pipeline diagram: 5 releases × 7 build variants × 9 tools, all in Docker.

### 4. Background: static vs dynamic (course slide tie-in)
- Static = reason over code, all inputs, can prove absence, false positives.
- Dynamic = run code, real inputs, finds presence, false negatives.
- Rice's theorem → every tool approximates.

### 5. The jq attack surface
- Pipeline: JSON file → `jv_parse` → values → filter compile → bytecode VM → builtins.
- Security-relevant modules + where the CVEs live (parser, decNumber, jv.c).

### 6. Experimental setup
- Docker image (AFL++ base + cppcheck/clang/semgrep/esbmc…).
- Build variants table (plain/asan/afl/cmplog/cov/libfuzzer).
- Fairness: same seeds, same 900 s budget.

### 7. Static analysis results  ⟶ **[Presenter A]**
- Table 1 (counts per release) + cost (Flawfinder 1 s … Clang SA 176 s).
- Key message: lexical tools = many false positives; cppcheck/Clang SA precise but **miss all
  CVE sites** (value-dependent). Semgrep weak on C.

### 8. Dynamic analysis: fuzzing (1) — the comparison  ⟶ **[Presenter B]**
- Table 2. Headline numbers:
  - **no-sanitizer AFL: 1.08M execs / 37% vs ASan: 180k / 18%** (6× speed, 2× coverage).
  - grey-box ≫ black-box (Radamsa/zzuf: 0 new coverage, ~4 exec/s).
  - CMPLOG no gain; libFuzzer in-process ~4.3k exec/s avg (fork-mode last-job rate ≠ campaign average).

### 9. Dynamic analysis: fuzzing (2) — what we found  ⟶ **[Presenter B]**
- No memory-corruption crashes in latest jq (hardened).
- **DoS findings:** `repeat(1)` infinite loop, unbounded `recurse`, pathological filters.
- Live demo: `echo 1 | jq 'repeat(1)'` hangs.

### 10. Rediscovery study (seeds/settings)  ⟶ **[Presenter B]**
- Hand PoC crashes 1.7.1 `decNaNs`, clean on 1.8.2 (show ASan trace).
- Fuzzer reached decNumber code but couldn't synthesize the 3-field structured input in minutes
  → why structured bugs need CPU-days / targeted repro.

### 11. Known-CVE reproduction matrix  ⟶ **[Presenter C]**
- Table 3 (6 CVEs × 5 releases). Demo one live crash under ASan.
- Highlight: **CVE-2024-53427 shows the 1.7.1 fix was incomplete** (still crashes 1.7.1).

### 12. Bug-injection experiment  ⟶ **[Presenter C]**
- 4 injected CWE bugs (strcpy / off-by-one / sprintf / UAF) in jq 1.8.2.
- Table 4 detection matrix → **static & dynamic are complementary** (static true-detects 0/4; only ASan catches B2).

### 13. Bounded model checking with ESBMC  ⟶ **[Presenter D]**
- SAT/SMT, bounded unwinding (course slide tie-in).
- Table: buggy models FAIL (counter-example), fixed models VERIFICATION SUCCESSFUL.
- The only technique that **verifies a safety property of a fix** (bounded domain, extracted model) — but doesn't scale to whole jq.

### 14. Comparison & effectiveness  ⟶ **[Presenter D]**
- Table 5 (technique matrix). Cost vs confidence curve (course slide).
- Which technique wins for which bug class.

### 15. Lessons / recommendations
- Layer them: static in CI (breadth) + sanitized fuzzing (depth) + BMC (critical routines).
- Run fuzzers in *two* builds (fast + sanitized). Harness & seeds decide reach.

### 16. Threats to validity & conclusion
- Single machine, 900 s budget, randomness, synthetic injected bugs, extracted BMC models.
- No single technique dominates; our matrices quantify where each pays off.

### 17. Q&A / references

---

## Suggested presenter split (each presents their own part)
- **A — Static analysis:** slides 7 + help on 4/5.
- **B — Fuzzing & dynamic:** slides 8–10 (+ setup 6).
- **C — CVE reproduction & bug injection:** slides 11–12.
- **D — Model checking & comparison:** slides 13–14 (+ conclusion 15–16).
