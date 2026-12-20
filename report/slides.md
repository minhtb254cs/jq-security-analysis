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
- **Key methods point: single runs lie.** We re-ran each config **3× with one variable changed**
  (`fair_compare.sh`, Table 2c) — this overturned two of our own first-draft numbers.
- Controlled results:
  - **Sanitizer tax ~17–22×** (not the 6× a contended single run showed): no-san ≈1400 vs ASan ≈83 exec/s.
  - **Grey-box ≈ black-box at equal conditions:** AFL only ~1.5–1.8× faster, and **same ~38% JSON
    line coverage** as Radamsa/zzuf. The old "~290× / 0 black-box coverage" was a measurement artifact.
  - Grey-box's real win is the **filter** target (seeds 45.8% → 64.7%). CMPLOG no gain; libFuzzer ~4.3k exec/s.

### 9. Dynamic analysis: fuzzing (2) — what we found  ⟶ **[Presenter B]**
- No memory-corruption crash on latest jq in budget.
- **Hang ≠ DoS:** replayed every "hang" on the plain build (`hang_replay.py`). JSON-doc hangs
  **terminate in <0.05s** (ASan/load artifact); only attacker-supplied **filters** (`repeat(1)`,
  `recurse`) loop forever → Turing-complete robustness issue, not a data DoS.
- Live demo: `echo 1 | jq 'repeat(1)'` hangs.

### 10. Rediscovery study — black-box beats grey-box  ⟶ **[Presenter B]**
- Fuzzed jq 1.7 (`jq . F`, 1800s ×3): **Radamsa found CVE-2023-50246 in 3/3 runs (106–834s);
  AFL++ in 0/6.** zzuf 0/3.
- Why: `bignum.json` seed holds `…E-999999999` (near miss); Radamsa's numeric mutation pushes the
  exponent past the `digits+14` overflow while keeping it parseable — AFL's byte havoc can't.
- Contrast: the *structured* NaN crash (53427) needs a 3-field input → no fuzzer synthesized it in minutes.

### 11. Known-CVE reproduction matrix  ⟶ **[Presenter C]**
- Table 3 (6 CVEs × 5 releases). Demo one live crash under ASan.
- Highlight: **50268 & 53427 are one root cause.** Payload-length sweep
  (`nan_threshold.csv`): the 1.7.1 patch only *widened* the stack buffer (overflow threshold
  4→10 digits), so a longer NaN payload still crashes 1.7.1; 1.8 closes it by rejecting the input.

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
