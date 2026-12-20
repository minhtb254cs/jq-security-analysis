# Following One Bug Through Every Lens
*A focused static & dynamic security analysis of jq*

> Slide deck (one `##` = one slide). Speaker notes in the `> notes:` lines.
> Every figure is backed by a file under `results/`; see `report/report_focused.md`.
> Suggested split: A = static (§2) · B = fuzzing (§5–7) · C = CVE + runtime (§3–4, §8) · D = ESBMC + comparison (§6, §9–11).

---

## 1 — Title
**Following One Bug Through Every Lens**
Static & dynamic security analysis of the **jq** JSON processor (C)

Team members · Software Security · 2026

> notes: jq = command-line JSON tool, written in C, complex input (JSON + a filter language with its own lexer/parser/compiler/VM), real CVE history. Good assignment fit.

---

## 2 — The method: depth, not breadth
- Assignment: compare ≥3 static/dynamic tools, strengths/weaknesses, effectiveness.
- A wide table of "warnings / execs-per-sec / crashes" hides *why* a tool wins or loses — and the campaigns aren't even comparable.
- **Our approach: pick one real bug and follow it through every technique.** Each tool answers the same question: *did it find this bug — and why?*
- Generalisation checked separately (controlled experiments + injected bugs).

> notes: This is the key framing slide. State it clearly so the audience knows we chose focus deliberately.

---

## 3 — The tools we follow
| technique | in depth | appendix |
|---|---|---|
| static | Clang SA, Flawfinder | cppcheck, Semgrep |
| verification | ESBMC | — |
| fuzzing | AFL++, Radamsa | libFuzzer, zzuf, CMPLOG |
| runtime | AddressSanitizer, Valgrind | — |

---

## 4 — The bug: CVE-2023-50246 (one line)
```c
int len = jvp_dec_number_ptr(n)->digits + 14;   // jq 1.7  — needs +15
plit->literal_data = jv_mem_alloc(len);
decNumberToString(pdec, plit->literal_data);     // writes NUL one byte past the end
```
- `decNumberToString` needs `digits+14` chars **plus** a NUL → jq allocated one byte too few.
- Fix (`71c2ab5`): `digits + 15 /* 14 + NUL */`.
- Same class as **CVE-2015-8863** (2015): a NUL one byte past a jq buffer. The lesson just moved functions.

> notes: Heap buffer overflow, 1 byte, in the bundled decNumber library, on the number-printing path.

---

## 5 — Trigger: one number, three conditions
Trigger: **`-10E-1000010001`** → printed as `-1.0E-1000010000` = digits+15 chars.

Three properties must hold **together** (each adds one character; the buffer has no slack):
1. **negative** → prints `-`
2. **≥ 2 significant digits** → prints `.`
3. **adjusted exponent ≤ −10⁹** → a 10-digit `E-…`

> notes: These three conditions are the spine. Every tool's pass/fail reduces to: can it reach / reason about a number with all three?

---

## 6 — Static #1: Flawfinder (lexical)
- Matches dangerous API names; **no concept of a value**.
- Cannot know `digits+14` is one short of what's needed.
- jq 1.7: 100 hits, **none** at the bug site. Sampled 20 → **20/20 false positives**.

`results/summary/static.csv`, `results/static/triage_sample.csv`

> notes: Fast, zero setup, but structurally blind to this bug.

---

## 7 — Static #2: Clang SA (path-sensitive) — a near miss
- Symbolically executes paths, tracks a value model → much stronger.
- Flags an out-of-bounds **inside `decToString`** … but at **line 3724**, not the real write at **3764**.
- Never connects the caller's `digits+14` alloc (`jv.c`) to the write (`decNumber.c`).

**No static tool hit the true cause/crash line on any release.**
`results/cve/static_sites.csv`

> notes: The bug lives in the *gap between two files* — exactly where path-sensitive analysis stopped.

---

## 8 — Verification: ESBMC on the *real* code
- BMC = unwind loops → SMT → "can any input violate the property?" Non-det input ⇒ **all** inputs at once.
- Harness `#include`s jq's real `decNumber.c`; we only play jq's caller with a non-deterministic number.

| buffer | restriction | verdict |
|:-:|---|---|
| digits+14 | none | **FAILED** @ 3764 |
| digits+15 | none | SUCCESSFUL |
| digits+14 | drop any 1 of the 3 conditions | SUCCESSFUL |
| digits+13 | each restriction | FAILED |

`results/esbmc/cve-2023-50246/summary.csv`

---

## 9 — ESBMC: what it proved
- ✅ Bug is real; the one-character fix is **verified** correct (not "not yet found").
- ✅ **It invented its own trigger** `-32E-1004011106` → crashes jq 1.7, clean on 1.7.1.
- ✅ The three conditions are **jointly necessary** and the bound is off by **exactly one**.
- ⚠️ Cost: one function + a hand-written caller; seconds–minutes. A scalpel, not a whole-program tool.

> notes: The counterexample is the showpiece — the solver produced a crashing input from the code alone.

---

## 10 — Fuzzing: the contest
Same jq 1.7 ASan binary, same `jq . FILE`, same seeds, **1800 s × 3**:

| fuzzer | found 50246 | first crash |
|---|:-:|---|
| AFL++ grey-box (all seeds) | **0 / 3** | — |
| AFL++ (no big-number seed) | 0 / 3 | — |
| **Radamsa** black-box | **3 / 3** | 106 / 522 / 834 s |
| zzuf black-box | 0 / 3 | — |

`results/fuzz_fair/summary.csv`

> notes: The surprise: the black-box tool won, decisively and repeatably.

---

## 11 — Fuzzing: *why* Radamsa won
Inputs containing a literal with all three conditions:

| fuzzer | 10-digit exponent | all three at once |
|---|:-:|:-:|
| Radamsa | ~100 / run | 1–9 → crash |
| AFL++ (kept corpus) | 2–4 | **0** |
| zzuf | **0** / ~62k | 0 |

- zzuf: bit-flips almost never make a valid long exponent.
- AFL++: reached 10-digit exps & negatives, rarely both — **4 inputs crash if one `-` is prepended** (one byte away!).
- Radamsa: *number-aware* → grows `E-999999999` → `E-1000295883`, still valid.

`results/walkthrough/{funnel,afl_one_byte_away}.csv`

---

## 12 — Fuzzing: it isn't the coverage feedback
`afl-showmap` edge tuples: crash input `-10E-1000010001` → **968**; near-misses → 1019–1026.

- Once reached, the path is clearly visible to instrumentation.
- The bottleneck was **reaching** the trigger by byte mutation, not recognising it.
- **Decisive factor = mutation operator's number-awareness, not grey vs black.**

`results/walkthrough/showmap.csv`

> notes: Kills the easy "grey-box is always better" story.

---

## 13 — Runtime: ASan & Valgrind confirm
**ASan** (compiled-in, shadow memory + red-zones) on the trigger:
```
WRITE of size 1 — heap-buffer-overflow
  decToString decNumber.c:3764  ←  jv.c:653
0 bytes after 16-byte region  alloc'd at jv.c:648
```
**Valgrind** (no rebuild, instruments the stock binary): same "Invalid write of size 1" at `decNumber.c:3764`.

- Neither *finds* the bug — they **locate & explain** a triggering input.
- ASan ~17× slowdown but exact; Valgrind any-binary but slower.

---

## 14 — Does it generalise? (1) controlled fuzzing
`fair_compare.sh`, one variable per batch, RNG fixed, ×3:
- Grey vs black throughput: AFL++ 61 / zzuf 40 / Radamsa 34 execs/s → **~1.5–1.8×**, *not* orders of magnitude. (An early draft claimed 290× — refuted.)
- Same ~38 % line coverage on the JSON target for all three.
- Sanitizer tax: ASan build ~**17×** slower.

`results/fuzz_fair/summary.csv`

---

## 15 — Does it generalise? (2) injected bugs
Four seeded defects in jq 1.8.2; "detected" = finding within ±4 lines (static) / crash (ASan):

| bug | class | cppcheck | Flawfinder | Clang SA | ASan |
|---|---|:-:|:-:|:-:|:-:|
| 1 | CWE-121 stack `strcpy` | ✗ | ✔ | ✔ | ✔ |
| 2 | **CWE-193 off-by-one** | ✗ | ✗ | ✗ | ✔ |
| 3 | CWE-787 `sprintf` | ✔ | ✔ | ✔ | ✔ |
| 4 | CWE-416 use-after-free | ✗ | ✔ | ✔ | ✔ |

**bug2 = same class as our CVE → missed by every static tool, caught only dynamically.** Exact mirror.
`results/injection/static_scored.csv`

---

## 16 — The central table
`results/walkthrough/tool_matrix.csv`

| tool | found 50246 | one-liner |
|---|:-:|---|
| Flawfinder / cppcheck | ✗ | no values → blind to size bugs |
| Clang SA | ~ | near-miss, wrong line |
| **ESBMC** | ✓ | proves it; own counterexample; 1 function |
| AFL++ (grey) | ✗ | one byte away |
| **Radamsa** (black) | ✓ | number-aware mutation |
| zzuf | ✗ | bit-flips can't build the exponent |
| **ASan / Valgrind** | ✓ | confirm & locate, don't explore |

---

## 17 — Conclusions
1. **No single tool suffices** — the winners were (structure-aware fuzzer + sanitizer) or (model checker on the right function).
2. **Static analysis is blind to inter-procedural size arithmetic** — confirmed by injected bug2.
3. **Grey-box ≠ automatically better** — structure-aware black-box won 3/3 vs 0/6; feedback wasn't the bottleneck.
4. **Verification is a scalpel** — settled bug, fix, and necessity of each condition, on one function.
5. **Sanitizers confirm, not discover** — but catch every memory bug class.

**Recommendation:** layer them — structure-aware corpus to *reach*, sanitizer to *detect/locate*, model checker to *prove* the hot routines.

---

## 18 — Appendix (not presented)
- Full 10-tool breadth survey, jq 1.5–1.8.2: `report/report.md`
- 6-CVE × 5-release matrix (all 6 reproduce): `results/cve/matrix.csv`
- CVE-2023-50268 / 2024-53427 share a root cause: `results/cve/nan_threshold.csv`
- cppcheck, Semgrep, libFuzzer, zzuf, CMPLOG: `results/static/`, `results/fuzz/`
- Environment & commands: `docker/Dockerfile`, `scripts/`
