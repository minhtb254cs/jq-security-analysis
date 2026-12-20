# Following One Bug Through Every Lens
### A focused static & dynamic security analysis of the jq JSON processor

*Software Security — final project. Target: **jq** (C, https://github.com/jqlang/jq). All tooling runs
in a Docker image `jq-sec`; the project is mounted at `/work`. Every number in this report comes from a
file under `results/`; the regeneration command is given with each experiment. This is the **focused**
report; the full breadth survey of all ten tools across all five releases is the companion document
`report/report.md`, used here as a technical appendix.*

---

## 0. Why this report is narrow on purpose

The assignment asks us to try at least three static/dynamic tools and compare their strengths,
weaknesses and effectiveness. The easy way to do that is a wide table of warning counts, execs/s and
crash totals. We found that such a table hides more than it shows: the campaigns differ in binary,
target, version and timeout, so the numbers are not comparable, and a reader learns nothing about
*why* a tool wins or loses.

Instead we take a single real vulnerability — **CVE-2023-50246**, a one-byte heap overflow in jq 1.7 —
and follow it through every technique. Each tool answers the same concrete question: *did it find this
bug, and why or why not?* The strengths and weaknesses then fall out of one worked example rather than
an abstract table. To show the conclusions are not an artefact of a single bug, Section 6 adds two
controlled "does this generalise?" experiments.

Tools presented in depth: **Clang Static Analyzer** and **Flawfinder** (static), **ESBMC**
(verification), **AFL++** and **Radamsa** (fuzzing), **AddressSanitizer** and **Valgrind** (runtime).
cppcheck, Semgrep, libFuzzer, zzuf and CMPLOG appear only in the appendix.

The target itself is a good fit for the assignment: jq reads one file on the command line in a complex
format — JSON data plus a small Turing-complete filter language with its own lexer, parser, compiler
and bytecode VM — and has a history of real CVEs.

---

## 1. The bug: CVE-2023-50246

### 1.1 Root cause — one missing byte
In jq 1.7, every JSON number is kept as a decimal literal through the bundled IBM *decNumber* library.
When jq prints a number it calls `jvp_literal_number_literal()` in `src/jv.c`:

```c
int len = jvp_dec_number_ptr(n)->digits + 14;   // jq 1.7
plit->literal_data = jv_mem_alloc(len);
decNumberToString(pdec, plit->literal_data);
```

`decNumberToString`'s own documented contract (`decNumber.c:444`) is that the buffer *"must be at least
`dn->digits+14` characters long"* — that is 14 formatting characters **plus** room for the terminating
NUL. jq read "digits+14" as the total size and so allocated one byte too few. For a number whose string
form actually uses all 14 extra characters, `decToString` writes the final `'\0'` (`decNumber.c:3764`)
one byte past the end of the heap allocation.

The fix (commit `71c2ab5`, advisory GHSA-686w-5m7m-54vc) is literally one character:

```c
int len = jvp_dec_number_ptr(n)->digits + 15 /* 14 + NUL */;
```

This is the same *class* of defect as **CVE-2015-8863** eight years earlier, where jq also wrote a NUL
one byte past a jq-sized buffer (in the token parser). The lesson — off-by-one on a NUL terminator — had
simply moved to another function.

### 1.2 Trigger — one number
A single JSON number reproduces it: `-10E-1000010001`. jq normalises it to `-1.0E-1000010000`, which is
`digits + 15` characters including the NUL, overrunning the `digits + 14` buffer by exactly one byte.

Analysing `decToString` shows three properties must hold **together** in one literal that jq still
parses, because each adds exactly one character to the output and the allocation has no slack:

1. **negative** — the `-` sign is printed;
2. **at least two significant digits** — forces a `.` into the output;
3. **adjusted exponent ≤ −10⁹** — a ten-digit `E-…`, one digit longer than the "normal" nine-digit range.

These three conditions are the spine of everything that follows: every tool's success or failure comes
down to whether it can reach, or reason about, a number with all three at once.

Evidence: `results/walkthrough/README.md`, `results/cve/poc/cve-2023-50246.json`.

---

## 2. Static analysis — Clang SA and Flawfinder

Static tools never run the program, so each is really a bet on a different approximation of the code.

### 2.1 Flawfinder — lexical pattern matching
Flawfinder scans tokens for dangerous API names (`strcpy`, `sprintf`, fixed-size `char` buffers …). It
has no notion of a *value*, so it cannot possibly reason that `digits + 14` is one less than the length
`decNumberToString` needs. On jq 1.7 it emits 100 hits (`results/summary/static.csv`), **none** of them
at the allocation site `jv.c:647` or the write site `decNumber.c:3764`. A 20-item random sample of its
hits (seed 2026) was triaged by hand: **20 of 20 were false positives** for this threat model —
Windows-only paths, buffers already bounded by a documented maximum, etc.
(`results/static/triage_sample.csv`). Flawfinder is fast and zero-setup, but for a size-arithmetic bug
it is blind.

### 2.2 Clang Static Analyzer — path-sensitive symbolic execution
Clang SA (via `scan-build`) is far more powerful: it symbolically executes individual paths, tracking a
constraint model of each value, and reports when a path can reach an error state. On jq 1.7 it produces
105 bug reports (`results/summary/static.csv`).

The interesting result is a **near miss**. Clang SA *does* flag an "Out-of-bound access" inside the very
function that overflows, `decToString` — but at **line 3724** (the coefficient-layout loop), not the
actual terminator write at **line 3764**
(`results/static/jq-1.7/scan-build/.../report-bdb8d2.html`, a 28-step path). It reasons about array
indexing within `decToString`, yet it never connects the *caller's* `digits + 14` allocation to the
terminator write: the allocation is in `jv.c`, the write is in `decNumber.c`, and the fatal fact — that
the buffer is one byte too short — lives in the gap between them. Across all releases, **no** static
tool reported a finding at the true cause/crash lines (`results/cve/static_sites.csv`).

**Takeaway.** Static analysis is cheap and needs no inputs, but both tools missed the real bug: the
lexical tool has no values at all, and even the path-sensitive one did not carry the size relationship
across the function boundary. Static analysis is strongest at *local* defects and weakest exactly where
this bug lives — an inter-procedural, arithmetic off-by-one.

Reproduce: `docker exec jqsec bash /work/scripts/static_analysis.sh` (then `static_cve_sites.py`).

---

## 3. Verification — ESBMC on the real code

Where a static analyser *approximates*, a bounded model checker *proves* (up to a bound). ESBMC unwinds
every loop a fixed number of times, turns the program plus a property into an SMT formula, and asks a
solver whether any input can violate it. If the inputs are left non-deterministic, this covers **every**
input in the modelled range at once — not the handful a fuzzer happens to try.

### 3.1 The harness
`harness/esbmc/dectostring_50246.c` does **not** re-implement anything: it `#include`s jq 1.7's real
`decNumber.c` verbatim and only plays the role of jq's caller. It builds a non-deterministic `decNumber`
(every sign, coefficient, digit count up to a bound, and every exponent the jq parser can produce — the
exponent range is taken from jq's own `ctx.digits` computation in `jv.c`), allocates `digits + SLACK`
bytes, and calls `decNumberToString`. ESBMC bounds-checks every write inside the library.

### 3.2 Results — `results/esbmc/cve-2023-50246/summary.csv`

| check | buffer | restriction | verdict |
|---|:-:|---|---|
| jq 1.7 | digits+14 | none | **FAILED** at `decNumber.c:3764` |
| jq 1.7.1 | digits+15 | none | SUCCESSFUL |
| condition 3 necessary | digits+14 | exponent ≤ 9 digits | SUCCESSFUL |
| condition 1 necessary | digits+14 | non-negative only | SUCCESSFUL |
| condition 2 necessary | digits+14 | one-digit coefficient | SUCCESSFUL |
| tightness (×3) | digits+13 | each restriction above | FAILED |

Three facts, all machine-checked:

1. **The bug is real and the fix is correct.** digits+14 fails; digits+15 verifies — with unwinding
   assertions on, so "SUCCESSFUL" means *no overflow exists up to the bound*, not merely "not yet found".
2. **ESBMC synthesised its own trigger.** The counterexample it returned is `-32E-1004011106`, a
   *different* number from the public PoC. Replayed on `jq-1.7-asan` it crashes in `decToString`; on
   `jq-1.7.1` it is clean (`results/esbmc/cve-2023-50246/replay.txt`). The checker found a crashing
   input from the code alone.
3. **All three conditions are jointly necessary and the bound is off by exactly one.** Removing any one
   condition makes digits+14 safe (the three "SUCCESSFUL" rows); shrinking the buffer to digits+13 makes
   it fail even under each restriction (the "tightness" rows). This is the formal version of the
   hand analysis in Section 1.2.

### 3.3 Cost
Each check solved in seconds to a few minutes (1.6 s to 263 s as the digit bound grows from 1 to 39).
The price is that ESBMC verifies **one function with a hand-written caller**, not the whole program, and
needs the exponent range modelled correctly. It is a scalpel: devastating on a well-isolated routine,
impractical on jq as a whole.

Reproduce: `docker exec jqsec bash /work/scripts/run_esbmc_50246.sh`.

---

## 4. Fuzzing — AFL++ versus Radamsa

Both tools generate inputs by mutation; they differ in whether they watch the program while they do it.

- **AFL++** is *grey-box*: the target is compiled with instrumentation, and AFL++ keeps any input that
  lights up a new edge in a coverage bitmap, then mutates the growing corpus (bit flips, arithmetic,
  havoc, splicing) through a fork-server. We seed it with 11 hand-written JSON files.
- **Radamsa** is *black-box* but **structure-aware**: it recognises grammar fragments such as numbers
  and mutates them in type-sensible ways (growing an exponent, flipping a sign), with no feedback.
- **zzuf** (appendix) is the black-box floor: it flips random bits with no structural knowledge.

### 4.1 Head-to-head on CVE-2023-50246 — `results/fuzz_fair/summary.csv`
Same jq 1.7 ASan build, same `jq . FILE` target, same seeds, 1800 s × 3 runs each:

| fuzzer | runs that found 50246 | first crash |
|---|:-:|---|
| AFL++ (all seeds) | **0 / 3** | — |
| AFL++ (without the big-number seed) | 0 / 3 | — |
| **Radamsa** | **3 / 3** (7 crashes total) | 106 s, 522 s, 834 s |
| zzuf | 0 / 3 | — |

All seven Radamsa crashes are the genuine `heap-buffer-overflow WRITE` in `decToString`; a representative
input is `[-38807132618692447880591162030710462727E-1000295883, …]`, i.e. a mutation of the seed's
`…E-999999999` into a ten-digit negative exponent
(`results/fuzz_fair/C_radamsa_*/crashes/*.stderr`).

### 4.2 Why the black-box tool won — `results/walkthrough/funnel.csv`
We counted, over every input each fuzzer generated in that experiment, how many contained a literal
meeting each of the three trigger conditions (AFL rows count its *kept corpus*; Radamsa/zzuf rows count
*every* executed input):

| fuzzer | 10-digit exponent | all three conditions at once |
|---|:-:|:-:|
| Radamsa (per run) | ~100 | 1 – 9 → crash |
| AFL++ (kept corpus) | 2 – 4 | **0** |
| zzuf (per run) | **0** | 0 |

- **zzuf** produced *zero* valid ten-digit exponents out of ~62 000 inputs: blind bit-flipping almost
  never makes a long exponent that still parses as a number.
- **AFL++** reached ten-digit exponents and negative numbers, but essentially never both in the same
  literal. Strikingly, four of its kept inputs (e.g. `0.0001000E-999999999`) crash the moment a single
  `-` is prepended to the literal (`results/walkthrough/afl_one_byte_away.csv`,
  `crashes_with_one_minus = 1`). Grey-box guidance got AFL++ to *one byte-insertion* away from the CVE —
  and its byte-level havoc never inserted that byte in a way that kept the number valid.
- **Radamsa** is number-aware: it grows the seed's `E-999999999` into `E-1000295883` while keeping the
  literal parseable, so it reaches "negative + multi-digit + ten-digit-exponent" repeatedly.

### 4.3 The coverage angle — `results/walkthrough/showmap.csv`
Is this a weakness of coverage feedback? No. `afl-showmap` shows the crashing `-10E-1000010001` lights
up 968 edge tuples while the near-misses sit at 1019–1026: once the path is reached, the instrumentation
sees it clearly. The problem was never *recognising* the path, only *reaching* it by byte mutation. The
decisive factor for this bug was the **mutation operator's awareness of number structure**, not the
presence or absence of coverage feedback.

**Takeaway.** "Grey-box beats black-box" is folklore, not a law. When the trigger is a rare, structured
token, a structure-aware black-box mutator can crush a coverage-guided byte mutator. The seed corpus and
the mutation grammar matter as much as the feedback loop.

Honest caveat: the seed `bignum.json` already held a nine-digit-exponent near-miss (it was written to
test big numbers, not planted for this CVE). That is why we also ran AFL++ *without* it — still 0/3.

Reproduce: `docker exec jqsec bash /work/scripts/fair_compare.sh C 1800 3`, then
`python3 /work/scripts/funnel_50246.py` and `bash /work/scripts/showmap_50246.sh`.

---

## 5. Runtime detection — AddressSanitizer and Valgrind

Neither tool *finds* a bug on its own; both make an already-triggering input report precisely what went
wrong. They are what turns a fuzzer's "it exited oddly" into a located, explained defect.

### 5.1 AddressSanitizer — compile-time instrumentation
ASan is compiled in. It surrounds every allocation with poisoned *red-zones* and keeps *shadow memory*
(one byte per eight application bytes) recording which addresses are valid; every load/store is checked
against the shadow. On `-10E-1000010001` it reports
(`results/cve/logs/CVE-2023-50246-jq-1.7.log`):

```
WRITE of size 1 ... heap-buffer-overflow
  #0 decToString          decNumber.c:3764
  ...
  #2 jvp_literal_number_literal  jv.c:653
0x... is located 0 bytes after 16-byte region
allocated by: jv_mem_alloc  jv.c:648
```

That single report contains the whole story of Section 1: a one-byte write, zero bytes past a 16-byte
block, allocated at `jv.c:648` and written at `decNumber.c:3764`. It is the fastest route from a
crashing input to a root cause.

### 5.2 Valgrind Memcheck — dynamic binary instrumentation
Valgrind needs no recompilation: it JIT-instruments the *stock* binary at run time. On the **plain**
jq 1.7 build it independently reports the same defect (`results/fuzz/valgrind_50246/`):

```
Invalid write of size 1
   at decToString (decNumber.c:3764)
 Address ... is 0 bytes after a block of size 16 alloc'd by jv_mem_alloc (jv_alloc.c:141)
```

The trade-off is the classic one: ASan needs the source and a rebuild but costs ~17× slowdown (§6);
Valgrind works on any binary but is far slower still. Both confirm and locate — neither explores.

---

## 6. Does the story generalise?

One bug could be a coincidence. Two controlled experiments check that the conclusions hold more widely.

### 6.1 Controlled fuzzer comparison — `results/fuzz_fair/summary.csv`
`fair_compare.sh` varies exactly one factor per batch, fixes the RNG seed and the 1 s timeout, and
repeats three times.

- **Grey-box vs black-box throughput (batch A).** On the identical binary and target, AFL++ averages
  61 execs/s, zzuf 40, Radamsa 34 — a ~1.5–1.8× edge for grey-box, **not** the orders of magnitude
  folklore suggests. On the JSON target all three reach the same ~38 % line coverage, barely above the
  seeds' 37 %. (An early draft of this project claimed a 290× gap; the controlled run refutes it.)
- **Sanitizer tax (batch B).** The same AFL++ campaign with ASan+UBSan vs without averages ~17× slower
  (22×, 5×, 22× across runs) — the real cost of the instrumentation that makes §5.1 possible.

### 6.2 Seeded-bug detection matrix — `results/injection/static_scored.csv`
We injected four independent defects into jq 1.8.2 and asked each tool whether it flags the **exact**
injected line (static) or crashes on it (ASan). "Detected" for a static tool means a finding within
±4 lines of the injected defect — not merely some unrelated warning in the same file.

| bug | class | cppcheck | Flawfinder | Clang SA | ASan |
|---|---|:-:|:-:|:-:|:-:|
| bug1 | CWE-121 stack overflow (`strcpy`) | ✗ | ✔ | ✔ | ✔ |
| bug2 | CWE-193 off-by-one heap overflow | ✗ | ✗ | ✗ | ✔ |
| bug3 | CWE-787 unbounded `sprintf` | ✔ | ✔ | ✔ | ✔ |
| bug4 | CWE-416 use-after-free | ✗ | ✔ | ✔ | ✔ |

The pattern mirrors the CVE exactly. The three bugs with a blatant local sink (`strcpy` into a fixed
buffer, `sprintf` into an 8-byte buffer, a use-after-free) are caught by the static tools —
Flawfinder and Clang SA flag all three, cppcheck the one obvious `sprintf`. But **bug2, an off-by-one
heap overflow — the same class as CVE-2023-50246 and CVE-2015-8863 — is missed by every static tool;
only the dynamic sanitizer catches it.** Static analysis handles obvious sinks but not arithmetic
off-by-ones; dynamic detection catches the memory error regardless of class, but only once an input
reaches it.

(The older `results/injection/matrix.csv` scores at file granularity and is looser; the line-accurate
`static_scored.csv` used here supersedes it.)

Reproduce: `docker exec jqsec bash /work/scripts/fair_compare.sh A 900 3` (and `B`); injection via
`scripts/injection.sh` then `scripts/injection_score.py`.

---

## 7. Comparison and conclusions

### 7.1 What each tool did with CVE-2023-50246 — `results/walkthrough/tool_matrix.csv`

| technique | tool | found it? | setup | speed | one-line verdict |
|---|---|:-:|---|---|---|
| static | Flawfinder | ✗ | trivial | instant | no values → blind to size bugs |
| static | cppcheck | ✗ | trivial | fast | same |
| static | Clang SA | ~ | moderate | minutes | path-sensitive; near-miss, wrong line |
| verification | **ESBMC** | ✓ | high (model) | sec–min | proves it; own counterexample; one function only |
| fuzzing | AFL++ (grey) | ✗ | moderate | fast | one byte away; byte havoc never got there |
| fuzzing | **Radamsa** (black) | ✓ | low | fast | number-aware mutation reached the trigger |
| fuzzing | zzuf (black) | ✗ | low | fast | bit-flips never made a valid long exponent |
| runtime | **ASan** | ✓ | rebuild | ~17× slow | exact located report; confirms, not explores |
| runtime | Valgrind | ✓ | none | very slow | same, on the stock binary |

### 7.2 Lessons
1. **No single tool suffices.** The only techniques that caught this bug end-to-end were a
   structure-aware fuzzer plus a sanitizer, or a model checker aimed at the right function. Each has a
   blind spot the others cover.
2. **Static analysis is blind to inter-procedural size arithmetic.** Even a path-sensitive analyser
   missed an off-by-one that spans an allocation in one file and a write in another. This is confirmed
   by the injected bug2.
3. **Grey-box is not automatically better than black-box.** For a rare structured trigger, a
   structure-aware mutator (Radamsa) beat a coverage-guided byte mutator (AFL++) 3/3 to 0/6, while
   coverage feedback itself was not the bottleneck.
4. **Verification is a scalpel.** ESBMC settled the bug *and* its fix *and* the necessity of each
   trigger condition — on one isolated function. It does not scale to the whole program.
5. **Sanitizers confirm, they do not discover.** They are the indispensable back-end to a fuzzer, and
   also the only tool that caught every injected memory bug regardless of class.

### 7.3 Recommendation for a C program with a complex input format
Combine the layers: a structure-aware corpus and mutator to *reach* bugs, a sanitizer to *detect and
locate* them, and a model checker aimed at the few hot, self-contained routines (here: number
formatting) to *prove* them fixed. Lexical static analysis is useful only as a cheap first pass for
blatant sinks.

---

## 8. Appendix — pointers

Kept out of the main line but available as evidence:
- **Full ten-tool breadth survey across jq 1.5–1.8.2:** `report/report.md`.
- **Six-CVE × five-release reproduction matrix:** `results/cve/matrix.csv` (all 6 reproduce; the
  decNumber CVEs mark "code-not-present" before 1.7, which is distinct from "patched").
- **CVE-2023-50268 / CVE-2024-53427 share one root cause:** `results/cve/nan_threshold.csv` shows the
  NaN-payload overflow threshold moving from ≥4 digits (1.7) to ≥10 (1.7.1, buffer widened by one unit)
  to rejected-at-parse (1.8.2) — i.e. the 1.7.1 fix only raised the threshold.
- **Other tools:** cppcheck, Semgrep (0 findings with the default ruleset), libFuzzer (jq's own
  harnesses), zzuf, CMPLOG — `results/static/`, `results/fuzz/`, `results/summary/`.
- **Environment, versions, commands:** `docker/Dockerfile`, `scripts/`, and the companion report.
