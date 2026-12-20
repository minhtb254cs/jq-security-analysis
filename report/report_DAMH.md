::: {custom-style="Center"}
**HANOI UNIVERSITY OF SCIENCE AND TECHNOLOGY**

**SCHOOL OF INFORMATION AND COMMUNICATION TECHNOLOGY**

· · ·

![](report/assets/logo_hust.png){width=1.5in}

&nbsp;

**COURSE PROJECT — SOFTWARE SECURITY**

&nbsp;

***Topic:* Static and Dynamic Security Analysis of the jq JSON Processor**

&nbsp;
&nbsp;

Supervisor: ……………………………………………

&nbsp;

Group members:

Trần Bình Minh — 20235607

Vũ Văn Nam — 20235610

Nguyễn Công Sơn — 20235619

Nguyễn Đức Kiên — 20235597

&nbsp;
&nbsp;

**Hanoi, 2026**
:::

```{=openxml}
<w:p><w:r><w:br w:type="page"/></w:r></w:p>
```

::: {custom-style="Center"}
**TABLE OF CONTENTS**
:::

```{=openxml}
<w:sdt><w:sdtPr><w:docPartObj><w:docPartGallery w:val="Table of Contents"/><w:docPartUnique/></w:docPartObj></w:sdtPr><w:sdtContent>
<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText xml:space="preserve"> TOC \o "1-3" \h \z \u </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>Right-click here and choose “Update Field” to build the table of contents.</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>
</w:sdtContent></w:sdt>
<w:p><w:r><w:br w:type="page"/></w:r></w:p>
```

# Introduction

Modern software spends much of its time parsing untrusted input. A JSON processor is a textbook
example: it accepts arbitrary bytes from a file, a network socket or another program, and turns them
into structured data. When such a parser is written in C — a language with no automatic bounds
checking — a single arithmetic mistake can become an exploitable memory-corruption vulnerability. The
central question of software security is therefore not only *"does the program compute the right
answer?"* but *"can any input make it violate memory safety or crash?"*, and, in practice, *"which
analysis tools can find such a defect, and at what cost?"*

This project studies that question on a real, widely deployed C program: **jq**, the command-line JSON
processor (https://github.com/jqlang/jq). jq fits the assignment well — it reads a file from the
command line in a complex input format (JSON data plus a small filter language), it is written in C,
and it has a documented history of real CVEs. We experiment with ten static and dynamic analysis tools —
eight of them studied in depth — grouped into four families: **static analysis** (lexical and
path-sensitive), **bounded model checking**, **fuzzing** (grey-box and black-box) and **runtime
instrumentation**. We compare their strengths, weaknesses and effectiveness. Two further static tools,
cppcheck and Semgrep, are not given a mechanism walk-through but are included in the quantitative
comparison of Chapter 4.

Rather than present a wide but shallow table of warning counts for ten tools, we deliberately organise
the core of the report around **one concrete, intuitive vulnerability, CVE-2023-50246**, a one-byte
heap buffer overflow in jq 1.7. We follow this single bug through every technique and ask of each tool:
*did it find the bug, and — just as important — why or why not?* The strengths and weaknesses of each
approach then emerge from one worked example instead of an abstract comparison. To show that the
conclusions are not an accident of a single bug, the final chapter adds controlled experiments
(repeated fuzzing campaigns and a seeded-bug detection matrix) whose numbers generalise the findings.

Every quantitative claim in this report is backed by a file under the project's `results/` directory,
and every experiment can be reproduced with the command stated beside it. All tooling runs inside a
single Docker image (`jq-sec`) so that results are portable and repeatable. Through the work the group
practised reading and auditing a non-trivial C codebase, building fuzzing harnesses and a bounded
model-checking model, triaging tool output for false positives, and — importantly — correcting our own
earlier conclusions when controlled measurement contradicted them.

# Chapter 1 — Background and Core Concepts

## 1.1 The target program: jq

**jq** is a command-line tool that reads JSON and transforms it with a compact, Turing-complete filter
language. A typical invocation is:

```
jq '.users[] | .name' data.json
```

Here `data.json` is the JSON **data** and `'.users[] | .name'` is a jq **program** (filter). jq is not
a simple parser: internally it contains a full language pipeline, which is exactly why it is an
interesting security target:

1. a **JSON lexer/parser** (`jv_parse.c`) that turns input bytes into jq's internal value type `jv`;
2. a **filter lexer and parser** (`lexer.l`, `parser.y`) for the filter language;
3. a **compiler** that lowers the filter into bytecode;
4. a **bytecode virtual machine** (`execute.c`) that runs the program over the data;
5. a **printer** (`jv_print.c`) that serialises results back to JSON text.

A single run therefore exercises two independent parsers (data and program), a compiler and an
interpreter. Any of these stages can mishandle malformed input.

**JSON numbers and the decNumber library.** JSON numbers are the relevant part for this report. Since
version 1.7, jq preserves the *exact decimal* form of a number — so that `1E1000` is not silently
rounded — by storing it with IBM's vendored **decNumber** arbitrary-precision decimal library
(`src/decNumber/`). When jq prints a number, decNumber formats the decimal back into a text string. The
bug we study lives precisely at this boundary between jq's own code and the decNumber library.

## 1.2 Program-analysis techniques

Security analysis tools divide into two broad families.

**Static analysis** examines the program *without running it*. Because it never executes code, it
needs no inputs and can in principle reason about all paths, but it must *approximate* program
behaviour, which produces false positives (warnings that are not real bugs) and false negatives (real
bugs it misses). Static analysers themselves range widely in power:

- **Lexical / pattern tools** (e.g. Flawfinder) scan the source text for dangerous constructs — calls
  to `strcpy`, `sprintf`, fixed-size `char` buffers — using little more than a dictionary of risky
  names. They are instant and need no build, but have *no model of values*, so they cannot reason that
  a computed size is one byte too small.
- **Path-sensitive symbolic tools** (e.g. the Clang Static Analyzer) symbolically execute individual
  paths through the code, maintaining a constraint model of each variable, and report when a path can
  reach an error state such as an out-of-bounds access. They are far more precise but far slower, and
  usually analyse within a single translation unit.

**Formal verification / bounded model checking (BMC)** goes further than static analysis: instead of
heuristically approximating, it *proves* (up to a bound) that no input can violate a property. A BMC
tool such as **ESBMC** unrolls every loop a fixed number of times, encodes the program plus the
negation of the property as a logical (SMT) formula, and asks a solver whether any assignment satisfies
it. If the inputs are left non-deterministic, this reasons about **all** inputs in the modelled range
at once; if a violation exists, the solver returns a concrete **counterexample**. The price is that it
scales to a single function or small module, not a whole program, and the engineer must model the
environment correctly.

**Dynamic analysis** runs the program on concrete inputs and observes what happens. Its defining
strength is the opposite of static analysis: no false positives (a crash is a real crash), but it only
sees the paths the supplied inputs actually reach.

- **Fuzzing** automatically *generates* many inputs by mutation to drive the program into crashing
  states. A **grey-box** fuzzer (AFL++) compiles coverage instrumentation into the target and keeps
  inputs that reach new code, steering itself deeper. A **black-box** fuzzer (Radamsa, zzuf) has no
  feedback and simply mutates seeds; it is structure-aware (Radamsa) or purely random (zzuf bit-flips).
- **Runtime instrumentation / sanitizers** do not generate inputs; they make an already-running
  execution *detect and report* memory errors precisely. **AddressSanitizer (ASan)** is compiled into
  the program and checks every memory access against shadow memory; **Valgrind Memcheck** instruments a
  stock binary at run time via dynamic binary translation, needing no recompilation.

In short: static tools and verification find bugs *without inputs* but must reason about the code;
fuzzers find bugs *by producing inputs*; sanitizers *detect and locate* a bug once an input triggers
it. The techniques are complementary, which is the central theme of this report.

## 1.3 Memory-safety bug classes

The defects in this report are all memory-safety violations, identified by their Common Weakness
Enumeration (CWE) number:

- **Heap/stack buffer overflow (CWE-787 / CWE-121/122):** writing outside the bounds of an allocation.
- **Off-by-one (CWE-193):** a special, common overflow of exactly one element — frequently a forgotten
  NUL terminator byte, as in the CVE studied here.
- **Use-after-free (CWE-416):** accessing memory after it has been freed.

All of these are undefined behaviour in C and can corrupt adjacent data, crash the process, or — in the
worst case — be leveraged for code execution.

# Chapter 2 — Analysis Tools and How They Work

This chapter explains the mechanism of each tool we study in depth, before Chapter 3 applies all of
them to one bug. The complete environment is an Ubuntu-based Docker image `jq-sec` built on
`aflplusplus/aflplusplus`; the exact tool versions are listed in §2.6.

## 2.1 Flawfinder — lexical static analysis

Flawfinder (v2.0.20) tokenises C source and matches identifiers against a built-in database of risky
functions, each annotated with a risk level and a CWE. For a hit on `strcpy` it reports the file, line,
level and a suggested safer API. Crucially it performs *no* data-flow or value analysis: it cannot
know whether a buffer is actually large enough, so on real code the overwhelming majority of its hits
are false positives for a given threat model. Its value is as an instant, build-free first pass that
points at the obvious dangerous sinks.

## 2.2 Clang Static Analyzer — path-sensitive symbolic execution

The Clang Static Analyzer (clang 20.1.2, driven by `scan-build`) performs *symbolic execution*: it
walks the control-flow graph path by path, representing each value as a symbolic expression with a set
of constraints, and forks the state at each branch. A bundle of *checkers* (core, security, unix,
alpha.security) watch for error conditions — null dereference, uninitialised reads, out-of-bounds
indexing, use-after-free — and when a checker proves a path can reach the error it emits a report
together with the exact path that leads there. This is dramatically more precise than lexical matching,
but it is bounded: analysis is essentially per–translation-unit, path explosion forces heuristics that
can drop paths, and reasoning rarely crosses function or file boundaries cleanly. scan-build produces
an HTML report per finding showing the highlighted path.

## 2.3 ESBMC — bounded model checking

ESBMC (v8.8.0) is a bounded model checker for C. Given a function and a bound *k*, it:

1. unrolls every loop up to *k* iterations (optionally asserting that *k* was enough — an *unwinding
   assertion*);
2. converts the unrolled program, in SSA form, plus the negation of each safety property (array bounds,
   pointer validity, arithmetic overflow, user `assert`s) into a single SMT formula;
3. hands the formula to an SMT solver (here Bitwuzla over bit-vectors and arrays).

If the formula is unsatisfiable, **no execution up to the bound violates the property** —
`VERIFICATION SUCCESSFUL`. If it is satisfiable, the solver's model is decoded into a concrete
**counterexample** input and ESBMC prints `VERIFICATION FAILED`. Declaring an input as
`nondet_*()` makes ESBMC consider *every* value it can take, so a single successful run covers an
entire input class. The limitation is scalability: the technique is practical on one self-contained
function (such as a number formatter), not on jq as a whole.

## 2.4 AFL++ — grey-box, coverage-guided fuzzing

AFL++ (v5.04a) is the de-facto standard grey-box fuzzer. Its mechanism:

- **Instrumentation.** The target is recompiled with AFL++'s compiler, which injects, at every edge of
  the control-flow graph, code that records the edge into a 64 KiB shared-memory **coverage bitmap**.
- **Fork server.** To avoid paying `execve`/initialisation on every run, AFL++ starts the target once
  and `fork()`s a fresh copy per input, reaching hundreds to thousands of executions per second.
- **Queue and feedback.** Starting from seed inputs, AFL++ runs each input and inspects the bitmap; any
  input that hits a *new edge* is added to the **queue**. This is the grey-box feedback loop: coverage
  steers the search toward unexplored code.
- **Mutation stages.** Queue entries are mutated through deterministic stages (bit/byte flips,
  arithmetic increments, interesting-value insertion) and then random **havoc** (stacked random edits)
  and **splicing** (combining two inputs). An optional **CMPLOG** mode learns magic values from
  comparisons.

We seed AFL++ with 11 hand-written JSON files and 17 filter programs covering numbers, Unicode, nesting
and streaming, and fuzz two targets: the JSON path (`jq . FILE`) and the filter path (`jq -f FILE`).

## 2.5 Radamsa and zzuf — black-box mutational fuzzing

**Radamsa (v0.8a)** is a black-box mutator with *no* feedback, but it is **structure-aware**: it
recognises recurring patterns in the seed — numbers, repetitions, delimiters — and mutates them in
type-sensible ways, for example lengthening a number or its exponent, or repeating a token. This lets
it produce inputs that remain syntactically valid far more often than random mutation does.

**zzuf (v0.15)** is the black-box baseline: it flips input bits at a fixed probability with no
structural knowledge whatsoever. It represents the floor of mutational fuzzing — useful precisely to
show what *structure awareness* buys over blind bit-flipping.

## 2.6 AddressSanitizer and Valgrind — runtime detection

**AddressSanitizer (ASan)** is compiled into the program (`-fsanitize=address`). It surrounds every
heap and stack allocation with poisoned **red-zones** and maintains **shadow memory** — one shadow byte
per eight application bytes — recording which addresses are currently valid. Every load and store is
rewritten to first consult the shadow; a single access into a red-zone is reported immediately with the
faulting instruction, the access size, and the allocation it ran past. ASan is precise and fast to
*report*, but costs memory and roughly an order-of-magnitude slowdown, and requires a rebuild. We also
enable **UBSan** (UndefinedBehaviorSanitizer) to catch signed-overflow and similar undefined behaviour.

**Valgrind Memcheck (v3.22.0)** needs no recompilation: it runs the *stock* binary under a dynamic
binary-translation engine that instruments every memory operation, tracking the addressability and
definedness of every byte. It catches the same class of errors on an unmodified binary, at a much
larger slowdown. It is the tool of choice when source or a sanitizer build is unavailable.

**Environment and versions.** Windows 11 host; all tools run in Docker image `jq-sec`
(`aflplusplus/aflplusplus` base) with: AFL++ 5.04a, clang 20.1.2 / scan-build, gcc 11, cppcheck 2.13.0,
Flawfinder 2.0.20, Semgrep 1.187.0, Valgrind 3.22.0, Radamsa 0.8a, zzuf 0.15, ESBMC 8.8.0. jq source is
cloned inside the image and built in several variants per release (`plain`, `asan`, `afl`, …) for
jq 1.5, 1.6, 1.7, 1.7.1 and 1.8.2.

# Chapter 3 — Case Study: CVE-2023-50246 Through Every Lens

## 3.1 The vulnerability

**Root cause — one missing byte.** When jq prints a JSON number it calls, in `src/jv.c`
(`jvp_literal_number_literal`):

```c
if (plit->literal_data == NULL) {
    int len = jvp_dec_number_ptr(n)->digits + 14;   /* jv.c:647 (jq 1.7) — the off-by-one */
    plit->literal_data = jv_mem_alloc(len);          /* jv.c:648 — allocates one byte too few */
    decNumberToString(pdec, plit->literal_data);     /* jv.c:653 — writes the NUL past the end */
}
```

The decNumber routine `decNumberToString` documents its own contract in `decNumber.c`:

```c
/*  string must be at least dn->digits+14 characters long             */
```

That is, the buffer must hold `digits+14` formatting characters **plus** the terminating NUL — a total
of `digits+15` bytes. jq read "digits+14 characters long" as the total allocation size and allocated
one byte too few. For a number whose textual form actually uses all 14 extra characters, the final NUL
written by `decToString` lands one byte past the end of the heap buffer. The offending write is the
very last statement of `decToString` in `decNumber.c`:

```c
  *c='\0';          // terminate the string (all paths)   <-- line 3764: 1-byte heap overflow
  return;
```

**The fix** (upstream commit `71c2ab5`, advisory GHSA-686w-5m7m-54vc) is literally one character:

```diff
- int len = jvp_dec_number_ptr(n)->digits + 14;
+ int len = jvp_dec_number_ptr(n)->digits + 15 /* 14 + NUL */;
```

This is the *same class* of defect as **CVE-2015-8863** eight years earlier, where jq also wrote a NUL
one byte past a jq-sized buffer, in the token parser. The off-by-one-on-a-terminator lesson had simply
moved to another function.

**Trigger — one number.** A single JSON number reproduces the bug:

```
echo '-10E-1000010001' | jq .
```

jq normalises this to the string `-1.0E-1000010000`, which is exactly `digits+15` bytes including the
NUL, overflowing the `digits+14` allocation by one byte. Analysing `decToString` shows three properties
must hold **together** in one literal that jq still parses, because each adds exactly one character to
the output and the allocation has no slack:

1. **negative** → a `-` sign is printed;
2. **at least two significant digits** → a `.` is forced into the output;
3. **an adjusted exponent ≤ −10⁹** → a ten-digit `E-…`, one digit longer than the nine-digit "normal"
   range.

These three conditions are the spine of the whole case study: each tool's success reduces to whether it
can *reach*, or *reason about*, a number with all three at once.
*(Evidence: `results/walkthrough/README.md`, `results/cve/poc/cve-2023-50246.json`.)*

## 3.2 Static analysis against the bug

**Flawfinder (lexical).** On jq 1.7, Flawfinder reports 100 hits
(`results/summary/static.csv`), **none** on the faulty length/allocation lines (`jv.c:647–648`) or at
the write site (`decNumber.c:3764`). Having no model of values, it cannot possibly relate `digits+14`
to the required
length. A 20-item random sample of its hits was triaged by hand: **20 of 20 were false positives** for
this threat model (`results/static/triage_sample.csv`).

**Clang Static Analyzer (path-sensitive).** On jq 1.7 it produces 105 reports. The revealing result is
a **near miss**: Clang SA *does* flag an "Out-of-bound access" inside the very function that overflows,
`decToString`, but at **line 3724** (the coefficient-layout loop) — not the actual terminator write at
**line 3764** (`results/static/jq-1.7/scan-build/…/report-bdb8d2.html`). It reasons about array
indexing within the function, yet it never connects the *caller's* `digits+14` allocation in `jv.c` to
the write in `decNumber.c`: the fatal fact lives in the gap between the two files. Across all releases
and all static tools, no finding landed on the true cause or crash line
(`results/cve/static_sites.csv`).

**Takeaway.** Static analysis is cheap and input-free, but both tools missed the real bug — the lexical
one has no values at all, and even the path-sensitive one did not carry the size relationship across the
function boundary. Static analysis is strongest at *local* sinks and weakest exactly where this bug
lives: an inter-procedural arithmetic off-by-one.

## 3.3 Verification with ESBMC

We built a harness, `harness/esbmc/dectostring_50246.c`, that does **not** re-implement anything: it
`#include`s jq 1.7's real `decNumber.c` verbatim and only plays the role of jq's caller. It constructs a
non-deterministic `decNumber` — every sign, coefficient, digit count up to a bound, and every exponent
the jq parser can produce — allocates `digits + SLACK` bytes, and calls `decNumberToString`; ESBMC then
bounds-checks every write inside the library. Its core:

```c
int digits = nondet_int(), exponent = nondet_int();
__ESBMC_assume(digits >= 1 && digits <= MAXDIGITS);
__ESBMC_assume(exponent >= ETINY && exponent <= EMAX - (digits - 1));
/* ... fill the coefficient units non-deterministically ... */
char *literal_data = malloc(digits + SLACK);        /* SLACK = 14 (jq 1.7) or 15 (jq 1.7.1) */
decNumberToString(&d.n, literal_data);              /* every write inside is bounds-checked  */
```

The results (`results/esbmc/cve-2023-50246/summary.csv`):

| Check | Buffer | Restriction | Verdict |
|---|:-:|---|---|
| jq 1.7 | digits+14 | none | **FAILED** at `decNumber.c:3764` |
| jq 1.7.1 | digits+15 | none | SUCCESSFUL |
| condition 3 necessary | digits+14 | exponent ≤ 9 digits | SUCCESSFUL |
| condition 1 necessary | digits+14 | non-negative only | SUCCESSFUL |
| condition 2 necessary | digits+14 | one-digit coefficient | SUCCESSFUL |
| tightness (×3) | digits+13 | each restriction above | FAILED |

Three facts, all machine-checked:

1. **The bug is real and the fix is correct.** digits+14 fails; digits+15 verifies — with unwinding
   assertions enabled, so "SUCCESSFUL" means *no overflow exists up to the bound*, not "not yet found".
2. **ESBMC synthesised its own trigger.** The counterexample it returned, `-32E-1004011106`, is a
   *different* number from the public PoC. Replayed on `jq-1.7-asan` it crashes in `decToString`; on
   `jq-1.7.1` it is clean (`results/esbmc/cve-2023-50246/replay.txt`). The solver produced a crashing
   input from the code alone.
3. **The three conditions are jointly necessary and the bound is off by exactly one.** Removing any one
   condition makes digits+14 safe; shrinking the buffer to digits+13 makes it fail even under each
   restriction. This is the formal counterpart of the hand analysis in §3.1.

Each check solved in seconds to a few minutes (1.6 s to 263 s as the digit bound grows from 1 to 39).
The cost is that ESBMC verifies one function with a hand-written caller, not the whole program.
*Reproduce: `docker exec jqsec bash /work/scripts/run_esbmc_50246.sh`.*

## 3.4 Fuzzing: AFL++ versus Radamsa

**The contest.** Same jq 1.7 ASan build, same `jq . FILE` target, same seeds, 1800 s × 3 runs each
(`results/fuzz_fair/summary.csv`):

| Fuzzer | Runs that found CVE-2023-50246 | First crash |
|---|:-:|---|
| AFL++ (all seeds) | **0 / 3** | — |
| AFL++ (without the big-number seed) | 0 / 3 | — |
| **Radamsa** | **3 / 3** (7 crashes total) | 106 s, 522 s, 834 s |
| zzuf | 0 / 3 | — |

The black-box tool won, decisively and repeatably. All seven Radamsa crashes are the genuine
`heap-buffer-overflow WRITE` in `decToString`; a representative crashing input is
`[-38807132618692447880591162030710462727E-1000295883, …]` — a mutation of the seed's `…E-999999999`
into a ten-digit negative exponent.

**Why the black-box tool won** (`results/walkthrough/funnel.csv`). We counted, over every input each
fuzzer generated, how many contained a literal meeting each trigger condition (AFL rows count its
*kept* corpus; Radamsa/zzuf rows count *every* executed input):

| Fuzzer | 10-digit exponent | All three conditions at once |
|---|:-:|:-:|
| Radamsa (per run) | ~100 | 1 – 9 → crash |
| AFL++ (kept corpus) | 2 – 4 | **0** |
| zzuf (per run) | **0** / ~62 000 | 0 |

- **zzuf** produced *zero* valid ten-digit exponents out of ~62 000 inputs: blind bit-flipping almost
  never builds a long exponent that still parses as a number.
- **AFL++** reached ten-digit exponents and negatives, but essentially never both in the same literal.
  Strikingly, four of its kept inputs (e.g. `0.0001000E-999999999`) crash the instant a single `-` is
  prepended to the literal (`results/walkthrough/afl_one_byte_away.csv`). Grey-box guidance got AFL++ to
  *one byte-insertion* away from the CVE — its byte-level havoc never inserted that byte in a way that
  kept the number valid.
- **Radamsa** is number-aware: it grows the seed's `E-999999999` into `E-1000295883` while keeping the
  literal parseable, so it reaches "negative + multi-digit + ten-digit-exponent" repeatedly.

**It is not the coverage feedback** (`results/walkthrough/showmap.csv`). `afl-showmap` shows the
crashing `-10E-1000010001` lights up 968 edge tuples while the near-misses sit at 1019–1026: once the
path is reached, the instrumentation sees it clearly. The bottleneck was *reaching* the trigger by byte
mutation, not recognising it. The decisive factor for this bug was the **mutation operator's awareness
of number structure**, not the presence of coverage feedback.

**Takeaway.** "Grey-box beats black-box" is folklore, not a law. When the trigger is a rare, structured
token, a structure-aware black-box mutator can beat a coverage-guided byte mutator. (Honest caveat: the
seed `bignum.json` already held a nine-digit-exponent near-miss; that is why we also ran AFL++ *without*
it — still 0/3.) *Reproduce: `scripts/fair_compare.sh C 1800 3`, then `funnel_50246.py`,
`showmap_50246.sh`.*

## 3.5 Runtime detection: ASan and Valgrind

Neither tool *finds* the bug on its own; both turn a triggering input into a precise, located report.

**AddressSanitizer** on `-10E-1000010001` (`results/cve/logs/CVE-2023-50246-jq-1.7.log`):

```
==ERROR: AddressSanitizer: heap-buffer-overflow ... WRITE of size 1
    #0 decToString                 decNumber.c:3764
    #2 jvp_literal_number_literal   jv.c:653
0x... is located 0 bytes after 16-byte region
allocated by: jv_mem_alloc  jv.c:648
```

That single report contains the whole story of §3.1: a one-byte write, zero bytes past a 16-byte block,
allocated at `jv.c:648` and written at `decNumber.c:3764`.

**Valgrind Memcheck**, on the **plain** (non-instrumented) jq 1.7 build, independently reports the same
defect without any recompilation (`results/fuzz/valgrind_50246/`):

```
Invalid write of size 1
   at decToString (decNumber.c:3764)
 Address ... is 0 bytes after a block of size 16 alloc'd by jv_mem_alloc (jv_alloc.c:141)
```

ASan needs source and a rebuild but is fast and exact; Valgrind works on any binary but is far slower.
Both confirm and locate — neither explores.

# Chapter 4 — Experimental Comparison

The case study shows *what* each tool does with one bug; this chapter gives the measured numbers and
checks that the conclusions generalise.

## 4.1 Static analysis: volume and false positives

Warning counts per release (`results/summary/static.csv`):

| Release | LoC | cppcheck | Clang SA | Flawfinder | Semgrep |
|---|--:|--:|--:|--:|--:|
| jq-1.5 | 13 931 | 13 | 57 | 79 | 0 |
| jq-1.6 | 14 579 | 12 | 69 | 90 | 0 |
| jq-1.7 | 16 764 | 12 | 105 | 100 | 0 |
| jq-1.7.1 | 16 736 | 11 | 98 | 95 | 0 |
| jq-1.8.2 | 17 623 | 9 | 104 | 99 | 0 |

The counts grow with the codebase but say nothing about *quality*: a hand triage of a 20-item Flawfinder
sample found 20/20 false positives for memory-safety, and none of the tools flagged the CVE site (§3.2).
Volume is not effectiveness.

## 4.2 Controlled fuzzer comparison

`fair_compare.sh` varies exactly one factor per batch, fixes the RNG seed and a 1 s timeout, and repeats
three times (`results/fuzz_fair/summary.csv`).

**Throughput, grey-box vs black-box (batch A).** On the identical binary and JSON target:

| Fuzzer | execs/s (mean of 3) | Line coverage |
|---|--:|--:|
| AFL++ | 61 | 38.1 % |
| zzuf | 40 | 37.8 % |
| Radamsa | 34 | 37.9 % |
| (seeds only) | — | 36.8 % |

Grey-box runs only ~1.5–1.8× more executions, and all three reach the same ~38 % line coverage on the
JSON target — barely above the seeds. (An early draft of this project claimed a 290× gap; the controlled
run refutes it.)

**Sanitizer cost (batch B).** The same AFL++ campaign with ASan+UBSan vs without is **typically ~22×
slower**: the per-run ratios are 22×, 5×, 22×, so the representative (median) cost is ~22×. The middle
run's 5× is an outlier — its *no-sanitizer* process was unusually slow under load (394 vs ~1 900
execs/s), which also drags the three-run mean down to ~17×. We report all three ratios honestly; the
instrumentation cost that makes §3.5 possible is best read as ~22×.

## 4.3 Seeded-bug detection matrix

We injected four independent defects into jq 1.8.2 and asked each tool whether it flags the **exact**
injected line (static, within ±4 lines) or crashes on its trigger (ASan)
(`results/injection/static_scored.csv`, `matrix.csv`):

| Bug | Class | cppcheck | Flawfinder | Clang SA | ASan |
|---|---|:-:|:-:|:-:|:-:|
| bug1 | CWE-121 stack overflow (`strcpy`) | ✗ | ✔ | ✔ | ✔ |
| bug2 | CWE-193 off-by-one heap overflow | ✗ | ✗ | ✗ | ✔ |
| bug3 | CWE-787 unbounded `sprintf` | ✔ | ✔ | ✔ | ✔ |
| bug4 | CWE-416 use-after-free | ✗ | ✔ | ✔ | ✔ |

The pattern mirrors the CVE exactly. The three bugs with a *blatant local sink* are caught by the static
tools, but **bug2, an off-by-one heap overflow — the same class as CVE-2023-50246 and CVE-2015-8863 — is
missed by every static tool; only the dynamic sanitizer catches it.** Static analysis handles obvious
sinks but not arithmetic off-by-ones; dynamic detection catches the memory error regardless of class,
but only once an input reaches it.

## 4.4 CVE reproduction across releases

Six public jq CVEs were replayed against each release built with ASan+UBSan
(`results/cve/matrix.csv`); all six reproduce on the affected versions:

| CVE | Crash site | 1.5 | 1.6 | 1.7 | 1.7.1 | 1.8.2 |
|---|---|:-:|:-:|:-:|:-:|:-:|
| CVE-2015-8863 | `check_literal` jv_parse.c | ● | · | · | · | · |
| CVE-2016-4074 | `jv_dump_term` jv_print.c | ● | · | · | · | · |
| CVE-2023-50246 | `decToString` decNumber.c | ∅ | ∅ | ● | · | · |
| CVE-2023-50268 | `decNumberCopy` decNumber.c | ∅ | ∅ | ● | · | · |
| CVE-2024-53427 | `decNumberCopy` decNumber.c | ∅ | ∅ | ● | ● | · |
| CVE-2024-23337 | `jvp_array_write` jv.c | ● | ● | ● | ● | · |

(● = reproduced, · = patched, ∅ = vulnerable code not yet present — the decNumber CVEs cannot exist
before jq 1.7 added the library, which is distinct from "patched".) CVE-2024-23337 is the only row
reaching back to jq 1.5: it is a signed-integer overflow in `jvp_array_write` triggered by assigning an
array index of 2 147 483 647 (INT_MAX), present since jq 1.0 and fixed only after 1.7.1. We confirmed
its affected range (≤ 1.7.1) and crash site against the public advisory; it is an integer-overflow crash
(a denial-of-service of low/disputed severity — Debian records "crash in CLI tool, no security impact"),
which is why UBSan, not a memory sanitizer, is what flags it. A measured study of CVE-2023-50268
and CVE-2024-53427 shows they share one root cause: the NaN-payload overflow threshold moves from ≥4
digits (1.7) to ≥10 (1.7.1, buffer widened by one unit) to rejected-at-parse (1.8.2)
(`results/cve/nan_threshold.csv`) — i.e. the 1.7.1 fix only raised the threshold.

## 4.5 Central comparison and discussion

What each tool did with CVE-2023-50246 (`results/walkthrough/tool_matrix.csv`):

| Technique | Tool | Found it? | Setup | Speed | One-line verdict |
|---|---|:-:|---|---|---|
| static | Flawfinder | ✗ | trivial | instant | no values → blind to size bugs |
| static | cppcheck | ✗ | trivial | fast | same |
| static | Clang SA | ~ | moderate | minutes | path-sensitive; near miss, wrong line |
| verification | ESBMC | ✓ | high | sec–min | proves it; own counterexample; one function |
| fuzzing | AFL++ (grey) | ✗ | moderate | fast | one byte away; byte havoc never got there |
| fuzzing | Radamsa (black) | ✓ | low | fast | number-aware mutation reached the trigger |
| fuzzing | zzuf (black) | ✗ | low | fast | bit-flips never built a valid long exponent |
| runtime | ASan | ✓ | rebuild | ~22× slow | exact located report; confirms, not explores |
| runtime | Valgrind | ✓ | none | very slow | same, on the stock binary |

**Discussion.** The results support five conclusions. (1) *No single tool suffices* — the only
techniques that caught this bug end-to-end were a structure-aware fuzzer plus a sanitizer, or a model
checker aimed at the right function. (2) *Static analysis is blind to inter-procedural size arithmetic*
— confirmed independently by injected bug2. (3) *Grey-box is not automatically better than black-box* —
a structure-aware mutator beat a coverage-guided one 3/3 vs 0/6, while coverage feedback was not the
bottleneck. (4) *Verification is a scalpel* — ESBMC settled the bug, the fix, and the necessity of each
trigger condition, but only on one isolated function. (5) *Sanitizers confirm, they do not discover* —
yet they caught every injected memory bug regardless of class, making them the indispensable back-end to
any fuzzer.

# Conclusion

This project analysed the jq JSON processor with eight static and dynamic security tools and compared
them, not through a broad table of numbers, but by following one real vulnerability —
CVE-2023-50246, a one-byte heap overflow caused by allocating `digits+14` instead of `digits+15` bytes
for a formatted decimal — through every technique. The study met the requirements of the assignment: at
least three tools were exercised (eight in depth, plus cppcheck and Semgrep for the quantitative
comparison), their strengths and weaknesses were compared on a
concrete bug and on controlled experiments, six known CVEs were reproduced across five releases, four
bugs were injected to build a detection matrix, and tool settings and seeds were varied in repeated runs.

The central finding is that the four techniques are complementary rather than competing. Lexical static
analysis is an instant first pass but blind to computed sizes; path-sensitive analysis is far stronger
yet still missed an off-by-one spanning two files; bounded model checking proved the defect and its fix
exhaustively but only on a single function; fuzzing found the bug by producing inputs, where — against
the common assumption — a structure-aware black-box mutator (Radamsa) beat a coverage-guided grey-box
one (AFL++) because the trigger was a rare structured number; and sanitizers discovered nothing by
themselves but turned a triggering input into an exact, located diagnosis and caught every injected
memory bug. For a C program with a complex input format we therefore recommend layering the tools: a
structure-aware corpus and mutator to *reach* bugs, a sanitizer to *detect and locate* them, and a model
checker aimed at the few hot, self-contained routines to *prove* them fixed.

Equally important was the methodological discipline the project demanded. Several conclusions from our
own first draft — a "290× grey-box advantage", a "6× sanitizer cost", "CVE-2023-50246 has no
reproducer" — did not survive controlled, repeated measurement and were corrected; every number in this
report is tied to a file in `results/` and a reproduction command. Through the work the group gained
practical experience in reading and auditing a real C codebase, writing fuzzing harnesses and a bounded
model-checking model, operating a containerised analysis environment, triaging tool output for false
positives, and reporting security results honestly.

The main limitation is scope: the in-depth analysis centres on one bug and one subsystem (number
formatting via decNumber). ESBMC was applied only to isolated functions, and the fuzzing budget (tens of
minutes per campaign) is short by industrial standards. Natural extensions are longer coverage-guided
campaigns with a filter-language dictionary, structural (grammar-aware) fuzzing of the filter language,
and applying bounded model checking to further self-contained routines in the parser and printer.

# References

1. jq — command-line JSON processor. Source repository: https://github.com/jqlang/jq
2. GHSA-686w-5m7m-54vc — jq heap buffer overflow in `decNumberToString` (CVE-2023-50246); upstream fix
   commit `71c2ab5`. https://github.com/jqlang/jq/security/advisories/GHSA-686w-5m7m-54vc
3. IBM decNumber / General Decimal Arithmetic library documentation (`src/decNumber/` in the jq tree).
4. AFL++ — M. Fioraldi, D. Maier, H. Eißfeldt, M. Heuse. *AFL++: Combining Incremental Steps of Fuzzing
   Research.* USENIX WOOT 2020. https://github.com/AFLplusplus/AFLplusplus
5. Radamsa — a general-purpose black-box fuzzer. https://gitlab.com/akihe/radamsa
6. ESBMC — Efficient SMT-Based Context-Bounded Model Checker. https://github.com/esbmc/esbmc
7. AddressSanitizer — K. Serebryany et al. *AddressSanitizer: A Fast Address Sanity Checker.* USENIX ATC
   2012. https://clang.llvm.org/docs/AddressSanitizer.html
8. Valgrind / Memcheck — N. Nethercote, J. Seward. *Valgrind: A Framework for Heavyweight Dynamic Binary
   Instrumentation.* PLDI 2007. https://valgrind.org
9. Clang Static Analyzer. https://clang-analyzer.llvm.org
10. Flawfinder — D. A. Wheeler. https://dwheeler.com/flawfinder/
11. Common Weakness Enumeration (CWE), MITRE. https://cwe.mitre.org
