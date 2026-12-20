# CVE-2023-50246 walkthrough — evidence index

Everything the focused presentation threads through one bug. Every claim below points to a file
in `results/`. Regenerate with the commands at the bottom.

## The bug (one line)
`src/jv.c` in jq 1.7, `jvp_literal_number_literal()`:

```c
int len = jvp_dec_number_ptr(n)->digits + 14;   // needs digits + 15 (14 + NUL)
plit->literal_data = jv_mem_alloc(len);
decNumberToString(pdec, plit->literal_data);     // writes the terminating NUL one byte past the end
```

`decNumberToString`'s own contract (decNumber.c:444) says the buffer "must be at least dn->digits+14
characters long" — i.e. 14 payload chars **plus** room for the NUL. jq read that as the total size.
Fix commit `71c2ab5` (GHSA-686w-5m7m-54vc): `digits + 15 /* 14 + NUL */`. Same bug *class* as
CVE-2015-8863 eight years earlier (a NUL written one past a jq-sized buffer).

## Trigger
One number is enough: `-10E-1000010001` (oss-fuzz #64574). Printed as `-1.0E-1000010000` =
`digits(=2) + 15` chars incl. NUL, but only `digits + 14` were allocated → 1-byte heap overflow.

Three conditions must hold together in one literal that jq still parses (`scripts/funnel_50246.py`):
1. **negative** — the `-` sign is printed;
2. **>= 2 significant digits** — forces a `.` into the output;
3. **adjusted exponent <= -10^9** — a 10-digit `E-...`, one character longer than the "normal" range.
Each adds exactly one character; together they are the +1 that overruns `digits + 14`.

## What each tool did — `tool_matrix.csv`
| technique | tool | found it? | one-line |
|---|---|:-:|---|
| static | Flawfinder / cppcheck / Semgrep | ✗ | nothing at jv.c:647 or decNumber.c:3764 |
| static | Clang SA | ~ | out-of-bounds in `decToString`, but line **3724**, not the 3764 NUL write |
| verification | **ESBMC** | ✓ | proves it on the real code; own counterexample `-32E-1004011106` |
| dynamic | AFL++ (grey-box) | ✗ | 0/6; corpus came one `-` insertion away (`afl_one_byte_away.csv`) |
| dynamic | **Radamsa** (black-box) | ✓ | 3/3, first crash 106 s (`replay_all3.csv`) |
| dynamic | zzuf (black-box) | ✗ | 0/3; bit-flips never made a valid 10-digit exponent |
| dynamic | ASan | ✓ | WRITE size 1, decNumber.c:3764 |
| dynamic | Valgrind | ✓ | Invalid write size 1 on the plain build, no recompile |

## ESBMC in depth — `../esbmc/cve-2023-50246/summary.csv`
Harness `harness/esbmc/dectostring_50246.c` includes the **real** `decNumber.c` verbatim and plays
jq's caller: a non-deterministic `decNumber` (every sign, coefficient, digit count, exponent the
parser can produce) printed into a `digits + SLACK` buffer, all writes bounds-checked.

| check | SLACK | restriction | verdict |
|---|:-:|---|---|
| jq 1.7 | 14 | none | **FAILED** @ decNumber.c:3764 |
| jq 1.7.1 | 15 | none | SUCCESSFUL |
| necessity of cond.3 | 14 | exponent <= 9 digits | SUCCESSFUL |
| necessity of cond.1 | 14 | non-negative only | SUCCESSFUL |
| necessity of cond.2 | 14 | one-digit coefficient | SUCCESSFUL |
| non-vacuity | 13 | each restriction above | FAILED (so +14 is *exactly* tight) |

The three "SUCCESSFUL under one restriction" + three "FAILED at 13" rows prove the three conditions
are jointly necessary and that `digits+14` is off by exactly one. Counterexample `-32E-1004011106`
replays on jq-1.7-asan (heap-buffer-overflow in decToString) and is clean on 1.7.1 (`replay.txt`).

## Why Radamsa won and AFL++ lost — `funnel.csv`, `afl_one_byte_away.csv`
Counts of generated inputs containing a literal that meets each condition (AFL rows = *kept* corpus;
Radamsa/zzuf rows = *every* executed input):

- **all three at once:** Radamsa 15 inputs (across the 3 runs) → crash; AFL++ 0; zzuf 0.
- AFL++ reached 10-digit exponents (`exp10` > 0) and negatives, but essentially never both in the
  same literal; 4 kept inputs (e.g. `0.0001000E-999999999`) crash the moment one `-` is prepended
  (`crashes_with_one_minus=1`) — grey-box was one byte-insertion away.
- zzuf (pure bit-flips) produced **0** valid 10-digit exponents out of ~62k inputs.
- Radamsa is number-aware: it grows `E-999999999` (already in `seeds/json/bignum.json`) into
  `E-1000295883` etc. while keeping the literal parseable.

Honest caveat: `bignum.json` already contained a 9-digit-exponent near-miss (it was written to test
big numbers, not planted for this CVE). Batch C therefore also ran AFL++ **without** bignum.json
(`C_afl_nobignum_*`) — still 0/3.

## Coverage angle — AFL showmap — `showmap.csv`
`afl-showmap` on jq-1.7-afl, edge tuples per input: the crashing `-10E-1000010001` exits non-zero
(the overflow) and lights up **968** tuples, while the three near-misses and the safe single-digit
case all run clean at **1019–1026** tuples. The negative 10-digit path reaches distinct edges in
`decToString`'s sign and exponent branches. Grey-box *can* see the path once it hits it — the
problem is reaching it by byte mutation, not recognizing it.

## Regenerate
```bash
D=docker exec jqsec                     # container 'jqsec', project at /work
# ESBMC (needs /build/jq-1.7-plain source tree)
$D bash /work/scripts/run_esbmc_50246.sh
# trigger-condition funnel + replays over the saved batch-C corpora in /fuzz
$D python3 /work/scripts/funnel_50246.py
# ASan + Valgrind confirmation
$D /build/jq-1.7-asan/jq . /work/results/cve/poc/cve-2023-50246.json
$D valgrind /build/jq-1.7-plain/jq . /work/results/cve/poc/cve-2023-50246.json
# edge-coverage of the crash path vs near-misses
$D bash /work/scripts/showmap_50246.sh
```
Batch C itself (the 1800 s × 3 fuzzing runs) comes from `scripts/fair_compare.sh C 1800 3`; its raw
corpora live in the container's `/fuzz/C_*`, which is why the funnel script reads from there.
