#!/usr/bin/env python3
"""Single source of truth for the seeded-bug detection matrix.

A static tool is credited with a bug ONLY if it reports a finding ON or NEAR the injected line
(within +/- WINDOW lines of the `INJECTED BUGn` marker) -- not merely for emitting some unrelated
warning elsewhere in the same file. The dynamic (ASan) verdict and the bug metadata are supplied by
injection.sh in results/injection/meta.csv (it is the step that actually builds and runs the binary).

Reuses the per-bug tool outputs already saved by injection.sh; does not rebuild anything.

Emits, consistently (so matrix.csv and static_scored.csv can never disagree again):
  results/injection/static_scored.csv  bug,injected_line,cppcheck,flawfinder,clang_sa
  results/injection/matrix.csv         bug,cwe,desc,file,func,cppcheck,flawfinder,clang_sa,asan_dynamic

usage: injection_score.py <results/injection dir> <build-root>
"""
import csv, sys, re, pathlib

WINDOW = 4
RES = pathlib.Path(sys.argv[1])
BUILD = pathlib.Path(sys.argv[2])
BUGFILE = {"bug1": "src/jv_print.c", "bug2": "src/jv_parse.c",
           "bug3": "src/jv_print.c", "bug4": "src/jv_print.c"}


def injected_line(bug):
    src = BUILD / f"inj-{bug}" / BUGFILE[bug]
    if not src.exists():
        return None
    for i, ln in enumerate(src.read_text(errors="ignore").splitlines(), 1):
        if f"INJECTED {bug.upper()}" in ln:
            return i
    return None


def lines_in(path):
    p = RES / path
    return p.read_text(errors="ignore") if p.exists() else ""


def near(text, target, pat_line_group):
    """True if any match of a 'line number' pattern falls within WINDOW of target."""
    if target is None:
        return False
    for m in re.finditer(pat_line_group, text):
        try:
            if abs(int(m.group(1)) - target) <= WINDOW:
                return True
        except (ValueError, IndexError):
            pass
    return False


yn = lambda b: "YES" if b else "no"


def main():
    meta = {r["bug"]: r for r in csv.DictReader(open(RES / "meta.csv"))}
    scored, matrix = [], []
    for bug in ["bug1", "bug2", "bug3", "bug4"]:
        L = injected_line(bug)
        cc = near(lines_in(f"{bug}/cppcheck.txt"), L, r'line="(\d+)"')          # cppcheck XML
        ff = near(lines_in(f"{bug}/flawfinder.txt"), L, r':(\d+):')             # path:LINE:
        cs = near(lines_in(f"{bug}/clang_sa.txt"), L, r':(\d+):\d+: warning')   # file:LINE:COL: warning
        scored.append({"bug": bug, "injected_line": L,
                       "cppcheck": yn(cc), "flawfinder": yn(ff), "clang_sa": yn(cs)})
        m = meta.get(bug, {})
        matrix.append({"bug": bug, "cwe": m.get("cwe", ""), "desc": m.get("desc", ""),
                       "file": m.get("file", ""), "func": m.get("func", ""),
                       "cppcheck": yn(cc), "flawfinder": yn(ff), "clang_sa": yn(cs),
                       "asan_dynamic": m.get("asan_dynamic", "")})
        print(f"{bug:5} line={str(L):>4}  cppcheck={yn(cc):3} flawfinder={yn(ff):3} "
              f"clang_sa={yn(cs):3} asan={m.get('asan_dynamic','?')}")

    for name, rows in (("static_scored.csv", scored), ("matrix.csv", matrix)):
        with open(RES / name, "w", newline="\n") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
            w.writeheader()
            w.writerows(rows)


main()
