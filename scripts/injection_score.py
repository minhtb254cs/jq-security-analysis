#!/usr/bin/env python3
"""Line-accurate scoring of the seeded-bug detection matrix.

A static tool only gets credit for a bug if it reports a finding ON or NEAR the injected line
(within +/- WINDOW lines) -- not merely for emitting some unrelated warning elsewhere in the
file. Reuses the per-bug outputs already saved by injection.sh (no rebuild).

usage: injection_score.py <results/injection dir> <build-root>
"""
import sys, re, pathlib

WINDOW = 4
RES = pathlib.Path(sys.argv[1])
BUILD = pathlib.Path(sys.argv[2])
BUGFILE = {"bug1":"src/jv_print.c","bug2":"src/jv_parse.c","bug3":"src/jv_print.c","bug4":"src/jv_print.c"}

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
    if target is None: return False
    for m in re.finditer(pat_line_group, text):
        try:
            if abs(int(m.group(1)) - target) <= WINDOW:
                return True
        except (ValueError, IndexError):
            pass
    return False

rows = []
for bug in ["bug1","bug2","bug3","bug4"]:
    L = injected_line(bug)
    # cppcheck.txt is XML <error ...><location ... line="N"/>
    cc = near(lines_in(f"{bug}/cppcheck.txt"), L, r'line="(\d+)"')
    # flawfinder.txt plain: "path:LINE:  [level] ..."
    ff = near(lines_in(f"{bug}/flawfinder.txt"), L, r':(\d+):')
    # clang_sa.txt text: "file:LINE:COL: warning:"
    cs = near(lines_in(f"{bug}/clang_sa.txt"), L, r':(\d+):\d+: warning')
    rows.append((bug, L, cc, ff, cs))

print(f"{'bug':5} {'line':>4}  cppcheck flawfinder clang_sa")
yn = lambda b: "YES" if b else "no"
out = ["bug,injected_line,cppcheck,flawfinder,clang_sa"]
for bug, L, cc, ff, cs in rows:
    print(f"{bug:5} {str(L):>4}  {yn(cc):8} {yn(ff):9} {yn(cs)}")
    out.append(f"{bug},{L},{yn(cc)},{yn(ff)},{yn(cs)}")
(RES / "static_scored.csv").write_text("\n".join(out) + "\n")
