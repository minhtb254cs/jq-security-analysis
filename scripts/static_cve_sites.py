#!/usr/bin/env python3
"""Did any static tool report a finding at a known CVE site?

Criterion (same as injection_score.py): a finding counts if it lies within +/- WINDOW lines of a
site line, in the same file, in a release that ASan shows to be vulnerable. A site is either the
faulty statement changed by the upstream fix ("cause") or the jq/decNumber frame in which the
sanitizer fired ("crash", from results/cve/logs). Every hit is listed with its message so that
"right line, wrong reason" can be told apart from a real detection.

usage: static_cve_sites.py <results dir>     -> <results>/cve/static_sites.csv
"""
import csv, html, pathlib, re, sys
import xml.etree.ElementTree as ET

WINDOW = 4
R = pathlib.Path(sys.argv[1])
SITES = [  # cve, release, file, line, kind
    ("CVE-2015-8863",  "jq-1.5",   "jv_parse.c", 386, "cause"),   # tokenadd() growth check
    ("CVE-2015-8863",  "jq-1.5",   "jv_parse.c", 488, "crash"),   # NUL write in check_literal()
    ("CVE-2016-4074",  "jq-1.5",   "jv_print.c", 140, "crash"),   # jv_dump_term() entry
    ("CVE-2016-4074",  "jq-1.5",   "jv_print.c", 215, "cause"),   # recursion on array elements
    ("CVE-2016-4074",  "jq-1.5",   "jv_print.c", 287, "cause"),   # recursion on object values
    ("CVE-2023-50246", "jq-1.7",   "jv.c", 647, "cause"),         # digits + 14, no room for NUL
    ("CVE-2023-50246", "jq-1.7",   "decNumber.c", 3764, "crash"), # decToString()
    ("CVE-2023-50268", "jq-1.7",   "jv.c", 752, "cause"),         # decNumber res
    ("CVE-2023-50268", "jq-1.7",   "decNumber.c", 3375, "crash"), # decNumberCopy()
    ("CVE-2024-53427", "jq-1.7",   "jv.c", 752, "cause"),
    ("CVE-2024-53427", "jq-1.7.1", "jv.c", 745, "cause"),         # res.units[1], still too small
    ("CVE-2024-53427", "jq-1.7.1", "decNumber.c", 3375, "crash"),
    ("CVE-2024-23337", "jq-1.5",   "jv.c", 244, "crash"),         # i + 1 in jvp_array_write()
    ("CVE-2024-23337", "jq-1.6",   "jv.c", 245, "crash"),
    ("CVE-2024-23337", "jq-1.7",   "jv.c", 865, "crash"),
    ("CVE-2024-23337", "jq-1.7.1", "jv.c", 860, "crash"),
]

def findings(rel):
    d = R / "static" / rel
    with open(d / "flawfinder.csv", newline="", errors="ignore") as fh:
        for r in csv.DictReader(fh):
            yield "flawfinder", pathlib.Path(r["File"]).name, int(r["Line"]), r["Name"]
    for e in ET.parse(d / "cppcheck.xml").getroot().iter("error"):
        for loc in e.iter("location"):
            yield "cppcheck", pathlib.Path(loc.get("file")).name, int(loc.get("line")), e.get("id")
    for f in d.glob("scan-build/*/report-*.html"):
        s = f.read_text(errors="ignore")
        g = lambda k: (re.search(rf"<!-- {k} (.*?) -->", s) or [None, ""])[1]
        yield "clang_sa", pathlib.Path(g("BUGFILE")).name, int(g("BUGLINE")), html.unescape(g("BUGTYPE"))
    # Semgrep is omitted: it returned 0 results on every release

cache, out = {}, []
for cve, rel, file, line, kind in SITES:
    if rel not in cache:
        cache[rel] = list(findings(rel))
        assert {t for t, *_ in cache[rel]} >= {"flawfinder", "cppcheck", "clang_sa"}, rel
    row = {"cve": cve, "release": rel, "file": file, "line": line, "kind": kind}
    for tool in ("flawfinder", "cppcheck", "clang_sa"):
        row[tool] = "; ".join(f"{l}: {m}" for t, f, l, m in cache[rel]
                              if t == tool and f == file and abs(l - line) <= WINDOW) or "-"
    out.append(row)
with open(R / "cve" / "static_sites.csv", "w", newline="\n") as fh:
    w = csv.DictWriter(fh, out[0].keys(), lineterminator="\n"); w.writeheader(); w.writerows(out)
for r in out: print(*r.values(), sep=" | ")
