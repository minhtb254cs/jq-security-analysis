#!/usr/bin/env python3
"""Draw the reproducible sample of Flawfinder warnings that was triaged by hand.

Simple random sample (no stratification) of 20 of the jq-1.8.2 warnings, RNG seed 2026.
Verdicts come from reading the surrounding source and are stored below, keyed by file:line:name,
so re-running the script regenerates results/static/triage_sample.csv.

usage: triage_sample.py <results dir>
"""
import csv, pathlib, random, sys

R = pathlib.Path(sys.argv[1]) / "static"
VERDICT = {  # FP = no defect; DEFECT = real but not security relevant; VULN = vulnerability
 "src/util.c:115:getenv": ("FP", "Windows only; value goes into a dynamically sized string; the user controls their own environment"),
 "src/builtin.c:53:char": ("FP", "errbuf only written by jv_dump_string_trunc with sizeof(errbuf)"),
 "src/execute.c:772:char": ("FP", "errbuf only written by jv_dump_string_trunc with sizeof(errbuf)"),
 "src/inject_errors.c:40:fopen": ("FP", "test-only fopen wrapper used for error injection"),
 "src/jv.c:1189:memcpy": ("FP", "guarded by jvp_string_remaining_space(s) >= len"),
 "src/jv_print.c:109:MultiByteToWideChar": ("FP", "size query (NULL output buffer); Windows only"),
 "src/jv_print.c:212:char": ("FP", "64-byte buffer sized by JVP_DTOA_FMT_MAX_LEN, the documented maximum of jvp_dtoa_fmt"),
 "src/util.c:72:MultiByteToWideChar": ("FP", "size query (NULL output buffer); Windows only"),
 "src/util.c:76:MultiByteToWideChar": ("FP", "size query (NULL output buffer); Windows only"),
 "src/util.c:78:MultiByteToWideChar": ("FP", "alloca(sz + 2) is sized by the preceding query; mode is a program constant"),
 "src/builtin.c:498:strlen": ("FP", "jv strings are always NUL-terminated; comparison deliberately detects embedded NULs"),
 "src/builtin.c:596:strlen": ("FP", "walks a compile-time constant escape table"),
 "src/builtin.c:1898:strlen": ("FP", "result only sizes a buffer; strftime is bounded by max_size"),
 "src/compile.c:386:strlen": ("FP", "allocation is strlen + matchlen + 1, exactly what the two copies need"),
 "src/execute.c:1236:strlen": ("FP", "program text is NUL-terminated by the caller"),
 "src/jq_test.c:153:strlen": ("FP", "buf[strlen(buf)-1] would underflow on an empty buf, but skipline() has already left the loop when buf[0] is NUL"),
 "src/jq_test.c:159:strlen": ("FP", "buf is NUL-terminated by fgets; advance follows a successful strncmp of that length"),
 "src/jv_print.c:130:strlen": ("FP", "callers pass literals or NUL-terminated buffers"),
 "src/main.c:183:strlen": ("FP", "jv strings are always NUL-terminated; deliberately detects embedded NULs"),
 "src/util.c:1247:strlen": ("FP", "walks constant day/month name tables"),
}
rows = list(csv.DictReader(open(R / "jq-1.8.2" / "flawfinder.csv", newline="")))
random.seed(2026)
out = []
for i in sorted(random.sample(range(len(rows)), 20)):
    r = rows[i]
    v, why = VERDICT[f"{r['File']}:{r['Line']}:{r['Name']}"]
    out.append([i + 1, r["File"], r["Line"], r["Level"], r["Name"], v, why])
with open(R / "triage_sample.csv", "w", newline="\n") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["row", "file", "line", "level", "check", "verdict", "reason"]); w.writerows(out)
n = [o[5] for o in out]
print(f"population {len(rows)}, sample {len(out)}: FP {n.count('FP')}, DEFECT {n.count('DEFECT')}, VULN {n.count('VULN')}")
