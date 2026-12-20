#!/usr/bin/env python3
"""Is a saved "hang" a real non-termination, or only an input that was slow under ASan + load?

Replays every hang/timeout artifact one at a time, on an otherwise idle machine:
  AFL++ / black-box -> the uninstrumented PLAIN build of the same release, 3 GB address-space cap
                       (so a generator that accumulates output cannot take the machine down)
  libFuzzer         -> the same (ASan) harness binary, because the input encoding is harness-specific
Output: results/fuzz/hang_replay.csv

usage (inside the container): hang_replay.py [timeout_s=30]
"""
import csv, os, pathlib, re, resource, shutil, subprocess, sys, time

T = int(sys.argv[1]) if len(sys.argv) > 1 else 30
R = pathlib.Path("/work/results")
INP = "/tmp/hr_input.json"; shutil.copy("/work/seeds/input.json", INP)
CAP = 3000 * 2**20

def run(cmd, cap):
    pre = (lambda: resource.setrlimit(resource.RLIMIT_AS, (CAP, CAP))) if cap else None
    t0 = time.time()
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, preexec_fn=pre,
                         env={**os.environ, "ASAN_OPTIONS": "detect_leaks=0"})
    try:
        err = p.communicate(timeout=T)[1].decode(errors="replace"); rc = p.returncode
    except subprocess.TimeoutExpired:
        p.kill(); p.communicate(); err, rc = "", "timeout"
    dt = time.time() - t0
    if rc == "timeout": v = f"still running after {T}s"
    elif "cannot allocate memory" in err or "out-of-memory" in err: v = "memory exhausted"
    elif rc < 0 or "ERROR: AddressSanitizer" in err: v = "crash"
    else: v = "terminates"
    return rc, round(dt, 2), v

rows = []
dirs = sorted((R / "fuzz").glob("*/")) + sorted((R / "fuzz_fair").glob("*/"))
for d in dirs:
    cf = d / "cmd.txt"
    if not cf.exists(): continue
    cmd = cf.read_text()
    files = sorted((d / "hangs").glob("id*")) + sorted((d / "artifacts").glob("timeout-*"))
    for f in files:
        if f.parent.name == "artifacts":
            h = re.search(r"/build/\S+-libfuzzer/jq_fuzz_\w+", cmd)[0]
            on, argv, cap = h[len("/build/"):], [h, "-rss_limit_mb=3000", f"-timeout={T+5}", str(f)], False
        else:
            ver = re.findall(r"/build/(jq-[0-9.]+)-", cmd)[-1]
            on, cap = f"{ver}-plain", True
            jq = f"/build/{ver}-plain/jq"
            flt = "mode=filter" in cmd or " -f @@" in cmd
            argv = [jq, "-f", str(f), INP] if flt else [jq, ".", str(f)]
        rc, s, v = run(argv, cap)
        ex = "".join(chr(b) if 32 <= b < 127 else "." for b in f.read_bytes()[:70])
        rows.append([d.name, f.name, f.stat().st_size, on, rc, s, v, ex])
        print(*rows[-1][:1], *rows[-1][2:], sep=" | ", flush=True)
with open(R / "fuzz" / "hang_replay.csv", "w", newline="\n") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["campaign", "file", "bytes", "replayed_on", "exit", "seconds", "verdict", "input_excerpt"])
    w.writerows(rows)
