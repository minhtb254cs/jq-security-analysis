#!/usr/bin/env python3
"""Why did Radamsa reach CVE-2023-50246 and AFL++/zzuf did not?

The overflow needs three things in ONE number literal that jq still parses:
    neg    a minus sign                                   ('-' is printed)
    multi  at least two significant digits                ('.' is printed)
    exp10  an adjusted exponent of 10 digits, <= -10^9    (one character more than normal)

This script reads every input generated in batch C of fair_compare.sh (/fuzz/C_*/queue) and
counts how many inputs contain a literal fulfilling each condition, and all of them at once.

Basis of the counts: Radamsa/zzuf directories hold EVERY executed input; an AFL++ queue holds only
the inputs AFL++ chose to keep (new coverage), so its row describes the corpus AFL++ mutates
from, not everything it executed.

Two follow-up checks on jq-1.7-asan:
  * every input that fulfils all three conditions is replayed: the ones that do not crash are
    malformed JSON (jq exits 5 before it prints the number);
  * every kept AFL++ input with a 10-digit exponent is replayed with ONE '-' inserted in front of
    that literal: a crash means AFL++ was a single one-byte insertion away from the CVE.

Output -> results/walkthrough/{funnel,replay_all3,afl_one_byte_away}.csv
"""
import csv, glob, os, re, subprocess

RES = "/work/results/walkthrough"
JQ = "/build/jq-1.7-asan/jq"
NUM = re.compile(rb"(-?)(\d+(?:\.\d*)?|\.\d+)[eE]([+-]?\d{1,30})(?![\w.+-])")
ETINY = -999999999 - (147483648 - 1)          # smallest exponent decNumber keeps in jq 1.7


def conditions(sign, mantissa, exponent):
    intpart, _, frac = mantissa.partition(b".")
    digits = (intpart + frac).lstrip(b"0")
    n = max(len(digits), 1)
    exp = int(exponent) - len(frac)
    adjusted = exp + n - 1
    # decNumber turns numbers far below the range into (rounded) subnormals at ETINY or zero
    return sign == b"-", n >= 2, adjusted <= -10**9 and exp >= ETINY


def scan(data):
    seen = dict.fromkeys(("exp_literal", "neg", "multi", "exp10", "neg_exp10", "all3"), False)
    for m in NUM.finditer(data):
        neg, multi, exp10 = conditions(*m.groups())
        seen["exp_literal"] = True
        seen["neg"] |= neg
        seen["multi"] |= multi
        seen["exp10"] |= exp10
        seen["neg_exp10"] |= neg and exp10
        seen["all3"] |= neg and multi and exp10
    return seen


def crashes(path):
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:allocator_may_return_null=1")
    p = subprocess.run([JQ, ".", path], capture_output=True, env=env)
    return p.returncode, (b"heap-buffer-overflow" in p.stderr and b"in decToString" in p.stderr)


def write(name, rows):
    with open(f"{RES}/{name}", "w", newline="\n") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def main():
    os.makedirs(RES, exist_ok=True)
    groups = [("seeds", "/work/seeds/json", "all seeds")]
    for d in sorted(glob.glob("/fuzz/C_*")):
        afl = os.path.isdir(d + "/default/queue")
        groups.append((os.path.basename(d), d + ("/default/queue" if afl else "/queue"),
                       "kept corpus" if afl else "every input"))

    funnel, all3, away = [], [], []
    for name, directory, basis in groups:
        total = 0
        acc = {}
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            if not entry.is_file():
                continue
            total += 1
            data = open(entry.path, "rb").read()
            seen = scan(data)
            for k, v in seen.items():
                acc[k] = acc.get(k, 0) + v

            # follow-up 1: replay every input that meets all three conditions
            if seen["all3"]:
                rc, boom = crashes(entry.path)
                all3.append({"run": name, "input": entry.name[:48], "exit": rc,
                             "crashes_decToString": int(boom)})

            # follow-up 2: AFL++ kept corpus only -- insert one '-' before a 10-digit-exp literal
            if name.startswith("C_afl") and seen["exp10"]:
                lits = [m.group() for m in NUM.finditer(data) if conditions(*m.groups())[2]]
                plain_rc, plain_boom = crashes(entry.path)
                neg = data.replace(lits[0], b"-" + lits[0], 1)
                with open(f"{RES}/_tmp.json", "wb") as f:
                    f.write(neg)
                neg_rc, neg_boom = crashes(f"{RES}/_tmp.json")
                away.append({"run": name, "input": entry.name[:48],
                             "literal": lits[0].decode()[:48],
                             "plain_crashes": int(plain_boom),
                             "crashes_with_one_minus": int(neg_boom)})

        funnel.append({"run": name, "basis": basis, "inputs": total, **acc})
        print(funnel[-1])

    if os.path.exists(f"{RES}/_tmp.json"):
        os.remove(f"{RES}/_tmp.json")
    write("funnel.csv", funnel)
    if all3:
        write("replay_all3.csv", all3)
    if away:
        write("afl_one_byte_away.csv", away)
    print(f"all3 replays: {len(all3)}  |  afl one-byte-away rows: {len(away)}")


main()
