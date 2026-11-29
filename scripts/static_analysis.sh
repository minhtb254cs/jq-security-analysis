#!/usr/bin/env bash
# Run the static analysers on one jq release.
#   usage: static_analysis.sh <git-tag>
# Results: /work/results/static/<tag>/{cppcheck.xml,scan-build/,flawfinder.csv,semgrep.json,timing.txt}
set -uo pipefail
TAG=$1
SRC=/src/jq-git
D=/build/static-$TAG
R=/work/results/static/$TAG
rm -rf "$D" "$R"; mkdir -p "$D" "$R"
git -C "$SRC" archive "$TAG" | tar -x -C "$D"
cd "$D"
# source dir differs between releases (1.5 keeps sources in the root)
S=src; [ -d src ] || S=.
# generated / vendored code is excluded so the numbers describe jq's own code
EXCL=(lexer.c parser.c)
FILES=$(ls $S/*.c | grep -v -e lexer.c -e parser.c)
echo "files analysed: $(echo "$FILES" | wc -l)" > "$R/timing.txt"
echo "loc: $(cat $FILES | wc -l)" >> "$R/timing.txt"

# 1) cppcheck --------------------------------------------------------------
t0=$(date +%s)
cppcheck --enable=warning,portability,performance --inconclusive --force --std=c99 \
         -I $S -I . --xml --xml-version=2 $FILES 2> "$R/cppcheck.xml" >/dev/null
echo "cppcheck $(( $(date +%s)-t0 ))s $(cppcheck --version)" >> "$R/timing.txt"

# 2) Clang Static Analyzer via scan-build ------------------------------------
autoreconf -fi >/dev/null 2>&1
t0=$(date +%s)
scan-build ./configure --disable-docs --disable-maintainer-mode $( [ $TAG = jq-1.5 ] || echo --with-oniguruma=yes ) >/dev/null 2>&1
make src/builtin.inc >/dev/null 2>&1
scan-build -o "$R/scan-build" --use-cc=clang -enable-checker security,nullability,unix,alpha.security.ArrayBoundV2 \
           make -j"$(nproc)" jq > "$R/scan-build.log" 2>&1
echo "scan-build $(( $(date +%s)-t0 ))s $(clang --version | head -1)" >> "$R/timing.txt"

# 3) Flawfinder (lexical) ---------------------------------------------------
t0=$(date +%s)
flawfinder --csv --minlevel=1 $FILES > "$R/flawfinder.csv" 2>/dev/null
echo "flawfinder $(( $(date +%s)-t0 ))s $(flawfinder --version)" >> "$R/timing.txt"

# 4) Semgrep (rule-based, community C ruleset) ------------------------------
t0=$(date +%s)
semgrep scan --config p/c --metrics=off --json --quiet $FILES > "$R/semgrep.json" 2>"$R/semgrep.err"
echo "semgrep $(( $(date +%s)-t0 ))s $(semgrep --version 2>/dev/null)" >> "$R/timing.txt"
cat "$R/timing.txt"
