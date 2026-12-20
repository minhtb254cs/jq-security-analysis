#!/usr/bin/env bash
# Seeded-bug experiment: for each injected bug, measure which analysers detect it.
#   static : cppcheck, flawfinder, clang static analyzer (scan-build) on the patched file
#   dynamic: ASan/UBSan build + the bug's trigger input (and a short AFL++ run)
# Output -> results/injection/{matrix.csv, <bug>/...}
set -u
R=/work/results/injection; mkdir -p "$R"
# injection.sh records only the facts it alone knows: the bug metadata and the dynamic (ASan)
# verdict it actually ran. The static detection verdicts (and the final matrix.csv) are computed
# line-accurately by scripts/injection_score.py at the end, so the matrix can never again disagree
# with static_scored.csv (both come from one scorer).
echo "bug,cwe,desc,file,func,asan_dynamic" > "$R/meta.csv"
declare -A TRIG
# trigger command templates ($J = buggy jq binary)
TRIG[bug1]='echo "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"" | "$J" .'
TRIG[bug2]='python3 -c "print(\"[\"+\"0\"*256+\"]\")" | "$J" .'
TRIG[bug3]='printf "\"\xf0\x9f\x98\x80\"" | "$J" -a .'
TRIG[bug4]='"$J" -n "1/3"'

for bug in bug1 bug2 bug3 bug4; do
  echo "===== $bug ====="
  D=/build/inj-$bug; BR=$R/$bug; rm -rf "$D" "$BR"; mkdir -p "$BR"
  git -C /src/jq-git archive jq-1.8.2 | tar -x -C "$D" 2>/dev/null || { mkdir -p "$D"; git -C /src/jq-git archive jq-1.8.2 | tar -x -C "$D"; }
  meta=$(python3 -I /work/harness/inject_bugs.py "$bug" "$D") || { echo "patch failed"; continue; }
  cwe=$(echo "$meta" | grep -oE "CWE-[0-9]+")
  file=$(echo "$meta" | grep -oE "src/[a-z_]+\.c")
  func=$(echo "$meta" | sed -E "s/.*'([a-z_]+)'\)/\1/")
  desc=$(echo "$meta" | sed -E "s/.*, '(.*)', 'src.*/\1/")

  # ---- static tools on the PATCHED source file ----
  # Raw output only -- injection_score.py decides "detected" by proximity to the injected line.
  cppcheck --enable=warning,portability --inconclusive --std=c99 -I "$D/src" -I "$D" \
           --xml "$D/$file" 2> "$BR/cppcheck.txt" >/dev/null
  flawfinder --minlevel=1 "$D/$file" > "$BR/flawfinder.txt" 2>/dev/null
  # Clang Static Analyzer on just the patched file (fast; full-project scan-build re-analyses
  # the huge decNumber.c every time). Text output, located bug reports.
  ( cd "$D" && autoreconf -fi >/dev/null 2>&1 && ./configure --disable-docs --disable-maintainer-mode --with-oniguruma=yes >/dev/null 2>&1 && make src/builtin.inc >/dev/null 2>&1 )
  clang --analyze -Xclang -analyzer-output=text \
        -Xclang -analyzer-checker=core,security,unix,alpha.security \
        -I"$D/src" -I"$D" -I"$D/vendor" "$D/$file" > "$BR/clang_sa.txt" 2>&1

  # ---- dynamic: ASan build + trigger ----
  # -U_FORTIFY_SOURCE so the strcpy/sprintf overflow is reported by ASan (precise CWE trace)
  # rather than glibc's coarse "*** buffer overflow detected ***" fortify abort.
  # Must RE-RUN ./configure under the ASan env so the generated Makefile embeds the sanitizer
  # flags (the clang-SA step above configured without them); setting CFLAGS for `make` alone
  # would leave a non-instrumented binary.
  ( cd "$D"; make clean >/dev/null 2>&1
    export CC=clang CFLAGS="-O1 -g -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined"
    ./configure --disable-docs --disable-maintainer-mode --with-oniguruma=yes >/dev/null 2>&1
    make src/builtin.inc >/dev/null 2>&1; make -j4 jq >/dev/null 2>&1 )
  nm "$D/.libs/jq" 2>/dev/null | grep -q asan || echo "WARN: $bug binary not ASan-instrumented" >&2
  J="$D/jq"; export ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
  eval "${TRIG[$bug]}" >/dev/null 2>"$BR/asan.txt"; rc=$?
  if grep -qE "AddressSanitizer|runtime error|buffer overflow detected|stack smashing" "$BR/asan.txt" || [ $rc -ge 128 ] || [ $rc -eq 134 ]; then as=YES; else as=no; fi
  grep -m1 -E "AddressSanitizer: [a-z-]+|runtime error:[^,]*|buffer overflow detected" "$BR/asan.txt" | sed 's/,/;/g' | head -c140 > "$BR/asan_summary.txt"

  echo "$bug,$cwe,$desc,$file,$func,$cg,$ff,$cs,$as" | tee -a "$R/matrix.csv"
done
echo "=== injection experiment done ==="; cat "$R/matrix.csv"
