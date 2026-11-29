#!/usr/bin/env bash
# Build one jq release in one instrumentation variant.
#   usage: build_jq.sh <git-tag> <variant>
#   variants:
#     plain     gcc -O2 -g                          (baseline, valgrind)
#     asan      clang ASan+UBSan -O1 -g             (crash triage, black-box fuzzing)
#     afl       afl-clang-fast + ASan + UBSan       (AFL++ grey-box fuzzing)
#     aflplain  afl-clang-fast, no sanitizers       (AFL++ speed comparison)
#     cmplog    afl-clang-fast + CMPLOG             (AFL++ input-to-state / redqueen)
#     cov       gcc --coverage                      (measure coverage of fuzzing corpora)
#     libfuzzer clang -fsanitize=fuzzer-no-link,address,undefined + jq's OSS-Fuzz harnesses
# Output: /build/<tag>-<variant>/jq  (and fuzz harness binaries for libfuzzer)
set -euo pipefail
TAG=$1; VARIANT=$2
SRC=/src/jq-git
OUT=/build/$TAG-$VARIANT
rm -rf "$OUT"; mkdir -p "$OUT"
git -C "$SRC" archive "$TAG" | tar -x -C "$OUT"
cd "$OUT"

CONF=(--disable-docs --disable-maintainer-mode --disable-shared --enable-static --with-oniguruma=yes --disable-valgrind)
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer"
case $VARIANT in
  plain)     export CC=gcc   CFLAGS="-O2 -g" ;;
  asan)      export CC=clang CFLAGS="-O1 -g $SAN" LDFLAGS="$SAN" ;;
  afl)       export CC=afl-clang-fast CFLAGS="-O2 -g" AFL_USE_ASAN=1 AFL_USE_UBSAN=1 ;;
  aflplain)  export CC=afl-clang-fast CFLAGS="-O2 -g" ;;
  cmplog)    export CC=afl-clang-fast CFLAGS="-O2 -g" AFL_LLVM_CMPLOG=1 ;;
  cov)       export CC=gcc   CFLAGS="-O0 -g --coverage" LDFLAGS="--coverage" ;;
  libfuzzer) export CC=clang CXX=clang++ CFLAGS="-O1 -g -fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer" ;;
  *) echo "unknown variant $VARIANT"; exit 1 ;;
esac

# old releases do not know every flag; drop unknown ones silently
# jq 1.5 interprets --with-oniguruma=yes as an install prefix
[ "$TAG" = jq-1.5 ] && CONF=(--disable-docs --disable-maintainer-mode --disable-shared --enable-static)
autoreconf -fi >/dev/null 2>&1 || autoreconf -fi
./configure "${CONF[@]}" >configure.log 2>&1 || { tail -30 configure.log; exit 1; }
# builtin.inc is generated and not ordered before builtin.c under -j
make src/builtin.inc >make.log 2>&1 || true
make -j"$(nproc)" jq >>make.log 2>&1 || { tail -40 make.log; exit 1; }

if [ "$VARIANT" = libfuzzer ]; then
  # jq >= 1.7 ships OSS-Fuzz harnesses in tests/jq_fuzz_*.c(pp)
  LIB=$(ls .libs/libjq.a 2>/dev/null || ls src/.libs/libjq.a)
  for h in tests/jq_fuzz_*.c tests/jq_fuzz_*.cpp; do
    [ -f "$h" ] || continue
    n=$(basename "${h%.*}")
    comp=clang; [[ $h == *.cpp ]] && comp=clang++
    $comp -O1 -g -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -Isrc -I. "$h" \
          -o "$n" "$LIB" -lonig -lm && echo "built $n"
  done
fi
ls -la "$OUT/jq" && "$OUT/jq" --version || true
