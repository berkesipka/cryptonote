#!/bin/bash
# Builds and runs tests/UnitTests/KeyImageSubgroup.cpp standalone (crypto lib + bundled gtest only;
# no Boost / full CMake build needed). Usage: tests/KeyImageSubgroup/run_standalone.sh [builddir]
set -e
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$(mktemp -d)}"
mkdir -p "$OUT"
GT="$ROOT/external/gtest"
CFLAGS="-O2 -I$ROOT/src -I$ROOT/include"
for f in crypto-ops crypto-ops-data hash keccak random hash-extra-blake hash-extra-groestl hash-extra-jh hash-extra-skein blake256 groestl jh skein; do
  gcc $CFLAGS -c "$ROOT/src/crypto/$f.c" -o "$OUT/$f.o"
done
g++ -std=c++11 $CFLAGS -c "$ROOT/src/crypto/crypto.cpp" -o "$OUT/crypto.o"
g++ -std=c++11 -O1 -I"$GT/include" -I"$GT" -c "$GT/src/gtest-all.cc" -o "$OUT/gtest-all.o"
g++ -std=c++11 -O1 -I"$GT/include" -I"$GT" -c "$GT/src/gtest_main.cc" -o "$OUT/gtest_main.o"
g++ -std=c++11 $CFLAGS -I"$GT/include" -c "$ROOT/tests/UnitTests/KeyImageSubgroup.cpp" -o "$OUT/test.o"
g++ "$OUT"/*.o -lpthread -o "$OUT/keyimage_subgroup_tests"
"$OUT/keyimage_subgroup_tests"
