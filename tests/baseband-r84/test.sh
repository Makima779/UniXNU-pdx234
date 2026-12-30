#!/usr/bin/env bash
# nm-r84 b2 tests: [1] fix84=0 parity vs originals (F3a c4 / c136b) x {s2stab on, s2stab off} x {-O2, ASan/UBSan}
#                  [2] c136b T0..T7 regression with fix84=0   [3] bb84 B1..B10 with default mask
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PDX="${1:-$(cd "$(dirname "$0")/../.." && pwd)/drivers/modem}"
ORIG="$HERE/../orig"
C136B="$HERE/../../nm-r72/c136b"
TMP=$(mktemp -d /tmp/bb84t.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/before" "$TMP/after"
cp -a "$PDX"/*.h "$PDX"/*.inc "$TMP/before/"
cp -a "$ORIG"/*.h "$ORIG"/*.inc "$TMP/before/"
cp -a "$PDX"/*.h "$PDX"/*.inc "$TMP/after/"
cp -a "$HERE/head_stubs.inc" "$HERE/helpers.inc" "$TMP/after/"

python3 - "$PDX" "$TMP/after" <<'PY'
import sys
pdx, out = sys.argv[1], sys.argv[2]
bb = open(f"{pdx}/PdxBaseband.inc").read()
v=bb[bb.index('    if(!strcmp(op,"voice86")'):bb.index('    if(!strcmp(op,"deny85")')]
open(f"{out}/voice86_cmd.inc","w").write("static unsigned cmd86(const char *op,char *out,unsigned size){\n"+v+"return 0;}\n")
a = bb.index('    if(!strcmp(op,"fix84")||!strncmp(op,"fix84 ",6)){')
b = bb.index('    if(!strcmp(op,"c74"))return status74(out,size);', a)
open(f"{out}/bb84_bbcmd_slice.inc", "w").write("static unsigned bbCmd84(const char *op, char *out, unsigned size){\n" + bb[a:b] + "    return 0;\n}\n")
c0 = bb.index('    // b13: Conservative one-shot 65 s self-heal')
c1 = bb.index('\n}\n// c60:', c0)
open(f"{out}/bb84_ccheal_slice.inc", "w").write("static void ccHealSlice(){\n" + bb[c0:c1] + "\n}\n")
s0 = bb.index('    if(!strcmp(op,"s2stab136b")||!strcmp(op,"s2stab")||!strncmp(op,"s2stab ",7)){')
s1 = bb.index('    if(!strcmp(op,"fast5g136")||!strcmp(op,"fast5g")||!strncmp(op,"fast5g ",7)){', s0)
open(f"{out}/c136b_bbcmd_slice.inc", "w").write("static unsigned bbCmd136b(const char *op, char *out, unsigned size){\n" + bb[s0:s1] + "    return 0;\n}\n")
ap = open(f"{pdx}/AdspProbe.cpp").read() if __import__("os").path.exists(f"{pdx}/AdspProbe.cpp") else open("$(cd "$(dirname "$0")/../.." && pwd)/drivers/modem/AdspProbe.cpp").read()
r0 = ap.index("    bool readOnly="); r1 = ap.index(";\n", r0) + 2
open(f"{out}/c136b_ro_slice.inc", "w").write("static bool checkReadOnly136b(const char *args){\n" + ap[r0:r1] + "    return readOnly;\n}\n")
PY

CXX=clang++-21
echo "compiler: $("$CXX" --version | sed -n '1p')"
W="-std=c++20 -Wall -Wextra -Werror -Wno-unused-function"
SAN="-O1 -UNDEBUG -g -fsanitize=address,undefined -fno-sanitize-recover=all"

echo "=== [1] parity fix84=0 vs originals ==="
for s2 in "" "-DS2OFF"; do
  for fl in "-O2 -UNDEBUG" "$SAN"; do
    "$CXX" $W $fl $s2 -DMODE_BEFORE -I"$TMP/before" "$HERE/bb84_parity.cpp" -o "$TMP/pb"
    "$CXX" $W $fl $s2 -DMODE_AFTER -DPDX_FIX84_DEFAULT=0u -I"$TMP/after" "$HERE/bb84_parity.cpp" -o "$TMP/pa"
    ASAN_OPTIONS=detect_leaks=1 "$TMP/pb" > "$TMP/b.out"
    ASAN_OPTIONS=detect_leaks=1 "$TMP/pa" > "$TMP/a.out"
    diff -q "$TMP/b.out" "$TMP/a.out" >/dev/null || { diff -u "$TMP/b.out" "$TMP/a.out" | head -40; echo "PARITY FAIL [$s2 $fl]"; exit 1; }
    echo "PASS parity [${s2:-s2stab=1}] [${fl%% *}] lines=$(wc -l < "$TMP/a.out") tx=$(grep -c '^TX' "$TMP/a.out")"
  done
done

echo "=== [2] c136b T0..T7 regression (fix84=0) ==="
for fl in "-O2 -UNDEBUG" "$SAN"; do
  "$CXX" $W $fl -DPDX_FIX84_DEFAULT=0u -I"$TMP/after" "$C136B/c136b_test.cpp" -o "$TMP/c136b"
  ASAN_OPTIONS=detect_leaks=1 "$TMP/c136b" | tail -1
done

echo "=== [3] bb84 B1..B10 (default mask 0x3ff) ==="
for fl in "-O2 -UNDEBUG" "$SAN"; do
  "$CXX" $W $fl -I"$TMP/after" "$HERE/bb84_test.cpp" -o "$TMP/bb84"
  ASAN_OPTIONS=detect_leaks=1 "$TMP/bb84"
done
echo "=== [4] bb85 feat85 T1..T6 ==="
for fl in "-O2 -UNDEBUG" "$SAN"; do
  "$CXX" $W $fl -I"$TMP/after" "$HERE/bb85_test.cpp" -o "$TMP/bb85"
  ASAN_OPTIONS=detect_leaks=1 "$TMP/bb85" | tail -1
done
mkdir "$TMP/b4"
cp "$TMP/after/"* "$TMP/b4/"
cp "$HERE/../b4-src/"*.h "$HERE/../b4-src/"*.inc "$TMP/b4/"
for fl in "-O2 -UNDEBUG" "$SAN"; do
  "$CXX" $W $fl -I"$TMP/after" "$HERE/bb86_test.cpp" -o "$TMP/bb86"
  ASAN_OPTIONS=detect_leaks=1 "$TMP/bb86"
  for ver in b4 after; do
    "$CXX" $W $fl -DMODE_AFTER -I"$TMP/$ver" "$HERE/bb84_parity.cpp" -o "$TMP/p86"
    "$TMP/p86" > "$TMP/$ver.out"
  done
  cmp "$TMP/b4.out" "$TMP/after.out"
  echo "PASS b4/b5 parity $fl"
done
bash "$HERE/host86.sh" "$PDX"
echo "bb84_all_tests=PASS"
