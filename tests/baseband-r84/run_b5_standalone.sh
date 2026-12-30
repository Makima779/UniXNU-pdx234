#!/usr/bin/env bash
# Standalone runner for NM-R84-BB b5 baseband unit & fuzz tests directly against drivers/modem/.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PDX="${1:-$REPO/drivers/modem}"
CXX="${CXX:-clang++-21}"
if ! command -v "$CXX" >/dev/null 2>&1; then CXX="clang++"; fi

TMP="$(mktemp -d /tmp/pdx234-bb84.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/after"
cp -a "$PDX"/*.h "$PDX"/*.inc "$TMP/after/"
cp -a "$HERE/head_stubs.inc" "$HERE/helpers.inc" "$TMP/after/"

python3 - "$PDX" "$TMP/after" <<'PY'
import sys
pdx, out = sys.argv[1], sys.argv[2]
bb = open(f"{pdx}/PdxBaseband.inc").read()
v = bb[bb.index('    if(!strcmp(op,"voice86")'):bb.index('    if(!strcmp(op,"deny85")')]
open(f"{out}/voice86_cmd.inc", "w").write("static unsigned cmd86(const char *op,char *out,unsigned size){\n" + v + "return 0;}\n")
a = bb.index('    if(!strcmp(op,"fix84")||!strncmp(op,"fix84 ",6)){')
b = bb.index('    if(!strcmp(op,"c74"))return status74(out,size);', a)
open(f"{out}/bb84_bbcmd_slice.inc", "w").write("static unsigned bbCmd84(const char *op, char *out, unsigned size){\n" + bb[a:b] + "    return 0;\n}\n")
c0 = bb.index('    // b13: Conservative one-shot 65 s self-heal')
c1 = bb.index('\n}\n// c60:', c0)
open(f"{out}/bb84_ccheal_slice.inc", "w").write("static void ccHealSlice(){\n" + bb[c0:c1] + "\n}\n")
s0 = bb.index('    if(!strcmp(op,"s2stab136b")||!strcmp(op,"s2stab")||!strncmp(op,"s2stab ",7)){')
s1 = bb.index('    if(!strcmp(op,"fast5g136")||!strcmp(op,"fast5g")||!strncmp(op,"fast5g ",7)){', s0)
open(f"{out}/c136b_bbcmd_slice.inc", "w").write("static unsigned bbCmd136b(const char *op, char *out, unsigned size){\n" + bb[s0:s1] + "    return 0;\n}\n")
ap = open(f"{pdx}/AdspProbe.cpp").read()
r0 = ap.index("    bool readOnly=")
r1 = ap.index(";\n", r0) + 2
open(f"{out}/c136b_ro_slice.inc", "w").write("static bool checkReadOnly136b(const char *args){\n" + ap[r0:r1] + "    return readOnly;\n}\n")
PY

W="-std=c++20 -Wall -Wextra -Werror -Wno-unused-function"
echo "=== [1/4] bb84 B1..B10 ==="
"$CXX" $W -O2 -UNDEBUG -I"$TMP/after" "$HERE/bb84_test.cpp" -o "$TMP/bb84"
"$TMP/bb84"

echo "=== [2/4] bb85 feat85 T1..T6 (300k fuzz) ==="
"$CXX" $W -O2 -UNDEBUG -I"$TMP/after" "$HERE/bb85_test.cpp" -o "$TMP/bb85"
"$TMP/bb85"

echo "=== [3/4] bb86 voice86 (100k fuzz) ==="
"$CXX" $W -O2 -UNDEBUG -I"$TMP/after" "$HERE/bb86_test.cpp" -o "$TMP/bb86"
"$TMP/bb86"

echo "=== [4/4] bb86 host bridge gating ==="
"$CXX" $W -O2 -UNDEBUG -DMODE_AFTER -I"$TMP/after" "$HERE/bb86_host.cpp" -o "$TMP/bb86_host"
"$TMP/bb86_host"

echo "BB84_B5_STANDALONE=PASS"
