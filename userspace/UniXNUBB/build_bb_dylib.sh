#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-${PDX_WORK_ROOT}/kernel/stage3/UniXNUBB.dylib}"
B=${PDX_CLEAN_ROOT}/out/metal-addon-build
SDK="$B/sdk/iOS-SDKs/iPhoneOS27.0.sdk"
export PATH="/usr/lib/llvm-21/bin:$PATH"

TMP="$(mktemp -d /tmp/ub_dylib.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

"$B/bin/clang++-apple" -x c -std=gnu17 -target arm64e-apple-ios27.0 -isysroot "$SDK" \
  -Os -Wall -Wextra -Werror -Wno-fuse-ld-path -Wno-unused-command-line-argument -Wno-unknown-attributes -c "$HERE/unixnu_bb.c" -o "$TMP/unixnu_bb.o"

"$B/bin/clang++-apple" -x c++ -std=c++17 -target arm64e-apple-ios27.0 -isysroot "$SDK" \
  -Os -fno-exceptions -fno-rtti -Wall -Wextra -Werror -Wno-fuse-ld-path -Wno-unused-command-line-argument -Wno-unknown-attributes -c "$HERE/unixnu_bb_cxx.cpp" -o "$TMP/unixnu_bb_cxx.o"

echo "=== Audit x8 indirect sret ABI in unixnu_bb_cxx.o ==="
/usr/lib/llvm-21/bin/llvm-objdump --disassemble "$TMP/unixnu_bb_cxx.o" | sed -n '1,45p'

"$B/bin/clang++-apple" -target arm64e-apple-ios27.0 -isysroot "$SDK" -Os -Wno-fuse-ld-path \
  -dynamiclib -Wl,-adhoc_codesign -install_name /usr/lib/UniXNUBB.dylib \
  -framework CoreFoundation \
  "$SDK/usr/lib/CarrierBundleUtilities.tbd" \
  "$SDK/System/Library/Frameworks/CoreTelephony.framework/Support/libCommCenterBase.tbd" \
  "$SDK/usr/lib/system/libsystem_featureflags.tbd" \
  -Wl,-dead_strip_dylibs \
  "$TMP/unixnu_bb.o" "$TMP/unixnu_bb_cxx.o" -o "$OUT"

"$B/bin/codesign" --force --sign - --pagesize 4096 --identifier org.unixnu.bb "$OUT"
"$B/bin/codesign" --verify --strict "$OUT"
"$B/bin/codesign" -d --verbose=4 "$OUT" 2>&1 | grep -E 'CDHash=|Identifier=|CodeDirectory'
ls -l "$OUT"

echo "=== Audit __DATA,__interpose & LC_LOAD_DYLIB ==="
/usr/lib/llvm-21/bin/llvm-otool -L "$OUT"
/usr/lib/llvm-21/bin/llvm-otool -l "$OUT" | grep -A6 'sectname __interpose'
