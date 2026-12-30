#!/usr/bin/env bash
set -euo pipefail

STAGING="${PDX_FP_F3A_STAGING:-${PDX_WORK_ROOT}/nm-fp-f3a-staging}"
WIN_SRC="${PDX_FP_SRC:-$(cd "$(dirname "$0")" && pwd)}"
B="${PDX_CLEAN_ROOT}/out/metal-addon-build"
SDK="$B/sdk/iOS-SDKs/iPhoneOS27.0.sdk"
OTOOL="/usr/lib/llvm-21/bin/llvm-otool"
NM="/usr/lib/llvm-21/bin/llvm-nm"
export PATH="/usr/lib/llvm-21/bin:$PATH"

mkdir -p "$STAGING/src" "$STAGING/out" "$STAGING/logs"
cp "$WIN_SRC/PdxFpBridgeCore.h" "$STAGING/src/"
cp "$WIN_SRC/PdxFpUserClient.cpp" "$STAGING/src/"
cp "$WIN_SRC/unixnu_fp_dylib.m" "$STAGING/src/"
cp "$WIN_SRC/libBKDM1.m" "$STAGING/src/"
cp "$WIN_SRC/com.apple.biometrickitd.plist" "$STAGING/src/"

TMP="$(mktemp -d /tmp/f3a_dylibs.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

echo "=== [1/2] Compiling UniXNUFP.dylib (arm64e, -Wall -Wextra -Werror) ==="
"$B/bin/clang++-apple" -x objective-c -fobjc-arc -std=gnu17 \
  -target arm64e-apple-ios27.0 -isysroot "$SDK" \
  -I"$STAGING/src" \
  -Os -Wall -Wextra -Werror -Wno-fuse-ld-path -Wno-unused-command-line-argument \
  -c "$STAGING/src/unixnu_fp_dylib.m" -o "$TMP/unixnu_fp_dylib.o"

"$B/bin/clang++-apple" -target arm64e-apple-ios27.0 -isysroot "$SDK" -Os -Wno-fuse-ld-path \
  -dynamiclib -Wl,-adhoc_codesign -install_name /usr/lib/UniXNUFP.dylib \
  -framework CoreFoundation \
  -framework Foundation \
  -framework IOKit \
  -lobjc \
  "$SDK/usr/lib/libMobileGestalt.tbd" \
  -Wl,-dead_strip_dylibs \
  "$TMP/unixnu_fp_dylib.o" -o "$STAGING/out/UniXNUFP.dylib"

"$B/bin/codesign" --force --sign - --pagesize 4096 --identifier org.unixnu.fp "$STAGING/out/UniXNUFP.dylib"
"$B/bin/codesign" --verify --strict "$STAGING/out/UniXNUFP.dylib"

echo "=== [2/2] Compiling libBKDM1.dylib (arm64e, -Wall -Wextra -Werror) ==="
"$B/bin/clang++-apple" -x objective-c -fobjc-arc -std=gnu17 \
  -target arm64e-apple-ios27.0 -isysroot "$SDK" \
  -I"$STAGING/src" \
  -Os -Wall -Wextra -Werror -Wno-fuse-ld-path -Wno-unused-command-line-argument \
  -c "$STAGING/src/libBKDM1.m" -o "$TMP/libBKDM1.o"

"$B/bin/clang++-apple" -target arm64e-apple-ios27.0 -isysroot "$SDK" -Os -Wno-fuse-ld-path \
  -dynamiclib -Wl,-adhoc_codesign -install_name /usr/lib/libBKDM1.dylib \
  -framework CoreFoundation \
  -framework Foundation \
  -framework IOKit \
  -lobjc \
  -Wl,-dead_strip_dylibs \
  "$TMP/libBKDM1.o" -o "$STAGING/out/libBKDM1.dylib"

"$B/bin/codesign" --force --sign - --pagesize 4096 --identifier org.unixnu.bkdm1 "$STAGING/out/libBKDM1.dylib"
"$B/bin/codesign" --verify --strict "$STAGING/out/libBKDM1.dylib"

# P2-36: Strict return-code, non-empty output, and semantic symbol/section verification
audit_checked() {
  local dylib="$1"
  local name
  name="$(basename "$dylib")"

  local cs_out hv_out libs_out load_out exp_out undef_out sha_out cdhash_line cdhash_val
  "$B/bin/codesign" --verify --strict "$dylib"
  cs_out="$("$B/bin/codesign" -d --verbose=4 "$dylib" 2>&1)"
  test -n "$cs_out" || { echo "FAIL: codesign -d produced empty output for $name" >&2; exit 1; }
  cdhash_line="$(printf '%s\n' "$cs_out" | grep -E '^CDHash=[0-9a-f]{40}$' | head -n 1)"
  test -n "$cdhash_line" || { echo "FAIL: missing 40-hex CDHash for $name" >&2; exit 1; }
  cdhash_val="${cdhash_line#CDHash=}"

  hv_out="$("$OTOOL" -hv "$dylib")"
  test -n "$hv_out" || { echo "FAIL: llvm-otool -hv empty for $name" >&2; exit 1; }
  printf '%s\n' "$hv_out" | grep -qE 'ARM64[[:space:]]+E' || { echo "FAIL: $name is not ARM64E" >&2; exit 1; }
  printf '%s\n' "$hv_out" | grep -q 'DYLIB' || { echo "FAIL: $name is not MH_DYLIB" >&2; exit 1; }

  libs_out="$("$OTOOL" -L "$dylib")"
  test -n "$libs_out" || { echo "FAIL: llvm-otool -L empty for $name" >&2; exit 1; }
  if printf '%s\n' "$libs_out" | grep -qE 'UIKit|QuartzCore|CoreGraphics'; then
    echo "FAIL: forbidden UI framework linked into $name" >&2
    exit 1
  fi

  load_out="$("$OTOOL" -l "$dylib")"
  test -n "$load_out" || { echo "FAIL: llvm-otool -l empty for $name" >&2; exit 1; }

  exp_out="$("$NM" -gU "$dylib")"
  undef_out="$("$NM" -u "$dylib")"
  test -n "$undef_out" || { echo "FAIL: llvm-nm -u empty for $name" >&2; exit 1; }

  sha_out="$(sha256sum "$dylib" | awk '{print $1}')"
  test "${#sha_out}" -eq 64 || { echo "FAIL: bad sha256sum for $name" >&2; exit 1; }

  if [ "$name" = "UniXNUFP.dylib" ]; then
    printf '%s\n' "$load_out" | grep -A6 'sectname __interpose' | grep -q 'size 0x0000000000000040' || {
      echo "FAIL: UniXNUFP.dylib missing expected 0x40-byte __interpose section" >&2
      exit 1
    }
    printf '%s\n' "$libs_out" | grep -q 'libMobileGestalt' || {
      echo "FAIL: UniXNUFP.dylib missing libMobileGestalt link" >&2
      exit 1
    }
    printf '%s\n' "$undef_out" | grep -q '_IOConnectCallStructMethod' || {
      echo "FAIL: UniXNUFP.dylib missing _IOConnectCallStructMethod" >&2
      exit 1
    }
    printf '%s\n' "$undef_out" | grep -q '__os_log_error_impl' || {
      echo "FAIL: UniXNUFP.dylib missing __os_log_error_impl" >&2
      exit 1
    }
  elif [ "$name" = "libBKDM1.dylib" ]; then
    test -n "$exp_out" || { echo "FAIL: libBKDM1.dylib has no exported symbols" >&2; exit 1; }
    printf '%s\n' "$exp_out" | grep -q '_BKDMInitialize' || {
      echo "FAIL: libBKDM1.dylib missing _BKDMInitialize export" >&2
      exit 1
    }
    printf '%s\n' "$exp_out" | grep -q '_BKDMTerminate' || {
      echo "FAIL: libBKDM1.dylib missing _BKDMTerminate export" >&2
      exit 1
    }
    printf '%s\n' "$undef_out" | grep -q '_dispatch_source_set_cancel_handler' || {
      echo "FAIL: libBKDM1.dylib missing _dispatch_source_set_cancel_handler" >&2
      exit 1
    }
    printf '%s\n' "$undef_out" | grep -q '__os_log_error_impl' || {
      echo "FAIL: libBKDM1.dylib missing __os_log_error_impl" >&2
      exit 1
    }
  fi

  echo ""
  echo "--------------------------------------------------------------------"
  echo "FILE: $name"
  echo "SHA256: $sha_out"
  echo "CDHASH: $cdhash_val"
  ls -lh "$dylib"
  file "$dylib"
  echo "--- codesign ---"
  echo "codesign verify: STRICT PASS"
  printf '%s\n' "$cs_out" | grep -E 'CDHash=|Identifier=|CodeDirectory|Flags='
  echo "--- llvm-otool -hv ---"
  printf '%s\n' "$hv_out"
  echo "--- llvm-otool -L ---"
  printf '%s\n' "$libs_out"
  echo "--- __DATA,__interpose ---"
  if printf '%s\n' "$load_out" | grep -q 'sectname __interpose'; then
    printf '%s\n' "$load_out" | grep -A6 'sectname __interpose'
  else
    echo "(none)"
  fi
  echo "--- Exported globals (llvm-nm -gU) ---"
  if [ -n "$exp_out" ]; then
    printf '%s\n' "$exp_out"
  else
    echo "(none)"
  fi
  echo "--- Undefined symbols (llvm-nm -u) ---"
  printf '%s\n' "$undef_out"
}

echo "=== Generating dylib-audit.txt (P2-36 strict checked) ==="
{
  echo "=== PDX234 NM-FP-F3a arm64e Dylib Audit (ABI v2, P2-36 Checked) ==="
  audit_checked "$STAGING/out/UniXNUFP.dylib"
  audit_checked "$STAGING/out/libBKDM1.dylib"
} > "$STAGING/logs/dylib-audit.txt"

cat "$STAGING/logs/dylib-audit.txt"
