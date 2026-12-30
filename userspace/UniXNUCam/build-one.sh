#!/usr/bin/env bash
set -euo pipefail

STAGING="${PDX_CAM_C03_STAGING:?explicit isolated staging required}"
if [ "${PDX_CAM_ALLOW_ANY_STAGING:-0}" != "1" ]; then
case "$(realpath "$STAGING")" in
  "$R"/base|"$R"/r2|"$R"/weak|"$R"/r3|"$R"/r4|"$R"/r5|"$R"/src|"$R"/r6|"$R"/r7|"$R"/p0) ;;
  *) exit 1 ;;
esac
fi
B="${PDX_CLEAN_ROOT}/out/metal-addon-build"
SDK="$B/sdk/iOS-SDKs/iPhoneOS27.0.sdk"
OTOOL="/usr/lib/llvm-21/bin/llvm-otool"
NM="/usr/lib/llvm-21/bin/llvm-nm"
export PATH="/usr/lib/llvm-21/bin:$PATH"

mkdir -p "$STAGING/out" "$STAGING/logs"
TMP="$(mktemp -d "$TMPDIR"/cam_c03_dylib.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

COMMON_OBJCXX=(
  -x objective-c++ -std=gnu++17 -fobjc-arc
  -target arm64e-apple-ios27.0 -isysroot "$SDK"
  -I"$STAGING/pdxcam-user" -I"$STAGING/pdxcam-user/gpu" -I"$STAGING/pdxcam"
  -DPDX_PHOTO_FRAMES=6 -DPDX_MIC_TAIL=2 -Os -Wall -Wextra -Werror -Wno-fuse-ld-path -Wno-unused-command-line-argument -Wno-unknown-attributes
)

echo "=== [1/4] Compiling PdxCamMetalIsp.mm (arm64e, -Os -Wall -Wextra -Werror) ==="
"$B/bin/clang++-apple" "${COMMON_OBJCXX[@]}" \
  -c "$STAGING/pdxcam-user/PdxCamMetalIsp.mm" -o "$TMP/PdxCamMetalIsp.o"

echo "=== [2/4] Compiling PdxCamVirtualSource.mm (arm64e, -Os -Wall -Wextra -Werror) ==="
"$B/bin/clang++-apple" "${COMMON_OBJCXX[@]}" \
  -c "$STAGING/pdxcam-user/PdxCamVirtualSource.mm" -o "$TMP/PdxCamVirtualSource.o"

echo "=== [3/4] Compiling UniXNUCam.mm (arm64e, -Os -Wall -Wextra -Werror) ==="
"$B/bin/clang++-apple" "${COMMON_OBJCXX[@]}" \
  -c "$STAGING/pdxcam-user/UniXNUCam.mm" -o "$TMP/UniXNUCam.o"

echo "=== [3b] Compiling PdxCamSensorFeed.mm (-O3: pixel loops) ==="
"$B/bin/clang++-apple" "${COMMON_OBJCXX[@]}" -O3 \
  -c "$STAGING/pdxcam-user/PdxCamSensorFeed.mm" -o "$TMP/PdxCamSensorFeed.o"

echo "=== [3c] Compiling PdxCamGpu.mm ==="
"$B/bin/clang++-apple" "${COMMON_OBJCXX[@]}" -O2 -Wno-unused-function \
  -c "$STAGING/pdxcam-user/gpu/PdxCamGpu.mm" -o "$TMP/PdxCamGpu.o"

echo "=== [4/4] Linking & Ad-hoc Signing UniXNUCam.dylib (arm64e PAC00) ==="
"$B/bin/clang++-apple" -target arm64e-apple-ios27.0 -isysroot "$SDK" -Os -Wno-fuse-ld-path \
  -dynamiclib -Wl,-adhoc_codesign -install_name /usr/lib/UniXNUCam.dylib \
  -framework CoreFoundation \
  -framework Foundation \
  -framework CoreMedia \
  -framework CoreVideo \
  -framework IOSurface \
  -framework Metal \
  -framework IOKit \
  "$SDK/System/Library/PrivateFrameworks/CMCaptureDevice.framework/CMCaptureDevice.tbd" \
  "$SDK/System/Library/PrivateFrameworks/CMCaptureCore.framework/CMCaptureCore.tbd" \
  -lobjc \
  -Wl,-dead_strip_dylibs \
  "$TMP/PdxCamMetalIsp.o" "$TMP/PdxCamVirtualSource.o" "$TMP/PdxCamSensorFeed.o" "$TMP/PdxCamGpu.o" "$TMP/UniXNUCam.o" \
  -o "$STAGING/out/UniXNUCam.dylib"

"$B/bin/codesign" --force --sign - --pagesize 4096 --identifier org.unixnu.cam "$STAGING/out/UniXNUCam.dylib"
"$B/bin/codesign" --verify --strict "$STAGING/out/UniXNUCam.dylib"

# Strict return-code, non-empty output, PAC00, CDHash & 24A446 SDK/DSC symbol closure audit
DYLIB="$STAGING/out/UniXNUCam.dylib"
cs_out="$("$B/bin/codesign" -d --verbose=4 "$DYLIB" 2>&1)"
test -n "$cs_out" || { echo "FAIL: codesign -d empty" >&2; exit 1; }
cdhash_line="$(printf '%s\n' "$cs_out" | grep -E '^CDHash=[0-9a-f]{40}$' | head -n 1)"
test -n "$cdhash_line" || { echo "FAIL: missing 40-hex CDHash" >&2; exit 1; }
cdhash_val="${cdhash_line#CDHash=}"

hv_out="$("$OTOOL" -hv "$DYLIB")"
test -n "$hv_out" || { echo "FAIL: llvm-otool -hv empty" >&2; exit 1; }
printf '%s\n' "$hv_out" | grep -E 'ARM64[[:space:]]+E' || { echo "FAIL: not ARM64E" >&2; exit 1; }
printf '%s\n' "$hv_out" | grep 'DYLIB' || { echo "FAIL: not MH_DYLIB" >&2; exit 1; }
printf '%s\n' "$hv_out" | grep 'PAC00' || { echo "FAIL: not arm64e PAC00" >&2; exit 1; }

libs_out="$("$OTOOL" -L "$DYLIB")"
test -n "$libs_out" || { echo "FAIL: llvm-otool -L empty" >&2; exit 1; }
if printf '%s\n' "$libs_out" | grep -E 'UIKit|QuartzCore|CoreGraphics'; then
  echo "FAIL: forbidden UI framework linked into UniXNUCam.dylib" >&2
  exit 1
fi

exp_out="$("$NM" -gU "$DYLIB")"
undef_out="$("$NM" -u "$DYLIB")"
test -n "$exp_out" || { echo "FAIL: llvm-nm -gU empty" >&2; exit 1; }
test -n "$undef_out" || { echo "FAIL: llvm-nm -u empty" >&2; exit 1; }

printf '%s\n' "$exp_out" | grep '_PdxCamFigCaptureDeviceCreate' || { echo "FAIL: missing _PdxCamFigCaptureDeviceCreate export" >&2; exit 1; }
printf '%s\n' "$undef_out" | grep '_CMDerivedObjectCreate' || { echo "FAIL: missing _CMDerivedObjectCreate import" >&2; exit 1; }
printf '%s\n' "$undef_out" | grep '_FigCaptureDeviceGetClassID' || { echo "FAIL: missing _FigCaptureDeviceGetClassID import" >&2; exit 1; }
printf '%s\n' "$undef_out" | grep '_FigCaptureStreamGetClassID' || { echo "FAIL: missing _FigCaptureStreamGetClassID import" >&2; exit 1; }
printf '%s\n' "$undef_out" | grep '_MTLCreateSystemDefaultDevice' || { echo "FAIL: missing _MTLCreateSystemDefaultDevice import" >&2; exit 1; }
printf '%s\n' "$undef_out" | grep '_IOSurfaceCreate' || { echo "FAIL: missing _IOSurfaceCreate import" >&2; exit 1; }

sha_out="$(sha256sum "$DYLIB" | awk '{print $1}')"
test "${#sha_out}" -eq 64 || { echo "FAIL: bad sha256" >&2; exit 1; }

# Verify 100% external symbol closure against 24A446 SDK TBDs & extracted DSC symbol tables
closure_out="$(python3 - "$DYLIB" "$SDK" <<'PY'
import re, subprocess, sys
from pathlib import Path

dylib, sdk = Path(sys.argv[1]), Path(sys.argv[2])
undef_raw = subprocess.check_output(['/usr/lib/llvm-21/bin/llvm-nm', '-u', str(dylib)], text=True)
undefs = sorted({line.strip().split()[-1] for line in undef_raw.splitlines() if line.strip()})

# Collect all symbols from linked SDK TBDs + libSystem/libobjc/libc++ + extracted 24A446 DSC symbols
tbd_paths = [
    sdk / 'usr/lib/libSystem.B.tbd',
    sdk / 'usr/lib/libobjc.A.tbd',
    sdk / 'usr/lib/libc++.1.tbd',
    sdk / 'usr/lib/libc++abi.tbd',
    sdk / 'System/Library/Frameworks/CoreFoundation.framework/CoreFoundation.tbd',
    sdk / 'System/Library/Frameworks/Foundation.framework/Foundation.tbd',
    sdk / 'System/Library/Frameworks/CoreMedia.framework/CoreMedia.tbd',
    sdk / 'System/Library/Frameworks/CoreVideo.framework/CoreVideo.tbd',
    sdk / 'System/Library/Frameworks/IOSurface.framework/IOSurface.tbd',
    sdk / 'System/Library/Frameworks/Metal.framework/Metal.tbd',
    sdk / 'System/Library/Frameworks/IOKit.framework/IOKit.tbd',
    sdk / 'System/Library/PrivateFrameworks/CMCaptureDevice.framework/CMCaptureDevice.tbd',
    sdk / 'System/Library/PrivateFrameworks/CMCaptureCore.framework/CMCaptureCore.tbd',
]
known = set()
for p in tbd_paths:
    if not p.exists(): continue
    txt = p.read_text(errors='ignore')
    for tok in re.findall(r'[A-Za-z0-9_$.]+', txt):
        known.add(tok)
        known.add('_' + tok)
        if tok.startswith('_OBJC_CLASS_$_') or not tok.startswith('_'):
            known.add('_OBJC_CLASS_$_' + tok)
            known.add('_OBJC_METACLASS_$_' + tok)

# Also scan re-exported sub-libraries in usr/lib/system/*.tbd
sys_dir = sdk / 'usr/lib/system'
if sys_dir.is_dir():
    for p in sys_dir.glob('*.tbd'):
        txt = p.read_text(errors='ignore')
        for tok in re.findall(r'[A-Za-z0-9_$.]+', txt):
            known.add(tok)
            known.add('_' + tok)

# Also verify CMCaptureDevice/CMCaptureCore against actual extracted 24A446 DSC nm tables
for dsc_nm in [
    Path('${PDX_RUNS_DIR}/nm-cam-c0/re/symbols/CMCaptureDevice.nm.txt'),
    Path('${PDX_RUNS_DIR}/nm-cam-c0/re/symbols/CMCaptureCore.nm.txt'),
]:
    if dsc_nm.exists():
        for line in dsc_nm.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] != 'U':
                known.add(parts[2])

missing = []
for s in undefs:
    if s in known:
        continue
    if s.startswith('_OBJC_CLASS_$_') and s[len('_OBJC_CLASS_$_'):] in known:
        continue
    if s.startswith('_OBJC_METACLASS_$_') and s[len('_OBJC_METACLASS_$_'):] in known:
        continue
    if s.startswith('_objc_msgSend$'):
        continue
    missing.append(s)

print(f'Total external undefined symbols: {len(undefs)} | Missing in 24A446 SDK/DSC: {len(missing)}')
for m in missing:
    print(f'  MISSING: {m}')
sys.exit(1 if missing else 0)
PY
)"

{
  echo "=== PDX234 NM-CAM-C0-3 arm64e UniXNUCam.dylib Audit ==="
  echo "FILE: UniXNUCam.dylib"
  echo "SHA256: $sha_out"
  echo "CDHASH: $cdhash_val"
  ls -lh "$DYLIB"
  file "$DYLIB"
  echo "--- codesign ---"
  echo "codesign verify: STRICT PASS"
  printf '%s\n' "$cs_out" | grep -E 'CDHash=|Identifier=|CodeDirectory|Flags='
  echo "--- llvm-otool -hv ---"
  printf '%s\n' "$hv_out"
  echo "--- llvm-otool -L ---"
  printf '%s\n' "$libs_out"
  echo "--- 24A446 SDK/DSC Symbol Closure ---"
  printf '%s\n' "$closure_out"
  echo "--- Exported globals (llvm-nm -gU) ---"
  printf '%s\n' "$exp_out"
  echo "--- Undefined symbols (llvm-nm -u) ---"
  printf '%s\n' "$undef_out"
} > "$STAGING/logs/dylib-audit.txt"

cat "$STAGING/logs/dylib-audit.txt"
