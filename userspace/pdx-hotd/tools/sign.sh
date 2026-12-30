#!/bin/bash
# sign.sh: builds device/pdx-hotd for the phone (arm64e), signs it ad hoc with embedded XML and DER entitlements, and checks the result.
set -e
S=${PDX_RUNS_DIR}/nm-heal8-perf-hotd28/hotd32; B=${PDX_WORK_ROOT}/nm-heal8-perf-hotd32/ios; C=${PDX_CLEAN_ROOT}/out/metal-addon-build
rm -rf $B; mkdir -p $B $S/logs; cd $S/device
export PYTHONDONTWRITEBYTECODE=1 PATH=/usr/lib/llvm-21/bin:$PATH
$C/bin/clang-apple -target arm64e-apple-ios27.0 -isysroot $C/sdk/iOS-SDKs/iPhoneOS27.0.sdk -O2 -Wall -Wextra -Werror -Wno-fuse-ld-path pdx-hotd.c -Wl,-adhoc_codesign -lz -o $B/unsigned 2>$B/compile.log || { cat $B/compile.log; exit 1; }
cat $B/compile.log
/root/.cargo/bin/rcodesign sign -C /dev/null --binary-identifier org.unixnu.pdx-hotd -e entitlements.plist $B/unsigned $B/pdx-hotd > $B/sign.log 2>&1 || { cat $B/sign.log; exit 1; }
chmod 755 $B/pdx-hotd; cp $B/pdx-hotd $S/device/pdx-hotd
python3 $S/tests/verify_ios.py $B/pdx-hotd entitlements.plist ${PDX_WORK_ROOT}/kernel-heal8-perf-hotd28/source/ci/platform069/codesign.py
