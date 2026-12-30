#!/usr/bin/env bash
# Standalone runner for F3a Touch ID bridge & F2 core offline unit tests (O2 + ASan/UBSan/LSan).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
FP_DRV="$REPO_ROOT/drivers/fingerprint"
F2_TEST="$REPO_ROOT/tests/fingerprint-f2/test_fp_f2.cpp"
OUT_DIR="${PDX_TEST_OUT:-/tmp/pdx234-fp-tests}"
CXX="${CXX:-clang++}"
mkdir -p "$OUT_DIR"

echo "=== [1/4] $CXX -O2: test_fp_bridge.cpp ==="
"$CXX" -std=c++17 -O2 -Wall -Wextra -Werror \
  -I"$FP_DRV" "$SCRIPT_DIR/test_fp_bridge.cpp" \
  -o "$OUT_DIR/test_fp_bridge_o2"
"$OUT_DIR/test_fp_bridge_o2"

echo "=== [2/4] $CXX -O1 ASan/UBSan: test_fp_bridge.cpp ==="
"$CXX" -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
  -Wall -Wextra -Werror \
  -I"$FP_DRV" "$SCRIPT_DIR/test_fp_bridge.cpp" \
  -o "$OUT_DIR/test_fp_bridge_asan"
"$OUT_DIR/test_fp_bridge_asan"

echo "=== [3/4] $CXX -O2: test_fp_f2.cpp ==="
"$CXX" -std=c++17 -O2 -Wall -Wextra -Werror \
  -I"$FP_DRV" "$F2_TEST" \
  -o "$OUT_DIR/test_fp_f2_o2"
"$OUT_DIR/test_fp_f2_o2"

echo "=== [4/4] $CXX -O1 ASan/UBSan: test_fp_f2.cpp ==="
"$CXX" -std=c++17 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined \
  -Wall -Wextra -Werror \
  -I"$FP_DRV" "$F2_TEST" \
  -o "$OUT_DIR/test_fp_f2_asan"
"$OUT_DIR/test_fp_f2_asan"

echo "ALL_F3A_F2_TESTS=PASS"
