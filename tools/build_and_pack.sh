#!/bin/bash
# Usage: PDX_KDIR=<内核树> bash tools/build_and_pack.sh <run> <cand> --addon <path> --trust <path> --addon-entries <N> [--data-seed <img>] [--skip-build]
# 内核树、附加包、信任包、条数都没有默认值：以前的默认值是旧树和旧包，漏写会悄悄编出旧内核。
set -euo pipefail

usage() {
  echo "error: $1" >&2
  echo "用法: PDX_KDIR=<内核树> $0 <run> <cand> --addon <path> --trust <path> --addon-entries <N> [--skip-build]" >&2
  echo "现行底座 G: 内核树 ${PDX_WORK_ROOT}/kernel-mega-G，附加包和信任包 ${PDX_RUNS_DIR}/nm-mega-all5/base/，18 条，相机库 PDX_CAM_DYLIB=${PDX_RUNS_DIR}/nm-cam-audio-batch1-offline/userland/UniXNUCam.dylib" >&2
  exit 2
}

[ $# -ge 2 ] || usage "缺少 <run> <cand>"

RUN="$1"
CAND="$2"
shift 2

SKIP_BUILD=0
ADDON=""
TRUST=""
ADDON_ENTRIES=""
DATA_SEED=()  # 空 = pack_and_verify.py 的默认种子

while [ $# -gt 0 ]; do
  case "$1" in
    --skip-build) SKIP_BUILD=1; shift ;;
    --addon) ADDON="$2"; shift 2 ;;
    --trust) TRUST="$2"; shift 2 ;;
    --addon-entries) ADDON_ENTRIES="$2"; shift 2 ;;
    --data-seed)
      [ $# -ge 2 ] && [ -f "$2" ] || usage "数据种子不存在: ${2:-}"
      [ "$(basename "$2")" = scratch-data-skip-setup-zh.img ] || usage "数据种子文件名必须是 scratch-data-skip-setup-zh.img: $2"
      DATA_SEED=(--data-seed "$2"); shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

KDIR="${PDX_KDIR:-}"
[ -n "$KDIR" ] || usage "没有指定内核树 PDX_KDIR"
[ -f "$KDIR/build-clean-stage3-kernel.py" ] || usage "内核树不存在或不完整: $KDIR"
[ -n "$ADDON" ] || usage "没有指定 --addon"
[ -f "$ADDON" ] || usage "附加包不存在: $ADDON"
[ -n "$TRUST" ] || usage "没有指定 --trust"
[ -f "$TRUST" ] || usage "信任包不存在: $TRUST"
[ -n "$ADDON_ENTRIES" ] || usage "没有指定 --addon-entries"
export PDX_KDIR="$KDIR"  # pack_and_verify.py 也读它，保证编译和封包用同一棵树
[ -z "${PDX_CAM_DYLIB:-}" ] || [ -f "$PDX_CAM_DYLIB" ] || usage "相机库不存在: $PDX_CAM_DYLIB"
echo "内核树 $KDIR | 附加包 $ADDON ($ADDON_ENTRIES 条) | 信任包 $TRUST | 相机库 ${PDX_CAM_DYLIB:-无（编出来没有相机）}"

OUT="$KDIR/stage3"
LOGS="${PDX_RUNS_DIR}/$RUN/logs"
mkdir -p "$LOGS"

if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "[1/2] Incremental stage3 kernel build -> $LOGS/stage3-build-$CAND.log"
  python3 -B "$KDIR/build-clean-stage3-kernel.py" \
    --out "$OUT" \
    --owner-trust "$TRUST" \
    > "$LOGS/stage3-build-$CAND.log" 2>&1 || {
      echo "BUILD FAILED (last 30 lines):" >&2
      tail -n 30 "$LOGS/stage3-build-$CAND.log" >&2
      exit 1
    }
  tail -n 12 "$LOGS/stage3-build-$CAND.log"
fi

if [ -n "${PDX_PACK_TRUST:-}" ]; then
  PACK_TRUST="$PDX_PACK_TRUST"
elif [ "$SKIP_BUILD" -eq 0 ] && [ -f "$OUT/owner-trust.bundle" ]; then
  PACK_TRUST="$OUT/owner-trust.bundle"
else
  PACK_TRUST="$TRUST"
fi

echo "[2/2] Gate check, repack (--vroot), and FAT readback (trust=$PACK_TRUST)..."
python3 -B tools/pack_and_verify.py \
  --run "$RUN" \
  --cand "$CAND" \
  --addon "$ADDON" \
  --trust "$PACK_TRUST" \
  --addon-entries "$ADDON_ENTRIES" \
  "${DATA_SEED[@]}"
