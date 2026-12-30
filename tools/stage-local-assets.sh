#!/usr/bin/env bash
# Stage device-local untracked build assets (TA-derived ModemTaData.inc, Qualcomm VPU fw, prebuilt VPU bins)
# into kernel/ without ever committing them to Git.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC_TREE="${1:-${PDX_WORK_ROOT}/kernel-call-dualsim-fix}"

if [ -f "$SRC_TREE/pdxpower/ModemTaData.inc" ]; then
  cp -a "$SRC_TREE/pdxpower/ModemTaData.inc" "$REPO_ROOT/kernel/pdxpower/ModemTaData.inc"
  echo "Staged kernel/pdxpower/ModemTaData.inc (untracked/gitignored)"
fi
if [ -d "$SRC_TREE/pdxvpu/fw" ]; then
  mkdir -p "$REPO_ROOT/kernel/pdxvpu/fw"
  cp -a "$SRC_TREE/pdxvpu/fw/." "$REPO_ROOT/kernel/pdxvpu/fw/"
  echo "Staged kernel/pdxvpu/fw/ (untracked/gitignored)"
fi
if [ -d "$SRC_TREE/pdxvpu/bin" ]; then
  mkdir -p "$REPO_ROOT/kernel/pdxvpu/bin"
  cp -a "$SRC_TREE/pdxvpu/bin/." "$REPO_ROOT/kernel/pdxvpu/bin/"
  echo "Staged kernel/pdxvpu/bin/ (untracked/gitignored)"
fi
if [ -d "${PDX_WORK_ROOT}/ath12k-mega-G/deps" ] && [ ! -e "$REPO_ROOT/drivers/ath12k-wifi/deps" ]; then
  ln -s "${PDX_WORK_ROOT}/ath12k-mega-G/deps" "$REPO_ROOT/drivers/ath12k-wifi/deps"
  echo "Linked drivers/ath12k-wifi/deps (untracked/gitignored)"
fi
# These inputs are neither built nor fetched by build-clean-stage3-kernel.py.
# Pin the device-local pair and libraries; do not copy kernels or old trust caches.
manifest="$REPO_ROOT/tools/stage3-inputs.sha256"
(
  cd "$SRC_TREE/stage3"
  sha256sum --check --quiet "$manifest"
)
while read -r digest rel; do
  target="$REPO_ROOT/kernel/stage3/$rel"
  if [[ -L "$target" ]]; then
    echo "Refusing stage3 symlink: $rel" >&2
    exit 1
  fi
  if [[ ! -e "$target" ]]; then
    mkdir -p -- "$(dirname "$target")"
    cp -p -- "$SRC_TREE/stage3/$rel" "$target"
  fi
done < "$manifest"
(
  cd "$REPO_ROOT/kernel/stage3"
  sha256sum --check --quiet "$manifest"
)
echo "Verified $(wc -l < "$manifest") device-local stage3 inputs."
echo "Done. Run git status to verify repository stays clean."
