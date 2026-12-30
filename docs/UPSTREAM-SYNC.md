# Upstream Sync & Companion Fork Audit (2026-12-30)

Revisions checked via GitHub API on 2026-12-30 against local PDX234 16K `B4r8`
(`v3-16k-b4r8` / `48dcc58`) and earlier 4K release snapshots.

## 1. Upstream Repository Comparison

| Repository | Upstream HEAD (2026-12-30) | PDX234 16K `B4r8` Base | Notes |
| --- | --- | --- | --- |
| `UniXNU/UniXNU` | `bd69c18` | 16K base snapshot (`58fd80f` equiv.) | Upstream delta is docs-only (`refresh device records`). |
| `UniXNU/UniXNU-sm8550-common` | `e595ea0` | `e595ea0` (4K parity `a9f45dc`) | Matches `UniXNU-sheng` pin. |
| `UniXNU/UniXNU-sheng` | `d08f67e` | Reference | Bumped `NativeMetal` (`2ff51c4`, PR #155) and `QcomIris` (`3944d594`). |
| `UniXNU/UniXNU-fuxi` | `b829e46` | Reference | SM8550 iOS 27.0.1 (`24A446`) board layout reference. |
| `UniXNU/NativeMetal` | `2ff51c4` (PR #155) | `19d7e70` + `patches/native-metal/pdx234-19d7e70.patch` | Older 4K fork sat on `24d1597` (`a2eaccf`); upgrade candidate when syncing PR #155. |
| `UniXNU/Ath12kWifi` | `247804b` (PR #31) | In-tree (`aa9a1b0` + PDX234 delta) | Older 4K fork sat on `aa9a1b0` (`3aaa693`); upstream adds workqueue crash-cancel fix (#31). |
| `UniXNU/GopFramebuffer` | `9c23b50` | Reference for `drivers/dpu4/` | Latest `sheng` DPU4 branch merged upstream. |
| `UniXNU/QcomSdx70Baseband` | `2aeb17b` (PR #24) | Board logic in `drivers/pdxpower/` | PR #25 already mirrored; PR #24 has revert notes so intentionally skipped. |

## 2. Companion Fork Sync Recommendation

| Companion Repo | Old Published Fork Snapshot | Status vs `v3-16k-b4r8` | Sync Needed? |
| --- | --- | --- | --- |
| `NativeMetal` | `a2eaccf` (based on `24d1597`, 4K R83 c3) | **Behind**: 16K B4r8 runs on `19d7e70` + 7-file delta (638+, 33-) | **Yes** if publishing a companion fork branch. Exact diff is already archived in `patches/native-metal/pdx234-19d7e70.patch` so this repo stays self-contained. |
| `Ath12kWifi` | `3aaa693` (based on `aa9a1b0`, 4K R80) | **Minor delta**: in-tree `drivers/ath12k-wifi/` adds `nw_batch.h` and TX-ring/radio-stop refinements across 3 `.c` files + `apply-ath12k-patches.py` | **Optional**: full source is already included in `drivers/ath12k-wifi/` and exact delta is archived in `patches/ath12k/ath12k-pdx234-intree-delta.patch`. |
