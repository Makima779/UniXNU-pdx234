# Build & Verification Guide

This repository contains source, patches, and tools only. Proprietary Apple IPSW
inputs and Sony/Qualcomm device firmware must be extracted locally (see
[proprietary-files.txt](../proprietary-files.txt)).

## 1. Prerequisites

- Linux build host (e.g., Ubuntu 24.04) with `python3`, `clang`/`llvm`, `lld`,
  `gcc`/`g++`, `git`, `cargo`/`rustc` (for `NativeMetal`).
- Upstream checkouts pinned in [feeds.toml](../feeds.toml) (override via
  `local.toml` or environment variables).
- Extracted proprietary inputs placed under `./inputs/` (ignored by Git).

## 2. Environment Variables

All machine-specific paths have been removed from scripts and replaced with
environment variables:

| Variable | Purpose |
| --- | --- |
| `PDX_CLEAN_ROOT` | Read-only base tree (XNU / IPSW extracted inputs) |
| `PDX_WORK_ROOT` | Workspace holding `xnu-16k-base`, `native-metal-19d7e70`, etc. |
| `PDX_GPU_REF` | Adreno 740 driver directory (defaults to `drivers/adreno740/`) |
| `PDX_ATH12K_DIR` | Ath12kWifi directory (defaults to `drivers/ath12k-wifi/`) |
| `PDX_BASELINES_DIR` | Local protected baseline boot images (used by `tools/check_baselines.py`) |
| `PDX_FAT_TEMPLATE_IMG` | Stock/template FAT boot image used by `tools/pack_and_verify.py` |
| `PDX_SERIAL` | Target handset serial for optional live flashing tools |
| `PDX_IPSW` | Local iOS 27.0.1 (`24A446`) IPSW path |

## 3. Staging Local Assets

Place your locally extracted `ModemTaData.inc`, `vpu30_4v.mbn`, and `ath12k`
dependency directory in your private workspace, then link them with:

```sh
./tools/stage-local-assets.sh
```

Never commit staged assets (`.gitignore` and `tools/check_release_hygiene.py`
reject them automatically).

## 4. Companion Driver Builds

- **NativeMetal (`19d7e70`)**:
  ```sh
  git clone https://github.com/UniXNU/NativeMetal.git ../NativeMetal
  git -C ../NativeMetal checkout 19d7e70
  git -C ../NativeMetal apply ../UniXNU-pdx234-16k/patches/native-metal/pdx234-19d7e70.patch
  ```
- **XNU (`12377.121.6`, 16K)**:
  Apply `patches/xnu/series-16k.txt` (with env variables expanded),
  `patches/xnu/BootReset-pages.patch`, and `patches/xnu/xnu-16k-start-cpacr-isb.patch`.
- **Ath12kWifi**:
  Either use the in-tree `drivers/ath12k-wifi/` directly or apply
  `patches/ath12k/ath12k-pdx234-intree-delta.patch` over the pinned base.

## 5. Offline Gates (Required Before Any Live Flash)

1. `python3 tools/check_release_hygiene.py` — 0 violations across all categories.
2. `python3 tools/check_baselines.py` — verify local fallback images are intact.
3. `python3 tools/gate-16k.py` — 16K build/ABI static gate (configure env vars above).
4. `python3 tools/pack_and_verify.py` — verifies:
   - `strict prelink`: `0 unresolved / 0 stub`
   - FAT readback `unixnu.toml` SHA-256 matches approved profile
   - `kernel.macho.adt == 14,492` bytes
   - Boot image `<= 98,304 KiB`
   - Full `NGPUADD2` & `stage3/*.dylib` CDHash cross-check against `owner-trust.bundle`
