# UniXNU PDX234 (16K)

[简体中文](README.zh-CN.md)

Experimental standalone board repository for running **iOS 27.0.1 (`24A446`, `iPhone14,7` / `D27AP`)** on the **Sony Xperia 1 V (`PDX234` / `XQ-DQ72`, Qualcomm SM8550)** in **native 16 KiB CPU / 4 KiB GPU & SMMU hybrid page mode** (`v3-16k-b4r8`).

Built on the open-source [UniXNU](https://github.com/UniXNU/UniXNU) framework ([unixnu.com](https://unixnu.com)), [UniXNU-sm8550-common](https://github.com/UniXNU/UniXNU-sm8550-common), and upstream ecosystem drivers listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [feeds.toml](feeds.toml).

> **Experimental Research Software — Read Carefully**
> - This repository distributes **source code, patches, build tooling, tests, and documentation only**. Zero Apple OS binaries, Qualcomm/Sony firmware blobs, `ModemTaData.inc`, shader caches, or device-private data are included.
> - Not affiliated with or endorsed by the official UniXNU organization, Apple Inc., Sony Corporation, or Qualcomm Incorporated. **No sponsorship, donation, or commercial funding is accepted.**
> - Do not purchase hardware specifically to run experimental ports.

## Highlights (`v3-16k-b4r8`)

- **Native 16 KiB CPU + 4 KiB GPU/SMMU Hybrid Mode**: `hw.pagesize=16384`, 8-core SMP (`hw.physicalcpu=8`), `CPACR_EL1` `isb sy` secondary bring-up fix (`patches/xnu/xnu-16k-start-cpacr-isb.patch`), 16K `bootstrap_pagetables` / `CpuDataEntries` cache cleans (`drivers/owners/ArmCpu.cpp`), and SPMI alignment (`drivers/owners/NativeUfs.cpp`).
- **Scattered GMU iCache Aperture**: `PDX_GMU_SCATTER` maps Adreno 740 GMU iCache contiguously through SMMU across 16K-allocated segments (`1013-1022` spans) without requiring physically contiguous allocation.
- **Iris3 VPU Hardware Encode/Decode**: Retained `boot_version` telemetry survives idle power-down (`drivers/pdxvpu/`), verified across 1080p30 capture and playback.
- **Dual-SIM 5G SA + IMS (`B4r8`)**: Automated `mode=6/0` bring-up, `auto126`, explicit mux2 `pdp_ip1` IPv6 IMS with bidirectional ESP, and eUICC slot preservation verified 5/5 on cold boot.
- **Self-Contained Patch Archive**: Relative patches for `xnu`, `darwinboot`, `native-metal` (`19d7e70`), and `ath12k` (`aa9a1b0` delta) are bundled under `patches/` alongside `feeds.toml`.

## Hardware Status (`B4r8` Verified 2026-12-30)

Verified across 5/5 consecutive cold boots (`R29`-`R33`) and an 897 s multi-subsystem regression on a 48 GiB persistent APFS Data volume.

| Subsystem | Status | Verified Behavior / Notes |
| --- | --- | --- |
| CPU / 16K SMP | Working | 8-core SM8550, `hw.pagesize=16384`, `cpu1..7 step=7 fail=0` |
| GPU (Adreno 740) | Working | `NativeMetal` (`19d7e70` + patch), `stage=97`, `icache_spans=1013-1022`, `33,367` jobs, `0` faults/hangs/restarts |
| Display (OLED 120 Hz) | Working | DPU4 4-layer UBWC 2.0, `TE 120/120`, `22,784` flips, `0` errors/underruns, 2x physical sleep/wake |
| Video (Iris3 VPU) | Working | HW 1080p30 encode + Photos HW decode, `boot_version` retained, `broken=0`, `fault=0` |
| Camera (`UniXNUCam`) | Working | Live viewfinder, still JPEG & 1080p30 MOV saved to persistent Data, `0` `cameracaptured` crashes |
| Baseband / 5G / IMS | Working | Dual-SIM `NR/1` + `LTE/1`, `pdp_ip1` IPv6 IMS + P-CSCF + bidirectional ESP, `bridge stop=0`, 5/5 cold boots |
| Wi-Fi 7 (WCN7850) | Working | Auto-reconnect, `wifi_nw state=6 err=0`, `0` stalls / `0` refused / `0` `peer_id 0` errors |
| Bluetooth (WCN7850) | Working | SE14 UART HCI `mode=3 phase=9 healthy=1`, active live scan, paired device retention |
| Audio & Mic | Working | Dual CS35L45 amps + LPASS DMIC1 (`+24 dB`), `rc=0 st=60 err=0 underrun=0` (in-person ear check pending) |
| Fingerprint (ET713) | Working | `UniXNUFP`/`libBKDM1` daemon ready, TA autoload OK, RAM-shadowed RPMB (`+0` writes; physical press pending) |
| Storage & Persistence | Working | Native UFS root + 48 GiB persistent APFS Data (`mode=2 state=2 err=0 poisoned=0`) |
| Battery / ADSP / RTC | Working | `adsp st=13 err=0 to_err=0`, read-only RTC `valid=1` matches uptime |
| Haptics (CS40L25A) | Partial (P2) | Firmware loads (`rev=b1 state=cb/cb waves=14/14`) and includes the `1147dda` polling fix; the low-battery regression sample tripped the driver's `< 3500 mV` `powerGate` (`3493 mV`, `hold=3`), pending charged-battery tactile recheck |
| MobileSafari | Working | Loads pages cleanly; the single simulated `ExcUserFault` (`bug_type=308`) is confirmed to be Apple's benign internal `+[WebView initialize]` WebKit1 deprecation notice (non-fatal, PID unchanged) |

Details and unverified in-person items (real voice/SMS calls, `iperf` throughput, acoustic quality, physical fingerprint press, tactile vibration) are listed in [docs/HARDWARE-MATRIX.md](docs/HARDWARE-MATRIX.md).

## Repository Layout

```text
UniXNU-pdx234/
  board/                 # Defconfigs, DTS, dual-boot header, Sony UEFI overlay, OS profiles
  drivers/               # PDX234 kernel drivers (adreno740, ath12k-wifi, pdxpower, pdxvpu,
                         # pdxcam, pdxaudio, pdxhap, pdxbt, pdxrtc, dpu4, ufs_v2, m2, sysfix,
                         # wifi, display, owners) — zero firmware or ModemTaData.inc
  userspace/             # HAL plugins, injection dylibs, pdx-hotd, SSH maint scripts (SOURCES.md)
  patches/               # Bundled patches: xnu/, darwinboot/, native-metal/, ath12k/,
                         # sm8550-common/, baseband/, host/, upstream-parity/, upstream-startup/
  build/                 # Stage 3 builders, XnuPrelink, repack scripts
  tools/                 # Hygiene scanner, gate-16k.py, pack_and_verify.py, diagnostics
  tests/                 # Offline host unit tests (16K bridge, B4r8 host, baseband, FP, Wi-Fi)
  docs/                  # Architecture, build guide, hardware matrix, upstream sync audit
  .github/workflows/     # CI: hygiene check, Python compile check, host unit tests
  board.toml             # UniXNU schema v2 board configuration (16K CPU + 4K GPU)
  feeds.toml             # Pinned upstream & reference repository revisions
  porting.toml           # Structured subsystem verification record
  proprietary-files.txt  # User-extracted firmware & IPSW input checklist
  local.toml.example     # Local checkout override template
  LICENSE                # BSD-2-Clause-Patent
  THIRD_PARTY_NOTICES.md # Full upstream & license attribution
```

## Quick Start (Build & Verify)

1. Review [proprietary-files.txt](proprietary-files.txt) and extract required inputs from your own device and official Apple IPSW. Copy `local.toml.example` to `local.toml` (ignored by Git).
2. See [docs/BUILD.md](docs/BUILD.md) for configuring environment variables (`PDX_CLEAN_ROOT`, `PDX_WORK_ROOT`, `PDX_GPU_REF`, `PDX_ATH12K_DIR`, `PDX_BASELINES_DIR`) and staging local assets (`tools/stage-local-assets.sh`).
3. Run offline repository checks:
   ```sh
   python3 tools/check_release_hygiene.py
   python3 -m compileall -q build tools tests
   PYTHONPATH=tools python3 tests/pdx234-16k/test_battery_guard.py
   ```
4. For architectural details on the 16 KiB hybrid layout, see [docs/ARCHITECTURE-16K.md](docs/ARCHITECTURE-16K.md).

## Licensing & Attribution

Original code in this repository is licensed under **BSD-2-Clause-Patent** ([LICENSE](LICENSE)). Patches targeting Apple XNU carry **APSL 2.0**, and `ath12k` components retain upstream **BSD-3-Clause-Clear / Dual BSD/GPL** terms. Full details in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
