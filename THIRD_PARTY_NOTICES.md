# Third-Party Notices & Licensing

This repository contains board bring-up code, kernel drivers, userspace HAL
adapters, build/packaging tools, offline host tests, and patches for running
[UniXNU](https://github.com/UniXNU/UniXNU) on the Sony Xperia 1 V (`PDX234` /
Qualcomm SM8550) in native 16 KiB CPU / 4 KiB GPU & SMMU hybrid page mode.

## 1. Original Repository Code

Unless an individual file or subdirectory carries its own license header or
`LICENSE` file, original code in this repository is licensed under the
**BSD-2-Clause-Patent** license (see [LICENSE](LICENSE)), matching the
upstream UniXNU repository convention.

## 2. Upstream UniXNU Ecosystem

This port builds directly on the shared architecture, drivers, and porting
documentation of the official UniXNU organization and early community work:

- **UniXNU Core & Build System**: `UniXNU/UniXNU` (reference `bd69c18`, docs at
  <https://unixnu.com>) — BSD-2-Clause-Patent.
- **SM8550 Common Platform**: `UniXNU/UniXNU-sm8550-common` (reference
  `e595ea0`, prior parity base `a9f45dc`) — BSD-2-Clause-Patent.
- **Board References**: `UniXNU/UniXNU-sheng` (`d08f67e`) and
  `UniXNU/UniXNU-fuxi` (`b829e46`) — BSD-2-Clause-Patent.
- **Graphics (`NativeMetal`)**: `UniXNU/NativeMetal` (`2ff51c4` upstream HEAD;
  PDX234 16K B4r8 tested against `19d7e70` + `patches/native-metal/pdx234-19d7e70.patch`,
  with legacy 4K diff `patches/native-metal/native-metal-r83-24d1597.diff` retained
  for reference).
- **Display (`GopFramebuffer`)**: `UniXNU/GopFramebuffer` (`9c23b50`) — see
  `drivers/dpu4/LICENSE.GopFramebuffer`, `drivers/dpu4/LICENSE.UniXNU-sheng`, and
  `drivers/dpu4/LICENSE.UniXNU-sm8550-common`.
- **Wi-Fi 7 (`Ath12kWifi`)**: `UniXNU/Ath12kWifi` (`247804b` upstream HEAD;
  base `aa9a1b0` + PDX234 deltas in `drivers/ath12k-wifi/` and `patches/ath12k/`).
- **Baseband (`QcomSdx70Baseband`)**: `UniXNU/QcomSdx70Baseband` (`2aeb17b`)
  and board IPC/QMI/QRTR design references.
- **Video (`QcomIris`)**: Upstream Iris3 HFI design references applied to
  `drivers/pdxvpu/`.
- **Earlier PDX234 Public Foundation**: `Sulee7z/UniXNU-pdx234-public` and
  community PDX234 bring-up notes.

Please retain all upstream copyright notices and license files present inside
`drivers/adreno740/`, `drivers/dpu4/`, `drivers/pdxbt/`, and `build/XnuPrelink/`.

## 3. External Upstream Licenses

- **Apple XNU Kernel Patches** (`patches/xnu/`, `patches/upstream-parity/`,
  `patches/upstream-startup/`): Patches modifying Apple XNU (`12377.121.6`)
  files are subject to the **Apple Public Source License (APSL) 2.0**. No Apple
  binaries, IPSWs, kernelcaches, or proprietary plists are distributed here.
- **Linux Mainline / Qualcomm `ath12k` & `mac80211`/`cfg80211`**
  (`drivers/ath12k-wifi/`, `patches/ath12k/`): Follow upstream
  **BSD-3-Clause-Clear / Dual BSD/GPL** licensing as stated in upstream source
  headers.
- **Qualcomm Bluetooth Transport** (`drivers/pdxbt/`): See
  `drivers/pdxbt/QcaBluetooth.LICENSE`, `drivers/pdxbt/QcaBluetooth.NOTICE.md`,
  and `drivers/pdxbt/LICENSES/`.
- **Qualcomm SoC IPC / GLINK / SMEM / RPMh / MDT / QMI**: Board implementations
  referencing public Linux mainline SM8550 register definitions and QMI IDL
  documentation.

## 4. Official Scope, Trademarks & Non-Commercial Notice

- This repository is an independent community hardware-compatibility research
  port for PDX234. It is not affiliated with, sponsored by, or endorsed by the
  official UniXNU organization, Apple Inc., Sony Corporation, or Qualcomm
  Incorporated.
- **No sponsorship, donation, or commercial funding is accepted or solicited.**
- Apple, iOS, iPhone, iPadOS, macOS, Touch ID, Metal, VideoToolbox, and
  CoreAudio are trademarks of Apple Inc. Sony and Xperia are trademarks of Sony
  Corporation. Qualcomm, Snapdragon, and Adreno are trademarks of Qualcomm
  Incorporated.
