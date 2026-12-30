# Architecture: 16 KiB CPU + 4 KiB GPU/SMMU Hybrid Mode on PDX234

## Overview

`v3-16k-b4r8` migrates Sony Xperia 1 V (`PDX234` / SM8550) from legacy 4 KiB CPU
page tables (`v2-4k-final`) to **native 16 KiB CPU page tables** matching Apple
iOS 27 (`24A446`) userland ABI expectations, while keeping GPU/SMMU hardware page
tables at **4 KiB** granularity.

## Key Engineering Changes

1. **Secondary Core Bring-Up (`B3`)**
   - `patches/xnu/xnu-16k-start-cpacr-isb.patch`: adds `isb sy` immediately after
     `msr CPACR_EL1, x0` in `osfmk/arm64/start.s` so NEON/FP enable is synchronized
     before any subsequent FP/SIMD instruction executes on SM8550 secondary cores.
   - `drivers/owners/ArmCpu.cpp`: under `XNU_ARM64_16K_PAGES`, expands
     `CpuDataEntries` to 16 entries (`0x100` B), cleans `0x20000` B of
     `bootstrap_pagetables` (8 x 16 KiB), cleans `0x4000` B per per-CPU data page,
     and cleans `native_pac_keys` (`0x100` B) before PSCI `CPU_ON`.
   - Result: `hw.pagesize=16384`, `hw.physicalcpu=8`, `cpu1..7 step=7 fail=0`.

2. **Boot Window, Retained FD & SPMI Alignment (`B2`)**
   - `patches/xnu/BootReset-pages.patch` & `patches/darwinboot/darwinboot-16k.patch`
     align the DarwinBoot handoff and kernel reset window for 16 KiB pages.
   - `drivers/owners/NativeUfs.cpp` aligns SPMI mappings to 16 KiB boundaries.
   - Retained UEFI firmware descriptor (`FD_BASE=0xa7100000`, `FD_SIZE=0x300000`)
     is verified offline with `tools/verify-fd.py` and `tools/verify-early.py`.

3. **Adreno 740 Hybrid 4 KiB SMMU + Scattered GMU iCache (`B4r8`)**
   - Under 16 KiB host allocation, large GMU iCache buffers may span many
     non-contiguous physical runs (`1013-1022` observed on device).
   - `drivers/adreno740/NativeAdrenoGmuMemory.cpp`, `NativeAdrenoGmuConfig.cpp`,
     and `NativeAdrenoGmuContext.cpp` guard scattered allocation behind
     `PDX_GMU_SCATTER`: the private `pdx_gmu_payloads()` view maps the write-combined
     iCache aperture contiguously through the SMMU while preserving the strict
     single-span physical ABI in `NativeAdrenoGmuContextPayloads()`.

4. **Iris3 VPU `boot_version` Retention (`B4r8`)**
   - `drivers/pdxvpu/iris3.c`, `iris3.h`, and `PdxVpuBoard.cpp` latch firmware
     version bytes (`boot_version` / `boot_size`) on initial `CAPS` success so
     post-boot idle power-down preserves verifiable startup telemetry without
     keeping VPU clocks powered.

5. **Dual-SIM Baseband & Explicit `pdp_ip1` IMS (`B4r8`)**
   - `drivers/pdxpower/` (`AdspProbe.cpp`, `PdxBridge76.h`, `PdxDial123.inc`,
     `PdxEsim.inc`, `PdxIsdr.inc`, `ModemHlos.inc`) fixes cold-boot Sahara/QMUX
     bring-up, preserves idle eUICC slot state, and keeps secondary IMS bound
     explicitly on `mux2` (`pdp_ip1` IPv6 + P-CSCF + bidirectional ESP).

6. **DPU4 Continuous Direct-Flip Invariants**
   - `CTL_TOP=0xf0020000`, `INTF1/2 AUTOREFRESH=0x80000001 / 0x00000000`.
   - Updates only `VIG0/1 +0x14/+0x24` and `CTL+0x018=0x3`; never writes `CTL_START`.
   - `IOSurface` backing stays retained/prepared until CB5 retirement completes.
