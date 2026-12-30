# PDX234 Userland / HAL / Daemon Source Index

All active userland sources consolidated from scattered `${PDX_RUNS_DIR}\*` directories into one Git-tracked tree.

| Component | Artifact | In-Tree Path | Original Source |
|---|---|---|---|
| **pdx-hotd** (v3.2) | `pdx-hotd` | `userland/pdx-hotd/` (`legacy-v2/`) | `runs/nm-heal8-perf-hotd28/hotd32/` (`runs/nm-vpu-v2/hotd/device/`) |
| **pdx-run** | `pdx-run` | `userland/pdx-run/pdx-run.c` | `runs/nm-mega-all5/src/pdx-run.c` |
| **UniXNUBB** | `UniXNUBB.dylib` | `userland/UniXNUBB/` | `runs/nm-r72/c130b/bb_dylib/` |
| **UniXNULayout** | `UniXNULayout.dylib` | `userland/UniXNULayout/unixnu_layout.m` | `runs/nm-r79/layout_dylib/unixnu_layout.m` |
| **UniXNUBacklight** | `UniXNUBacklight.dylib` | `userland/UniXNUBacklight/BacklightMode.m` | `runs/nm-r46/BacklightMode.m` |
| **ShengAudio** | `ShengAudio.driver` | `userland/ShengAudio/ShengAudioPlugIn.c` | `runs/nm-r72/c131/hal/ShengAudioPlugIn.c` |
| **UniXNUFP + libBKDM1** | `UniXNUFP.dylib`, `libBKDM1.dylib` | `userland/UniXNUFP/` | `runs/nm-fp-f3/c6r2/src/` (+ `04-libbkdm1-ul11-ul13.patch`) |
| **UniXNUCam** | `UniXNUCam.dylib` | `userland/UniXNUCam/` | Reconstructed: `nm-cam-c39/user` + `c41r5` + `isp-v36` + `p0r8` + `02b-camera-uc9.patch` |
| **UniXNUVideo** | `UniXNUVideo.dylib` | `userland/UniXNUVideo/` | `runs/nm-cam-c41/vpu/src/user/` + `runs/nm-daily-g/src/vpu/iris_vt_decoder.c` |
| **QcaBluetooth** | BT userland | `userland/bt-hap-rtc/QcaBluetooth/` | `${PDX_WORK_ROOT}/bt-hap-rtc-userland/QcaBluetooth/` |
| **SSH Maint** | `dropbear` scripts/patches | `userland/ssh-maint/` | `runs/nm-core-fix-ad/ssh-maint/` (keys/binaries excluded) |
