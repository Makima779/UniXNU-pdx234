# Hardware Verification Matrix (`v3-16k-b4r8`, 2026-12-30)

All measurements below were collected on a Sony Xperia 1 V (`PDX234`, SM8550)
booting iOS 27.0.1 (`24A446`, `iPhone14,7` / `D27AP`) with a 48 GiB persistent
APFS Data volume (`boot-pdx234-16k-persist2-b4r8.img`, 96,544 KiB).

## Cold-Boot Reliability (`R29`-`R33`, 5/5 PASS)

| Round | First Valid 4/1 (s) | icache Spans | GPU Jobs | DPU Flips | TE | IMS (`pdp1`) | ESP Tx/Rx | Result |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- | --- |
| R29 | 44.06 | 1014 | 3708 | 1449 | 119/119 | Up / IPv6 / 2 P-CSCF | 13 / 11 | PASS |
| R30 | 44.03 | 1013 | 2791 | 954 | 119/119 | Up / IPv6 / 2 P-CSCF | 12 / 10 | PASS |
| R31 | 44.05 | 1022 | 2781 | 921 | 120/120 | Up / IPv6 / 2 P-CSCF | 13 / 9 | PASS |
| R32 | 44.02 | 1016 | 2728 | 887 | 119/119 | Up / IPv6 / 2 P-CSCF | 13 / 10 | PASS |
| R33 | 44.03 | 1017 | 3506 | 1516 | 119/119 | Up / IPv6 / 2 P-CSCF | 12 / 9 | PASS |

## 897 s Multi-Subsystem Regression Summary

- **Boot & Memory**: USB ready at `30.2 s`; `hw.pagesize=16384`; `hw.physicalcpu=8`; `vm.compressor.mode=32` (`swap=0/0`).
- **Display & GPU**: `scroll20` Settings list (`41` swipes / `20.843 s`): `DPU4 flips +2479` (`118.94 fps`), `gpu_jobs +2486`, `gpu_faults=0`, `panel_err=0`, `TE 120/120`. Final at `t=897 s`: `GPU jobs=33367`, `DPU4 flips=22784`, `hangs/restarts/faults/errors/underruns=0`.
- **Sleep / Wake**: 2x consecutive physical `PWR` sleep/wake (`~3.6 s`), `sleep 3->4->5`, `wake 2->3->4`, restored 120 Hz & `TE 120/120`.
- **Camera & VPU**: `cameracaptured` zero crashes; still JPEG (`2,418,087 B`) and 1080p30 MOV (`10,114,577 B`, `0:05`) saved; encode & Photos HW decode `fault=0 poison=0 broken=0`, idle `all_off=1`.
- **Audio**: `AUDIO rc=0 st=60 err=0 i2cfail=0 underrun=0`; dual CS35L45 amps (`0x30`/`0x31`) and DMIC1 (`+24 dB`); tone preview incremented writes/peaks.
- **Wi-Fi 7 & BT**: Auto-connected `wifi_nw state=6 err=0`, `0` stalls/refused/`peer_id 0`; BT `mode=3 phase=9 healthy=1` with live scan RX/TX/IRQ growth.
- **Dual-SIM 5G SA + IMS**: `mode=6/0`, `s1=NR/1`, `s2=LTE/1`, `pdp0=1/1`, `pdp1=0/1`, `pdp1Up=1 pdp1V6=1 pdp1Pcscf=2 pdp1EspTx=11 pdp1EspRx=8`, `bridge stop=0`, `CommCenter` stable.
- **Fingerprint**: `FP_F1/F2 ready=1 init=1 autoload=ok ta_ret=0 deny_wr=0`, RPMB `+0`.
- **Storage & RTC**: `PERSIST mode=2 state=2 hdr=0 ready=1 err=0 poisoned=0`; `kern.pdx_rtc valid=1 writes=0` elapsed delta matched uptime.
- **Crash Audit**: Zero new crashes across `SpringBoard`, `backboardd`, `SBRendererService`, `CommCenter`, `audiomxd`, `mediaserverd`, `cameracaptured`, `Photos`, `Spotlight`.

## Open P2 Observations & Unverified In-Person Scope

- **CS40L25A Haptics (`hold=3 phase=5 reason=16 low=1`)**: Offline audit confirmed `1147dda` is already compiled into `B4r8`; the regression sample tripped the driver's `< 3500 mV` battery `powerGate` (`3493 mV` at `t=88.77 s`, pulling reset GPIO low). Retest at charged battery (`>= 30%`, `>= 3800 mV` open-circuit).
- **MobileSafari `bug_type=308`**: Confirmed via 52-frame DSC symbolization to be Apple's benign internal `+[WebView initialize]` WebKit1 deprecation notice (`is_simulated=1`, non-fatal, PID unchanged; identical on 4K). No kernel or WebKit change needed.
- **Pending In-Person Verification**: Acoustic speaker quality, physical fingerprint press unlock, physical haptic sensation, real voice/SMS calls, LAN `iperf` throughput, and individual QSH sensor sampling rates.
