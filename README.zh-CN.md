# UniXNU PDX234（16K 开源版）

[English](README.md)

面向 **Sony Xperia 1 V（`PDX234` / `XQ-DQ72`，Qualcomm SM8550）** 的实验性独立板级开源仓库，支持以**原生 16 KiB CPU + 4 KiB GPU/SMMU 混合页模式**运行 **iOS 27.0.1（`24A446`、`iPhone14,7` / `D27AP`）**（对应验收快照 `v3-16k-b4r8`）。

基于开源项目 [UniXNU](https://github.com/UniXNU/UniXNU)（[unixnu.com](https://unixnu.com)）、[UniXNU-sm8550-common](https://github.com/UniXNU/UniXNU-sm8550-common) 及 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 与 [feeds.toml](feeds.toml) 所列上游生态构建。

> **实验性研究项目声明**
> - 本仓库**仅包含源码、补丁、构建脚本、主机单测与技术文档**；不包含任何 Apple 系统二进制、Sony/Qualcomm 固件、`ModemTaData.inc`、着色器缓存或个人设备数据。
> - 本仓库与官方 UniXNU 组织、Apple Inc.、Sony Corporation、Qualcomm Incorporated 无隶属或背书关系。**不接受任何赞助、捐赠或商业资助。**
> - 请勿仅为运行实验性移植而购买硬件。

## 核心特性（`v3-16k-b4r8`）

- **原生 16 KiB CPU + 4 KiB GPU/SMMU 混合架构**：`hw.pagesize=16384`、8 核 SMP（`hw.physicalcpu=8`）、从核 `CPACR_EL1` `isb sy` 屏障补丁（`patches/xnu/xnu-16k-start-cpacr-isb.patch`）、16K `bootstrap_pagetables` / `CpuDataEntries` 缓存清理（`drivers/owners/ArmCpu.cpp`）及 SPMI 映射对齐（`drivers/owners/NativeUfs.cpp`）。
- **GMU iCache 分段 SMMU 映射**：`PDX_GMU_SCATTER` 在 16K 分配器下通过 SMMU 将分段物理页（`1013-1022` spans）映射为连续 GMU 指令视图，无需大块物理连续内存。
- **Iris3 VPU 硬编硬解**：保留空载掉电前的 `boot_version` 校验信息（`drivers/pdxvpu/`），已通过 1080p30 录像编码与 Photos 硬解回放。
- **双卡 5G SA + IMS（`B4r8`）**：冷启自动 `mode=6/0`、`auto126`、显式 mux2 `pdp_ip1` IPv6 IMS 双向 ESP 及 eUICC 槽位保护，连续 5/5 冷启通过。
- **自包含补丁归档**：`patches/` 内置相对路径补丁（`xnu/`、`darwinboot/`、`native-metal/pdx234-19d7e70.patch`、`ath12k/ath12k-pdx234-intree-delta.patch`），配合 `feeds.toml` 清晰锚定上游版本。

## 硬件支持状态（`B4r8`，2026-12-30 实测）

数据来自 48 GiB 持久化 APFS 数据卷上的连续 5/5 冷启（`R29`-`R33`）及 897 s 多子系统回归测试。

| 子系统 | 状态 | 实测表现 / 备注 |
| --- | --- | --- |
| CPU / 16K SMP | 正常 | SM8550 8 核、`hw.pagesize=16384`、`cpu1..7 step=7 fail=0` |
| GPU（Adreno 740） | 正常 | `NativeMetal`（`19d7e70` + 补丁），`stage=97`、`icache_spans=1013-1022`、`33,367` 作业、`0` 故障/挂起/重启 |
| 显示（120 Hz OLED） | 正常 | DPU4 4 层 UBWC 2.0、`TE 120/120`、`22,784` 次翻帧、`0` 错误/欠载，连续 2 次物理息屏唤醒通过 |
| 视频（Iris3 VPU） | 正常 | 1080p30 硬编与 Photos 硬解正常，`boot_version` 保留，`broken=0`、`fault=0` |
| 相机（`UniXNUCam`） | 正常 | 取景、拍照 JPEG 与 1080p30 MOV 落盘持久化卷，`cameracaptured` 零崩溃 |
| 基带 / 5G SA / IMS | 正常 | 双卡 `NR/1` + `LTE/1`、`pdp_ip1` IPv6 IMS + P-CSCF + 双向 ESP、`bridge stop=0`，5/5 冷启通过 |
| Wi-Fi 7（WCN7850） | 正常 | 自动重连、`wifi_nw state=6 err=0`、Safari 重载 `0` 停顿 / `0` 拒收 / `0` `peer_id 0` 错误 |
| 蓝牙（WCN7850） | 正常 | SE14 UART HCI `mode=3 phase=9 healthy=1`，实时扫描活跃、已配对设备保留 |
| 音频与麦克风 | 正常 | 双 CS35L45 + 底部 DMIC1（`+24 dB`），`rc=0 st=60 err=0 underrun=0`（现场人耳听感待复核） |
| 侧边指纹（ET713） | 正常 | `UniXNUFP`/`libBKDM1` 就绪、TA 自动加载、RPMB RAM 影子（`+0` 写入；现场按压待复核） |
| 存储与持久化 | 正常 | 原生 UFS 根卷 + 48 GiB 持久化 APFS Data（`mode=2 state=2 err=0 poisoned=0`） |
| 电池 / ADSP / RTC | 正常 | `adsp st=13 err=0 to_err=0`，只读 RTC `valid=1` 与运行时长一致 |
| 触感马达（CS40L25A） | 部分（P2） | 固件正常加载（`rev=b1 state=cb/cb waves=14/14`），`1147dda` 轮询修复已在 `B4r8` 内；本次低电回归因单帧 `3493 mV < 3500 mV` 触发驱动 `powerGate` 保护锁停（`hold=3`），待满电复验出振 |
| MobileSafari | 正常 | 页面正常加载；单份模拟报告 `ExcUserFault`（`bug_type=308`）已反汇编证实为苹果内部 `+[WebView initialize]` WebKit1 弃用提醒（非致命，进程未退） |

完整矩阵与现场待补测项（真呼/短信、`iperf` 吞吐、听感、指纹按压、实体震感）见 [docs/HARDWARE-MATRIX.md](docs/HARDWARE-MATRIX.md)。

## 目录结构

```text
UniXNU-pdx234/
  board/                 # defconfig、DTS、双启动头、Sony UEFI overlay、OS profile
  drivers/               # PDX234 内核驱动源码（零固件、零 ModemTaData.inc）
  userspace/             # HAL 插件、注入库、pdx-hotd、SSH 维护脚本（附 SOURCES.md）
  patches/               # xnu/、darwinboot/、native-metal/、ath12k/、sm8550-common/ 等补丁
  build/                 # Stage 3 构建脚本、XnuPrelink、封包脚本
  tools/                 # 卫生扫描、gate-16k.py、pack_and_verify.py、诊断工具
  tests/                 # 离线主机单元测试（16K 桥接、B4r8 主机、基带、指纹、Wi-Fi）
  docs/                  # 架构说明、构建指南、硬件矩阵、上游同步记录
  .github/workflows/     # CI：脱敏门禁、Python 语法检查、主机单测
  board.toml             # UniXNU schema v2 板级配置（16K CPU + 4K GPU）
  feeds.toml             # 外部上游仓库锚点记录
  porting.toml           # 结构化子系统验证记录
  proprietary-files.txt  # 用户自提专有固件与 IPSW 清单
  local.toml.example     # 本地路径覆盖模板
  LICENSE                # BSD-2-Clause-Patent
  THIRD_PARTY_NOTICES.md # 完整上游致谢与协议说明
```

## 快速开始

1. 按 [proprietary-files.txt](proprietary-files.txt) 从自有设备及官方 IPSW 提取所需输入，复制 `local.toml.example` 为 `local.toml`（已被 `.gitignore` 忽略）。
2. 参考 [docs/BUILD.md](docs/BUILD.md) 配置环境变量（`PDX_CLEAN_ROOT`、`PDX_WORK_ROOT`、`PDX_GPU_REF`、`PDX_ATH12K_DIR`、`PDX_BASELINES_DIR`）并使用 `tools/stage-local-assets.sh` 挂接本地资产。
3. 运行离线校验：
   ```sh
   python3 tools/check_release_hygiene.py
   python3 -m compileall -q build tools tests
   PYTHONPATH=tools python3 tests/pdx234-16k/test_battery_guard.py
   ```
4. 16 KiB 混页设计说明见 [docs/ARCHITECTURE-16K.md](docs/ARCHITECTURE-16K.md)。

## 许可与致谢

本仓原创代码采用 **BSD-2-Clause-Patent** 协议（[LICENSE](LICENSE)）。针对 Apple XNU 的补丁适用 **APSL 2.0**，`ath12k` 组件沿用上游 **BSD-3-Clause-Clear / Dual BSD/GPL**。详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
