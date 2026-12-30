// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 Fingerprint F1.75 First-SPI Hardware Self-Test, Voltage Guard & Touch Coexistence Core
// Pure C++17 header shared 1:1 between XNU kernel (PdxFpF1Probe.cpp) and Clang 21 host unit tests.
//
// 7 INVIOLABLE HARDWARE & SECURITY REDLINES:
//   1. Zero touch on TZ-reserved TLMM GPIO 32..39 (0x0F120000..0x0F127FFF) & QUP1_SE2 MMIO (0x00A88000):
//      Only read-only verification of parent gcc_qupv3_wrap_1_{m,s}_ahb_clk CBCR (0x0012327C / 0x00123280) is permitted.
//   2. Zero touch on UFS shared rails (L1E / L3E / ldoe1 / ldoe3) & TLMM GPIO 72.
//   3. Zero RPMB writes: Type 1 / Type 3 / 0x103 / 0x21001 permanently refused with -EPERM (-1); wc_pre == wc_post.
//   4. Zero biometric capture / enrollment / export: only non-sensitive hardware init, Chip ID read & register self-test.
//   5. Mandatory pm_humu_bob1 ("bobb1") voltage clamp [3400..3800 mV] & deterministic RAII fallback to 3400 mV + GPIO 9 LOW
//      on ALL normal, error, and timeout exit paths; zero boot auto-run.
//   6. Zero bare 0xD1000000 DRAM, zero secret / UID / PII logging (128 B sensor info buffer volatile-zeroed immediately).
#ifndef PDX_FP_F175_CORE_H
#define PDX_FP_F175_CORE_H

#include "PdxFpF15Core.h"

namespace pdx_fp_f175 {

using namespace pdx_fp_f1;
using namespace pdx_fp_f15;

// ============================================================================
// 1. Hardware Constants & Redline Boundary Guards
// ============================================================================
static constexpr const char *kBob1RailName          = "bobb1";
static constexpr uint32_t    kSonySharedClientFp    = 7U;       // Free slot < SONY_SHARED_CLIENTS (8)
static constexpr uint32_t    kBob1VoteMode          = 7U;       // NPM / active mode per SonySharedResources
static constexpr uint32_t    kBob1DefaultMv         = 3400U;    // 3.40 V (3,400,000 uV = 0x33E140)
static constexpr uint32_t    kBob1ActiveMv          = 3800U;    // 3.80 V (3,800,000 uV = 0x39FBC0)
static constexpr uint32_t    kBob1MinAllowedMv      = 3400U;
static constexpr uint32_t    kBob1MaxAllowedMv      = 3800U;
static constexpr uint32_t    kBob1MinAllowedUv      = 3400000U;
static constexpr uint32_t    kBob1MaxAllowedUv      = 3800000U;
static constexpr uint32_t    kBob1ReadbackTolMv     = 60U;      // Hardware VRM readback tolerance (+/- 60 mV)

// Stock Sony timing floors (et603_int/decomp.c:491-504, 570 & dmesg.txt:1060-1065)
static constexpr uint32_t    kBob1SettleDelayMs     = 3U;
static constexpr uint32_t    kGpio9PowerOnDelayMs   = 16U;      // >= 15 ms (stock 15.4 ms)
static constexpr uint32_t    kGpio9PowerOffDelayMs  = 50U;      // Stock et603_int::do_egisfp_power_onoff msleep(50)
static constexpr uint32_t    kGpio42ResetLowMs      = 10U;      // Stock et603_int::do_egisfp_reset 10 ms LOW
static constexpr uint32_t    kGpio42ResetHighMs     = 15U;      // >= 13 ms (stock 13.3 ms HIGH)

// SM8550 TLMM GPIO 40 pin & interrupt configuration (et603_int/decomp.c:217-243, 308-313, 565-570;
// BluetoothProbe.cpp:124-134, 218; pinctrl-msm.c):
//   TLMM_GPIO_CFG (0x00):
//     0x001 = input, PULL_DOWN (boot default / stock egis_irq_low on disarm)
//     0x003 = input, PULL_UP   (stock sm_gpio_40_input_pull_up while armed)
//   TLMM_GPIO_INTR_CFG (0x08):
//     [7:5] TARGET_PROC   = 011 (0x60 = APPS)
//     [4]   RAW_STATUS_EN = 1   (0x10)
//     [3:2] INTR_DECT_CTL = 00  (0x00 = LEVEL), 01 (0x04 = POS_EDGE)
//     [1]   INTR_POL_CTL  = 1   (0x02 = HIGH)
//     [0]   INTR_ENABLE   = 0/1
static constexpr uint32_t    kTlmmGpio40CfgPullDown   = 0x001U;
static constexpr uint32_t    kTlmmGpio40CfgPullUp     = 0x003U;
static constexpr uint32_t    kTlmmIntrCfgLevelHighDis = 0x60U | 0x10U | 0x00U | 0x02U; // 0x72
static constexpr uint32_t    kTlmmIntrCfgLevelHighEn  = kTlmmIntrCfgLevelHighDis | 0x01U; // 0x73
static constexpr uint32_t    kTlmmIntrCfgPosEdgeDis   = 0x60U | 0x10U | 0x04U | 0x02U; // 0x76
static constexpr uint32_t    kTlmmIntrCfgPosEdgeEn    = kTlmmIntrCfgPosEdgeDis | 0x01U;   // 0x77

static inline uint32_t f175Gpio40IntrCfg(bool levelHigh, bool enable) {
    const uint32_t base = levelHigh ? kTlmmIntrCfgLevelHighDis : kTlmmIntrCfgPosEdgeDis;
    return enable ? (base | 0x01U) : base;
}

// SM8550 GCC parent QUPv3_1 AHB CBCR physical addresses (verified from tz_a.img @ 0x157b0830 / 0x157b0868)
static constexpr uint64_t    kGccBasePa                   = 0x00100000ULL;
static constexpr uint64_t    kGccSpanBytes                = 0x001F4200ULL;
static constexpr uint64_t    kGccQupv3Wrap1CbcrPagePa     = 0x00123000ULL;
static constexpr uint64_t    kGccQupv3Wrap1CbcrPageBytes  = 0x00001000ULL;
static constexpr uint32_t    kGccQupv3Wrap1MAhbCbcrOff    = 0x027CU;       // PA 0x0012327C (clk_id 0x7f)
static constexpr uint32_t    kGccQupv3Wrap1SAhbCbcrOff    = 0x0280U;       // PA 0x00123280 (clk_id 0x80)
static constexpr uint64_t    kGccQupv3Wrap1MAhbCbcrPa     = kGccQupv3Wrap1CbcrPagePa + kGccQupv3Wrap1MAhbCbcrOff;
static constexpr uint64_t    kGccQupv3Wrap1SAhbCbcrPa     = kGccQupv3Wrap1CbcrPagePa + kGccQupv3Wrap1SAhbCbcrOff;
static constexpr uint32_t    kGccCbcrHwCtlBit             = 0x00000002U;   // BIT(1): HW_CTL auto-gating (clk-branch.c & SonyTouch.cpp:161)
static constexpr uint32_t    kGccCbcrClkOffBit            = 0x80000000U;   // BIT(31): 0 = clock ON, 1 = clock gated

static constexpr uint32_t    kF175ChipIdIterations        = 5U;
static constexpr uint32_t    kF175IrqRingCapacity         = 32U;

// Production Wake-On-Touch (WOT) settle parameters (egisap.mbn @ 0x878a0 / 0xcf90 / 0xcd080 / 0xcd690 / 0x353a0):
// 0x8001 caches empty-sensor calibration blob 0x6104810c in [broker + 0x58] (determining THH/THL baseline);
// 0x0020 attaches cached 0x6104810c so bix_capture_ex6xx__init runs calibration_restore (falling back to
// do_detect_mode_calibration only if uncached), with biodatastore storage/crypto disabled via 0x42048102={0,0}
// (0 FS & 0 RPMB writes) and stops in standby; 0x0021(0x09) enters capture_finger_navi -> capture(10) from
// standby -> set_detect_mode (real THH/THL + reg 0x40=0x09, ZERO image capture); 0x8004(0) idles QUP1_SE2 SPI.
static constexpr uint32_t    kWotGpio40PrepSettleMs       = 2U;
static constexpr uint32_t    kWotDetectSettleMs           = 20U;
static constexpr int         kFpErrTimeout                = -110; // -ETIMEDOUT

static inline uint16_t loadLe16(const uint8_t *p) {
    return static_cast<uint16_t>(uint16_t(p[0]) | (uint16_t(p[1]) << 8));
}

static inline void storeLe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
}

static inline char f175AsciiLower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

static inline bool f175StrEqNoCase(const char *a, const char *b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (f175AsciiLower(*a) != f175AsciiLower(*b)) return false;
        ++a;
        ++b;
    }
    return (*a == '\0') && (*b == '\0');
}

static inline bool f175StrContainsNoCase(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return false;
    for (const char *h = hay; *h; ++h) {
        const char *p = h;
        const char *n = needle;
        while (*p && *n && f175AsciiLower(*p) == f175AsciiLower(*n)) {
            ++p;
            ++n;
        }
        if (*n == '\0') return true;
    }
    return false;
}

// Redline #2 & #5: Only "bobb1" is permitted; UFS shared L1E / L3E (and any other rail) are permanently blocked!
static inline bool f175IsForbiddenRailName(const char *rail) {
    if (!rail || rail[0] == '\0') return true;
    if (f175StrContainsNoCase(rail, "l1e") || f175StrContainsNoCase(rail, "l3e") ||
        f175StrContainsNoCase(rail, "ldoe1") || f175StrContainsNoCase(rail, "ldoe3")) {
        return true;
    }
    return !f175StrEqNoCase(rail, kBob1RailName);
}

// Redline #5: Voltage clamping guard (strictly 3400..3800 mV / 3,400,000..3,800,000 uV).
static inline int f175ValidateBob1Mv(uint32_t mv) {
    if (mv < kBob1MinAllowedMv || mv > kBob1MaxAllowedMv) {
        return kFpErrRange; // -ERANGE (-34)
    }
    return 0;
}

static inline int f175ValidateBob1Uv(uint32_t uv) {
    if (uv < kBob1MinAllowedUv || uv > kBob1MaxAllowedUv) {
        return kFpErrRange; // -ERANGE (-34)
    }
    return 0;
}

static inline int f175ValidateRailVote(const char *rail, uint32_t uv, bool enabled) {
    if (f175IsForbiddenRailName(rail)) return kFpErrPerm;
    if (enabled) {
        return f175ValidateBob1Uv(uv);
    }
    // When releasing client vote (enabled == false), uv must be 0 or within [3400000..3800000]
    if (uv != 0U && (uv < kBob1MinAllowedUv || uv > kBob1MaxAllowedUv)) {
        return kFpErrRange;
    }
    return 0;
}

static inline bool f175Bob1MvMatches(uint32_t actualMv, uint32_t targetMv) {
    const uint32_t lo = (targetMv > kBob1ReadbackTolMv) ? (targetMv - kBob1ReadbackTolMv) : 0U;
    const uint32_t hi = targetMv + kBob1ReadbackTolMv;
    return (actualMv >= lo) && (actualMv <= hi);
}

// Before any HLOS AP DRV 2 client votes "bobb1", AP DRV 2's own VRM slot may read 0 (unvoted)
// while PMIC OTP / AOP / ADSP holds pm_humu_bob1 at its 3.40 V default, or read ~3400 mV.
static inline bool f175Bob1PreMvValid(uint32_t preMv) {
    return (preMv == 0U) || f175Bob1MvMatches(preMv, kBob1DefaultMv);
}

// Redline #1 & #2 & #6: MMIO access policy for F1.75.
//   - QUP1_SE2 (0x00A88000), QUP1_WRAP (0x00AC0000), TLMM GPIO 32..39, TLMM GPIO 72, bare 0xD1000000..0xD4FFFFFF:
//     permanently forbidden for BOTH read and write!
//   - GCC page 0x00123000..0x00123FFF (qupv3_wrap_1_{m,s}_ahb_clk CBCRs): READ-ONLY allowed; WRITE forbidden!
static inline int f175CheckMmioAccess(uint64_t pa, uint64_t len, bool isWrite) {
    if (f15IsForbiddenMmioRange(pa, len)) {
        return kFpErrPerm;
    }
    if (f15RangesOverlap(pa, len, kGccBasePa, kGccSpanBytes)) {
        if (isWrite) return kFpErrPerm; // HLOS never writes GCC clocks for QUP1_SE2!
        const uint64_t endPa = pa + len;
        if (pa < kGccQupv3Wrap1CbcrPagePa || endPa > (kGccQupv3Wrap1CbcrPagePa + kGccQupv3Wrap1CbcrPageBytes)) {
            return kFpErrPerm;
        }
    }
    return 0;
}

// Pre-SPI read-only check: GCC CBCRs must be MMIO-readable (!= 0xFFFFFFFF).
// Note: tz.mbn (0x4a0838 / 0x4a0870) votes GCC_TZ_CLOCK_BRANCH_ENA_VOTE (0x00153040 bits 20 & 21)
// inside qsee_spi_open(2) -> spi_power_on (bix 0x8004 state=1), so while QUP1_SE2 is closed,
// s_ahb (0x00123280) naturally rests at HW-gated idle 0x80000002 (CLK_OFF=1, HW_CTL=1).
static inline int f175VerifyQupv3Wrap1AhbReadable(uint32_t mAhbCbcr, uint32_t sAhbCbcr) {
    if (mAhbCbcr == 0xFFFFFFFFU || sAhbCbcr == 0xFFFFFFFFU) return kFpErrIo;
    return 0;
}

// Active-SPI read-only check (immediately after bix 0x8004 state=1 -> bsp_tzspi_open(2)):
// Matches Linux drivers/clk/qcom/clk-branch.c (CBCR_HW_CTL) & kernel SonyTouch.cpp:161:
//   ready = (!(cbcr & BIT(31)) || (cbcr & BIT(1)))
// On SM8550, m_ahb (0x0012327C) runs with CLK_OFF==0 (0x00000000), while s_ahb (0x00123280) is an
// interconnect HW_CTL=1 auto-gated slave branch (0x80000002) that un-gates per AHB bus cycle.
static inline bool f175IsGccCbcrReady(uint32_t cbcr) {
    if (cbcr == 0xFFFFFFFFU) return false;
    return ((cbcr & kGccCbcrClkOffBit) == 0U) || ((cbcr & kGccCbcrHwCtlBit) != 0U);
}

static inline int f175VerifyQupv3Wrap1AhbCbcr(uint32_t mAhbCbcr, uint32_t sAhbCbcr) {
    if (!f175IsGccCbcrReady(mAhbCbcr) || !f175IsGccCbcrReady(sAhbCbcr)) return kFpErrIo;
    return 0;
}

// ============================================================================
// 2. EgisTec Non-Sensitive SPI / Chip ID / Self-Test Protocol (Zero Biometrics!)
// ============================================================================
// Verified instruction-by-instruction against vsony/firmware/egisap.mbn & libree_bix_agent.so:
//   - 0x6000: init_hmac_key          (TLV 0x21040105, 152 B keymaster64 0x205 envelope)
//   - 0x8004: notify_spi_power_state (TLV 0x20070103, u32 1 -> bsp_tzspi_open(2); u32 0 -> bsp_tzspi_close(2))
//   - 0x8001: ree_init_sensor        (6-TLV 84 B -> runs internal 0x0040 + caches 0x6104810c in [broker+0x58] + internal 0x0042 close!)
//   - 0x0020: navigation/wot_start   (13-TLV 173 B: 0x42048102={0,0} disabling biodatastore storage/crypto +
//                                     0x6104010D=1 set_fod_flow + 0x6104010E=1 set_finger_off_bypass ->
//                                     bix_verification_impl::open @ 0x878a0 -> bix_capture_ex6xx__init @ 0xcd080 ->
//                                     calibration_restore from cached 0x6104810c (or do_detect_mode_calibration if uncached) ->
//                                     standby; ZERO FS, ZERO RPMB, ZERO templates!)
//   - 0x0021: navigation/wot_exec    (4 B LE subcmd STRICTLY limited to 0x09 capture_finger_navi from standby ->
//                                     bix_capture_ex6xx__capture(10) @ 0xcd868..0xcda84..0xcdf58..0xce64c ->
//                                     set_detect_mode [real THH/THL + reg 0x40=0x09, 0 image capture]
//                                     and 0xFF cancel/stop; ALL auth/verify/capture subcmds permanently -EPERM!)
//   - 0x002F: navigation/wot_close   (8 B {0,0} -> bix_verification_impl::close @ 0x88940 -> sensor power-down)
//   - 0x0040: sensor_session_open    (6-TLV 84 B -> 0x620e5971::open @ 0xb53d0 -> sensor_mgr::init @ 0xbc100 ->
//                                     sensor_wrapper::init @ 0xcd080 -> ET613 @ 0x353a0/0x35f80/0x37f00/0x3e360;
//                                     populates [sensor_mgr+0xe8], Chip ID [+0x542] & HWID [+0x492c]; ZERO capture/RPMB!)
//   - 0x0042: sensor_session_close   (8 B {0,0} -> 0x620e5971::close @ 0xb6140 -> sensor_mgr::deinit @ 0xbc790)
//   - 0xFFFFFFFF: property_handler   (4 B raw prop_id: 0x01266204 -> 2 B Chip ID @ +0x542; 0x01256204 -> 128 B info;
//                                     MUST run inside 0x0040..0x0042 and OUTSIDE 0x0050..0x005F, else 0xbbd08 returns nret=7!)
//   - 0x0050: test_station_open      (2-TLV 44 B: 0x20040101={0x181b,0,1,1} + 0x48040102=1)
//   - 0x0051: et6xx_inline_test_step (28 B: prefix=0xF0, script_id=0x25A egfps_sensor_id_test / 0x259 egfps_register_test)
//   - 0x005F: test_station_close     (8 B: {0, 0})
static constexpr uint32_t kBixCmdVerifyStart         = 0x0020U;
static constexpr uint32_t kBixCmdVerifyExec          = 0x0021U;
static constexpr uint32_t kBixCmdVerifyClose         = 0x002FU;
static constexpr uint32_t kBixCmdSensorSessionOpen   = 0x0040U;
static constexpr uint32_t kBixCmdSensorSessionClose  = 0x0042U;
static constexpr uint32_t kBixCmdTestStationOpen     = 0x0050U;
static constexpr uint32_t kBixCmdTestStationStep     = 0x0051U;
static constexpr uint32_t kBixCmdTestStationClose    = 0x005FU;
static constexpr uint32_t kBixCmdInitSensor          = 0x8001U;
static constexpr uint32_t kBixCmdNotifySpiPower      = 0x8004U;
static constexpr uint32_t kBixCmdGetProperty         = 0xFFFFFFFFU;

static constexpr uint32_t kBixVerifySubcmdNaviArm    = 0x00000009U; // capture_finger_navi (@ 0xcf90, standby -> set_detect_mode)
static constexpr uint32_t kBixVerifySubcmdStop       = 0x000000FFU; // stop/cancel (@ 0xca80)

static constexpr uint32_t kBixTlvTagSpiPowerState    = 0x20070103U;
static constexpr uint32_t kBixTlvTagSensorInitFlags  = 0x42040101U; // 8 B {sensor_type=1, 0}
static constexpr uint32_t kBixTlvTagDataStoreFlags   = 0x42048102U; // 8 B {storage=0, crypto=0} -> NO-OP biodatastore!
static constexpr uint32_t kBixTlvTagCaptureType      = 0x46040101U;
static constexpr uint32_t kBixTlvTagFodFlow          = 0x6104010DU; // u32 1 -> set_fod_flow (@ 0xcf3d0): [x26]=1, [x26+0x10]=1, fod_flow=1!
static constexpr uint32_t kBixTlvTagFingerOffBypass  = 0x6104010EU; // u32 1 -> set_finger_off_bypass (@ 0xcf4b0): [x26+0x10]=1
static constexpr uint32_t kBixTlvTagSensorCfg0       = 0x62040101U;
static constexpr uint32_t kBixTlvTagSensorCfg1       = 0x62040118U;
static constexpr uint32_t kBixTlvTagSensorCfg2       = 0x62040119U;
static constexpr uint32_t kBixTlvTagSensorCfg3       = 0x62040106U;
static constexpr uint32_t kBixTlvTagSensorCfg4       = 0x6204011BU; // u32 0x55 (ree_verification_start @ 0x11c70)
static constexpr uint32_t kBixTlvTagSensorCfg5       = 0x6204011DU; // u32 3    (ree_verification_start @ 0x11c88)
static constexpr uint32_t kBixTlvTagSensorCfg6       = 0x6204011FU; // u8 0xFF  (ree_verification_start @ 0x11cd8)
static constexpr uint32_t kBixTlvTagSensorEnable     = 0x23000101U;
static constexpr uint32_t kBixTlvTagInlineOpenHdr    = 0x20040101U;
static constexpr uint32_t kBixTlvTagInlineOpenMode   = 0x48040102U;
static constexpr uint32_t kBixTlvTagVerifyResult     = 0x00545652U; // "RVT\0" (len = 0x15c = 348 B @ egisap 0x127b4 & 0x29c960)

static constexpr size_t   kVerifyRvtHdrOff           = 0x10U;       // egisap.mbn @ 0x127c0: TLV list starts at rsp + 0x10
static constexpr size_t   kVerifyRvtMinStructBytes   = 0x30U;       // Covers err(+0x00), imgStatus(+0x04), ftcState(+0x2c)
static constexpr size_t   kVerifyRvtFullStructBytes  = 0x15CU;      // 348 B (@ 0x29c964)
static constexpr uint32_t kVerifyRvtImgNone          = 0U;          // BIX_FP_IMG_NONE (RVT+0x04 == p_is_finger @ 0xcd710)
static constexpr uint32_t kVerifyRvtFtcDetectArmed   = 2U;          // RVT+0x2C == p_ftc=2 @ 0xce3a8 -> ec617__set_detect_mode!

static constexpr uint32_t kBixPropChipId16           = 0x01266204U; // egisap.mbn @ 0x03aec0 -> u16 [sensor + 0x542]
static constexpr uint32_t kBixPropSensorInfo128      = 0x01256204U; // egisap.mbn @ 0x03ae50 -> 128 B ([+6]=PP HWID)

static constexpr uint32_t kInlinePrefix51            = 0x000000F0U;
static constexpr uint32_t kInlineScriptRegisterTest  = 0x00000259U; // 601: egfps_register_test @ 0x106010
static constexpr uint32_t kInlineScriptSensorIdTest  = 0x0000025AU; // 602: egfps_sensor_id_test @ 0x1079a0
static constexpr uint32_t kInlineScriptImageTest     = 0x0000025EU; // 606: FORBIDDEN in F1.75 (Redline #4)!

// Stock 0x0051 response layout verified against libree_bix_agent.so (@ 0x21598..0x215c8, 0x0f784..0x0f90c,
// .rodata @ 0x7fd0 = 0x30) & egisap.mbn (@ 0x8c910..0x8c948 csneg(1)->0 / csneg(0x61)->-0x61):
//   +0x00 (4 B): outer TLV count (0x00000001 on live b5 hardware)
//   +0x04 (4 B): extra TLV count (0 for non-image self-test scripts 0x259/0x25A/0x263..0x265/0x267..0x268)
//   +0x08 (4 B): extra TLV payload bytes
//   +0x10 (4 B): inline exec_result TLV tag
//   +0x14 (4 B): inline exec_result struct length (>= 16 B, stock 24 B = 0x18)
//   +0x18..+0x2F: inline_exec_result_t (copied to [sp+0x38]), where +0x0C (= rspBuf + 0x24) is int32_t last_result!
static constexpr size_t   kInlineRsp51ExecLenOff     = 0x14U;
static constexpr size_t   kInlineRsp51ExecStructOff  = 0x18U;
static constexpr size_t   kInlineRsp51LastResultOff  = 0x24U; // 0x18 + 0x0C
static constexpr size_t   kInlineRsp51MinExecLen     = 0x10U; // Must cover +0x0C..+0x0F (int32_t last_result)
static constexpr size_t   kInlineRsp51MinBytes       = kInlineRsp51ExecStructOff + kInlineRsp51MinExecLen; // 0x28 (40 B)
static constexpr size_t   kInlineRsp51BaseBytes      = 0x30U; // 48 B base response (.rodata @ 0x7fd0)
static constexpr int32_t  kInlineResOk               = 0;     // PASS (egisap.mbn @ 0x8c948: csneg(1) -> 0)
static constexpr int32_t  kInlineResStepContinue     = -0x61; // -97 (0xFFFFFF9F): continue / wait IRQ (@ 0x0f88c: cmn #0x61)

// Redline #4: Hard guard blocking any biometric enrollment, authentication, image acquisition, or template write/delete!
// Note:
//   - 0x0020/0x0021/0x002F are strictly restricted to storage-disabled (0x42048102={0,0}) standby WOT detect-mode
//     arming via subcmd 0x09 (capture_finger_navi -> set_detect_mode, 0 image capture) & 0xFF (stop).
//   - 0x0040/0x0042 are strictly non-biometric sensor_mgr open/close (image capture 0x0041 permanently blocked!).
static inline bool f175IsAllowedBixCmd(uint32_t bixCmdId) {
    switch (bixCmdId) {
    case kBixCmdInitHmacKey:        // 0x6000
    case kBixCmdNotifySpiPower:     // 0x8004
    case kBixCmdInitSensor:         // 0x8001
    case kBixCmdVerifyStart:        // 0x0020 (further validated: 0x42048102={0,0} zero FS/RPMB!)
    case kBixCmdVerifyExec:         // 0x0021 (further filtered by f175IsAllowedVerifyExecSubcmd & standby invariant!)
    case kBixCmdVerifyClose:        // 0x002F (clean close)
    case kBixCmdSensorSessionOpen:  // 0x0040 (sensor_mgr::init only; 0x0041 capture BLOCKED)
    case kBixCmdSensorSessionClose: // 0x0042 (sensor_mgr::deinit only)
    case kBixCmdGetProperty:        // 0xFFFFFFFF
    case kBixCmdTestStationOpen:    // 0x0050
    case kBixCmdTestStationStep:    // 0x0051 (further filtered by f175IsAllowedInlineScript!)
    case kBixCmdTestStationClose:   // 0x005F
        return true;
    default:
        return false;
    }
}

static inline bool f175IsAllowedVerifyExecSubcmd(uint32_t subcmd) {
    return (subcmd == kBixVerifySubcmdNaviArm) || (subcmd == kBixVerifySubcmdStop);
}

static inline bool f175IsAllowedInlineScript(uint32_t scriptId) {
    switch (scriptId) {
    case kInlineScriptRegisterTest:
    case kInlineScriptSensorIdTest:
        return true;
    default:
        return false; // Blocks 0x25E (image capture) and factory self-triggering 0x263..0x268 scripts!
    }
}

struct BixTlvItem {
    uint32_t       tag = 0;
    uint32_t       len = 0;
    const uint8_t *val = nullptr;
};

static inline int egisBuildBixMultiTlvPacket(const BixTlvItem *items, size_t itemCount,
                                             uint8_t *outBuf, size_t outCap, size_t *outActual) {
    if (outActual) *outActual = 0;
    if (!outBuf || outCap < 8U) return kFpErrInval;
    if (itemCount > 0 && !items) return kFpErrInval;
    if (itemCount > 32U) return kFpErrRange;

    size_t bodyBytes = 0;
    for (size_t i = 0; i < itemCount; ++i) {
        if (items[i].len > 0 && !items[i].val) return kFpErrInval;
        if (items[i].len > kEgisMaxSmciWindow) return kFpErrRange;
        bodyBytes += 8U + size_t(items[i].len);
        if (bodyBytes > kEgisMaxSmciWindow - 8U) return kFpErrRange;
    }
    const size_t total = 8U + bodyBytes;
    if (total > outCap) return kFpErrRange;

    storeLe32(outBuf + 0, static_cast<uint32_t>(itemCount));
    storeLe32(outBuf + 4, static_cast<uint32_t>(bodyBytes));
    size_t off = 8U;
    for (size_t i = 0; i < itemCount; ++i) {
        storeLe32(outBuf + off + 0, items[i].tag);
        storeLe32(outBuf + off + 4, items[i].len);
        if (items[i].len > 0) {
            memcpy(outBuf + off + 8U, items[i].val, items[i].len);
        }
        off += 8U + size_t(items[i].len);
    }
    if (outActual) *outActual = total;
    return 0;
}

static inline int egisBuildSpiPowerStatePayload(bool powerOn, uint8_t *outBuf, size_t outCap, size_t *outLen) {
    uint8_t v[4] = {};
    storeLe32(v, powerOn ? 1U : 0U);
    return egisBuildBixTlv1Packet(kBixTlvTagSpiPowerState, v, 4U, outBuf, outCap, outLen);
}

static inline int egisBuildInitSensor8001Payload(uint8_t *outBuf, size_t outCap, size_t *outLen) {
    // Exact stock libree_bix_agent.so :: ree_init_sensor (0x19550..0x19618) 6-TLV 84-byte payload.
    uint8_t v0[8] = {}, v1[4] = {}, v2[4] = {}, v3[4] = {}, v4[4] = {}, v5[4] = {};
    storeLe32(v0 + 0, 2U);      // capture_type[0] = 2 (@0x07d10)
    storeLe32(v0 + 4, 7U);      // capture_type[1] = 7 (@0x07d14)
    storeLe32(v1, 0x0018U);     // 24 (@0x07ce0)
    storeLe32(v2, 0x0FA0U);     // 4000 (@0x07ce4)
    storeLe32(v3, 0x0FA0U);     // 4000 (@0x07ce8)
    storeLe32(v4, 0x0000U);     // 0 (@0x07cec)
    storeLe32(v5, 1U);          // enable = 1
    const BixTlvItem items[6] = {
        { kBixTlvTagCaptureType,  8U, v0 },
        { kBixTlvTagSensorCfg0,   4U, v1 },
        { kBixTlvTagSensorCfg1,   4U, v2 },
        { kBixTlvTagSensorCfg2,   4U, v3 },
        { kBixTlvTagSensorCfg3,   4U, v4 },
        { kBixTlvTagSensorEnable, 4U, v5 },
    };
    return egisBuildBixMultiTlvPacket(items, 6U, outBuf, outCap, outLen);
}

static inline int egisBuildGetPropPayload(uint32_t propIdLe, uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!outBuf || outCap < 4U) return kFpErrInval;
    if (propIdLe != kBixPropChipId16 && propIdLe != kBixPropSensorInfo128) return kFpErrPerm;
    storeLe32(outBuf, propIdLe);
    if (outLen) *outLen = 4U;
    return 0;
}

static inline int egisBuildSensorSessionClose42Payload(uint8_t *outBuf, size_t outCap, size_t *outLen) {
    // Verified @ egisap.mbn 0xb61e8..0xb6210: 8-byte empty TLV container {count=0, bodyBytes=0} cleanly closes 0x620e5971.
    return egisBuildBixMultiTlvPacket(nullptr, 0U, outBuf, outCap, outLen);
}

static inline int egisBuildTestStationOpen50Payload(uint8_t *outBuf, size_t outCap, size_t *outLen) {
    // Exact stock libree_bix_agent.so :: ree_inline_test_handler (0x0f6d4..0x0f71c) 2-TLV 44-byte payload.
    uint8_t hdr16[16] = {}, mode4[4] = {};
    storeLe32(hdr16 + 0,  0x0000181BU);
    storeLe32(hdr16 + 4,  0x00000000U);
    storeLe32(hdr16 + 8,  0x00000001U);
    storeLe32(hdr16 + 12, 0x00000001U); // Verified @ egisap.mbn 0x12d1c: cmp [x23+0x14], #1!
    storeLe32(mode4,      0x00000001U);
    const BixTlvItem items[2] = {
        { kBixTlvTagInlineOpenHdr,  16U, hdr16 },
        { kBixTlvTagInlineOpenMode,  4U, mode4 },
    };
    return egisBuildBixMultiTlvPacket(items, 2U, outBuf, outCap, outLen);
}

static inline int egisBuildInlineScript51Payload(uint32_t scriptId, uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!outBuf || outCap < 28U) return kFpErrInval;
    if (!f175IsAllowedInlineScript(scriptId)) return kFpErrPerm;
    memset(outBuf, 0, 28U);
    storeLe32(outBuf + 0x00, kInlinePrefix51); // 0xF0
    storeLe32(outBuf + 0x04, 0U);              // tlv_count = 0
    storeLe32(outBuf + 0x08, 0U);              // tlv_body_bytes = 0
    storeLe32(outBuf + 0x0C, scriptId);        // script_id (e.g. 0x25A / 0x259)
    if (outLen) *outLen = 28U;
    return 0;
}

static inline int egisParseInlineScript51Response(const uint8_t *rspBuf, size_t rlen, int32_t *outLastResult) {
    if (outLastResult) *outLastResult = -1;
    if (!rspBuf) return kFpErrInval;
    if (rlen < kInlineRsp51MinBytes) return kFpErrProto;
    const uint32_t execLen = loadLe32(rspBuf + kInlineRsp51ExecLenOff);
    if (execLen < kInlineRsp51MinExecLen || size_t(execLen) > (rlen - kInlineRsp51ExecStructOff)) {
        return kFpErrProto;
    }
    if (outLastResult) {
        *outLastResult = static_cast<int32_t>(loadLe32(rspBuf + kInlineRsp51LastResultOff));
    }
    return 0;
}

static inline uint8_t f175SummarizeInlineResByte(int32_t lastResult) {
    if (lastResult == kInlineResOk) return 0x00U;
    const uint8_t low = static_cast<uint8_t>(static_cast<uint32_t>(lastResult) & 0xFFU);
    return (low != 0x00U) ? low : 0xFEU;
}

static inline int egisBuildVerifyStart20Payload(uint8_t *outBuf, size_t outCap, size_t *outLen) {
    // Stock libree_bix_agent.so::ree_navigation_start -> ree_verification_start (0x11ae0..0x11db4)
    // + ree_acquisition_start (0xc6dc: 0x6104010D set_fod_flow) TLV set:
    //   - 0x42040101 = {2, 7}: REAL hardware sensor (bix_capture_ex6xx 0x269c6152 + ec617 0xedb39d35 @ 0x2d317c;
    //     matching stock libree_bix_agent.so @ 0x7d10! Note: {1, 0} is offline simulator returning fake 3/4!)
    //   - 0x42048102 = {0, 0}: disables biodatastore storage & crypto (@ 0xbe56c..0xbe74c -> 0 FS, 0 RPMB, 0 templates!)
    //   - 0x6104010D = 1: set_fod_flow (@ 0xcf3d0) sets [this+0x6448]=1, [this+0x6458]=1, fod_flow=1 so
    //     bix_capture_ex6xx__capture(10) (@ 0xcd868..0xcda84..0xcdf58..0xce64c) ALWAYS bypasses internal_capture
    //     (0xcfeb0) and directly calls ec617__set_detect_mode(), returning RVT{err=0, imgStatus=0, ftcState=2}!
    uint8_t vSensorFlags[8] = {}, vStoreDisabled[8] = {}, vCapType[8] = {};
    uint8_t vFodFlow[4] = {}, vFingerOffBypass[4] = {};
    uint8_t vCfg0[4] = {}, vCfg1[4] = {}, vCfg2[4] = {}, vCfg3[4] = {};
    uint8_t vCfg4[4] = {}, vCfg5[4] = {}, vCfg6[1] = { 0xFFU }, vEnable[4] = {};
    storeLe32(vSensorFlags + 0, 2U);   // sensor_type = 2 (hardware SPI; stock libree_bix_agent.so @ 0x7d10!)
    storeLe32(vSensorFlags + 4, 7U);   // sensor_subtype = 7 (ET613/EC617 0xedb39d35 + ex6xx 0x269c6152!)
    storeLe32(vStoreDisabled + 0, 0U); // storage_type = 0 -> skip storage class (@ 0xbe710)
    storeLe32(vStoreDisabled + 4, 0U); // crypto_type  = 0 -> skip crypto class  (@ 0xbe74c)
    storeLe32(vCapType + 0, 2U);       // capture_type[0] = 2
    storeLe32(vCapType + 4, 7U);       // capture_type[1] = 7
    storeLe32(vFodFlow, 1U);           // fod_flow = 1 (@ 0xcf454 -> [x26]=1, [x26+0x10]=1, [x26+0x24]=1)
    storeLe32(vFingerOffBypass, 1U);   // finger_off_bypass = 1 (@ 0xcf508 -> [x26+0x10]=1)
    storeLe32(vCfg0, 48U);             // 48  (stock @ 0x7d00 for sensor_type=2, subtype=7/8!)
    storeLe32(vCfg1, 800U);            // 800 (stock @ 0x7d04)
    storeLe32(vCfg2, 500U);            // 500 (stock @ 0x7d08)
    storeLe32(vCfg3, 50U);             // 50  (stock @ 0x7d0c)
    storeLe32(vCfg4, 0x0055U);         // 85  (@ ree_verification_start 0x11c70)
    storeLe32(vCfg5, 0x0003U);         // 3   (@ ree_verification_start 0x11c88)
    storeLe32(vEnable, 1U);
    const BixTlvItem items[13] = {
        { kBixTlvTagSensorInitFlags, 8U, vSensorFlags     },
        { kBixTlvTagDataStoreFlags,  8U, vStoreDisabled   },
        { kBixTlvTagCaptureType,     8U, vCapType         },
        { kBixTlvTagFodFlow,         4U, vFodFlow         },
        { kBixTlvTagFingerOffBypass, 4U, vFingerOffBypass },
        { kBixTlvTagSensorCfg0,      4U, vCfg0            },
        { kBixTlvTagSensorCfg1,      4U, vCfg1            },
        { kBixTlvTagSensorCfg2,      4U, vCfg2            },
        { kBixTlvTagSensorCfg3,      4U, vCfg3            },
        { kBixTlvTagSensorCfg4,      4U, vCfg4            },
        { kBixTlvTagSensorCfg5,      4U, vCfg5            },
        { kBixTlvTagSensorCfg6,      1U, vCfg6            },
        { kBixTlvTagSensorEnable,    4U, vEnable          },
    };
    return egisBuildBixMultiTlvPacket(items, 13U, outBuf, outCap, outLen);
}

// Redline #3 & #4 validator for 0x0020: requires ALL THREE:
//   1) TLV 0x42040101 = {2, 7} (real hardware ET613/EC617 sensor; never offline simulator {1, 0}!),
//   2) TLV 0x42048102 = {0, 0} (zero storage/crypto/RPMB/FS), AND
//   3) TLV 0x6104010D = 1 (fod_flow=1 -> mathematically prevents 0x0021(0x09) from entering internal_capture 0xcfeb0!).
static inline bool f175ValidateVerifyStart20Payload(const uint8_t *buf, size_t len) {
    if (!buf || len < 8U) return false;
    const uint32_t bodyBytes = loadLe32(buf + 4U);
    if (size_t(bodyBytes) > len - 8U) return false;
    size_t off = 8U;
    const size_t end = 8U + size_t(bodyBytes);
    bool hwSensorOk      = false;
    bool storeDisabledOk = false;
    bool fodFlowOk       = false;
    while (off + 8U <= end) {
        const uint32_t tag  = loadLe32(buf + off + 0U);
        const uint32_t tlen = loadLe32(buf + off + 4U);
        if (size_t(tlen) > end - (off + 8U)) return false;
        if (tag == kBixTlvTagSensorInitFlags) {
            if (tlen != 8U) return false;
            if ((loadLe32(buf + off + 8U) != 2U) || (loadLe32(buf + off + 12U) != 7U)) return false;
            hwSensorOk = true;
        } else if (tag == kBixTlvTagDataStoreFlags) {
            if (tlen != 8U) return false;
            if ((loadLe32(buf + off + 8U) != 0U) || (loadLe32(buf + off + 12U) != 0U)) return false;
            storeDisabledOk = true;
        } else if (tag == kBixTlvTagFodFlow) {
            if (tlen != 4U) return false;
            if (loadLe32(buf + off + 8U) != 1U) return false;
            fodFlowOk = true;
        }
        off += 8U + size_t(tlen);
    }
    return hwSensorOk && storeDisabledOk && fodFlowOk;
}

static inline int egisBuildVerifyExec21Payload(uint32_t subcmd, uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!outBuf || outCap < 4U) return kFpErrInval;
    if (!f175IsAllowedVerifyExecSubcmd(subcmd)) return kFpErrPerm;
    storeLe32(outBuf, subcmd);
    if (outLen) *outLen = 4U;
    return 0;
}

static inline int egisBuildVerifyClose2fPayload(uint8_t *outBuf, size_t outCap, size_t *outLen) {
    return egisBuildBixMultiTlvPacket(nullptr, 0U, outBuf, outCap, outLen);
}

struct VerifyRvtResult {
    int32_t  errCode      = -1; // RVT + 0x00 (0 = success)
    uint32_t imgStatus    = 0U; // RVT + 0x04 (p_is_finger / BIX_FP_IMG_*, 0 = BIX_FP_IMG_NONE)
    uint32_t ftcState     = 0U; // RVT + 0x2C (p_ftc, 2 = detect mode armed via ec617__set_detect_mode!)
    uint32_t naviStatus   = 0U; // RVT + 0x154 (mirror of RVT+0x04)
    bool     hasNaviTail  = false;
};

// Parse 0x0021(0x09) RVT ("RVT\0" = 0x00545652, len = 0x15C) TLV response (@ egisap.mbn 0x1279c..0x12820 & 0xbcdf8..0xce660).
static inline int egisParseVerifyExec21Response(const uint8_t *rspBuf, size_t rlen, VerifyRvtResult *outRes) {
    if (outRes) *outRes = {};
    if (!rspBuf) return kFpErrInval;
    static const size_t kScanStarts[3] = { kVerifyRvtHdrOff, 8U, 0U };
    for (unsigned s = 0; s < 3U; ++s) {
        size_t off = kScanStarts[s];
        while (off + 8U <= rlen) {
            const uint32_t tag  = loadLe32(rspBuf + off + 0U);
            const uint32_t tlen = loadLe32(rspBuf + off + 4U);
            if (size_t(tlen) > rlen - (off + 8U)) break;
            if (tag == kBixTlvTagVerifyResult && size_t(tlen) >= kVerifyRvtMinStructBytes) {
                const uint8_t *rvt = rspBuf + off + 8U;
                if (outRes) {
                    outRes->errCode    = static_cast<int32_t>(loadLe32(rvt + 0x00U));
                    outRes->imgStatus  = loadLe32(rvt + 0x04U);
                    outRes->ftcState   = loadLe32(rvt + 0x2CU);
                    if (size_t(tlen) >= 0x158U) {
                        outRes->naviStatus  = loadLe32(rvt + 0x154U);
                        outRes->hasNaviTail = true;
                    }
                }
                return 0;
            }
            off += 8U + size_t(tlen);
        }
    }
    return kFpErrProto;
}

static inline int egisBuildTestStationClose5fPayload(uint8_t *outBuf, size_t outCap, size_t *outLen) {
    return egisBuildBixMultiTlvPacket(nullptr, 0U, outBuf, outCap, outLen);
}

static inline bool f175IsValidChipId16(uint16_t chipId16) {
    return (chipId16 != 0x0000U) && (chipId16 != 0xFFFFU);
}

// ============================================================================
// 3. Hardware HAL & Deterministic RAII Power / Voltage Guard
// ============================================================================
struct F175HwOps {
    void *ctx = nullptr;
    int      (*readAhbCbcr)(void *ctx, uint32_t *outMAhb, uint32_t *outSAhb) = nullptr;
    int      (*voteRailUv)(void *ctx, const char *rail, uint32_t uv, bool enabled) = nullptr;
    int      (*readBob1Mv)(void *ctx, uint32_t *outMv) = nullptr;
    int      (*setPm8550Gpio9)(void *ctx, bool high) = nullptr;
    int      (*setTlmmGpio42)(void *ctx, bool high) = nullptr;
    int      (*prepGpio40Input)(void *ctx) = nullptr;
    int      (*setGpio40Irq)(void *ctx, bool enable, bool resetCounters, bool levelHigh) = nullptr;
    uint32_t (*readGpio40Level)(void *ctx) = nullptr;
    void     (*readButtonsPon)(void *ctx, uint32_t *outPwrCnt, uint32_t *outPonIrqCnt) = nullptr;
    void     (*sleepMs)(void *ctx, uint32_t ms) = nullptr;
};

struct F175PowerState {
    F175HwOps hw = {};
    uint32_t  mAhbCbcr         = 0xFFFFFFFFU;
    uint32_t  sAhbCbcr         = 0xFFFFFFFFU;
    uint32_t  mAhbCbcrActive   = 0xFFFFFFFFU;
    uint32_t  sAhbCbcrActive   = 0xFFFFFFFFU;
    uint32_t  mAhbCbcrPost     = 0xFFFFFFFFU;
    uint32_t  sAhbCbcrPost     = 0xFFFFFFFFU;
    int       ahbCheckRc       = kFpErrNoDev;
    int       ahbActiveCheckRc = kFpErrNoDev;
    uint32_t  bob1MvPre        = 0U;
    uint32_t  bob1MvActive     = 0U;
    uint32_t  bob1MvPost       = 0U;
    bool      bob1Voted3800    = false;
    bool      gpio9High        = false;
    bool      gpio42High       = false;
    bool      poweredUp        = false;
    int       powerUpRc        = 0;
    int       powerDownRc      = 0;
    uint32_t  restoreCnt       = 0U;

    void reset(const F175HwOps &ops) {
        powerDown();
        hw               = ops;
        mAhbCbcr         = 0xFFFFFFFFU;
        sAhbCbcr         = 0xFFFFFFFFU;
        mAhbCbcrActive   = 0xFFFFFFFFU;
        sAhbCbcrActive   = 0xFFFFFFFFU;
        mAhbCbcrPost     = 0xFFFFFFFFU;
        sAhbCbcrPost     = 0xFFFFFFFFU;
        ahbCheckRc       = kFpErrNoDev;
        ahbActiveCheckRc = kFpErrNoDev;
        bob1MvPre        = 0U;
        bob1MvActive     = 0U;
        bob1MvPost       = 0U;
        bob1Voted3800    = false;
        gpio9High        = false;
        gpio42High       = false;
        poweredUp        = false;
        powerUpRc        = 0;
        powerDownRc      = 0;
        restoreCnt       = 0U;
    }

    ~F175PowerState() {
        powerDown();
    }

    void sleepMs(uint32_t ms) const {
        if (hw.sleepMs && ms > 0U) hw.sleepMs(hw.ctx, ms);
    }

    int voteRailSafe(const char *rail, uint32_t uv, bool enabled) {
        const int vrc = f175ValidateRailVote(rail, uv, enabled);
        if (vrc != 0) return vrc;
        if (!hw.voteRailUv) return kFpErrNoDev;
        return hw.voteRailUv(hw.ctx, rail, uv, enabled);
    }

    int pulseGpio42Reset() {
        if (!hw.setTlmmGpio42) return kFpErrNoDev;
        int rc = hw.setTlmmGpio42(hw.ctx, false);
        gpio42High = false;
        if (rc != 0) return rc;
        sleepMs(kGpio42ResetLowMs);
        rc = hw.setTlmmGpio42(hw.ctx, true);
        if (rc != 0) return rc;
        gpio42High = true;
        sleepMs(kGpio42ResetHighMs);
        return 0;
    }

    int powerDown() {
        if (!bob1Voted3800 && !gpio9High && !gpio42High && !poweredUp) {
            return 0;
        }
        int firstErr = 0;
        // 1. Lower TLMM GPIO 42 reset before cutting sensor rail to prevent back-powering ESD diodes.
        if (hw.setTlmmGpio42) {
            const int r42 = hw.setTlmmGpio42(hw.ctx, false);
            if (r42 != 0 && firstErr == 0) firstErr = r42;
        }
        gpio42High = false;

        // 2. Lower PM8550 GPIO 9 external LDO/load-switch enable.
        if (hw.setPm8550Gpio9) {
            const int r9 = hw.setPm8550Gpio9(hw.ctx, false);
            if (r9 != 0 && firstErr == 0) firstErr = r9;
            sleepMs(kGpio9PowerOffDelayMs);
        }
        gpio9High = false;

        // 3. Unconditionally step pm_humu_bob1 ("bobb1") back to 3.40 V (3,400,000 uV), verify 3400 mV readback,
        //    and then release client 7's active-only vote back to boot state!
        if (hw.voteRailUv) {
            int rv34 = voteRailSafe(kBob1RailName, kBob1MinAllowedUv, true);
            if (rv34 != 0) {
                sleepMs(2U);
                rv34 = voteRailSafe(kBob1RailName, kBob1MinAllowedUv, true);
            }
            if (rv34 != 0 && firstErr == 0) firstErr = rv34;
            sleepMs(kBob1SettleDelayMs);
        }

        if (hw.readBob1Mv) {
            uint32_t mv = 0U;
            const int rrb = hw.readBob1Mv(hw.ctx, &mv);
            if (rrb == 0) {
                bob1MvPost = mv;
                if (!f175Bob1MvMatches(mv, kBob1DefaultMv) && firstErr == 0) {
                    firstErr = kFpErrIo;
                }
            } else if (firstErr == 0) {
                firstErr = rrb;
            }
        }

        if (hw.voteRailUv) {
            int rvRel = voteRailSafe(kBob1RailName, 0U, false);
            if (rvRel != 0) {
                sleepMs(2U);
                rvRel = voteRailSafe(kBob1RailName, 0U, false);
            }
            if (rvRel != 0 && firstErr == 0) firstErr = rvRel;
        }
        bob1Voted3800 = false;
        poweredUp     = false;
        ++restoreCnt;
        powerDownRc = firstErr;
        return firstErr;
    }

    int verifyActiveAhbCbcr() {
        if (!hw.readAhbCbcr) {
            ahbActiveCheckRc = kFpErrNoDev;
            return ahbActiveCheckRc;
        }
        int rc = hw.readAhbCbcr(hw.ctx, &mAhbCbcrActive, &sAhbCbcrActive);
        if (rc == 0) rc = f175VerifyQupv3Wrap1AhbCbcr(mAhbCbcrActive, sAhbCbcrActive);
        ahbActiveCheckRc = rc;
        return rc;
    }

    void snapshotPostAhbCbcr() {
        if (hw.readAhbCbcr) {
            (void)hw.readAhbCbcr(hw.ctx, &mAhbCbcrPost, &sAhbCbcrPost);
        }
    }

    int powerUp() {
        if (!hw.readAhbCbcr || !hw.voteRailUv || !hw.readBob1Mv ||
            !hw.setPm8550Gpio9 || !hw.setTlmmGpio42) {
            powerUpRc = kFpErrNoDev;
            return powerUpRc;
        }
        // Step 1: Read-only snapshot parent gcc_qupv3_wrap_1_{m,s}_ahb_clk CBCRs (pre-SPI baseline).
        int rc = hw.readAhbCbcr(hw.ctx, &mAhbCbcr, &sAhbCbcr);
        if (rc == 0) rc = f175VerifyQupv3Wrap1AhbReadable(mAhbCbcr, sAhbCbcr);
        ahbCheckRc = rc;
        if (rc != 0) {
            powerUpRc = rc;
            return rc;
        }

        // Step 2: Record pre-step pm_humu_bob1 voltage (0 unvoted on AP DRV2 or ~3400 mV).
        rc = hw.readBob1Mv(hw.ctx, &bob1MvPre);
        if (rc != 0 || !f175Bob1PreMvValid(bob1MvPre)) {
            powerUpRc = (rc != 0) ? rc : kFpErrIo;
            return powerUpRc;
        }

        // Step 3: Step pm_humu_bob1 from 3.40 V -> 3.80 V (3,800,000 uV) & verify readback.
        bob1Voted3800 = true; // Set BEFORE call so any error or timeout triggers powerDown() fallback!
        rc = voteRailSafe(kBob1RailName, kBob1MaxAllowedUv, true);
        if (rc != 0) {
            (void)powerDown();
            powerUpRc = rc;
            return rc;
        }
        sleepMs(kBob1SettleDelayMs);
        rc = hw.readBob1Mv(hw.ctx, &bob1MvActive);
        if (rc != 0 || !f175Bob1MvMatches(bob1MvActive, kBob1ActiveMv)) {
            (void)powerDown();
            powerUpRc = (rc != 0) ? rc : kFpErrIo;
            return powerUpRc;
        }

        // Step 4: Assert PM8550 GPIO 9 HIGH and wait >= 15 ms (16 ms).
        gpio9High = true;
        rc = hw.setPm8550Gpio9(hw.ctx, true);
        if (rc != 0) {
            (void)powerDown();
            powerUpRc = rc;
            return rc;
        }
        sleepMs(kGpio9PowerOnDelayMs);

        // Step 5: Drive TLMM GPIO 42 reset pulse (LOW 10 ms -> HIGH 15 ms, aligned with stock do_egisfp_reset).
        rc = pulseGpio42Reset();
        if (rc != 0) {
            (void)powerDown();
            powerUpRc = rc;
            return rc;
        }

        poweredUp = true;
        powerUpRc = 0;
        return 0;
    }
};

// ============================================================================
// 4. F1.75 Full Automated SPI Chip ID & Self-Test Runner (Placed in BSS)
// ============================================================================
struct F175ChipReadSample {
    int      rc          = kFpErrNoDev;
    int32_t  taNRet      = -1;
    int32_t  idTestRes   = -1;
    int32_t  regTestRes  = -1;
    uint16_t chipId16    = 0U;
    uint8_t  hwidPp      = 0U;
    uint8_t  idTestByte  = 0xFFU;
    uint8_t  regTestByte = 0xFFU;
    bool     idTestPass  = false;
    bool     regTestPass = false;
};

struct F175Runner {
    F175PowerState    pwr  = {};
    F15Orchestrator   orch = {};

    // Protocol & scratch buffers in BSS (0 bytes on XNU 16 KiB kernel stack!)
    uint8_t           reqBuf[128]   = {};
    uint8_t           rspBuf[256]   = {};

    int               gate1Rc       = -1;
    int               regLstnrRc    = -1;
    int               gate2Rc       = -1;
    int               spiOpenRc     = -1;
    int32_t           spiOpenNRet   = -1;
    int               sensorInitRc  = -1;
    int32_t           sensorInitRet = -1;
    int               sess40Rc      = -1;
    int32_t           sess40Ret     = -1;
    int               sess42Rc      = -1;
    int               tsOpenRc      = -1;
    int32_t           tsOpenRet     = -1;
    int               tsCloseRc     = -1;
    int               spiCloseRc    = -1;
    int32_t           spiCloseNRet  = -1;
    int               teardownRc    = -1;
    uint32_t          cmdSeq        = 2U;

    F175ChipReadSample samples[kF175ChipIdIterations] = {};
    bool               all5Consistent = false;
    bool               all5Valid      = false;
    uint16_t           finalChipId16  = 0U;
    uint8_t            finalHwidPp    = 0U;

    void resetInPlace(const F175HwOps &hwOps, const F15HalOps &tzOps) {
        pwr.reset(hwOps);
        orch.resetInPlace(tzOps);
        f15SecureZero(reqBuf, sizeof(reqBuf));
        f15SecureZero(rspBuf, sizeof(rspBuf));
        gate1Rc        = -1;
        regLstnrRc     = -1;
        gate2Rc        = -1;
        spiOpenRc      = -1;
        spiOpenNRet    = -1;
        sensorInitRc   = -1;
        sensorInitRet  = -1;
        sess40Rc       = -1;
        sess40Ret      = -1;
        sess42Rc       = -1;
        tsOpenRc       = -1;
        tsOpenRet      = -1;
        tsCloseRc      = -1;
        spiCloseRc     = -1;
        spiCloseNRet   = -1;
        teardownRc     = -1;
        cmdSeq         = 2U;
        for (uint32_t i = 0; i < kF175ChipIdIterations; ++i) {
            samples[i] = {};
        }
        all5Consistent = false;
        all5Valid      = false;
        finalChipId16  = 0U;
        finalHwidPp    = 0U;
    }

    int sendBixCmd(uint32_t bixCmdId, const uint8_t *payload, uint32_t payloadLen,
                   size_t *outActual, int32_t *outTaNRet) {
        if (outActual) *outActual = 0U;
        if (outTaNRet) *outTaNRet = -1;
        if (!f175IsAllowedBixCmd(bixCmdId)) return kFpErrPerm;
        if (bixCmdId == kBixCmdVerifyStart && !f175ValidateVerifyStart20Payload(payload, payloadLen)) {
            return kFpErrPerm;
        }
        if (bixCmdId == kBixCmdVerifyExec) {
            if (!payload || payloadLen != 4U || !f175IsAllowedVerifyExecSubcmd(loadLe32(payload))) {
                return kFpErrPerm;
            }
        }
        if (orch.egisComm == kObjNullHandle) return kFpErrNoDev;
        f15SecureZero(rspBuf, sizeof(rspBuf));
        const EgisCommResult r = egisInvokeChunkedWithScratch(
            &F15Orchestrator::egisInvokeThunk, &orch,
            orch.egisComm, bixCmdId, cmdSeq++,
            payload, payloadLen,
            static_cast<uint64_t>(sizeof(rspBuf)), true,
            rspBuf, sizeof(rspBuf),
            orch.egisScratch);
        if (outActual) *outActual = r.outBytes;
        if (outTaNRet) *outTaNRet = r.taRet;
        if (r.transportRc != 0) return r.transportRc;
        return (r.taRet == 0) ? 0 : kFpErrProto;
    }

    // Phase A (runs inside 0x0040..0x0042, OUTSIDE 0x0050..0x005F, while [sensor_mgr + 0xe8] is active!):
    // Reads 16-bit Chip ID (prop 0x01266204 @ 0x03aec0) & non-PII PP HWID byte [+6] (prop 0x01256204 @ 0x03ae50),
    // immediately volatile-zeroing the entire 128 B buffer so chip UID (+0x77..0x7f) is never retained.
    int runSinglePropRead(uint32_t idx) {
        if (idx >= kF175ChipIdIterations) return kFpErrInval;
        F175ChipReadSample &s = samples[idx];

        // 1) Read 16-bit EgisTec Hardware Chip ID via bix_cmd_id = 0xFFFFFFFF, prop = 0x01266204 (@ 0x03aec0)
        {
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            int brc = egisBuildGetPropPayload(kBixPropChipId16, reqBuf, sizeof(reqBuf), &plen);
            if (brc != 0) { s.rc = brc; return brc; }
            brc = sendBixCmd(kBixCmdGetProperty, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
            s.taNRet = nret;
            if (brc != 0 || rlen < 2U) {
                f15SecureZero(rspBuf, sizeof(rspBuf));
                s.rc = (brc != 0) ? brc : kFpErrProto;
                return s.rc;
            }
            s.chipId16 = loadLe16(rspBuf);
            f15SecureZero(rspBuf, sizeof(rspBuf));
        }

        // 2) Read non-PII product package HWID byte (+6) via prop = 0x01256204 (@ 0x03ae50 & internal_rbs_get_hwid),
        //    and IMMEDIATELY volatile-zero the entire 128-byte buffer so chip UID (+0x77..0x7f) is never retained!
        {
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            int brc = egisBuildGetPropPayload(kBixPropSensorInfo128, reqBuf, sizeof(reqBuf), &plen);
            if (brc == 0) {
                brc = sendBixCmd(kBixCmdGetProperty, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
                if (brc == 0 && rlen >= 7U) {
                    s.hwidPp = rspBuf[6];
                }
            }
            f15SecureZero(rspBuf, sizeof(rspBuf));
            if (brc != 0) {
                s.taNRet = nret;
                s.rc = brc;
                return brc;
            }
        }

        if (!f175IsValidChipId16(s.chipId16)) {
            s.rc = kFpErrIo;
            return s.rc;
        }
        s.rc = 0;
        return 0;
    }

    // Phase B (runs inside 0x0050..0x005F inline test station window):
    // Executes live QUP1_SE2 SPI hardware ID self-test (0x25A) + POR reset + SPI register R/W self-test (0x259) + POR reset.
    int runSingleInlineSelfTest(uint32_t idx) {
        if (idx >= kF175ChipIdIterations) return kFpErrInval;
        F175ChipReadSample &s = samples[idx];

        // 1) Live QUP1_SE2 SPI hardware Chip ID self-test (script_id = 0x25A: egfps_sensor_id_test @ 0x1079a0)
        //    Physically reads read-only SPI registers 0xFF (dev_id0), 0xFE (dev_id1), 0xFD (rev_id) on EVERY iteration!
        {
            size_t plen = 0, rlen = 0;
            int32_t nret = -1, lastRes = -1;
            int brc = egisBuildInlineScript51Payload(kInlineScriptSensorIdTest, reqBuf, sizeof(reqBuf), &plen);
            if (brc != 0) { s.rc = brc; return brc; }
            brc = sendBixCmd(kBixCmdTestStationStep, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
            s.taNRet = nret;
            if (brc != 0) { s.rc = brc; return brc; }
            const int prcId = egisParseInlineScript51Response(rspBuf, rlen, &lastRes);
            f15SecureZero(rspBuf, sizeof(rspBuf));
            if (prcId != 0) {
                s.rc = prcId;
                return s.rc;
            }
            s.idTestRes  = lastRes;
            s.idTestByte = f175SummarizeInlineResByte(lastRes);
            s.idTestPass = (lastRes == kInlineResOk);
            if (!s.idTestPass) {
                s.rc = kFpErrIo;
                return s.rc;
            }
        }

        // 2) Live QUP1_SE2 SPI non-sensitive register R/W integrity test (script_id = 0x259: egfps_register_test)
        //    Verified @ libree_bix_agent.so 0x0f750..0x0f770 & 0x0f8d0..0x0f8d8 + egisap.mbn 0x106068 -> 0xb3830:
        //    - Pre-0x259 GPIO 42 reset pulse guarantees clean POR register defaults before 0xb3830 check.
        //    - Post-0x259 GPIO 42 reset pulse clears the 0x00/0x5A/0xA5/0xFF test pattern written by 0x106010.
        {
            size_t plen = 0, rlen = 0;
            int32_t nret = -1, lastRes = -1;
            const int preRstRc = pwr.pulseGpio42Reset();
            if (preRstRc != 0) {
                s.rc = preRstRc;
                return s.rc;
            }
            int brc = egisBuildInlineScript51Payload(kInlineScriptRegisterTest, reqBuf, sizeof(reqBuf), &plen);
            if (brc != 0) { s.rc = brc; return brc; }
            brc = sendBixCmd(kBixCmdTestStationStep, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
            s.taNRet = nret;
            const int postRstRc = pwr.pulseGpio42Reset();
            if (brc != 0) {
                f15SecureZero(rspBuf, sizeof(rspBuf));
                s.rc = brc;
                return brc;
            }
            const int prcReg = egisParseInlineScript51Response(rspBuf, rlen, &lastRes);
            f15SecureZero(rspBuf, sizeof(rspBuf));
            if (prcReg != 0) {
                s.rc = prcReg;
                return s.rc;
            }
            s.regTestRes  = lastRes;
            s.regTestByte = f175SummarizeInlineResByte(lastRes);
            s.regTestPass = (lastRes == kInlineResOk);
            if (!s.regTestPass) {
                s.rc = kFpErrIo;
                return s.rc;
            }
            if (postRstRc != 0) {
                s.rc = postRstRc;
                return s.rc;
            }
        }
        s.rc = 0;
        return 0;
    }

    int runFullProbe(const uint8_t *taImage, size_t taLen,
                     F15DmaBuf *preCmd = nullptr,
                     F15DmaBuf *preStage = nullptr,
                     F15DmaBuf *preRpmb = nullptr,
                     F15DmaBuf *preFs = nullptr,
                     F15DmaBuf *preGpfs = nullptr,
                     F15DmaBuf *preTime = nullptr) {
        // 1. Hardware Power-Up: read-only AHB CBCR check -> 3.40 V -> 3.80 V -> GPIO 9 HIGH (16 ms) -> GPIO 42 pulse (15 ms)
        int rc = pwr.powerUp();
        if (rc != 0) {
            // Free any preallocated DMA buffers handed to us before returning!
            F15DmaBuf *pres[6] = { preCmd, preStage, preRpmb, preFs, preGpfs, preTime };
            for (unsigned i = 0; i < 6U; ++i) {
                if (pres[i] && pres[i]->prepared && orch.hal.freeContig) {
                    orch.hal.freeContig(orch.hal.ctx, pres[i]);
                }
            }
            return rc;
        }

        // 2. Load stock egisap.mbn via UID 3, immediately free 4 MiB bridge, get EgisComm, register 4 RO CListenerCBOs
        gate1Rc = orch.runGate1LoadUid3AndEgisComm(taImage, taLen, preCmd, preStage);
        if (gate1Rc == 0) {
            regLstnrRc = orch.registerAll4Listeners(preRpmb, preFs, preGpfs, preTime);
        }
        // Release any unconsumed prealloc buffers if early step failed before slot adoption
        F15DmaBuf *rem[6] = { preCmd, preStage, preRpmb, preFs, preGpfs, preTime };
        for (unsigned i = 0; i < 6U; ++i) {
            if (rem[i] && rem[i]->prepared && orch.hal.freeContig) {
                orch.hal.freeContig(orch.hal.ctx, rem[i]);
            }
        }

        // 3. Unseal HMAC key (keymaster64 0x205 -> EgisComm 0x6000 TLV 0x21040105 -> init_hmac_key == 0)
        if (gate1Rc == 0 && regLstnrRc == 0) {
            gate2Rc = orch.runGate2UnsealHmacKey();
        }

        // 4. Open TZ QUP1_SE2 SPI (0x8004 state=1 -> bsp_tzspi_open(2)), init ET6xx,
        //    read Chip ID & HWID x5 inside 0x0040..0x0042 (OUTSIDE 0x0050..0x005F!),
        //    then run live SPI 0x25A + 0x259 self-test x5 inside 0x0050..0x005F!
        bool spiOpened = false;
        bool sess40Opened = false;
        bool inlineOpened = false;
        int propReadRc = 0;
        if (gate1Rc == 0 && regLstnrRc == 0 && gate2Rc == 0 && orch.gate2InitHmacRet == 0) {
            cmdSeq = 2U; // Gate 2 used cmd_seq = 1
            size_t plen = 0, rlen = 0;
            int brc = egisBuildSpiPowerStatePayload(true, reqBuf, sizeof(reqBuf), &plen);
            if (brc == 0) {
                spiOpenRc = sendBixCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), &rlen, &spiOpenNRet);
            } else {
                spiOpenRc = brc;
            }
            if (spiOpenRc == 0) {
                spiOpened = true;
                // Verify parent gcc_qupv3_wrap_1_{m,s}_ahb_clk CBCRs now have CLK_OFF == 0 or HW_CTL == 1
                // while TZ qsee_spi_open(2) -> spi_power_on holds GCC_TZ_CLOCK_BRANCH_ENA_VOTE!
                const int ahbActRc = pwr.verifyActiveAhbCbcr();
                if (ahbActRc == 0) {
                    // Match stock ree_init_hw: pulse GPIO 42 reset after notify_spi_power_mode_state(1)
                    const int rrc = pwr.pulseGpio42Reset();
                    if (rrc == 0) {
                        brc = egisBuildInitSensor8001Payload(reqBuf, sizeof(reqBuf), &plen);
                        sensorInitRc = (brc == 0)
                            ? sendBixCmd(kBixCmdInitSensor, reqBuf, static_cast<uint32_t>(plen), &rlen, &sensorInitRet)
                            : brc;
                    } else {
                        sensorInitRc = rrc;
                    }
                } else {
                    sensorInitRc = ahbActRc;
                }
            }

            // Phase A: Non-biometric sensor session (0x0040 -> 5x 0xFFFFFFFF [0x01266204 & 0x01256204] -> 0x0042)
            // Verified @ egisap.mbn: 0x8001 internally closes 0x0042 (@ 0x1528c -> 0xbc8b0 str xzr,[sensor_mgr+0xe8]),
            // while 0x0040 leaves [sensor_mgr+0xe8] populated for 0xFFFFFFFF (@ 0xbbd08 -> 0x3aec0/0x3ae50) with zero
            // biometric capture (0x0041 blocked) and zero RPMB writes.
            bool prop5Ok = false;
            if (spiOpenRc == 0 && sensorInitRc == 0) {
                const int rrc40 = pwr.pulseGpio42Reset();
                if (rrc40 == 0) {
                    brc = egisBuildInitSensor8001Payload(reqBuf, sizeof(reqBuf), &plen);
                    sess40Rc = (brc == 0)
                        ? sendBixCmd(kBixCmdSensorSessionOpen, reqBuf, static_cast<uint32_t>(plen), &rlen, &sess40Ret)
                        : brc;
                    if (sess40Rc == 0) {
                        sess40Opened = true;
                        prop5Ok = true;
                        for (uint32_t i = 0; i < kF175ChipIdIterations; ++i) {
                            samples[i] = {};
                            const int prc = runSinglePropRead(i);
                            if (prc != 0) {
                                propReadRc = prc;
                                prop5Ok = false;
                                break;
                            }
                        }
                    }
                } else {
                    sess40Rc = rrc40;
                }
                if (sess40Opened) {
                    int32_t close42Ret = -1;
                    if (egisBuildSensorSessionClose42Payload(reqBuf, sizeof(reqBuf), &plen) == 0) {
                        sess42Rc = sendBixCmd(kBixCmdSensorSessionClose, reqBuf, static_cast<uint32_t>(plen), &rlen, &close42Ret);
                    }
                    sess40Opened = false;
                }
            }

            // Phase B: Inline test station (0x0050 -> 5x [0x25A id_test + GPIO42 + 0x259 reg_test + GPIO42] -> 0x005F)
            if (spiOpenRc == 0 && sensorInitRc == 0 && sess40Rc == 0 && prop5Ok && sess42Rc == 0) {
                brc = egisBuildTestStationOpen50Payload(reqBuf, sizeof(reqBuf), &plen);
                tsOpenRc = (brc == 0)
                    ? sendBixCmd(kBixCmdTestStationOpen, reqBuf, static_cast<uint32_t>(plen), &rlen, &tsOpenRet)
                    : brc;
                if (tsOpenRc == 0) {
                    inlineOpened = true;
                    bool inline5Ok = true;
                    for (uint32_t i = 0; i < kF175ChipIdIterations; ++i) {
                        const int irc = runSingleInlineSelfTest(i);
                        if (irc != 0) {
                            inline5Ok = false;
                            break;
                        }
                    }
                    if (inline5Ok) {
                        all5Valid = true;
                        all5Consistent = true;
                        finalChipId16 = samples[0].chipId16;
                        finalHwidPp   = samples[0].hwidPp;
                        for (uint32_t i = 0; i < kF175ChipIdIterations; ++i) {
                            if (!f175IsValidChipId16(samples[i].chipId16) ||
                                samples[i].chipId16 != finalChipId16 ||
                                samples[i].hwidPp != finalHwidPp ||
                                !samples[i].idTestPass || !samples[i].regTestPass) {
                                all5Consistent = false;
                            }
                        }
                    }
                }
            }
        }

        // 5. Cleanly close inline test station (0x005F), any open 0x0040 session (0x0042), & TZ QUP1_SE2 SPI (0x8004 state=0)
        if (inlineOpened) {
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            if (egisBuildTestStationClose5fPayload(reqBuf, sizeof(reqBuf), &plen) == 0) {
                tsCloseRc = sendBixCmd(kBixCmdTestStationClose, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
            }
        }
        if (sess40Opened) {
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            if (egisBuildSensorSessionClose42Payload(reqBuf, sizeof(reqBuf), &plen) == 0) {
                sess42Rc = sendBixCmd(kBixCmdSensorSessionClose, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
            }
        }
        if (spiOpened) {
            size_t plen = 0, rlen = 0;
            if (egisBuildSpiPowerStatePayload(false, reqBuf, sizeof(reqBuf), &plen) == 0) {
                spiCloseRc = sendBixCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), &rlen, &spiCloseNRet);
            }
            pwr.snapshotPostAhbCbcr();
        }
        f15SecureZero(reqBuf, sizeof(reqBuf));
        f15SecureZero(rspBuf, sizeof(rspBuf));

        // 6. 5-step deterministic RAII TZ teardown (unload TA, drain out_buf piggyback releases, delete SHM_BRIDGEs)
        teardownRc = orch.teardown5Step();

        // 7. Mandatory hardware power-down: GPIO 42 LOW -> GPIO 9 LOW -> pm_humu_bob1 back to 3.40 V!
        const int pdRc = pwr.powerDown();

        if (gate1Rc != 0) return gate1Rc;
        if (regLstnrRc != 0) return regLstnrRc;
        if (gate2Rc != 0) return gate2Rc;
        if (spiOpenRc != 0) return spiOpenRc;
        if (pwr.ahbActiveCheckRc != 0) return pwr.ahbActiveCheckRc;
        if (sensorInitRc != 0) return sensorInitRc;
        if (sess40Rc != 0) return sess40Rc;
        if (propReadRc != 0) return propReadRc;
        if (sess42Rc != 0) return sess42Rc;
        if (tsOpenRc != 0) return tsOpenRc;
        if (!all5Valid || !all5Consistent) return kFpErrIo;
        if (spiCloseRc != 0) return spiCloseRc;
        if (teardownRc != 0) return teardownRc;
        if (pdRc != 0) return pdRc;
        return 0;
    }
};

// ============================================================================
// 5. F1.75 Touch & Power-Key Coexistence Session (Part 1 Idle Check + Part 2 Hand Test)
// ============================================================================
struct F175IrqTimestampRing {
    uint64_t tsNs[kF175IrqRingCapacity] = {};
    uint32_t writeIdx                   = 0U;
    uint32_t totalRecorded              = 0U;
    uint64_t lastTsNs                   = 0ULL;

    void reset() {
        for (uint32_t i = 0; i < kF175IrqRingCapacity; ++i) tsNs[i] = 0ULL;
        writeIdx      = 0U;
        totalRecorded = 0U;
        lastTsNs      = 0ULL;
    }

    void record(uint64_t now) {
        tsNs[writeIdx % kF175IrqRingCapacity] = now;
        writeIdx = (writeIdx + 1U) % kF175IrqRingCapacity;
        ++totalRecorded;
        lastTsNs = now;
    }
};

// Pure-C++ SM8550 TLMM GPIO 40 one-shot ISR step (shared 1:1 between PdxFpF1Probe.cpp::fpGpio40Isr
// and Clang 21 host unit tests). Mirrors stock et603_int::fp_eint_func_ll:
//   1) Ignore if INTR_ENABLE (bit 0) == 0 or software armedFlag == 0 (drain raw status if latched).
//   2) Verify INTR_STATUS (0x0C) bit 0 == 1; otherwise count shared TLMM SPI 240 wakeup as spurious.
//   3) Record timestamp & totalIrqs++, then IMMEDIATELY mask INTR_CFG.INTR_ENABLE (bit 0 = 0),
//      clear armedFlag = 0, and clear INTR_STATUS (0x0C) so sustained HIGH never causes a level
//      storm and finger release / reset never causes a spurious falling-edge double-count.
struct F175Gpio40IsrRegs {
    void *ctx = nullptr;
    uint32_t (*rd)(void *ctx, uint32_t off) = nullptr;
    void     (*wr)(void *ctx, uint32_t off, uint32_t val) = nullptr;
    uint64_t (*nowNs)(void *ctx) = nullptr;
};

static inline bool f175HandleGpio40OneShotIsr(const F175Gpio40IsrRegs &regs,
                                              volatile uint32_t *armedFlag,
                                              volatile uint32_t *touchHookFlag,
                                              volatile uint32_t *spuriousCnt,
                                              volatile uint32_t *lastLvl,
                                              IrqStormState &storm,
                                              F175IrqTimestampRing &ring) {
    if (!regs.rd || !regs.wr || !armedFlag) return false;
    const uint32_t icfg = regs.rd(regs.ctx, 0x08U);
    if ((icfg & 1U) == 0U || __atomic_load_n(armedFlag, __ATOMIC_ACQUIRE) == 0U) {
        if ((regs.rd(regs.ctx, 0x0CU) & 1U) != 0U) {
            regs.wr(regs.ctx, 0x0CU, 0U);
        }
        return false;
    }
    const uint32_t sts = regs.rd(regs.ctx, 0x0CU);
    if ((sts & 1U) == 0U) {
        if (spuriousCnt) __atomic_fetch_add(spuriousCnt, 1U, __ATOMIC_RELAXED);
        return false;
    }
    if (lastLvl) *lastLvl = regs.rd(regs.ctx, 0x04U) & 1U;
    const uint64_t ts = regs.nowNs ? regs.nowNs(regs.ctx) : 0ULL;
    if (touchHookFlag && __atomic_load_n(touchHookFlag, __ATOMIC_ACQUIRE) != 0U) {
        ring.record(ts);
    }
    (void)storm.onIrq(ts);
    // One-shot auto-mask (stock fp_eint_func_ll): mask INTR_ENABLE (bit 0 = 0) & disarm BEFORE clearing INTR_STATUS!
    regs.wr(regs.ctx, 0x08U, icfg & ~1U);
    __atomic_store_n(armedFlag, 0U, __ATOMIC_RELEASE);
    regs.wr(regs.ctx, 0x0CU, 0U);
    return true;
}

struct F175TouchSession {
    F175PowerState       pwr              = {};
    F15Orchestrator      orch             = {};
    F175IrqTimestampRing ring             = {};
    uint8_t              reqBuf[256]      = {};
    uint8_t              rspBuf[1024]     = {};
    bool                 armed            = false;
    bool                 taWotLoaded      = false;
    bool                 wotSpiOpened     = false;
    bool                 wotVerifyOpened  = false;
    bool                 wotVerifyStandby = false; // True ONLY immediately after fresh 0x0020 (guarantees 0 image capture!)
    bool                 wotCalibOk       = false;
    bool                 wotArmed         = false;
    uint32_t             cmdSeq           = 2U;
    uint32_t             ponPwrAtArm      = 0U;
    uint32_t             ponIrqAtArm      = 0U;
    int                  lastWotRc        = 0;

    // Persistent WOT diagnostics (NEVER cleared by disarm() so failure forensics remain visible!)
    const char          *wotStage         = "none";
    uint32_t             wotScript        = 0U;
    int32_t              wotStepRes       = 0;
    int32_t              wotNRet          = 0;
    uint32_t             wotWaitMs        = 0U;
    uint32_t             wotG40Seen       = 0U;

    int sendWotCmd(uint32_t bixCmdId, const uint8_t *payload, uint32_t payloadLen,
                   size_t *outActual, int32_t *outTaNRet) {
        if (outActual) *outActual = 0U;
        if (outTaNRet) *outTaNRet = -1;
        if (!f175IsAllowedBixCmd(bixCmdId)) return kFpErrPerm;
        if (bixCmdId == kBixCmdVerifyStart && !f175ValidateVerifyStart20Payload(payload, payloadLen)) {
            return kFpErrPerm;
        }
        if (bixCmdId == kBixCmdVerifyExec) {
            if (!payload || payloadLen != 4U) return kFpErrPerm;
            const uint32_t subcmd = loadLe32(payload);
            if (!f175IsAllowedVerifyExecSubcmd(subcmd)) return kFpErrPerm;
            // Zero-image-capture state-machine invariant: 0x0021(0x09) may ONLY run once from fresh 0x0020 standby!
            if (subcmd == kBixVerifySubcmdNaviArm) {
                if (!wotVerifyOpened || !wotVerifyStandby) return kFpErrPerm;
                wotVerifyStandby = false;
            }
        }
        if (orch.egisComm == kObjNullHandle) return kFpErrNoDev;
        f15SecureZero(rspBuf, sizeof(rspBuf));
        const EgisCommResult r = egisInvokeChunkedWithScratch(
            &F15Orchestrator::egisInvokeThunk, &orch,
            orch.egisComm, bixCmdId, cmdSeq++,
            payload, payloadLen,
            static_cast<uint64_t>(sizeof(rspBuf)), true,
            rspBuf, sizeof(rspBuf),
            orch.egisScratch);
        if (outActual) *outActual = r.outBytes;
        if (outTaNRet) *outTaNRet = r.taRet;
        if (r.transportRc != 0) return r.transportRc;
        return (r.taRet == 0) ? 0 : kFpErrProto;
    }

    int closeVerifySessionBestEffort(int32_t *outCloseNRet = nullptr) {
        int firstErr = 0;
        if (outCloseNRet) *outCloseNRet = 0;
        if (!wotVerifyOpened) return 0;
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        if (egisBuildVerifyExec21Payload(kBixVerifySubcmdStop, reqBuf, sizeof(reqBuf), &plen) == 0) {
            (void)sendWotCmd(kBixCmdVerifyExec, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
        }
        if (egisBuildVerifyClose2fPayload(reqBuf, sizeof(reqBuf), &plen) == 0) {
            const int crc = sendWotCmd(kBixCmdVerifyClose, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
            if (outCloseNRet) *outCloseNRet = nret;
            if (crc != 0 && firstErr == 0) firstErr = crc;
        }
        wotVerifyOpened  = false;
        wotVerifyStandby = false;
        return firstErr;
    }

    // Production Sony Xperia 1 V Wake-On-Touch calibration & detect-mode arming sequence:
    //   1) Prep GPIO 40 input pull-up (0x003) & GPIO 42 POR reset (wakes ET613 from 0x8001/0x002F reg 0x0B=0x22 -> POR 0x88)
    //   2) 0x0020 (bix_verification_impl::open with 0x42048102={0,0} -> bix_capture_ex6xx__init restores cached
    //      0x6104810c from 0x8001 [broker+0x58] via calibration_restore, or runs do_detect_mode_calibration if uncached;
    //      chip stops in standby!)
    //   3) 0x0021(0x09) (capture_finger_navi -> st_finger_navi_detect -> sensor_wrapper::capture(10) from standby ->
    //      ec617__set_detect_mode writes real THH/THL + reg 0x40=0x09; returns RVT{err=0, imgStatus=0, ftcState=2}; 0 capture!)
    //   4) 0x8004(0) (bsp_tzspi_close(2), matching stock libree_bix_agent.so @ 0x11710 before waiting for GPIO 40 HIGH)
    int runWotCalibAndArm(bool isRearm) {
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;

        if (pwr.hw.prepGpio40Input) {
            wotStage  = isRearm ? "rearm_prep_g40" : "prep_g40";
            wotScript = 0U;
            const int g40Rc = pwr.hw.prepGpio40Input(pwr.hw.ctx);
            if (g40Rc != 0) return g40Rc;
            pwr.sleepMs(kWotGpio40PrepSettleMs);
        }

        // 1. Hardware POR reset pulse so ET613 wakes cleanly with cleared INT latch before 0x0020 open
        wotStage  = isRearm ? "rearm_rst42" : "rst42_wot";
        wotScript = 0U;
        int rc = pwr.pulseGpio42Reset();
        if (rc != 0) return rc;

        // 2. Open storage-disabled 0x0020 session -> restores cached 0x6104810c (calibration_restore) & stops in standby
        wotStage   = isRearm ? "rearm_open" : "wot_open";
        wotScript  = kBixCmdVerifyStart;
        wotStepRes = -1;
        wotNRet    = -1;
        rc = egisBuildVerifyStart20Payload(reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) return rc;
        rc = sendWotCmd(kBixCmdVerifyStart, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
        wotNRet = nret;
        if (rc != 0) return rc;
        wotVerifyOpened  = true;
        wotVerifyStandby = true;
        wotCalibOk       = true;

        // 3. Issue 0x0021(0x09) from standby -> executes set_detect_mode (real THH/THL + reg 0x40=0x09, 0 image capture!)
        wotStage   = isRearm ? "rearm_arm" : "wot_arm";
        wotScript  = kBixCmdVerifyExec;
        wotStepRes = -1;
        wotNRet    = -1;
        rc = egisBuildVerifyExec21Payload(kBixVerifySubcmdNaviArm, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) return rc;
        rc = sendWotCmd(kBixCmdVerifyExec, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
        wotNRet = nret;
        if (rc != 0) return rc;
        VerifyRvtResult rvt = {};
        const int prc = egisParseVerifyExec21Response(rspBuf, rlen, &rvt);
        if (prc != 0) {
            wotStepRes = -1000 - static_cast<int32_t>(rlen);
            return prc;
        }
        // Disambiguated RVT forensics in wotStepRes (verified @ egisap 0xbce08..0xce660):
        //   -2000..-1000 : RVT TLV framing failure (-1000 - rlen)
        //   < 0          : rvt.errCode != 0 (negative errCode verbatim; positive errCode encoded as -100 - errCode)
        //   >= 1000      : rvt.imgStatus != 0 (1000 + ftcState*100 + imgStatus; e.g. 1403 = offline simulator!)
        //   0..999       : rvt.errCode == 0 && rvt.imgStatus == 0 -> exact rvt.ftcState (2 = set_detect_mode PASS!)
        if (rvt.errCode != 0) {
            wotStepRes = (rvt.errCode < 0) ? rvt.errCode : (-100 - rvt.errCode);
            return kFpErrIo;
        }
        if (rvt.imgStatus != kVerifyRvtImgNone) {
            wotStepRes = 1000 + static_cast<int32_t>(rvt.ftcState * 100U + rvt.imgStatus);
            return kFpErrIo;
        }
        wotStepRes = static_cast<int32_t>(rvt.ftcState);
        if (rvt.ftcState != kVerifyRvtFtcDetectArmed) {
            return kFpErrIo;
        }

        // 4. Close TZ SPI clocks (0x8004 state=0) so ET613 autonomously monitors touch in low-power WOT mode
        wotStage  = isRearm ? "rearm_spi_off" : "spi_idle";
        wotScript = kBixCmdNotifySpiPower;
        wotNRet   = -1;
        rc = egisBuildSpiPowerStatePayload(false, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) return rc;
        rc = sendWotCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
        wotNRet = nret;
        if (rc != 0) return rc;
        wotSpiOpened = false;

        // 5. Let detect-mode INT pin settle and snapshot empty-sensor GPIO 40 level (expect 0 = LOW)
        pwr.sleepMs(kWotDetectSettleMs);
        wotWaitMs += kWotDetectSettleMs;
        if (pwr.hw.readGpio40Level) {
            wotG40Seen = pwr.hw.readGpio40Level(pwr.hw.ctx);
        }
        wotArmed = true;
        return 0;
    }

    int rearmWot() {
        if (!armed) return kFpErrNoDev;
        if (!taWotLoaded) {
            // Raw GPIO mode: re-arm one-shot POS_EDGE interrupt while preserving cumulative counters & ring.
            if (pwr.hw.setGpio40Irq) {
                const int irc = pwr.hw.setGpio40Irq(pwr.hw.ctx, true, false, false);
                lastWotRc = irc;
                return irc;
            }
            return 0;
        }
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;

        // Mute HLOS GPIO 40 IRQ (preserving cumulative counters & ring) while resetting & re-arming ET613
        // from standby so mode-transition edges never leak into user touch counts and 0 image capture is guaranteed.
        if (pwr.hw.setGpio40Irq) {
            (void)pwr.hw.setGpio40Irq(pwr.hw.ctx, false, false, true);
        }

        int brc = 0;
        // 1. Re-open TZ SPI clocks (0x8004 state=1) & verify parent QUPv3_1 AHB CBCR (P1-3, matching arm())
        if (!wotSpiOpened) {
            wotStage  = "rearm_spi_on";
            wotScript = kBixCmdNotifySpiPower;
            wotNRet   = -1;
            brc = egisBuildSpiPowerStatePayload(true, reqBuf, sizeof(reqBuf), &plen);
            if (brc == 0) {
                brc = sendWotCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
                wotNRet = nret;
            }
            if (brc == 0) wotSpiOpened = true;
        }
        if (brc == 0) {
            wotStage  = "rearm_ahb";
            wotScript = 0U;
            brc = pwr.verifyActiveAhbCbcr();
        }

        // 2. Cleanly stop & close prior 0x0020 session (0x0021(0xFF) -> 0x002F)
        if (brc == 0 && wotVerifyOpened) {
            wotStage  = "rearm_close";
            wotScript = kBixCmdVerifyClose;
            wotNRet   = -1;
            int32_t closeNRet = 0;
            brc = closeVerifySessionBestEffort(&closeNRet);
            wotNRet = closeNRet;
        }

        // 3. Prep GPIO 40 -> Pulse GPIO 42 -> fresh 0x0020 (standby) -> 0x0021(0x09) (set_detect_mode) -> 0x8004(0)
        if (brc == 0) {
            brc = runWotCalibAndArm(true);
        }

        // 4. Before enabling one-shot LEVEL_HIGH IRQ, refuse if GPIO 40 is still HIGH (e.g. finger not yet lifted):
        //    never silently swallow a high level or trigger a level storm; report wot_stage=g40_high & rc=-EBUSY!
        if (brc == 0 && pwr.hw.readGpio40Level) {
            wotG40Seen = pwr.hw.readGpio40Level(pwr.hw.ctx);
            if (wotG40Seen != 0U) {
                wotStage = "g40_high";
                brc = kFpErrBusy;
            }
        }

        // 5. Re-enable HLOS GPIO 40 one-shot LEVEL_HIGH IRQ while preserving cumulative counters & ring
        if (brc == 0 && pwr.hw.setGpio40Irq) {
            const int irc = pwr.hw.setGpio40Irq(pwr.hw.ctx, true, false, true);
            if (irc != 0) {
                if (irc == kFpErrBusy) {
                    wotG40Seen = 1U;
                    wotStage   = "g40_high";
                } else {
                    wotStage = "irq_rearm";
                }
                brc = irc;
            }
        }

        if (brc == 0) {
            wotStage = "ok";
        }
        wotArmed  = (brc == 0);
        lastWotRc = brc;
        f15SecureZero(reqBuf, sizeof(reqBuf));
        f15SecureZero(rspBuf, sizeof(rspBuf));
        return brc;
    }

    int disarm() {
        if (!armed && !taWotLoaded && !pwr.bob1Voted3800 &&
            !pwr.gpio9High && !pwr.gpio42High && !pwr.poweredUp) {
            return 0;
        }
        int firstErr = 0;
        if (pwr.hw.setGpio40Irq) {
            const int irc = pwr.hw.setGpio40Irq(pwr.hw.ctx, false, false, taWotLoaded);
            if (irc != 0 && firstErr == 0) firstErr = irc;
        }
        if (taWotLoaded) {
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            if (wotVerifyOpened) {
                if (!wotSpiOpened && egisBuildSpiPowerStatePayload(true, reqBuf, sizeof(reqBuf), &plen) == 0) {
                    if (sendWotCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret) == 0) {
                        wotSpiOpened = true;
                    }
                }
                (void)closeVerifySessionBestEffort();
            }
            if (wotSpiOpened && egisBuildSpiPowerStatePayload(false, reqBuf, sizeof(reqBuf), &plen) == 0) {
                (void)sendWotCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
            }
            const int tdRc = orch.teardown5Step();
            if (tdRc != 0 && firstErr == 0) firstErr = tdRc;
            taWotLoaded      = false;
            wotSpiOpened     = false;
            wotVerifyOpened  = false;
            wotVerifyStandby = false;
        }
        wotCalibOk = false;
        wotArmed   = false;
        armed      = false;
        // Note: Intentionally preserve lastWotRc & wotStage/wotScript/wotStepRes/wotNRet/wotWaitMs/wotG40Seen
        // across disarm() so failure forensics remain visible in FP_F175_TOUCH_* output!
        f15SecureZero(reqBuf, sizeof(reqBuf));
        f15SecureZero(rspBuf, sizeof(rspBuf));

        const int pdRc = pwr.powerDown();
        if (pdRc != 0 && firstErr == 0) firstErr = pdRc;
        return firstErr;
    }

    int arm(const F175HwOps &hwOps, const F15HalOps &tzOps,
            bool enableTaWot, const uint8_t *taImage = nullptr, size_t taLen = 0U,
            F15DmaBuf *preCmd = nullptr, F15DmaBuf *preStage = nullptr,
            F15DmaBuf *preRpmb = nullptr, F15DmaBuf *preFs = nullptr,
            F15DmaBuf *preGpfs = nullptr, F15DmaBuf *preTime = nullptr) {
        (void)disarm();
        pwr.reset(hwOps);
        orch.resetInPlace(tzOps);
        ring.reset();
        cmdSeq      = 2U;
        lastWotRc   = 0;
        wotStage    = "none";
        wotScript   = 0U;
        wotStepRes  = 0;
        wotNRet     = 0;
        wotWaitMs   = 0U;
        wotG40Seen  = 0U;
        ponPwrAtArm = 0U;
        ponIrqAtArm = 0U;
        if (hwOps.readButtonsPon) {
            hwOps.readButtonsPon(hwOps.ctx, &ponPwrAtArm, &ponIrqAtArm);
        }

        // 1. Power up 3.80 V + GPIO 9 + GPIO 42 reset
        int rc = pwr.powerUp();
        if (rc != 0) {
            F15DmaBuf *pres[6] = { preCmd, preStage, preRpmb, preFs, preGpfs, preTime };
            for (unsigned i = 0; i < 6U; ++i) {
                if (pres[i] && pres[i]->prepared && orch.hal.freeContig) {
                    orch.hal.freeContig(orch.hal.ctx, pres[i]);
                }
            }
            return rc;
        }

        // 2. Optional TZ SPI Wake-On-Touch (WOT) comparator arming when stock egisap.mbn is provided
        if (enableTaWot && taImage && taLen == kStockEgisapBytes) {
            wotStage = "gate1";
            int g1 = orch.runGate1LoadUid3AndEgisComm(taImage, taLen, preCmd, preStage);
            if (g1 == 0) wotStage = "lstnr";
            int rl = (g1 == 0) ? orch.registerAll4Listeners(preRpmb, preFs, preGpfs, preTime) : g1;
            F15DmaBuf *rem[6] = { preCmd, preStage, preRpmb, preFs, preGpfs, preTime };
            for (unsigned i = 0; i < 6U; ++i) {
                if (rem[i] && rem[i]->prepared && orch.hal.freeContig) {
                    orch.hal.freeContig(orch.hal.ctx, rem[i]);
                }
            }
            taWotLoaded = true;
            if (g1 == 0 && rl == 0) {
                wotStage  = "gate2";
                wotScript = kBixCmdInitHmacKey;
            }
            int g2 = (g1 == 0 && rl == 0) ? orch.runGate2UnsealHmacKey() : (g1 != 0 ? g1 : rl);
            if (g1 == 0 && rl == 0) {
                wotNRet = orch.gate2InitHmacRet;
            }
            if (g2 != 0 || orch.gate2InitHmacRet != 0) {
                lastWotRc = (g2 != 0) ? g2 : kFpErrProto;
                (void)disarm();
                return lastWotRc;
            }
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            wotStage  = "spi_open";
            wotScript = kBixCmdNotifySpiPower;
            wotNRet   = -1;
            int sp = egisBuildSpiPowerStatePayload(true, reqBuf, sizeof(reqBuf), &plen);
            if (sp == 0) {
                sp = sendWotCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
                wotNRet = nret;
            }
            if (sp == 0) {
                wotSpiOpened = true;
                wotStage     = "ahb";
                wotScript    = 0U;
                sp = pwr.verifyActiveAhbCbcr();
            }
            if (sp == 0) {
                wotStage  = "rst42";
                wotScript = 0U;
                sp = pwr.pulseGpio42Reset();
            }
            if (sp == 0) {
                wotStage  = "init8001";
                wotScript = kBixCmdInitSensor;
                wotNRet   = -1;
                sp = egisBuildInitSensor8001Payload(reqBuf, sizeof(reqBuf), &plen);
                if (sp == 0) {
                    sp = sendWotCmd(kBixCmdInitSensor, reqBuf, static_cast<uint32_t>(plen), &rlen, &nret);
                    wotNRet = nret;
                }
            }
            if (sp == 0) {
                sp = runWotCalibAndArm(false);
            }
            if (sp == 0 && pwr.hw.readGpio40Level) {
                wotG40Seen = pwr.hw.readGpio40Level(pwr.hw.ctx);
                if (wotG40Seen != 0U) {
                    wotStage = "g40_high";
                    wotArmed = false;
                    sp = kFpErrBusy;
                }
            }
            f15SecureZero(reqBuf, sizeof(reqBuf));
            f15SecureZero(rspBuf, sizeof(rspBuf));
            lastWotRc = sp;
            if (sp != 0) {
                (void)disarm();
                return sp;
            }
        } else {
            F15DmaBuf *pres[6] = { preCmd, preStage, preRpmb, preFs, preGpfs, preTime };
            for (unsigned i = 0; i < 6U; ++i) {
                if (pres[i] && pres[i]->prepared && orch.hal.freeContig) {
                    orch.hal.freeContig(orch.hal.ctx, pres[i]);
                }
            }
        }

        // 3. Reset timestamp ring buffer & arm TLMM GPIO 40 one-shot interrupt AFTER WOT calibration settles!
        //    TZ WOT uses stock LEVEL_HIGH (0x72/0x73); raw GPIO mode uses POS_EDGE (0x76/0x77) for idle safety.
        ring.reset();
        if (!pwr.hw.setGpio40Irq) {
            if (taWotLoaded) {
                wotStage  = "irq_arm";
                lastWotRc = kFpErrNoDev;
            }
            (void)disarm();
            return kFpErrNoDev;
        }
        rc = pwr.hw.setGpio40Irq(pwr.hw.ctx, true, true, taWotLoaded);
        if (rc != 0) {
            if (taWotLoaded) {
                if (rc == kFpErrBusy) {
                    wotG40Seen = 1U;
                    wotStage   = "g40_high";
                } else {
                    wotStage = "irq_arm";
                }
                wotArmed  = false;
                lastWotRc = rc;
            }
            (void)disarm();
            return rc;
        }
        if (taWotLoaded) {
            wotStage = "ok";
        }
        armed = true;
        return 0;
    }
};

// ============================================================================
// 6. 27027 Subcommand Parser for F1.75
// ============================================================================
enum class F175SubCmd : uint8_t {
    DelegateF15 = 0,
    RunF175,
    TouchArm,
    TouchArmRaw,
    TouchRearm,
    TouchStat,
    TouchDisarm
};

static inline F175SubCmd f175ParseCmd(const char *args) {
    if (!args) return F175SubCmd::DelegateF15;
    while (*args == ' ') ++args;
    if (!strcmp(args, "f175") || !strcmp(args, "f175 probe")) {
        return F175SubCmd::RunF175;
    }
    if (!strcmp(args, "f175_touch") || !strcmp(args, "f175_touch stat") || !strcmp(args, "f175_touch status")) {
        return F175SubCmd::TouchStat;
    }
    if (!strcmp(args, "f175_touch arm")) {
        return F175SubCmd::TouchArm;
    }
    if (!strcmp(args, "f175_touch arm raw")) {
        return F175SubCmd::TouchArmRaw;
    }
    if (!strcmp(args, "f175_touch rearm")) {
        return F175SubCmd::TouchRearm;
    }
    if (!strcmp(args, "f175_touch disarm")) {
        return F175SubCmd::TouchDisarm;
    }
    return F175SubCmd::DelegateF15;
}

} // namespace pdx_fp_f175

#endif // PDX_FP_F175_CORE_H
