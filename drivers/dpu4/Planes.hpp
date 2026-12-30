// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234. Register programming adapted from UniXNU-sheng 0e33453.
// Caller serializes plan, submission and teardown on Native069's workloop.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#include "NativeDpuBackend.h"
#include "dpu/Sm8550Dpu9Catalog.h"
#include "dpu/Sm8550Dpu9Planes.h"
#include "dpu/Sm8550Dpu9Color.h"
#include "dpu/Sm8550Dpu9Sync.h"
namespace pdx4 {
constexpr unsigned kWidth=1096, kHeight=2560;
constexpr unsigned NM_A740_UBWC_UNCOMPRESSED_BYTE=0x1f;

// SM8550 DPU 9.0 / MDSS UBWC 4.0 register offsets & bitfields (aligned with
// ianchb/sm8550-mainline: drivers/gpu/drm/msm/registers/display/mdss.xml,
// drivers/gpu/drm/msm/msm_mdss.c, drivers/gpu/drm/msm/disp/dpu1/dpu_hw_sspp.c).
constexpr uint32_t kMdssUbwcDecHwVer     = 0x0058u;
constexpr uint32_t kMdssUbwcStaticReg    = 0x0144u;
constexpr uint32_t kMdssUbwcCtrl2Reg     = 0x0150u;
constexpr uint32_t kMdssUbwcPredModeReg  = 0x0154u;

constexpr uint32_t kSsppConstColor       = 0x003cu;
constexpr uint32_t kSsppExclRec          = 0x0040u;
constexpr uint32_t kSsppDangerLut        = 0x0060u;
constexpr uint32_t kSsppSafeLut          = 0x0064u;
constexpr uint32_t kSsppQosCtrl          = 0x006cu;
constexpr uint32_t kSsppCreqLut0         = 0x0074u;
constexpr uint32_t kSsppCreqLut1         = 0x0078u;
constexpr uint32_t kSsppUbwcStatsCtrl    = 0x007cu;
constexpr uint32_t kSsppSysCache         = 0x00b4u;
constexpr uint32_t kSsppSwPixExtC0Lr     = 0x0100u;
constexpr uint32_t kSsppSwPixExtC0Tb     = 0x0104u;
constexpr uint32_t kSsppSwPixExtC0Req    = 0x0108u;
constexpr uint32_t kSsppSwPixExtC1Lr     = 0x0110u;
constexpr uint32_t kSsppSwPixExtC1Tb     = 0x0114u;
constexpr uint32_t kSsppSwPixExtC1Req    = 0x0118u;
constexpr uint32_t kSsppSwPixExtC3Lr     = 0x0120u;
constexpr uint32_t kSsppSwPixExtC3Tb     = 0x0124u;
constexpr uint32_t kSsppSwPixExtC3Req    = 0x0128u;
constexpr uint32_t kSsppUbwcMetaErr      = 0x012cu;
constexpr uint32_t kSsppClkCtrl          = 0x0330u;

// SmartDMA v2.5 REC1 & Multi-Rect offsets (sde_hw_sspp.c / PadDpuScanout.inc:2805-2815).
constexpr uint32_t kSsppRec1OutSize      = 0x0160u;
constexpr uint32_t kSsppRec1OutXy        = 0x0164u;
constexpr uint32_t kSsppRec1SrcXy        = 0x0168u;
constexpr uint32_t kSsppRec1SrcSize      = 0x016cu;
constexpr uint32_t kSsppMultirectOp      = 0x0170u;
constexpr uint32_t kSsppRec1SrcFormat    = 0x0174u;
constexpr uint32_t kSsppRec1UnpackPat    = 0x0178u;
constexpr uint32_t kSsppRec1SrcOpMode    = 0x017cu;
constexpr uint32_t kMultirectParallel    = 0x3u; // EN | PARALLEL
constexpr uint32_t kMultirectTimeMx      = 0x7u; // EN | TIME_MX

// SSPP CSC10 sub-block offsets (PadDpuVideo.inc:77-90).
constexpr uint32_t kSsppCsc10PreClamp    = 0x1a18u;
constexpr uint32_t kSsppCsc10PostClamp   = 0x1a24u;
constexpr uint32_t kSsppCsc10PreBias     = 0x1a30u;
constexpr uint32_t kSsppCsc10PostBias    = 0x1a3cu;
constexpr uint32_t kSsppVideoUnpackPat   = 0x00000201u;

// QSEED4 v3.2 offsets (pipe-relative, SM8550 DPU 9.0).
constexpr uint32_t kQseed4PhaseStepX     = 0x0a10u;
constexpr uint32_t kQseed4PhaseStepY     = 0x0a14u;
constexpr uint32_t kQseed4PhaseStepUVX   = 0x0a18u;
constexpr uint32_t kQseed4PhaseStepUVY   = 0x0a1cu;
constexpr uint32_t kQseed4Preload        = 0x0a20u;
constexpr uint32_t kQseed4SrcSizeY       = 0x0a40u;
constexpr uint32_t kQseed4SrcSizeUV      = 0x0a44u;
constexpr uint32_t kQseed4OutSize        = 0x0a48u;
constexpr uint32_t kQseed4InitPhaseX     = 0x0a90u;
constexpr uint32_t kQseed4InitPhaseY     = 0x0a94u;
constexpr uint32_t kQseed4InitPhaseUVX   = 0x0a98u;
constexpr uint32_t kQseed4InitPhaseUVY   = 0x0a9cu;

// LM blend stages 3..10 (CTL stages 5..12): premultiplied BGRA alpha-over.
constexpr uint32_t kLmBlendBase          = 0x0020u;
constexpr uint32_t kLmBlendStride        = 0x0018u;
constexpr uint32_t kLmBlendOpOffset      = 0x0000u;
constexpr uint32_t kLmBlendConstAlphaOff = 0x0004u;
constexpr uint32_t kLmBlendOpPremul      = 0x00000600u;
constexpr uint32_t kLmBlendConstPremul   = 0x00ff0000u;
constexpr unsigned kLmBlendStageFirst    = 3u;
constexpr unsigned kLmBlendStageEnd      = 11u; // exclusive (stages 3..10)
constexpr uint32_t kDpuFetchCfgReset     = 0x00000087u;
constexpr uint32_t kMdpOpBwcEn           = 1u << 0;
constexpr uint32_t kMdpOpPeOverride      = 1u << 31;
constexpr uint32_t kUbwcFetchMode        = 2u << 30;
constexpr uint32_t kUbwcBgraUnpackWzyx   = 0x03010002u;
constexpr uint32_t kUbwcStaticCtrlRgb40  = 1u << 30;
constexpr uint32_t kUbwcErrClearBit      = 1u << 31;

// CTL_0 flush & border bits.
// Never set BIT(31) (CTL_INTF_FLUSH summary bit) without programming CTL_INTF_FLUSH.
constexpr uint32_t kCtlFlushLm0          = 1u << 6;
constexpr uint32_t kCtlFlushLm1          = 1u << 7;
constexpr uint32_t kCtlFlushCtl          = 1u << 17;
constexpr uint32_t kCtlBorderEn          = 1u << 24;

// Mainline msm_mdss_6x_setup_ubwc() encoding for MDSS_UBWC_STATIC (0x144).
constexpr uint32_t encodeMainlineMdssUbwcStatic(uint32_t swizzle, uint32_t hbb,
                                                bool bankSpread, bool macrotile) {
    const uint32_t hbbEnc = (hbb >= 13u && hbb <= 20u) ? (hbb - 13u) : 3u;
    return (swizzle & 0x7u) |
           (bankSpread ? (1u << 3) : 0u) |
           ((hbbEnc & 0x7u) << 4) |
           (macrotile ? (1u << 12) : 0u);
}

// Mainline qcom_ubwc_version_tag() encoding for MDSS_UBWC_CTRL_2 (0x150).
constexpr uint32_t mainlineUbwcCtrl2Tag(uint32_t decHwVer) {
    return (decHwVer & 0xffff0000u)==0x40030000u ? 3u : 2u;
}

// Mainline dpu_hw_sspp.c SSPP_FETCH_CONFIG (0x48) encoding for UBWC fetch.
constexpr uint32_t encodeMainlineFetchConfig(uint32_t hbb) {
    const uint32_t hbbEnc = (hbb >= 13u && hbb <= 20u) ? (hbb - 13u) : 3u;
    return kDpuFetchCfgReset | (hbbEnc << 18);
}

// Pack 0xAARRGGBB into LM_BORDER_COLOR_0/1 (GBR+A, 12-bit per channel, sde_hw_lm.c).
inline void packBorderColor(uint32_t argb, uint32_t &c0, uint32_t &c1) {
    if ((argb & 0x00ffffffu) == 0u) { c0 = 0u; c1 = 0u; return; }
    auto e12 = [](uint32_t c) -> uint32_t { return ((c & 0xffu) << 4) | ((c & 0xffu) >> 4); };
    const uint32_t a = e12(argb >> 24), r = e12(argb >> 16), g = e12(argb >> 8), b = e12(argb);
    c0 = g | (b << 16);
    c1 = r | (a << 16);
}

inline int32_t qseedLeftExt(int64_t initPhase, int32_t tap) {
    const int64_t clean = initPhase & ~0x7fffLL;
    const int64_t need = clean - (int64_t(tap) << 21);
    if (need < 0) return static_cast<int32_t>((-need + 0x1fffffLL) >> 21);
    return -static_cast<int32_t>(need >> 21);
}

inline int32_t qseedRightExt(int64_t initPhase, uint32_t outLen, uint32_t step,
                             uint32_t srcLen, int32_t tap) {
    const int64_t endDiff = initPhase + int64_t(outLen - 1u) * int64_t(step) -
                            (int64_t(srcLen - 1u) << 21);
    const int64_t clean = (endDiff & ~0x7fffLL) + (int64_t(tap) << 21) +
                          ((endDiff & 0x1f8000LL) == 0 ? (1LL << 21) : 0LL);
    if (clean > 0) return static_cast<int32_t>((clean + 0x1fffffLL) >> 21);
    return -static_cast<int32_t>((-clean) >> 21);
}
struct MmioOps {
    void *cookie;
    uint32_t (*rdMdss)(void *cookie, uint32_t off);
    void     (*wrMdss)(void *cookie, uint32_t off, uint32_t val);
    uint32_t (*rdMdp)(void *cookie, uint32_t off);
    void     (*wrMdp)(void *cookie, uint32_t off, uint32_t val);
    uint32_t (*rdDsi)(void *cookie, unsigned dsiIdx, uint32_t off);
    void     (*wrDsi)(void *cookie, unsigned dsiIdx, uint32_t off, uint32_t val);
    uint64_t (*nowAbs)(void *cookie);
    uint32_t (*fdtHbb)(void *cookie);
    void     (*barrier)(void *cookie);
};
struct Vig0QosSnapshot {
    uint32_t fetchCfg;
    uint32_t dangerLut;
    uint32_t safeLut;
    uint32_t qosCtrl;
    uint32_t creq0;
    uint32_t creq1;
    uint32_t cdpCntl;
    uint32_t clkCtrl;
    uint32_t opModeBase;
};

// Lock-free 3-stage preparing -> armed -> shown scanout-busy tracker.
// Tracks both first PA and anchor PA (for UBWC companion descriptors) so GPU
// writers never overwrite a buffer that is queued, armed, or currently scanning.
struct ScanoutBusyTracker {
    static constexpr unsigned kCap = native_dpu::kMaxLayers * 2u;
    volatile uint64_t prep[kCap] = {};
    volatile uint64_t armed[kCap] = {};
    volatile uint64_t prior[kCap] = {};
    volatile uint32_t priorCount = 0u;
    volatile uint64_t shown[kCap] = {};
    volatile uint32_t prepCount = 0u;
    volatile uint32_t armedCount = 0u;
    volatile uint32_t shownCount = 0u;
    volatile uint32_t activeCount = 0u;
    native_dpu::SurfaceKey shownKeys[native_dpu::kMaxLayers] = {};
    native_dpu::SurfaceKey armedKeys[native_dpu::kMaxLayers] = {};
    uint32_t shownKeyCount = 0u;
    uint32_t armedKeyCount = 0u;

    static uint32_t packPAs(const native_dpu::SurfaceKey *keys, uint32_t count, uint64_t out[kCap]) {
        uint32_t n = 0u;
        for (uint32_t i = 0; i < count && i < native_dpu::kMaxLayers; ++i) {
            if (keys[i].first && n < kCap) out[n++] = keys[i].first;
            if (keys[i].anchorPa && keys[i].anchorPa != keys[i].first && n < kCap) out[n++] = keys[i].anchorPa;
        }
        return n;
    }

    static void storeSet(volatile uint64_t dst[kCap], volatile uint32_t &dstCount,
                         const uint64_t src[kCap], uint32_t n) {
        for (uint32_t i = 0; i < n && i < kCap; ++i) {
            __atomic_store_n(&dst[i], src[i], __ATOMIC_RELAXED);
        }
        for (uint32_t i = n; i < kCap; ++i) {
            __atomic_store_n(&dst[i], 0ull, __ATOMIC_RELAXED);
        }
        __atomic_store_n(&dstCount, n, __ATOMIC_RELEASE);
    }

    void setPreparing(const native_dpu::SurfaceKey *keys, uint32_t count) {
        uint64_t tmp[kCap] = {};
        const uint32_t n = (keys && count) ? packPAs(keys, count, tmp) : 0u;
        storeSet(prep, prepCount, tmp, n);
    }

    void arm(const native_dpu::SurfaceKey *keys, uint32_t count) {
        uint64_t tmp[kCap] = {};
        const uint32_t n = (keys && count) ? packPAs(keys, count, tmp) : 0u;
        armedKeyCount = count < native_dpu::kMaxLayers ? count : native_dpu::kMaxLayers;
        for (uint32_t i = 0; i < armedKeyCount; ++i) armedKeys[i] = keys[i];
        storeSet(armed, armedCount, tmp, n);
        // Once armed is published, preparing reservation is superseded.
        storeSet(prep, prepCount, tmp, 0u);
    }

    void retirePrior() {
        __atomic_store_n(&priorCount,0u,__ATOMIC_RELEASE);
    }

    bool promoteArmedToShown() {
        const uint32_t ac = __atomic_load_n(&armedCount, __ATOMIC_ACQUIRE);
        const bool hadShown = __atomic_load_n(&shownCount, __ATOMIC_ACQUIRE) != 0u;
        uint64_t tmp[kCap] = {};
        for (uint32_t i = 0; i < ac && i < kCap; ++i) {
            tmp[i] = __atomic_load_n(&armed[i], __ATOMIC_RELAXED);
        }
        uint64_t old[kCap] = {};
        const auto oldCount=packPAs(shownKeys,shownKeyCount,old);
        storeSet(prior,priorCount,old,oldCount);
        shownKeyCount = armedKeyCount;
        for (uint32_t i = 0; i < shownKeyCount; ++i) shownKeys[i] = armedKeys[i];
        armedKeyCount = 0u;
        storeSet(shown, shownCount, tmp, ac);
        storeSet(armed, armedCount, tmp, 0u);
        __atomic_store_n(&activeCount, shownKeyCount, __ATOMIC_RELEASE);
        return hadShown;
    }

    bool clearAll() {
        const bool had = (__atomic_load_n(&prepCount, __ATOMIC_ACQUIRE) |
                          __atomic_load_n(&armedCount, __ATOMIC_ACQUIRE) |
                          __atomic_load_n(&shownCount, __ATOMIC_ACQUIRE)) != 0u;
        uint64_t z[kCap] = {};
        retirePrior();
        shownKeyCount = 0u;
        armedKeyCount = 0u;
        storeSet(prep, prepCount, z, 0u);
        storeSet(armed, armedCount, z, 0u);
        storeSet(shown, shownCount, z, 0u);
        __atomic_store_n(&activeCount, 0u, __ATOMIC_RELEASE);
        return had;
    }

    bool isBusy(uint64_t pa) const {
        if (!pa) return false;
        auto scan = [pa](const volatile uint64_t arr[kCap], const volatile uint32_t &cnt) -> bool {
            const uint32_t n = __atomic_load_n(&cnt, __ATOMIC_ACQUIRE);
            for (uint32_t i = 0; i < n && i < kCap; ++i) {
                if (__atomic_load_n(&arr[i], __ATOMIC_RELAXED) == pa) return true;
            }
            return false;
        };
        return scan(prep, prepCount) || scan(armed, armedCount) || scan(shown, shownCount) || scan(prior, priorCount);
    }

    // 0 idle, 1 preparing/armed, 2 on glass, 3 just left the glass (its page
    // tables are still held, but nothing fetches it any more).
    unsigned writeState(uint64_t pa) const {
        if (!pa) return 0u;
        auto scan = [pa](const volatile uint64_t *arr, const volatile uint32_t &cnt) -> bool {
            const uint32_t n = __atomic_load_n(&cnt, __ATOMIC_ACQUIRE);
            for (uint32_t i = 0; i < n && i < kCap; ++i)
                if (__atomic_load_n(&arr[i], __ATOMIC_RELAXED) == pa) return true;
            return false;
        };
        if (scan(prep, prepCount) || scan(armed, armedCount)) return 1u;
        if (scan(shown, shownCount)) return 2u;
        return scan(prior, priorCount) ? 3u : 0u;
    }

    uint32_t copyActive(native_dpu::SurfaceKey *out, uint32_t maxKeys) const {
        if (!out || !maxKeys) return 0u;
        const uint32_t n = shownKeyCount < maxKeys ? shownKeyCount : maxKeys;
        for (uint32_t i = 0; i < n; ++i) out[i] = shownKeys[i];
        return n;
    }
};

struct PlanState {
    sm8550_dpu9::PanelTopology topo{kWidth, kHeight, 2u};
    bool started = false;
    bool srcSplit = true;
    uint32_t defaultBgraFmt = 0x000237ffu;
    uint32_t defaultBgraPat = 0x03020001u;
    bool ubwcReady = false;
};
struct Dpu9State : PlanState {
    MmioOps io{};
    sm8550_dpu9::UbwcConfig ubwc{};
    sm8550_dpu9::UbwcErrorCounters ubwcErrors{};
    ScanoutBusyTracker busy{};

    bool blanked = false;
    bool lmBlendInited = false;
    bool hasAppliedBg = false;
    uint32_t appliedBg = 0u;
    uint32_t refreshHz = 120u;
    Vig0QosSnapshot vig0Qos{};
    uint32_t qseedOpSaved[sm8550_dpu9::kVigCount] = {};

    bool hasLayout = false;
    native_dpu::FetchLayout lastLayout{};
    sm8550_dpu9::rm::Plan lastPlan{};
    uint32_t pendingFlushMask = 0u;
    uint32_t usedPipeMask = 0u;
    uint32_t usedMrMask = 0u;
    uint32_t initedPipeMask = 0u;
    uint32_t ubwcPipeMask = 0u;
    uint32_t cscPipeMask = 0u;
    uint32_t cpPipeMask = 0u;
    uint32_t ubwcDecVer = 0u;
    uint32_t ubwcMdss144 = 0u;
    uint32_t ubwcCtrl2 = 0u;
    uint32_t ubwcPred = 0u;
    uint32_t ubwcFlips = 0u;
    uint32_t ubwcDataErrors = 0;
    uint32_t ubwcMetaErrors = 0u;

    // Telemetry counters
    uint32_t presents = 0u;
    uint32_t fastFlips = 0u;
    uint32_t fullPrograms = 0u;
    uint32_t latches = 0u;
    uint32_t scaledFlips = 0u;
    uint32_t vfpDcsCount = 0u;
    uint32_t lastDsiSched = 0u;
    uint32_t dma45Releases = 0u;
};
inline uint32_t pairX0(const Dpu9State &st, unsigned slice) {
    const uint32_t sliceW = st.topo.sliceWidth();
    return st.srcSplit ? ((slice / 2u) * 2u * sliceW) : (slice * sliceW);
}

inline uint32_t allLmFlushMask(const Dpu9State &st) {
    return st.topo.mixers >= 2u ? (kCtlFlushLm0 | kCtlFlushLm1) : kCtlFlushLm0;
}

static void initLmBlendStages(Dpu9State &st) {
    if (st.lmBlendInited) return;
    for (unsigned lm = 0; lm < st.topo.mixers && lm < 2u; ++lm) {
        const uint32_t base = sm8550_dpu9::lmBase(lm);
        for (unsigned stage = kLmBlendStageFirst; stage < kLmBlendStageEnd; ++stage) {
            const uint32_t off = base + kLmBlendBase + stage * kLmBlendStride;
            st.io.wrMdp(st.io.cookie, off + kLmBlendConstAlphaOff, kLmBlendConstPremul);
            st.io.wrMdp(st.io.cookie, off + kLmBlendOpOffset, kLmBlendOpPremul);
        }
    }
    st.lmBlendInited = true;
}

static void applyBorderColor(Dpu9State &st, uint32_t argb, bool force) {
    if (!force && st.hasAppliedBg && st.appliedBg == argb) return;
    uint32_t c0 = 0u, c1 = 0u;
    packBorderColor(argb, c0, c1);
    for (unsigned lm = 0; lm < st.topo.mixers && lm < 2u; ++lm) {
        const uint32_t base = sm8550_dpu9::lmBase(lm);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kLmBorderColor0, c0);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kLmBorderColor1, c1);
    }
    st.appliedBg = argb;
    st.hasAppliedBg = true;
}

static void initPipeFromVig0Qos(Dpu9State &st, unsigned pipe) {
    if (pipe >= sm8550_dpu9::kPipeCount) return;
    const uint32_t bit = 1u << pipe;
    if (st.initedPipeMask & bit) return;
    const uint32_t base = sm8550_dpu9::ssppBase(pipe);
    const auto &q = st.vig0Qos;
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFetchConfig, q.fetchCfg ? q.fetchCfg : kDpuFetchCfgReset);
    st.io.wrMdp(st.io.cookie, base + kSsppDangerLut, q.dangerLut);
    st.io.wrMdp(st.io.cookie, base + kSsppSafeLut,   q.safeLut);
    st.io.wrMdp(st.io.cookie, base + kSsppQosCtrl,   q.qosCtrl);
    st.io.wrMdp(st.io.cookie, base + kSsppCreqLut0,  q.creq0);
    st.io.wrMdp(st.io.cookie, base + kSsppCreqLut1,  q.creq1);
    if (q.cdpCntl)   st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppCdpCntl, q.cdpCntl);
    if (q.clkCtrl)   st.io.wrMdp(st.io.cookie, base + kSsppClkCtrl,   q.clkCtrl);
    st.io.wrMdp(st.io.cookie, base + kSsppSysCache, 0u);
    st.io.wrMdp(st.io.cookie, base + kSsppConstColor, 0u);
    st.io.wrMdp(st.io.cookie, base + kSsppExclRec, 0u);
    st.initedPipeMask |= bit;
}

static void writeSwPixExtFull(Dpu9State &st, uint32_t base,
                              uint32_t peLr, uint32_t peTb, uint32_t reqSize,
                              uint32_t uvPeLr, uint32_t uvReqSize) {
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC0Lr,  peLr);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC0Tb,  peTb);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC0Req, reqSize);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC1Lr,  uvPeLr);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC1Tb,  peTb);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC1Req, uvReqSize);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC3Lr,  peLr);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC3Tb,  peTb);
    st.io.wrMdp(st.io.cookie, base + kSsppSwPixExtC3Req, reqSize);
}

static void observeAndClearPipeUbwcErrors(Dpu9State &st, unsigned pipe, bool record) {
    const uint32_t base = sm8550_dpu9::ssppBase(pipe);
    const uint32_t dataErr = st.io.rdMdp(st.io.cookie, base + sm8550_dpu9::kSsppUbwcErrorStatus);
    const uint32_t metaErr = st.io.rdMdp(st.io.cookie, base + kSsppUbwcMetaErr);
    if (dataErr) {
        if (record) { ++st.ubwcDataErrors; (void)st.ubwcErrors.observe(pipe, dataErr); }
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppUbwcErrorStatus, kUbwcErrClearBit);
    }
    if (metaErr) {
        if (record) {
            ++st.ubwcMetaErrors;
            (void)st.ubwcErrors.observe(pipe, metaErr);
        }
        st.io.wrMdp(st.io.cookie, base + kSsppUbwcMetaErr, kUbwcErrClearBit);
    }
}

static void resetPipeUbwcState(Dpu9State &st, unsigned pipe) {
    const uint32_t base = sm8550_dpu9::ssppBase(pipe);
    observeAndClearPipeUbwcErrors(st, pipe, (st.ubwcPipeMask & (1u << pipe)) != 0u);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppUbwcStaticCtrl, 0u);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFetchConfig,
                st.vig0Qos.fetchCfg ? st.vig0Qos.fetchCfg : kDpuFetchCfgReset);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc2Addr, 0u);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc3Addr, 0u);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride1, 0u);
    st.ubwcPipeMask &= ~(1u << pipe);
}

static bool validateAndPlan(const PlanState &st, const native_dpu::LayerDesc *layers,
                            uint32_t layerCount, sm8550_dpu9::rm::Plan &outPlan) {
    outPlan = {};
    if (!st.started || !layerCount || layerCount > native_dpu::kMaxLayers) return false;
    if (layerCount == 0u) return true;
    if (!layers) return false;

    bool active[sm8550_dpu9::kMaxLayers]{};
    sm8550_dpu9::Geometry geom[sm8550_dpu9::kMaxLayers]{};
    sm8550_dpu9::Video vid[sm8550_dpu9::kMaxLayers]{};
    sm8550_dpu9::rm::LayerCaps caps[sm8550_dpu9::kMaxLayers]{};
    unsigned anyActive = 0u;

    for (unsigned l = 0; l < layerCount; ++l) {
        const auto &L = layers[l];
        if (!L.active) continue;
        const auto &g=L.geom;
        if (!L.iova || !g.sw || !g.sh || !g.dw || !g.dh ||
            uint64_t(g.dx)+g.dw>kWidth || uint64_t(g.dy)+g.dh>kHeight ||
            uint64_t(g.sx)+g.sw>16384 || uint64_t(g.sy)+g.sh>16384 ||
            (L.video.enabled() ? (L.format!=native_dpu::kFmtNv12Video && L.format!=native_dpu::kFmtNv12Full) :
                                 (L.format!=0x42475241u && L.format!=0x26424741u))) return false;
        ++anyActive;
        active[l] = true;
        geom[l] = {L.geom.sx, L.geom.sy, L.geom.sw, L.geom.sh,
                   L.geom.dx, L.geom.dy, L.geom.dw, L.geom.dh};
        if (L.video.enabled()) {
            if (L.ubwc.active || !native_dpu::isVideoFormat(L.format)) return false;
            vid[l] = {L.video.yBase, L.video.uvBase, L.video.yPitch, L.video.uvPitch,
                      L.video.bytes, L.video.matrix, L.video.tenBit, L.video.fullRange, L.video.transfer};
        } else {
            sm8550_dpu9::PixelFormat pf{};
            if (!sm8550_dpu9::decodePixelFormat(L.format, 0u, st.defaultBgraFmt, st.defaultBgraPat, pf))
                return false;
            if (L.ubwc.active) {
                if (!st.ubwcReady || pf.isFp16 || pf.is10Bit) return false;
                if (!sm8550_dpu9::ubwcCovers(L.ubwc.totalBytes, L.ubwc.pixelOffset,
                                             L.ubwc.pixelPitch, L.ubwc.flagPitch,
                                             uint64_t(L.geom.sx) + L.geom.sw,
                                             uint64_t(L.geom.sy) + L.geom.sh))
                    return false;
            } else {
                if (!L.stride || L.stride > 0xffffu || (L.stride & 3u) ||
                    uint64_t(L.geom.sx + L.geom.sw) * pf.bpp > L.stride)
                    return false;
            }
            caps[l].mrEligible = L.mrEligible && !L.ubwc.active && !pf.isFp16 && !geom[l].scaled() && L.transfer == 0u;
        }
    }
    if (!anyActive) return false; // zero active layers -> border background fill

    const bool allowDma45 = true;
    return sm8550_dpu9::rm::allocate(st.topo, active, geom, vid, caps, allowDma45, true, outPlan, st.srcSplit);
}

static void programPipeAddresses(Dpu9State &st, const sm8550_dpu9::rm::Assign &a,
                                 const native_dpu::LayerDesc &L, bool pipeHasMr) {
    const uint32_t base = sm8550_dpu9::ssppBase(a.pipe);
    if (a.rect == 1u) {
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc1Addr, L.iova);
        return;
    }
    if (L.video.enabled()) {
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc0Addr, L.iova + L.video.yBase);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc1Addr, L.iova + L.video.uvBase);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc2Addr, 0u);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc3Addr, 0u);
    } else if (L.ubwc.active) {
        // UBWC 4.0: SRC0 = compressed pixel payload, SRC2 = metadata flag buffer.
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc0Addr, L.iova + L.ubwc.pixelOffset);
        if (!pipeHasMr) st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc1Addr, 0u);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc2Addr, L.iova);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc3Addr, 0u);
    } else {
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc0Addr, L.iova);
        if (!pipeHasMr) st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc1Addr, 0u);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc2Addr, 0u);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc3Addr, 0u);
    }
}

static void programPipeRec0(Dpu9State &st, const sm8550_dpu9::rm::Assign &a,
                            const native_dpu::LayerDesc &L, bool pipeHasMr) {
    initPipeFromVig0Qos(st, a.pipe);

    const uint32_t base = sm8550_dpu9::ssppBase(a.pipe);
    const uint32_t pBit = 1u << a.pipe;
    const bool isVig = sm8550_dpu9::rm::isVig(a.pipe);
    const bool yuv = L.video.enabled();
    const bool geomScaled = L.geom.scaled();
    const bool scaled = isVig && (geomScaled || yuv);

    const uint32_t outX = uint32_t(a.ox0) - pairX0(st, a.slice);
    const uint32_t outY = uint32_t(a.oy0);
    const uint32_t outW = uint32_t(a.ox1 - a.ox0);
    const uint32_t outH = uint32_t(a.oy1 - a.oy0);

    uint32_t srcX = L.geom.sx + (uint32_t(a.ox0) - L.geom.dx);
    const uint32_t srcY = L.geom.sy;
    uint32_t srcW = outW;
    const uint32_t srcH = L.geom.sh;

    uint32_t stepX = 1u << 21, stepY = 1u << 21;
    uint32_t initX = 0u, initY = 0u;
    uint32_t peLr = 0u, peTb = 0u, reqW = srcW, reqH = srcH;
    uint32_t preloadX = 4u, preloadY = 2u;
    uint32_t uvPhaseX = 0u, uvPhaseY = 0u, uvPeLr = 0u, uvSize = 0u, uvLoadX = 0u, uvLoadY = 0u;

    if (scaled) {
        // Multi-LM split QSEED4 v3.2 math (ported verbatim from caihong PadDpuScanout.inc:2588-2703):
        // computes exact pixel-center initial phase and SW_PIX_EXT overfetch across LM0/LM1 seam.
        stepX = static_cast<uint32_t>((uint64_t(L.geom.sw) << 21) / L.geom.dw);
        stepY = static_cast<uint32_t>((uint64_t(L.geom.sh) << 21) / L.geom.dh);
        const int64_t gInitX = ((int64_t(stepX) - (1LL << 21)) >> 1) + 0x4000LL;
        const int64_t gInitY = ((int64_t(stepY) - (1LL << 21)) >> 1) + 0x4000LL;

        const uint32_t m0 = uint32_t(a.ox0) - L.geom.dx;
        const uint32_t m1 = uint32_t(a.ox1) - L.geom.dx;
        const int64_t p0 = gInitX + int64_t(m0) * int64_t(stepX);
        int64_t relX0s = p0 >> 21;
        if (relX0s < 0) relX0s = 0;
        if (relX0s >= int64_t(L.geom.sw)) relX0s = int64_t(L.geom.sw) - 1;
        if (yuv) relX0s &= ~1LL;
        const uint32_t relX0 = static_cast<uint32_t>(relX0s);

        const int64_t pEnd = gInitX + int64_t(m1 - 1u) * int64_t(stepX);
        int64_t relX1s = (pEnd >> 21) + 1;
        if (relX1s <= relX0s) relX1s = relX0s + 1;
        if (yuv) relX1s = (relX1s + 1) & ~1LL;
        if (relX1s > int64_t(L.geom.sw)) relX1s = int64_t(L.geom.sw);
        const uint32_t relX1 = static_cast<uint32_t>(relX1s);

        srcX = L.geom.sx + relX0;
        srcW = relX1 - relX0;

        const int64_t pipeInitX = p0 - (int64_t(relX0) << 21);
        initX = static_cast<uint32_t>(pipeInitX & 0x1fffffLL);
        initY = static_cast<uint32_t>(gInitY & 0x1fffffLL);

        const int32_t leftExt = qseedLeftExt(pipeInitX, 5);
        const int32_t rightExt = qseedRightExt(pipeInitX, outW, stepX, srcW, 5);
        const int32_t availLeft = static_cast<int32_t>(relX0);
        const int32_t availRight = static_cast<int32_t>(L.geom.sw - relX1);
        int32_t leftFtch = (leftExt > 0) ? (leftExt < availLeft ? leftExt : availLeft) : leftExt;
        int32_t rightFtch = (rightExt > 0) ? (rightExt < availRight ? rightExt : availRight) : rightExt;
        if (leftFtch < -int32_t(srcW - 1u)) leftFtch = -int32_t(srcW - 1u);
        if (rightFtch < -int32_t(srcW - 1u)) rightFtch = -int32_t(srcW - 1u);
        if (int32_t(srcW) + leftFtch + rightFtch < 1) { leftFtch = 0; rightFtch = 0; }
        reqW = static_cast<uint32_t>(int32_t(srcW) + leftFtch + rightFtch);
        peLr = ((static_cast<uint32_t>(rightFtch) & 0xffu) << 24) |
               ((static_cast<uint32_t>(leftFtch) & 0xffu) << 8);

        const int32_t topExt = qseedLeftExt(gInitY, 1);
        peTb = 0u;
        reqH = srcH;

        int32_t plX = leftFtch - leftExt + 12;
        int32_t plY = -topExt + 4;
        if (plX < 1) plX = 1;
        if (plX > 127) plX = 127;
        if (plY < 1) plY = 1;
        if (plY > 127) plY = 127;
        preloadX = static_cast<uint32_t>(plX);
        preloadY = static_cast<uint32_t>(plY);

        if (yuv) {
            const int64_t ux = (pipeInitX >> 1) - (1LL << 19);
            const int64_t uy = (gInitY >> 1) - (1LL << 19);
            uvPhaseX = static_cast<uint32_t>(ux) & 0x1fffffu;
            uvPhaseY = static_cast<uint32_t>(uy) & 0x1fffffu;
            const int32_t le = qseedLeftExt(ux, 5);
            const int32_t re = qseedRightExt(ux, outW, stepX / 2u, srcW / 2u, 5);
            const int32_t qLeft = le < 0 ? 0 : (le < availLeft / 2 ? le : availLeft / 2);
            const int32_t qRight = re < 0 ? 0 : (re < availRight / 2 ? re : availRight / 2);
            uvPeLr = (static_cast<uint32_t>(qLeft) << 8) | (static_cast<uint32_t>(qRight) << 24);
            uvSize = ((srcH / 2u) << 16) | (srcW / 2u + static_cast<uint32_t>(qLeft + qRight));
            int32_t ulX = 12 + qLeft - le;
            int32_t ulY = 4 - qseedLeftExt(uy, 1);
            if (ulX < 1) ulX = 1;
            if (ulX > 127) ulX = 127;
            if (ulY < 1) ulY = 1;
            if (ulY > 127) ulY = 127;
            uvLoadX = static_cast<uint32_t>(ulX);
            uvLoadY = static_cast<uint32_t>(ulY);
        }
    }

    const uint32_t srcPacked = (srcH << 16) | srcW;
    const uint32_t dstPacked = (outH << 16) | outW;
    const uint32_t reqPacked = (reqH << 16) | reqW;
    const uint32_t imgW = L.geom.sx + L.geom.sw;
    const uint32_t imgH = L.geom.sy + L.geom.sh;

    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcSize,    srcPacked);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcImgSize, (imgH << 16) | imgW);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcXy,      (srcY << 16) | srcX);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppOutSize,    dstPacked);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppOutXy,      (outY << 16) | outX);

    uint32_t opMode = st.vig0Qos.opModeBase | kMdpOpPeOverride;
    bool isDx = false;

    if (yuv) {
        if (st.ubwcPipeMask & pBit) resetPipeUbwcState(st, a.pipe);
        const sm8550_dpu9::Video v{L.video.yBase, L.video.uvBase, L.video.yPitch, L.video.uvPitch,
                                   L.video.bytes, L.video.matrix, L.video.tenBit, L.video.fullRange, L.video.transfer};
        isDx = v.ten;
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcFormat, sm8550_dpu9::encodeVideoSrcFormat(v));
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcUnpackPat, kSsppVideoUnpackPat);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride0, (v.uvPitch << 16) | (v.yPitch & 0xffffu));
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride1, 0u);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppUbwcStaticCtrl, 0u);
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFetchConfig,
                    st.vig0Qos.fetchCfg ? st.vig0Qos.fetchCfg : kDpuFetchCfgReset);

        // Complete CSC10 programming: coeff[0..4], preClamp[0..2], postClamp[0..2], preBias[0..2], postBias[0..2], opMode.
        const auto csc = sm8550_dpu9::encodeCsc10Regs(v);
        for (unsigned j = 0; j < 5u; ++j)
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppCsc10CoeffBase + j * 4u, csc.coeff[j]);
        for (unsigned j = 0; j < 3u; ++j) {
            st.io.wrMdp(st.io.cookie, base + kSsppCsc10PreClamp  + j * 4u, csc.preClamp[j]);
            st.io.wrMdp(st.io.cookie, base + kSsppCsc10PostClamp + j * 4u, csc.postClamp[j]);
            st.io.wrMdp(st.io.cookie, base + kSsppCsc10PreBias   + j * 4u, csc.preBias[j]);
            st.io.wrMdp(st.io.cookie, base + kSsppCsc10PostBias  + j * 4u, csc.postBias[j]);
        }
        st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppCsc10Offset, csc.opMode);
        st.cscPipeMask |= pBit;

        if (st.cpPipeMask & pBit) {
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFp16Rec0Offset, 0u);
            st.cpPipeMask &= ~pBit;
        }
    } else {
        if (isVig && (st.cscPipeMask & pBit)) {
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppCsc10Offset, 0u);
            st.cscPipeMask &= ~pBit;
        }
        sm8550_dpu9::PixelFormat pf{};
        (void)sm8550_dpu9::decodePixelFormat(L.format, 0u, st.defaultBgraFmt, st.defaultBgraPat, pf);
        isDx = pf.is10Bit || pf.isFp16;

        if (L.ubwc.active) {
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride0, L.ubwc.pixelPitch);
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride1, L.ubwc.flagPitch);
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcFormat, pf.srcFormat | kUbwcFetchMode);
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcUnpackPat, kUbwcBgraUnpackWzyx);
            const bool scaledUbwcStats = isVig && scaled;
            if (scaledUbwcStats) {
                st.io.wrMdp(st.io.cookie, base + kSsppUbwcStatsCtrl, 0u);
            }
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppUbwcStaticCtrl,
                        kUbwcStaticCtrlRgb40 | (scaledUbwcStats ? (1u << 24) : 0u));
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFetchConfig,
                        encodeMainlineFetchConfig(st.ubwc.highestBankBit));
            opMode |= kMdpOpBwcEn;
            const bool wasUbwc = (st.ubwcPipeMask & pBit) != 0u;
            st.ubwcPipeMask |= pBit;
            observeAndClearPipeUbwcErrors(st, a.pipe, wasUbwc);
            if (st.cpPipeMask & pBit) {
                st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFp16Rec0Offset, 0u);
                st.cpPipeMask &= ~pBit;
            }
        } else {
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcFormat, pf.srcFormat);
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcUnpackPat, pf.unpackPattern);
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride0, L.stride & 0xffffu);
            if (st.ubwcPipeMask & pBit) {
                resetPipeUbwcState(st, a.pipe);
            }
            const auto srcTr = static_cast<sm8550_dpu9::Transfer>(L.transfer);
            const uint32_t fpOp = pf.isFp16 ? sm8550_dpu9::fp16OpMode(srcTr, sm8550_dpu9::Transfer::Sdr) : 0u;
            if (fpOp || (st.cpPipeMask & pBit)) {
                st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFp16Rec0Offset, fpOp);
                if (fpOp) st.cpPipeMask |= pBit;
                else st.cpPipeMask &= ~pBit;
            }
        }
    }

    // Program SW_PIX_EXT (required with PE_OVERRIDE on every active pipe) and VIG QSEED4.
    if (isVig) {
        if (scaled) {
            writeSwPixExtFull(st, base, peLr, peTb, reqPacked,
                              yuv ? uvPeLr : peLr, yuv ? uvSize : reqPacked);
            const uint32_t preloadReg = ((yuv ? uvLoadY : preloadY) << 24) |
                                        ((yuv ? uvLoadX : preloadX) << 16) |
                                        (preloadY << 8) | preloadX;
            st.io.wrMdp(st.io.cookie, base + kQseed4InitPhaseX,   initX & 0x1fffffu);
            st.io.wrMdp(st.io.cookie, base + kQseed4InitPhaseY,   initY & 0x1fffffu);
            st.io.wrMdp(st.io.cookie, base + kQseed4InitPhaseUVX, yuv ? uvPhaseX : (initX & 0x1fffffu));
            st.io.wrMdp(st.io.cookie, base + kQseed4InitPhaseUVY, yuv ? uvPhaseY : (initY & 0x1fffffu));
            st.io.wrMdp(st.io.cookie, base + kQseed4PhaseStepX,   stepX & 0xffffffu);
            st.io.wrMdp(st.io.cookie, base + kQseed4PhaseStepY,   stepY & 0xffffffu);
            st.io.wrMdp(st.io.cookie, base + kQseed4PhaseStepUVX, yuv ? (stepX / 2u) : (stepX & 0xffffffu));
            st.io.wrMdp(st.io.cookie, base + kQseed4PhaseStepUVY, yuv ? (stepY / 2u) : (stepY & 0xffffffu));
            st.io.wrMdp(st.io.cookie, base + kQseed4Preload,      preloadReg);
            st.io.wrMdp(st.io.cookie, base + kQseed4SrcSizeY,     reqPacked);
            st.io.wrMdp(st.io.cookie, base + kQseed4SrcSizeUV,    yuv ? uvSize : reqPacked);
            st.io.wrMdp(st.io.cookie, base + kQseed4OutSize,      dstPacked);
            // EN | BIL(3)<<16 | NON_DX(BIT14) | YUV(BIT12 | UV_BIL(3)<<24) or RGB(ALPHA_EN(BIT10) | ALPHA_BIL(1)<<29)
            const uint32_t qOp = 1u | (3u << 16) | (isDx ? 0u : (1u << 14)) |
                                 (yuv ? ((1u << 12) | (3u << 24)) : ((1u << 10) | (1u << 29)));
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppQseed4OpMode, qOp);
            ++st.scaledFlips;
        } else {
            writeSwPixExtFull(st, base, 0u, 0u, srcPacked, 0u, srcPacked);
            st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppQseed4OpMode, st.qseedOpSaved[a.pipe]);
        }
    } else {
        writeSwPixExtFull(st, base, 0u, 0u, srcPacked, 0u, srcPacked);
    }

    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcOpMode, opMode);
    if (!pipeHasMr) {
        st.io.wrMdp(st.io.cookie, base + kSsppMultirectOp, 0u);
    }
    programPipeAddresses(st, a, L, pipeHasMr);
}

// SmartDMA v2.5 REC1 programming (PadDpuScanout.inc:2792-2816).
// MUST run after ALL REC0 items so YSTRIDE0[15:0] is already programmed.
static void programPipeRec1(Dpu9State &st, const sm8550_dpu9::rm::Assign &a,
                            const native_dpu::LayerDesc &L) {
    const uint32_t base = sm8550_dpu9::ssppBase(a.pipe);
    const uint32_t outX = uint32_t(a.ox0) - pairX0(st, a.slice);
    const uint32_t outW = uint32_t(a.ox1 - a.ox0);
    const uint32_t outH = uint32_t(a.oy1 - a.oy0);
    const uint32_t srcX = L.geom.sx + (uint32_t(a.ox0) - L.geom.dx);
    const uint32_t sz = (outH << 16) | outW;

    sm8550_dpu9::PixelFormat pf{};
    (void)sm8550_dpu9::decodePixelFormat(L.format, 0u, st.defaultBgraFmt, st.defaultBgraPat, pf);

    st.io.wrMdp(st.io.cookie, base + kSsppRec1OutSize,   sz);
    st.io.wrMdp(st.io.cookie, base + kSsppRec1OutXy,     (uint32_t(a.oy0) << 16) | outX);
    st.io.wrMdp(st.io.cookie, base + kSsppRec1SrcSize,   sz);
    st.io.wrMdp(st.io.cookie, base + kSsppRec1SrcXy,     (L.geom.sy << 16) | srcX);
    st.io.wrMdp(st.io.cookie, base + kSsppRec1SrcFormat, pf.srcFormat);
    st.io.wrMdp(st.io.cookie, base + kSsppRec1UnpackPat, pf.unpackPattern);
    st.io.wrMdp(st.io.cookie, base + kSsppRec1SrcOpMode, kMdpOpPeOverride);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrc1Addr, L.iova);
    const uint32_t curYstride0 = st.io.rdMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride0);
    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppSrcYstride0,
                (curYstride0 & 0xffffu) | ((L.stride & 0xffffu) << 16));
    const uint32_t mrCtl = (a.mrMode == sm8550_dpu9::rm::kTimeMx) ? kMultirectTimeMx : kMultirectParallel;
    st.io.wrMdp(st.io.cookie, base + kSsppMultirectOp, mrCtl);
}

static void cleanupRemovedPipes(Dpu9State &st, uint32_t newPipeMask, uint32_t newMrMask,
                                bool dpActive, uint32_t &extraFlushMask) {
    for (unsigned pi = 0; pi < sm8550_dpu9::kPipeCount; ++pi) {
        if (sm8550_dpu9::rm::isDma45(pi) && dpActive) continue;
        const uint32_t bit = 1u << pi;
        if ((st.usedMrMask & bit) && !(newMrMask & bit)) {
            st.io.wrMdp(st.io.cookie, sm8550_dpu9::ssppBase(pi) + kSsppMultirectOp, 0u);
            extraFlushMask |= sm8550_dpu9::rm::ctlFlushBit(pi);
        }
        if ((st.usedPipeMask & bit) && !(newPipeMask & bit)) {
            const uint32_t base = sm8550_dpu9::ssppBase(pi);
            if (sm8550_dpu9::rm::isVig(pi)) {
                st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppQseed4OpMode, st.qseedOpSaved[pi]);
                if (st.cscPipeMask & bit) {
                    st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppCsc10Offset, 0u);
                    st.cscPipeMask &= ~bit;
                }
            }
            if (st.cpPipeMask & bit) {
                st.io.wrMdp(st.io.cookie, base + sm8550_dpu9::kSsppFp16Rec0Offset, 0u);
                st.cpPipeMask &= ~bit;
            }
            if (st.ubwcPipeMask & bit) {
                resetPipeUbwcState(st, pi);
            }
            extraFlushMask |= sm8550_dpu9::rm::ctlFlushBit(pi);
        }
    }
}

static void programCtl0Mixers(Dpu9State &st, const sm8550_dpu9::rm::Plan &plan,
                              bool blank, uint32_t bgArgb, uint32_t extraFlushMask) {
    const uint32_t ctl = sm8550_dpu9::ctlBase(0u);
    uint32_t fetchActive = 0u;
    uint32_t flushMask = kCtlFlushCtl | allLmFlushMask(st) | extraFlushMask;
    uint32_t ext[2][5] = {};
    for (unsigned s = 0; s < st.topo.mixers && s < 2u; ++s) {
        ext[s][0] = kCtlBorderEn; // Always enable border layer on LM0/LM1
    }

    if (!blank) {
        applyBorderColor(st, bgArgb, false);
        for (unsigned i = 0; i < plan.count; ++i) {
            const auto &a = plan.items[i];
            if (a.slice >= 2u) continue;
            if (st.srcSplit && st.topo.mixers >= 2u) {
                // DPU_MIXER_SOURCESPLIT: every pipe in the LM0+LM1 pair stages into BOTH mixers.
                const unsigned baseLm = (a.slice / 2u) * 2u;
                sm8550_dpu9::rm::encodeStage(a.pipe, a.rect, a.stage, ext[baseLm]);
                sm8550_dpu9::rm::encodeStage(a.pipe, a.rect, a.stage, ext[baseLm + 1u]);
            } else {
                sm8550_dpu9::rm::encodeStage(a.pipe, a.rect, a.stage, ext[a.slice]);
            }
            fetchActive |= sm8550_dpu9::rm::fetchActiveBit(a.pipe);
            flushMask |= sm8550_dpu9::rm::ctlFlushBit(a.pipe);
        }
    } else {
        applyBorderColor(st, bgArgb, true);
    }

    for (unsigned s = 0; s < st.topo.mixers && s < 2u; ++s) {
        st.io.wrMdp(st.io.cookie, ctl + sm8550_dpu9::kCtlLayer0    + s * 4u, ext[s][0]);
        st.io.wrMdp(st.io.cookie, ctl + sm8550_dpu9::kCtlLayerExt0 + s * 4u, ext[s][1]);
        st.io.wrMdp(st.io.cookie, ctl + sm8550_dpu9::kCtlLayerExt1 + s * 4u, ext[s][2]);
        st.io.wrMdp(st.io.cookie, ctl + sm8550_dpu9::kCtlLayerExt2 + s * 4u, ext[s][3]);
        st.io.wrMdp(st.io.cookie, ctl + sm8550_dpu9::kCtlLayerExt4 + s * 4u, ext[s][4]);
    }
    st.io.wrMdp(st.io.cookie, ctl + sm8550_dpu9::kCtlFetchPipeActive, fetchActive);
    st.io.barrier(st.io.cookie);
    st.io.wrMdp(st.io.cookie, ctl + sm8550_dpu9::kCtlFlush, flushMask);
    st.io.barrier(st.io.cookie);
    st.pendingFlushMask = flushMask;
}
inline void capture(Dpu9State *st) {
    const auto vig0=sm8550_dpu9::vigBase(0);
    const auto hbb=sm8550_dpu9::kUbwcDefaultHbb;
    st->ubwc={sm8550_dpu9::kUbwcVersion,hbb,sm8550_dpu9::kUbwcDefaultSwizzle,1,1,32};
    st->usedPipeMask=st->initedPipeMask=3;
    st->started=true;
    st->vig0Qos.fetchCfg   = st->io.rdMdp(st->io.cookie, vig0 + sm8550_dpu9::kSsppFetchConfig);
    st->vig0Qos.dangerLut  = st->io.rdMdp(st->io.cookie, vig0 + kSsppDangerLut);
    st->vig0Qos.safeLut    = st->io.rdMdp(st->io.cookie, vig0 + kSsppSafeLut);
    st->vig0Qos.qosCtrl    = st->io.rdMdp(st->io.cookie, vig0 + kSsppQosCtrl);
    st->vig0Qos.creq0      = st->io.rdMdp(st->io.cookie, vig0 + kSsppCreqLut0);
    st->vig0Qos.creq1      = st->io.rdMdp(st->io.cookie, vig0 + kSsppCreqLut1);
    st->vig0Qos.cdpCntl    = st->io.rdMdp(st->io.cookie, vig0 + sm8550_dpu9::kSsppCdpCntl);
    st->vig0Qos.clkCtrl    = st->io.rdMdp(st->io.cookie, vig0 + kSsppClkCtrl);
    st->vig0Qos.opModeBase = st->io.rdMdp(st->io.cookie, vig0 + sm8550_dpu9::kSsppSrcOpMode) &
                             ~(kMdpOpBwcEn | kMdpOpPeOverride);
    for (unsigned v = 0; v < sm8550_dpu9::kVigCount; ++v) {
        st->qseedOpSaved[v] = st->io.rdMdp(st->io.cookie, sm8550_dpu9::vigBase(v) + sm8550_dpu9::kSsppQseed4OpMode);
    }

}
// SM8550 linux 458c6079f msm_mdss_setup_ubwc_dec_40 + mdss.xml.
// Read all four even on mismatch. No writes to global MDSS state.
struct Decoder {
    uint32_t ver,st,c2,pm,bad;
};
inline Decoder readDecoder(Dpu9State &s) {
    auto r=s.io.rdMdss; void *p=s.io.cookie;
    Decoder d{r(p,kMdssUbwcDecHwVer),r(p,kMdssUbwcStaticReg),
              r(p,kMdssUbwcCtrl2Reg),r(p,kMdssUbwcPredModeReg),0};
    const auto rev=d.ver & 0xffff0000u;
    const auto expected=encodeMainlineMdssUbwcStatic(s.ubwc.swizzle,s.ubwc.highestBankBit,true,true);
    if(rev!=0x40000000u && rev!=0x40030000u)d.bad|=1;
    if((d.st & 0x177fu)!=expected)d.bad|=2;
    if(d.c2!=mainlineUbwcCtrl2Tag(rev))d.bad|=4;
    if(d.pm!=1)d.bad|=8;
    return d;
}
inline bool decoderReady(Dpu9State &s){return !readDecoder(s).bad;}
inline void submit(Dpu9State *st,const native_dpu::LayerDesc *layers,
                   const sm8550_dpu9::rm::Plan &plan,uint32_t backgroundArgb) {
    initLmBlendStages(*st);
    constexpr bool dpActive=false;
        uint32_t extraFlush = 0u;
        cleanupRemovedPipes(*st, plan.pipeMask, plan.mrPipeMask, dpActive, extraFlush);

        // Pass 1: program all REC0 items (VIG + DMA) so YSTRIDE0[15:0] is finalized first.
        for (unsigned i = 0; i < plan.count; ++i) {
            const auto &a = plan.items[i];
            if (a.rect != 0u) continue;
            const bool pipeHasMr = (plan.mrPipeMask & (1u << a.pipe)) != 0u;
            programPipeRec0(*st, a, layers[a.layer], pipeHasMr);
        }
        // Pass 2: program all SmartDMA v2.5 REC1 items (updates YSTRIDE0[31:16] + REC1_* + MULTIRECT_OP).
        for (unsigned i = 0; i < plan.count; ++i) {
            const auto &a = plan.items[i];
            if (a.rect != 1u) continue;
            programPipeRec1(*st, a, layers[a.layer]);
        }

        programCtl0Mixers(*st, plan, plan.count == 0u, backgroundArgb, extraFlush);
        st->lastPlan = plan;

    st->usedPipeMask=plan.pipeMask;
    st->usedMrMask=plan.mrPipeMask;
    ++st->presents;
}
} // pdx4
