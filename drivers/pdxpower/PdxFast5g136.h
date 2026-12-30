// NM-R72 c136: 5G SA data-plane high-throughput & low-jitter core (SM8550 IPA v5.5 / GSI v3.0 / QMAP v1).
// Runtime master switch: fast5g136.en (default 1; "MODEM bb fast5g 0" restores pre-c136 behavior byte-for-byte).
// Pure header with zero XNU-only dependencies so Clang 21 offline parity/unit/fuzz tests exercise the exact kernel logic.
#pragma once
#include <stdint.h>
#include <stddef.h>
#if !defined(KERNEL) && __has_include(<stdio.h>)
#include <stdio.h>
#endif
#include <string.h>

// SM8550 hardware constants verified from live.dts, stock ipam.ko (IPA v5.5) and gsim.ko (GSI v3.0):
// - live.dts qcom,ipa@3e00000: interrupts = <0x00 0x28e 0x04  0x00 0x1b0 0x04> ("ipa-irq", "gsi-irq")
// - gsim.ko gsihal_reg_objs v3.0: TYPE_IRQ=0x25080, TYPE_IRQ_MSK=0x25088 (bit3=IEOB),
//   SRC_IEOB_IRQ_0=0x250a8, SRC_IEOB_IRQ_MSK_0=0x250ac (bit0=EV0, bit1=EV1), SRC_IEOB_IRQ_CLR_0=0x250b0,
//   CNTXT_INTSET=0x25220 (1=IRQ mode).
// - ipam.ko ipareg_construct_endp_init_aggr_n_v4_5 & live ep22=0x04645271:
//   [1:0] aggr_en (0=bypass, 1=enable_aggr, 2=enable_deaggr),
//   [4:2] aggr_type (4=GENERIC for QMAP v1/v5),
//   [10:5] aggr_byte_limit (KiB, max 63),
//   [16:12] aggr_time_limit (ticks; gran=0 -> 500 us/tick, gran=1 -> 100 us/tick),
//   [22:17] aggr_pkt_limit (0=unlimited, 1..63),
//   b23 sw_eof_active, b26 hard_byte_limit_en, b27 time_limit_gran, b28 coal_l2.
static constexpr uint32_t kFast5gSpiGsi136       = 0x1b0u;   // SPI 432 -> GIC INTID 32 + 432 = 464
static constexpr uint32_t kFast5gGsiIntid136     = 32u + kFast5gSpiGsi136;
static constexpr uint32_t kFast5gGsiTypeIrq      = 0x25080u;
static constexpr uint32_t kFast5gGsiTypeIrqMsk   = 0x25088u;
static constexpr uint32_t kFast5gGsiTypeIeobBit  = 0x00000008u; // bit 3 = IEOB
static constexpr uint32_t kFast5gGsiIeobStts0    = 0x250a8u;
static constexpr uint32_t kFast5gGsiIeobMsk0     = 0x250acu;
static constexpr uint32_t kFast5gGsiIeobClr0     = 0x250b0u;
static constexpr uint32_t kFast5gGsiIntSet       = 0x25220u;
static constexpr uint32_t kFast5gGsiIeobEvMask   = 0x00000003u; // EV0 (TX) + EV1 (RX)
static constexpr uint32_t kFast5gIpaAggrActive   = 0x00120u;
static constexpr uint32_t kFast5gIpaAggrForceCls = 0x006b0u;
static constexpr uint32_t kFast5gPipeRxBit       = (1u << 24);

static constexpr uint32_t kFast5gLegacyRxB136    = 2048u;
static constexpr uint32_t kFast5gRxSlotB136      = 16384u;  // 16 KiB = 1 ARM64 XNU page
static constexpr uint32_t kFast5gRxSlot32K136    = 32768u;  // 32 KiB = 2 ARM64 XNU pages (Mode 3 preferred)
static constexpr uint32_t kFast5gRxPrePost136    = 60u;     // out of 64 TREs (legacy 32)
static constexpr uint32_t kFast5gLegacyPre136    = 32u;
static constexpr uint32_t kFast5gTxInFlight136   = 56u;     // out of 64 TREs (legacy 32)
static constexpr uint32_t kFast5gLegacyTxWin136  = 32u;
static constexpr uint32_t kFast5gTxBurst136      = 48u;     // legacy 8
static constexpr uint32_t kFast5gLegacyBurst136  = 8u;
static constexpr uint32_t kFast5gEvBudget136     = 60u;     // legacy 16
static constexpr uint32_t kFast5gLegacyBudget136 = 16u;
static constexpr uint32_t kFast5gWdaDlN136       = 16u;
static constexpr uint32_t kFast5gWdaDlSz136      = 16384u;
static constexpr uint32_t kFast5gWdaDlN32K136    = 31u;
static constexpr uint32_t kFast5gWdaDlSz32K136   = 32768u;
static constexpr uint32_t kFast5gWdaUl136        = 1u;      // keep safe single-packet UL
static constexpr uint32_t kFast5gAggrByteKiB136  = 15u;     // 15 KiB hard limit < 16 KiB RX slot
static constexpr uint32_t kFast5gAggrByte32K136  = 30u;     // 30 KiB hard limit < 32 KiB RX slot (fits 20x1500B TCP + QMAP)
static constexpr uint32_t kFast5gAggrTime136     = 1u;      // 1 * 500 us = 0.5 ms flush timer for low ping/VoNR latency
static constexpr uint32_t kFast5gAggrPkt136      = 16u;     // max 16 QMAP sub-packets per 16 KiB DMA frame
static constexpr uint32_t kFast5gAggrPkt32K136   = 31u;     // max 31 QMAP sub-packets per 32 KiB DMA frame
static constexpr uint32_t kFast5gYieldSliceNs136 = 2000000u;// 2 ms cooperative preemption check (matches 640 Mbps WifiProbe)
static constexpr uint32_t kFast5gHotPollUs136    = 250u;    // fallback sub-ms sleep if IRQ disabled/unattached
static constexpr uint32_t kFast5gHotWinNs136     = 50000000u;// 50 ms hot window for fallback poll
static constexpr uint32_t kFast5gGateCacheNs136  = 20000000u;// 20 ms cGateMapped SRAM cache window under active flow
static constexpr uint32_t kFast5gHealthNs136     = 10000000u;// 10 ms full MMIO nhealthy cadence under active flow
static constexpr uint32_t kFast5gSpareFreeNs136  = 100000000u;// 100 ms idle before returning cached mbufs
static constexpr uint32_t kFast5gIrqStormLim136  = 16u;     // spurious IRQ circuit breaker

struct Fast5gState136 {
    // Runtime controls (atomic)
    uint32_t en = 1u;              // master switch (default 1; 0 = exact pre-c136 behavior)
    uint32_t irqEn = 1u;           // GSI SPI 432 hardware IRQ wakeup enable (default 1)
    uint32_t aggrEn = 1u;          // WDA + IPA pipe 24 hardware DL aggregation enable (default 1)
    uint32_t batchRxEn = 1u;       // BSD ifnet_input packet-chain batching enable (default 1)
    // Boot-latched hardware geometry (set in netAlloc / dEndp / dInit, never mutated unsafely while ring active)
    uint32_t hwRxSlotB = kFast5gLegacyRxB136; // 2048 or 16384
    uint32_t hwRxAllocMode = 0u;   // 0=legacy 2KiB in cn.buf, 1=4x256KiB, 2=64x16KiB
    uint32_t hwAggrActive = 0u;    // 1 if pipe 24 ENDP_INIT_AGGR was programmed non-zero at dInit
    uint32_t hwAggrReg = 0u;       // actual value written to ENDP_INIT_AGGR_24
    uint32_t hwRxPre = kFast5gLegacyPre136; // 32 or 60
    // GSI IRQ runtime state
    uint32_t irqAttached = 0u;     // 1 if armcpu_spi_attach(464) succeeded
    int32_t  irqAttachRc = 0;
    uint32_t irqArmed = 0u;        // 1 if SRC_IEOB_IRQ_MSK_0 currently unmasked
    uint32_t irqStormMasked = 0u;  // 1 if anti-storm circuit breaker tripped
    uint32_t irqSpurious = 0u;
    // WDA negotiation snapshot
    uint32_t wdaReqN = 1u;
    uint32_t wdaReqSz = kFast5gLegacyRxB136;
    uint32_t wdaNegUlN = 0u;
    uint32_t wdaNegUlSz = 0u;
    uint32_t wdaNegDlN = 0u;
    uint32_t wdaNegDlSz = 0u;
    // Live performance & diagnostic telemetry
    uint64_t irqHit = 0ull;
    uint64_t irqWake = 0ull;
    uint64_t napiLoop = 0ull;
    uint64_t napiYield = 0ull;
    uint64_t sleepShort = 0ull;
    uint64_t sleepIdle = 0ull;
    uint64_t rxAggrEv = 0ull;
    uint64_t rxSubPkts = 0ull;
    uint32_t maxEvB = 0u;
    uint32_t maxPktPerEv = 0u;
    uint64_t rxCode1 = 0ull;         // EOT completions
    uint64_t rxCode2 = 0ull;         // EOB completions
    uint32_t rxCodeBad = 0u;
    uint64_t rxDbWr = 0ull;          // RX ch1 doorbell MMIO writes
    uint64_t txDbWr = 0ull;          // TX ch11 doorbell MMIO writes
    uint64_t evDbWr = 0ull;          // EV0/EV1 doorbell MMIO writes
    uint64_t rxBatchCalls = 0ull;    // batched ifnet_input calls
    uint64_t rxBatchPkts = 0ull;     // total packets delivered via batched ifnet_input
    uint32_t qmapCtrl = 0u;
    uint32_t qmapBad = 0u;
    uint64_t mux1Pkts = 0ull;
    uint64_t mux2Pkts = 0ull;
    uint32_t aggrForceClose = 0u;
    uint64_t workerCpuUs = 0ull;
    uint64_t gateSkip = 0ull;
    uint64_t rxBulkAlloc = 0ull;
};

static inline void fast5gInitDefaults136(Fast5gState136 &s, bool enabled = true) {
    memset(&s, 0, sizeof s);
    s.en = enabled ? 1u : 0u;
    s.irqEn = 1u;
    s.aggrEn = 1u;
    s.batchRxEn = 1u;
    s.hwRxSlotB = kFast5gLegacyRxB136;
    s.hwRxPre = kFast5gLegacyPre136;
    s.wdaReqN = 1u;
    s.wdaReqSz = kFast5gLegacyRxB136;
}

static inline bool fast5gEnabled136(const Fast5gState136 &s) {
    return __atomic_load_n(&s.en, __ATOMIC_ACQUIRE) != 0u;
}
static inline bool fast5gIrqEnabled136(const Fast5gState136 &s) {
    return fast5gEnabled136(s) && __atomic_load_n(&s.irqEn, __ATOMIC_ACQUIRE) != 0u;
}
static inline bool fast5gAggrWanted136(const Fast5gState136 &s) {
    return fast5gEnabled136(s) && __atomic_load_n(&s.aggrEn, __ATOMIC_ACQUIRE) != 0u;
}
static inline bool fast5gBatchRxEnabled136(const Fast5gState136 &s) {
    return fast5gEnabled136(s) && __atomic_load_n(&s.batchRxEn, __ATOMIC_ACQUIRE) != 0u;
}

// Construct IPA v5.5 ENDP_INIT_AGGR_n register (verified from ipareg_construct_endp_init_aggr_n_v4_5).
static inline uint32_t fast5gBuildAggrReg136(bool enable, uint32_t byteKiB, uint32_t timeTicks,
                                             uint32_t pktLimit, bool hardByte = true, bool gran100us = false) {
    if (!enable) return 0u;
    const uint32_t bLim = byteKiB > 63u ? 63u : byteKiB;
    const uint32_t tLim = timeTicks & 0x1fu;
    const uint32_t pLim = pktLimit > 63u ? 63u : pktLimit;
    return 1u                        // [1:0]   aggr_en = 1 (IPA_ENABLE_AGGR)
         | (4u << 2)                 // [4:2]   aggr_type = 4 (IPA_GENERIC for QMAP v1)
         | (bLim << 5)               // [10:5]  aggr_byte_limit (KiB)
         | (tLim << 12)              // [16:12] aggr_time_limit
         | (pLim << 17)              // [22:17] aggr_pkt_limit
         | ((hardByte ? 1u : 0u) << 26)  // b26 hard_byte_limit_en (guarantees len <= byteKiB*1024)
         | ((gran100us ? 1u : 0u) << 27);// b27 aggr_time_limit_gran (0=500us, 1=100us)
}

// Compute pipe 24 ENDP_INIT_AGGR value for dEndp().
static inline uint32_t fast5gPipe24AggrReg136(const Fast5gState136 &s) {
    if (!fast5gAggrWanted136(s) || s.hwRxSlotB < kFast5gRxSlotB136) return 0u;
    if (s.hwRxSlotB >= kFast5gRxSlot32K136) {
        return fast5gBuildAggrReg136(true, kFast5gAggrByte32K136, kFast5gAggrTime136, kFast5gAggrPkt32K136, true, false);
    }
    return fast5gBuildAggrReg136(true, kFast5gAggrByteKiB136, kFast5gAggrTime136, kFast5gAggrPkt136, true, false);
}

// Compute WDA SET_DATA_FORMAT parameters for "port" and "wda1".
// When fast5g is off or 16/32 KiB RX pool was not allocated, returns exact legacy (1, 2048, 1).
static inline void fast5gWdaParams136(const Fast5gState136 &s, uint32_t &dlN, uint32_t &dlSz, uint32_t &ulEn) {
    if (fast5gAggrWanted136(s) && s.hwRxSlotB >= kFast5gRxSlot32K136) {
        dlN = kFast5gWdaDlN32K136;
        dlSz = kFast5gWdaDlSz32K136;
        ulEn = kFast5gWdaUl136;
    } else if (fast5gAggrWanted136(s) && s.hwRxSlotB >= kFast5gRxSlotB136) {
        dlN = kFast5gWdaDlN136;
        dlSz = kFast5gWdaDlSz136;
        ulEn = kFast5gWdaUl136;
    } else {
        dlN = 1u;
        dlSz = kFast5gLegacyRxB136;
        ulEn = 1u;
    }
}

// Validate WDA SET_DATA_FORMAT / GET_DATA_FORMAT response fields.
// Verified on live SM8550 MPSS (c34 + c136 Build #1):
//   TLV 0x15 = dl_data_aggregation_max_datagrams (matches req 0x15: 1 or 16)
//   TLV 0x16 = modem DL cap (63 on SM8550; byte ceiling enforced by pipe 24 hard_byte_limit_en)
//   TLV 0x17 = ul_data_aggregation_max_datagrams (matches req 0x1b: 1)
//   TLV 0x18 = ul_data_aggregation_max_size      (matches req 0x1c: 2048)
// When fast5g is off (or hwRxSlotB == 2048), matches pre-c136 exact check: 0x15==1 && 0x17==1 && 0x18==2048.
static inline bool fast5gWdaValidate136(Fast5gState136 &s, bool resOk, bool linkRawIp,
                                        bool ulQmap, bool dlQmap,
                                        bool hasT15, uint32_t t15DlN,
                                        bool hasT16, uint32_t t16Cap,
                                        bool hasT17, uint32_t t17UlN,
                                        bool hasT18, uint32_t t18UlSz) {
    if (hasT15) s.wdaNegDlN = t15DlN;
    if (hasT16) s.wdaNegDlSz = t16Cap;
    if (hasT17) s.wdaNegUlN = t17UlN;
    if (hasT18) s.wdaNegUlSz = t18UlSz;
    if (!resOk || !linkRawIp || !ulQmap || !dlQmap || !hasT15 || !hasT17 || !hasT18) return false;
    if (!fast5gAggrWanted136(s) || s.hwRxSlotB < kFast5gRxSlotB136) {
        return t15DlN == 1u && t17UlN == 1u && t18UlSz == kFast5gLegacyRxB136;
    }
    const uint32_t maxN = s.wdaReqN ? s.wdaReqN : kFast5gWdaDlN136;
    return t15DlN >= 1u && t15DlN <= maxN && t17UlN == 1u && t18UlSz == kFast5gLegacyRxB136;
}

// GSI RX completion code check: legacy strictly requires code==2 (EOB);
// with IPA hardware aggregation enabled, hardware emits code==1 (EOT) or code==2 (EOB).
static inline bool fast5gRxCodeValid136(Fast5gState136 &s, uint32_t code, bool isRx) {
    if (!isRx) return code == 2u;
    if (code == 1u) __atomic_fetch_add(&s.rxCode1, 1ull, __ATOMIC_RELAXED);
    else if (code == 2u) __atomic_fetch_add(&s.rxCode2, 1ull, __ATOMIC_RELAXED);
    else __atomic_fetch_add(&s.rxCodeBad, 1u, __ATOMIC_RELAXED);
    if (fast5gEnabled136(s) || s.hwAggrActive) {
        return code == 1u || code == 2u;
    }
    return code == 2u;
}

static inline uint32_t fast5gAlign64_136(uint32_t len, uint32_t maxSz) {
    if (!len) return 0u;
    uint32_t a = (len + 63u) & ~63u;
    return a > maxSz ? maxSz : a;
}

// Strict multi-frame QMAP v1 parser shared by kernel netUnpack and offline Clang 21 unit/fuzz tests.
// Invokes onFrame(mux, payloadPtr, payloadLen) for every valid data sub-frame.
struct Fast5gQmapErrs136 {
    uint32_t badShort, badSize, badFlags, badMux, badPad, bad, ctrl;
    uint32_t subPkts, mux1, mux2;
};

template <typename OnFrame>
static inline Fast5gQmapErrs136 fast5gParseQmapFrames136(const uint8_t *buf, uint32_t len,
                                                         bool allowMultiMux, OnFrame &&onFrame) {
    Fast5gQmapErrs136 r = {};
    const uint8_t *p = buf;
    uint32_t rem = len;
    while (rem) {
        if (rem < 4u) { ++r.badShort; ++r.bad; break; }
        const uint32_t sz = ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        if (sz > rem - 4u) { ++r.badSize; ++r.bad; break; }
        const uint32_t flags = p[0];
        const uint32_t mux = p[1];
        const uint32_t pad = flags & 63u;
        const uint8_t *ip = p + 4u;
        rem -= 4u + sz;
        p += 4u + sz;
        if (flags & 128u) { ++r.ctrl; continue; }
        if (flags & 64u)  { ++r.badFlags; ++r.bad; continue; }
        const bool muxOk = (mux == 1u) || (allowMultiMux && mux >= 2u && mux <= 4u);
        if (!muxOk)       { ++r.badMux; ++r.bad; continue; }
        if (pad > sz)     { ++r.badPad; ++r.bad; continue; }
        ++r.subPkts;
        if (mux == 1u) ++r.mux1;
        else if (mux == 2u) ++r.mux2;
        onFrame((uint8_t)mux, ip, sz - pad);
    }
    return r;
}

static inline void fast5gRecordRxEv136(Fast5gState136 &s, uint32_t evBytes, const Fast5gQmapErrs136 &qr) {
    __atomic_fetch_add(&s.rxAggrEv, 1ull, __ATOMIC_RELAXED);
    if (qr.subPkts) __atomic_fetch_add(&s.rxSubPkts, (uint64_t)qr.subPkts, __ATOMIC_RELAXED);
    if (qr.ctrl) __atomic_fetch_add(&s.qmapCtrl, qr.ctrl, __ATOMIC_RELAXED);
    if (qr.bad) __atomic_fetch_add(&s.qmapBad, qr.bad, __ATOMIC_RELAXED);
    if (qr.mux1) __atomic_fetch_add(&s.mux1Pkts, (uint64_t)qr.mux1, __ATOMIC_RELAXED);
    if (qr.mux2) __atomic_fetch_add(&s.mux2Pkts, (uint64_t)qr.mux2, __ATOMIC_RELAXED);
    if (evBytes > s.maxEvB) s.maxEvB = evBytes;
    if (qr.subPkts > s.maxPktPerEv) s.maxPktPerEv = qr.subPkts;
}

static inline void fast5gResetStats136(Fast5gState136 &s) {
    __atomic_store_n(&s.irqHit, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.irqWake, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.napiLoop, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.napiYield, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.sleepShort, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.sleepIdle, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxAggrEv, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxSubPkts, 0ull, __ATOMIC_RELAXED);
    s.maxEvB = 0u;
    s.maxPktPerEv = 0u;
    __atomic_store_n(&s.rxCode1, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxCode2, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxCodeBad, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxDbWr, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.txDbWr, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.evDbWr, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxBatchCalls, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxBatchPkts, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.qmapCtrl, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&s.qmapBad, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&s.mux1Pkts, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.mux2Pkts, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.aggrForceClose, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&s.workerCpuUs, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.gateSkip, 0ull, __ATOMIC_RELAXED);
    __atomic_store_n(&s.rxBulkAlloc, 0ull, __ATOMIC_RELAXED);
}

static inline unsigned fast5gFormatStat136(const Fast5gState136 &s, char *out, unsigned size) {
    const uint64_t ev = __atomic_load_n(&s.rxAggrEv, __ATOMIC_RELAXED);
    const uint64_t pk = __atomic_load_n(&s.rxSubPkts, __ATOMIC_RELAXED);
    const unsigned avg100 = ev ? (unsigned)((pk * 100ull) / ev) : 0u;
    const unsigned txWin = fast5gEnabled136(s) ? kFast5gTxInFlight136 : kFast5gLegacyTxWin136;
    return (unsigned)snprintf(out, size,
        "fast5g136 en=%u irqEn=%u aggrEn=%u batchRx=%u rxSlotB=%u rxPre=%u txWin=%u allocMode=%u "
        "wdaReq=%u/%u wdaNeg=%u/%u/%u/%u aggrHw=%u/%x forceCls=%u "
        "gsiIrq=%u/%d/%u/%u irqHit=%llu irqWake=%llu "
        "napi=%llu/%llu slp=%llu/%llu cpuUs=%llu "
        "rxEv=%llu subPkts=%llu avgPkt100=%u maxEvB=%u maxPkt=%u "
        "code=%llu/%llu/%u db=%llu/%llu/%llu batch=%llu/%llu "
        "qmap=%u/%u mux=%llu/%llu gateSkip=%llu bulk=%llu\n",
        __atomic_load_n(&s.en, __ATOMIC_ACQUIRE),
        __atomic_load_n(&s.irqEn, __ATOMIC_ACQUIRE),
        __atomic_load_n(&s.aggrEn, __ATOMIC_ACQUIRE),
        __atomic_load_n(&s.batchRxEn, __ATOMIC_ACQUIRE),
        s.hwRxSlotB, s.hwRxPre, txWin, s.hwRxAllocMode,
        s.wdaReqN, s.wdaReqSz, s.wdaNegUlN, s.wdaNegUlSz, s.wdaNegDlN, s.wdaNegDlSz,
        s.hwAggrActive, s.hwAggrReg, __atomic_load_n(&s.aggrForceClose, __ATOMIC_RELAXED),
        __atomic_load_n(&s.irqAttached, __ATOMIC_ACQUIRE), s.irqAttachRc,
        __atomic_load_n(&s.irqArmed, __ATOMIC_ACQUIRE),
        __atomic_load_n(&s.irqStormMasked, __ATOMIC_ACQUIRE),
        (unsigned long long)__atomic_load_n(&s.irqHit, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.irqWake, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.napiLoop, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.napiYield, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.sleepShort, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.sleepIdle, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.workerCpuUs, __ATOMIC_RELAXED),
        (unsigned long long)ev, (unsigned long long)pk, avg100, s.maxEvB, s.maxPktPerEv,
        (unsigned long long)__atomic_load_n(&s.rxCode1, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.rxCode2, __ATOMIC_RELAXED),
        __atomic_load_n(&s.rxCodeBad, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.rxDbWr, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.txDbWr, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.evDbWr, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.rxBatchCalls, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.rxBatchPkts, __ATOMIC_RELAXED),
        __atomic_load_n(&s.qmapCtrl, __ATOMIC_RELAXED),
        __atomic_load_n(&s.qmapBad, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.mux1Pkts, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.mux2Pkts, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.gateSkip, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&s.rxBulkAlloc, __ATOMIC_RELAXED));
}

// Parse "fast5g136" | "fast5g" | "fast5g 0|1|irq 0|1|aggr 0|1|batch 0|1|reset"
static inline unsigned fast5gCmd136(Fast5gState136 &s, const char *op, char *out, unsigned size, bool &changed) {
    changed = false;
    if (!strcmp(op, "fast5g136") || !strcmp(op, "fast5g")) {
        return fast5gFormatStat136(s, out, size);
    }
    if (strncmp(op, "fast5g ", 7) != 0) return 0u;
    const char *q = op + 7;
    while (*q == ' ') ++q;
    if (!*q) return fast5gFormatStat136(s, out, size);
    if ((*q == '0' || *q == '1') && (!q[1] || q[1] == ' ')) {
        const char *r = q + 1; while (*r == ' ') ++r;
        if (*r) return (unsigned)snprintf(out, size, "usage: MODEM bb fast5g [0|1|irq 0|1|aggr 0|1|batch 0|1|reset]\n");
        __atomic_store_n(&s.en, (uint32_t)(*q - '0'), __ATOMIC_RELEASE);
        changed = true;
        return fast5gFormatStat136(s, out, size);
    }
    auto parseToggle = [&](const char *kw, size_t klen, uint32_t &field) -> int {
        if (strncmp(q, kw, klen) != 0 || q[klen] != ' ') return -1;
        const char *r = q + klen + 1; while (*r == ' ') ++r;
        if ((*r != '0' && *r != '1')) return -2;
        const uint32_t v = (uint32_t)(*r - '0');
        ++r; while (*r == ' ') ++r;
        if (*r) return -2;
        __atomic_store_n(&field, v, __ATOMIC_RELEASE);
        changed = true;
        return 1;
    };
    int rc = parseToggle("irq", 3, s.irqEn);
    if (rc == -1) rc = parseToggle("aggr", 4, s.aggrEn);
    if (rc == -1) rc = parseToggle("batch", 5, s.batchRxEn);
    if (rc == 1) return fast5gFormatStat136(s, out, size);
    if (rc == -2) return (unsigned)snprintf(out, size, "usage: MODEM bb fast5g [0|1|irq 0|1|aggr 0|1|batch 0|1|reset]\n");
    if (!strcmp(q, "reset")) {
        fast5gResetStats136(s);
        return fast5gFormatStat136(s, out, size);
    }
    return (unsigned)snprintf(out, size, "usage: MODEM bb fast5g [0|1|irq 0|1|aggr 0|1|batch 0|1|reset]\n");
}
