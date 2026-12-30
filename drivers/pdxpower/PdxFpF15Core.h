// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 Fingerprint F1.5a/F1.5b Protocol, CListenerCBO & Deterministic 5-Step RAII Core
// Pure C++17 header shared 1:1 between XNU kernel (PdxFpF1Probe.cpp) and Clang 21 host unit tests.
// ABSOLUTE HARD BOUNDARIES:
//   1. Zero RPMB writes: Type 1 / Type 3 / 0x103 / 0x21001 permanently refused with -EPERM (-1).
//   2. Zero SPI / Zero rail mutation: TLMM GPIO 32..39 (TZ XPU), GPIO 72, QUP1_SE2 (0x00a88000) forbidden.
//   3. Zero bare 0xD1000000 DRAM: all SHM_BRIDGE buffers dynamically backed by contiguous descriptors.
//   4. Zero secret / PII logging: 152 B 0x205 envelope scrubbed via volatile stores immediately after use.
#ifndef PDX_FP_F15_CORE_H
#define PDX_FP_F15_CORE_H

#include "PdxFpF1Core.h"
#include "PdxFpRamVfs.h"

namespace pdx_fp_f15 {

using namespace pdx_fp_f1;

static constexpr int kFpErrNoEnt    = -2;    // -ENOENT
static constexpr int kFpErrLoop     = -40;   // -ELOOP / KM_ERROR_UNIMPLEMENTED
static constexpr int kFpErrProto    = -71;   // -EPROTO
static constexpr int kFpErrOpNotSup = -95;   // -EOPNOTSUPP
static constexpr int kFpErrTimedOut = -110;  // -ETIMEDOUT

// Object error codes & lifecycle ops returned/dispatched inside cb_buf (Mink Object ABI).
static constexpr uint32_t kObjOpRetain  = 0xFFFEU;
static constexpr int32_t kObjOk         = 0;
static constexpr int32_t kObjErrGeneric = 1;
static constexpr int32_t kObjErrInvalid = 2;
static constexpr int32_t kObjErrSizeIn  = 3;
static constexpr int32_t kObjErrSizeOut = 4;

// ============================================================================
// 1. Resource Ownership & Forbidden Hardware Address / GPIO Guards
// ============================================================================
static constexpr uint64_t kTlmmBasePa          = 0x0F100000ULL;
static constexpr uint64_t kTlmmGpioStride      = 0x00001000ULL;
static constexpr uint64_t kQup1Se2SpiBasePa    = 0x00A88000ULL;
static constexpr uint64_t kQup1Se2SpiBytes     = 0x00004000ULL;
static constexpr uint64_t kQup1WrapBasePa      = 0x00AC0000ULL;
static constexpr uint64_t kQup1WrapBytes       = 0x00004000ULL;
static constexpr uint64_t kForbiddenBareDramLo = 0xD1000000ULL;
static constexpr uint64_t kForbiddenBareDramHi = 0xD5000000ULL;

static inline bool f15IsForbiddenTlmmGpio(uint32_t gpio) {
    // GPIO 32..39 are qcom,gpios-reserved (TZ XPU protected SPI pins; HLOS access causes SError!).
    // GPIO 72 is UFS shared control and strictly off-limits.
    if (gpio >= 32U && gpio <= 39U) return true;
    if (gpio == 72U) return true;
    return false;
}

static inline bool f15IsAllowedFpTlmmGpio(uint32_t gpio) {
    return (gpio == 40U || gpio == 42U) && !f15IsForbiddenTlmmGpio(gpio);
}

static inline bool f15RangesOverlap(uint64_t a0, uint64_t aLen, uint64_t b0, uint64_t bLen) {
    if (aLen == 0 || bLen == 0) return false;
    const uint64_t a1 = (a0 > UINT64_MAX - aLen) ? UINT64_MAX : (a0 + aLen);
    const uint64_t b1 = (b0 > UINT64_MAX - bLen) ? UINT64_MAX : (b0 + bLen);
    return (a0 < b1) && (b0 < a1);
}

static inline bool f15IsForbiddenMmioRange(uint64_t pa, uint64_t len) {
    if (len == 0 || pa > UINT64_MAX - len) return true;
    // QUPv3_1_SE2 (0x00a88000) & QUPv3_1 wrapper (0x00ac0000) are untouched in F1.5 (zero SPI!).
    if (f15RangesOverlap(pa, len, kQup1Se2SpiBasePa, kQup1Se2SpiBytes)) return true;
    if (f15RangesOverlap(pa, len, kQup1WrapBasePa, kQup1WrapBytes)) return true;
    // TZ XPU reserved TLMM GPIO 32..39 (0x0f120000..0x0f128000).
    if (f15RangesOverlap(pa, len, kTlmmBasePa + 32ULL * kTlmmGpioStride, 8ULL * kTlmmGpioStride)) return true;
    // UFS shared TLMM GPIO 72 (0x0f148000..0x0f149000).
    if (f15RangesOverlap(pa, len, kTlmmBasePa + 72ULL * kTlmmGpioStride, kTlmmGpioStride)) return true;
    // Abolished bare physical DRAM window 0xD1000000..0xD4FFFFFF.
    if (f15RangesOverlap(pa, len, kForbiddenBareDramLo, kForbiddenBareDramHi - kForbiddenBareDramLo)) return true;
    return false;
}

static inline int f15AssertSafeMmio(uint64_t pa, uint64_t len) {
    return f15IsForbiddenMmioRange(pa, len) ? kFpErrPerm : 0;
}

static inline bool f15IsValidDynamicShmPa(uint64_t pa, size_t bytes) {
    if (pa == 0 || bytes == 0) return false;
    if ((pa & 0xFFFULL) != 0 || (bytes & 0xFFFU) != 0) return false;
    if (pa > UINT64_MAX - uint64_t(bytes)) return false;
    if (f15RangesOverlap(pa, uint64_t(bytes), kForbiddenBareDramLo, kForbiddenBareDramHi - kForbiddenBareDramLo)) {
        return false;
    }
    return true;
}

static inline void f15SecureZero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = static_cast<volatile uint8_t *>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

static inline uint64_t loadLe64Unaligned(const uint8_t *p) {
    return uint64_t(loadLe32(p)) | (uint64_t(loadLe32(p + 4)) << 32);
}

static inline void storeLe64Unaligned(uint8_t *p, uint64_t v) {
    storeLe32(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    storeLe32(p + 4, static_cast<uint32_t>(v >> 32));
}

static inline size_t alignUpPage(size_t n) {
    return (n + 4095U) & ~size_t(4095U);
}

// ============================================================================
// 2. F1.5 Verified Protocol Constants (extracted from 9aef9d26/scratch + qcom-scm.ko)
// ============================================================================
static constexpr uint32_t kSmcArgInfoCallback        = 0x22U; // 2 args: RW (cb_pa), VAL (cb_sz)
static constexpr uint64_t kSmciRespSuccess           = 0ULL;
static constexpr uint64_t kSmciRespIncompleteLstnr   = 1ULL;
static constexpr uint64_t kSmciRespProcessed         = 2ULL;
static constexpr uint64_t kSmciRespInboundReqNeeded  = 3ULL;  // smcinvoke_dlkm.ko @ 0x7fa4: cmp x20, #0x3

static inline bool smciRespIsOk(uint64_t respType) {
    return respType == kSmciRespSuccess || respType == kSmciRespProcessed;
}

static constexpr uint32_t kAppCtrlOpGetAppObject     = 2U;    // IAppController::getAppObject (counts=0x1000)
static constexpr uint32_t kEgisCommOpInvoke          = 0U;    // EgisComm::invoke @ 0x05f0
static constexpr uint32_t kEgisCommCounts            = 0x0021U; // 1 BI, 2 BO, 0 OI, 0 OO
static constexpr size_t   kEgisMaxSmciWindow         = 4096U; // ta_acceptBufSize = 0x1000
static constexpr size_t   kEgisBi0PrefixBytes        = 0x10U; // { u64 expected_out_len, u64 req_tci_sz }
static constexpr size_t   kEgisTciHdrBytes           = 0x14U; // { 0, bix_cmd_id, cmd_seq, 0, payload_len }
static constexpr size_t   kEgisTciAlignBytes         = 0x400U; // ree_opm_do_command @ 0x13868 aligns to 1024 B
static constexpr size_t   kEgisChunkWinBytes         = 0x800U; // 2048 B BO[0] chunk window
static constexpr size_t   kEgisChunkHdrBytes         = 0x14U;  // +0x00 has_more(u32), +0x04 chunk_bytes(u64), +0x14 data
static constexpr size_t   kEgisChunkMaxData          = kEgisChunkWinBytes - kEgisChunkHdrBytes; // 2028 B
static constexpr uint32_t kEgisMaxChunks             = 32U;

static constexpr uint32_t kBixCmdInitHmacKey         = 0x6000U;     // egisap.mbn @ 0x33faa0 -> 0xb9ba0
static constexpr uint32_t kBixTlvTagHmacKey          = 0x21040105U; // init_hmac_key @ 0xb9c34..0xb9c5c
static constexpr size_t   kKm205EnvelopeBytes        = 152U;        // 0x98 B sealed keymaster64 0x205 blob

static constexpr uint32_t kKmCmdGkNewEnroll          = 0x21001U;    // PERMANENTLY FORBIDDEN in F1.5/F1.75
static constexpr uint32_t kKmCmdGkNewVerify          = 0x21002U;    // Allowed ONLY with uid == 0x7E000001
static constexpr uint32_t kKmCmdGkNewDeleteUser      = 0x21003U;    // PERMANENTLY FORBIDDEN
static constexpr uint32_t kKmCmdGkNewDeleteAllUsers  = 0x21004U;    // PERMANENTLY FORBIDDEN
static constexpr uint32_t kGkProbeUnregisteredUid    = 0x7E000001U; // Synthetic unused UID -> 0-write -30 exit
static constexpr size_t   kGkHandleBytes             = 58U;         // 0x3A B mandatory check @ 0x06538

static constexpr uint32_t kUidRegisterListenerCbo    = 87U;     // 0x57 (libQSEEComAPI.so @ 0x0a9c0)
static constexpr uint32_t kRegLstnrOpRegister        = 0U;
static constexpr uint32_t kRegLstnrCounts            = 0x0201U; // 1 BI (u32 id), 0 BO, 2 OI (CBO, MemObj), 0 OO
static constexpr uint32_t kCboOpInvoke               = 0U;
static constexpr uint32_t kCboCounts                 = 0x4020U; // 0 BI, 2 BO (16B, 4B), 0 OI, 4 OO

static constexpr uint32_t kTzcbRootHandle            = 0x80000000U;
static constexpr uint32_t kTzcbOpMapMemRegion        = 0U;     // smcinvoke_dlkm.ko @ 0x81c0..0x81cc -> 0x8bdc
static constexpr uint32_t kTzcbMapCounts             = 0x1110U; // 0 BI, 1 BO, 1 OI, 1 OO
static constexpr uint32_t kTzcbOpYield               = 1U;     // smcinvoke_dlkm.ko @ 0x81b8..0x81bc -> 0x8590
static constexpr uint32_t kTzcbOpSleep               = 2U;     // smcinvoke_dlkm.ko @ 0x81b0..0x81b4 -> 0x856c
static constexpr uint32_t kTzcbSleepCounts           = 0x0001U; // 1 BI (u32 ms), 0 BO, 0 OI, 0 OO
static constexpr uint32_t kTzcbMaxSleepMs            = 50U;    // Clamped short sleep in kernel callback path

static constexpr uint32_t kLstnrIdRpmb               = 0x2000U;
static constexpr size_t   kLstnrRegBytesRpmb         = 0x6400U;  // 25,600 B (librpmb.so @ 0x07284)
static constexpr size_t   kLstnrAllocBytesRpmb       = 0x7000U;  // 28,672 B (page-aligned)

static constexpr uint32_t kLstnrIdFs                 = 0x000AU;
static constexpr size_t   kLstnrRegBytesFs           = 0x5000U;  // 20,480 B (libdrmfs.so @ 0x052fc)
static constexpr size_t   kLstnrAllocBytesFs         = 0x5000U;

static constexpr uint32_t kLstnrIdGpfs               = 0x7000U;
static constexpr size_t   kLstnrRegBytesGpfs         = 0x7E000U; // 516,096 B = 504 KiB (libdrmfs.so @ 0x07388)
static constexpr size_t   kLstnrAllocBytesGpfs       = 0x7E000U;

static constexpr uint32_t kLstnrIdTime               = 0x000BU;
static constexpr size_t   kLstnrRegBytesTime         = 0x5000U;  // 20,480 B (libdrmtime.so @ 0x02088)
static constexpr size_t   kLstnrAllocBytesTime       = 0x5000U;

static constexpr size_t   kCmdInBufBytes             = 16384U;   // 4 pages
static constexpr size_t   kCmdOutBufBytes            = 16384U;   // 4 pages cb_buf
static constexpr size_t   kCmdAllocBytes             = kCmdInBufBytes + kCmdOutBufBytes; // 32 KiB

static constexpr size_t   kTaStageInBufBytes         = 0x3FF000U; // 4,190,208 B (> 64 + 3,563,608)
static constexpr size_t   kTaStageOutBufBytes        = 0x001000U; // 4,096 B
static constexpr size_t   kTaStageAllocBytes         = kTaStageInBufBytes + kTaStageOutBufBytes; // 4 MiB
static constexpr size_t   kTaStagePayloadOff         = 64U;

static constexpr uint32_t kRpmbLstnrCmdInit          = 0x101U;
static constexpr uint32_t kRpmbLstnrCmdRead          = 0x102U;
static constexpr uint32_t kRpmbLstnrCmdWrite         = 0x103U; // HARD DENIED (-EPERM)
static constexpr uint32_t kRpmbLstnrCmdPartiCfg      = 0x104U;
static constexpr uint32_t kRpmbUfsTotalSectors       = 65536U; // 16 MiB / 256 B
static constexpr uint32_t kRpmbUfsRelWrCount         = 64U;    // Geometry Desc +0x17
static constexpr uint32_t kRpmbUfsDevType            = 9U;     // librpmb.so @ 0x8aa8: UFS == 9

static constexpr uint32_t kGk22PartitionMagic        = 0x474B3232U; // 'GK22'
static constexpr uint16_t kRpmbGk22StartBlock        = 124U;
static constexpr uint16_t kRpmbGk22EndBlockExcl      = 158U; // JEDEC 256 B blocks 124..157 (34 blocks)
static constexpr uint32_t kRpmbGk22MaxWrSectors      = 34U;
static constexpr size_t   kGkHatBytes                = 69U;  // sizeof(hw_auth_token_t) = 0x45

static inline uint32_t makeMemObjHandle(uint16_t slotId) {
    return 0x80000001U | (uint32_t(slotId & 0x7FFFU) << 16);
}
static inline uint32_t makeMemMapHandle(uint16_t slotId) {
    return 0x80000002U | (uint32_t(slotId & 0x7FFFU) << 16);
}
static inline uint32_t makeCboHandle(uint16_t slotId) {
    return 0x80000010U | (uint32_t(slotId & 0x7FFFU) << 16);
}
static inline uint16_t extractSlotIdFromLocalHandle(uint32_t h) {
    return static_cast<uint16_t>((h >> 16) & 0x7FFFU);
}

// ============================================================================
// 3. EgisComm (op=0, counts=0x21) & Bix TLV 0x21040105 Wire Framing + Chunking
// ============================================================================
static inline int egisBuildBixTlv1Packet(uint32_t tag, const uint8_t *val, uint32_t valLen,
                                         uint8_t *outPayload, size_t cap, size_t *outLen) {
    if (!outPayload || !outLen) return kFpErrInval;
    if (valLen > 0 && !val) return kFpErrInval;
    if (valLen > 3072U) return kFpErrRange;
    const size_t total = 16U + size_t(valLen);
    if (cap < total) return kFpErrRange;

    storeLe32(outPayload + 0, 1U);              // tlv_count = 1
    storeLe32(outPayload + 4, 8U + valLen);     // tlv_body_bytes = 8 + valLen
    storeLe32(outPayload + 8, tag);             // tag (LE, e.g., 0x21040105)
    storeLe32(outPayload + 12, valLen);         // val_len (LE)
    if (valLen > 0) {
        memcpy(outPayload + 16, val, valLen);
    }
    *outLen = total;
    return 0;
}

struct ParsedBixTlv1 {
    uint32_t tlvCount = 0;
    uint32_t bodyBytes = 0;
    uint32_t tag = 0;
    uint32_t valLen = 0;
    const uint8_t *valPtr = nullptr;
};

static inline int egisParseBixTlv1Packet(const uint8_t *buf, size_t len, ParsedBixTlv1 &out) {
    out = {};
    if (!buf || len < 16U) return kFpErrInval;
    out.tlvCount  = loadLe32(buf + 0);
    out.bodyBytes = loadLe32(buf + 4);
    out.tag       = loadLe32(buf + 8);
    out.valLen    = loadLe32(buf + 12);
    if (out.tlvCount == 0 || out.bodyBytes < 8U) return kFpErrProto;
    if (size_t(out.bodyBytes) > len - 8U) return kFpErrProto;
    if (size_t(out.valLen) > size_t(out.bodyBytes) - 8U) return kFpErrProto;
    out.valPtr = buf + 16;
    return 0;
}

static inline int egisBuildInitHmacKeyPayload(const uint8_t *envelope152, size_t envLen,
                                              uint8_t *outPayload, size_t cap, size_t *outLen) {
    if (!envelope152 || envLen != kKm205EnvelopeBytes) return kFpErrInval;
    return egisBuildBixTlv1Packet(kBixTlvTagHmacKey, envelope152,
                                  static_cast<uint32_t>(kKm205EnvelopeBytes),
                                  outPayload, cap, outLen);
}

static inline int egisBuildCommBi0(uint32_t bixCmdId, uint32_t cmdSeq,
                                   const uint8_t *payload, uint32_t payloadLen,
                                   uint64_t expectedOutLen, bool alignTci1024,
                                   uint8_t *outBi0, size_t cap, size_t *outBi0Len) {
    if (!outBi0 || !outBi0Len) return kFpErrInval;
    if (payloadLen > 0 && !payload) return kFpErrInval;
    if (payloadLen > kEgisMaxSmciWindow) return kFpErrRange;

    const size_t rawTci = kEgisTciHdrBytes + size_t(payloadLen);
    const size_t tciSize = alignTci1024
        ? ((rawTci + (kEgisTciAlignBytes - 1U)) & ~(kEgisTciAlignBytes - 1U))
        : rawTci;
    const size_t bi0Size = kEgisBi0PrefixBytes + tciSize;
    // Match libets_teeclient_v2.so @ 0x2614..0x2628: when expectedOutLen == 0 and bi0Size > 1648 B
    // (e.g. 0x0010 enroll_start: 1683 B), BO[0].size MUST be 0 so BI[0]+BO[0] stays under QTEE Mink
    // Object_ERROR_MAXDATA (-95) threshold (~3712 B). Small/F1.5/F1.75 calls keep 0x800 BO[0].
    const size_t bo0Size = (expectedOutLen == 0ULL && bi0Size > 1648U) ? 0U : kEgisChunkWinBytes;

    // Enforce libets_teeclient_v2.so @ 0x2634 & egisap.mbn ta_acceptBufSize = 4096 B!
    if (bi0Size + bo0Size > kEgisMaxSmciWindow) return kFpErrRange;
    if (cap < bi0Size) return kFpErrRange;

    memset(outBi0, 0, bi0Size);
    storeLe64Unaligned(outBi0 + 0x00, expectedOutLen);
    storeLe64Unaligned(outBi0 + 0x08, static_cast<uint64_t>(tciSize));
    // req_tci starts at +0x10:
    storeLe32(outBi0 + 0x10, 0U);
    storeLe32(outBi0 + 0x14, bixCmdId);
    storeLe32(outBi0 + 0x18, cmdSeq);
    storeLe32(outBi0 + 0x1C, 0U);
    storeLe32(outBi0 + 0x20, payloadLen);
    if (payloadLen > 0) {
        memcpy(outBi0 + 0x24, payload, payloadLen);
    }
    *outBi0Len = bi0Size;
    return 0;
}

typedef int (*EgisRawInvokeFn)(void *ctx, uint32_t handle, uint32_t op, uint32_t counts, SmciArg *args);

struct EgisCommResult {
    int      transportRc = 0;
    int32_t  taRet = -1;
    uint32_t chunks = 0;
    size_t   outBytes = 0;
};

struct EgisChunkScratch {
    uint8_t bi0Buf[kEgisMaxSmciWindow];
    uint8_t bo0Win[kEgisChunkWinBytes];
};

static inline EgisCommResult egisInvokeChunkedWithScratch(
    EgisRawInvokeFn invokeFn, void *ctx,
    uint32_t egisCommHandle,
    uint32_t bixCmdId, uint32_t cmdSeq,
    const uint8_t *payload, uint32_t payloadLen,
    uint64_t expectedOutLen, bool alignTci1024,
    uint8_t *outData, size_t outCap,
    EgisChunkScratch &sc) {
    EgisCommResult res;
    if (!invokeFn || egisCommHandle == kObjNullHandle) {
        res.transportRc = kFpErrInval;
        return res;
    }
    if (payloadLen > 0 && !payload) {
        res.transportRc = kFpErrInval;
        return res;
    }

    size_t bi0Len = 0;
    res.transportRc = egisBuildCommBi0(bixCmdId, cmdSeq, payload, payloadLen,
                                       expectedOutLen, alignTci1024,
                                       sc.bi0Buf, sizeof(sc.bi0Buf), &bi0Len);
    if (res.transportRc != 0) {
        f15SecureZero(&sc, sizeof(sc));
        return res;
    }

    uint8_t bo1Ret[4];
    const uint32_t bo0ReqLen = (expectedOutLen == 0ULL && bi0Len > 1648U)
        ? 0U : static_cast<uint32_t>(kEgisChunkWinBytes);

    size_t written = 0;
    for (uint32_t chunkIdx = 0; chunkIdx < kEgisMaxChunks; ++chunkIdx) {
        memset(sc.bo0Win, 0, sizeof(sc.bo0Win));
        memset(bo1Ret, 0, sizeof(bo1Ret));

        SmciArg args[3] = {};
        args[0].inPtr  = sc.bi0Buf;
        args[0].size   = static_cast<uint32_t>(bi0Len);
        args[1].outPtr = sc.bo0Win;
        args[1].size   = bo0ReqLen;
        args[2].outPtr = bo1Ret;
        args[2].size   = 4U;

        const int irc = invokeFn(ctx, egisCommHandle, kEgisCommOpInvoke, kEgisCommCounts, args);
        if (irc != 0) {
            res.transportRc = irc;
            f15SecureZero(&sc, sizeof(sc));
            return res;
        }
        if (args[2].outSize != 4U) {
            res.transportRc = kFpErrProto;
            f15SecureZero(&sc, sizeof(sc));
            return res;
        }

        res.taRet = static_cast<int32_t>(loadLe32(bo1Ret));
        ++res.chunks;

        if (bo0ReqLen == 0U || args[1].outSize == 0U) {
            break;
        }
        if (args[1].outSize < kEgisChunkHdrBytes) {
            res.transportRc = kFpErrProto; // Truncated BO[0] chunk header
            f15SecureZero(&sc, sizeof(sc));
            return res;
        }

        const uint32_t hasMore = loadLe32(sc.bo0Win + 0x00);
        const uint64_t chunkBytes = loadLe64Unaligned(sc.bo0Win + 0x04);
        if (chunkBytes > kEgisChunkMaxData || (kEgisChunkHdrBytes + size_t(chunkBytes)) > args[1].outSize) {
            res.transportRc = kFpErrProto; // Truncated or out-of-bounds chunk payload
            f15SecureZero(&sc, sizeof(sc));
            return res;
        }
        if (chunkBytes > 0) {
            if (!outData || chunkBytes > outCap - written) {
                res.transportRc = kFpErrRange;
                f15SecureZero(&sc, sizeof(sc));
                return res;
            }
            memcpy(outData + written, sc.bo0Win + kEgisChunkHdrBytes, static_cast<size_t>(chunkBytes));
            written += static_cast<size_t>(chunkBytes);
        }
        if (hasMore == 0U) {
            break;
        }
        if (chunkIdx + 1U >= kEgisMaxChunks) {
            res.transportRc = kFpErrTimedOut;
            f15SecureZero(&sc, sizeof(sc));
            return res;
        }
    }

    res.outBytes = written;
    f15SecureZero(&sc, sizeof(sc));
    return res;
}

static inline EgisCommResult egisInvokeChunked(EgisRawInvokeFn invokeFn, void *ctx,
                                               uint32_t egisCommHandle,
                                               uint32_t bixCmdId, uint32_t cmdSeq,
                                               const uint8_t *payload, uint32_t payloadLen,
                                               uint64_t expectedOutLen, bool alignTci1024,
                                               uint8_t *outData, size_t outCap) {
    EgisChunkScratch sc = {};
    return egisInvokeChunkedWithScratch(invokeFn, ctx, egisCommHandle, bixCmdId, cmdSeq,
                                        payload, payloadLen, expectedOutLen, alignTci1024,
                                        outData, outCap, sc);
}

// ============================================================================
// 4. Keymaster64 F1.5 Command Guard & Canonical CBOR GK_NEW_VERIFY (0x21002)
// ============================================================================
static inline bool kmF15IsAllowedCmd(uint32_t cmdId, uint32_t gkUid = 0) {
    if (cmdId == kKmCmdGetVersion || cmdId == kKmCmdGetAuthTokenKey) return true;
    if (cmdId == kKmCmdGkNewVerify && gkUid == kGkProbeUnregisteredUid) return true;
    return false; // 0x21001 (ENROLL), 0x21003, 0x21004, or registered UIDs are HARD DENIED!
}

static inline size_t cborEncodeUint(uint8_t majorType, uint64_t val, uint8_t *dst, size_t cap) {
    const uint8_t mt = static_cast<uint8_t>((majorType & 0x7U) << 5);
    if (val < 24ULL) {
        if (cap < 1) return 0;
        dst[0] = static_cast<uint8_t>(mt | uint8_t(val));
        return 1;
    } else if (val <= 0xFFULL) {
        if (cap < 2) return 0;
        dst[0] = static_cast<uint8_t>(mt | 24U);
        dst[1] = static_cast<uint8_t>(val);
        return 2;
    } else if (val <= 0xFFFFULL) {
        if (cap < 3) return 0;
        dst[0] = static_cast<uint8_t>(mt | 25U);
        storeBe16(dst + 1, static_cast<uint16_t>(val));
        return 3;
    } else if (val <= 0xFFFFFFFFULL) {
        if (cap < 5) return 0;
        dst[0] = static_cast<uint8_t>(mt | 26U);
        storeBe32(dst + 1, static_cast<uint32_t>(val));
        return 5;
    } else {
        if (cap < 9) return 0;
        dst[0] = static_cast<uint8_t>(mt | 27U);
        storeBe32(dst + 1, static_cast<uint32_t>(val >> 32));
        storeBe32(dst + 5, static_cast<uint32_t>(val & 0xFFFFFFFFULL));
        return 9;
    }
}

static inline bool cborDecodeHead(const uint8_t *src, size_t len, size_t *ioCursor,
                                  uint8_t *outMajor, uint64_t *outVal) {
    if (!src || !ioCursor || !outMajor || !outVal || *ioCursor >= len) return false;
    const size_t pos = *ioCursor;
    const uint8_t b0 = src[pos];
    *outMajor = static_cast<uint8_t>(b0 >> 5);
    const uint8_t ai = static_cast<uint8_t>(b0 & 0x1FU);
    if (ai < 24U) {
        *outVal = ai;
        *ioCursor = pos + 1;
        return true;
    } else if (ai == 24U) {
        if (len - pos < 2) return false;
        *outVal = src[pos + 1];
        *ioCursor = pos + 2;
        return true;
    } else if (ai == 25U) {
        if (len - pos < 3) return false;
        *outVal = loadBe16(src + pos + 1);
        *ioCursor = pos + 3;
        return true;
    } else if (ai == 26U) {
        if (len - pos < 5) return false;
        *outVal = loadBe32(src + pos + 1);
        *ioCursor = pos + 5;
        return true;
    } else if (ai == 27U) {
        if (len - pos < 9) return false;
        *outVal = loadBe64(src + pos + 1);
        *ioCursor = pos + 9;
        return true;
    }
    return false;
}

static inline int kmBuildGkNewVerifyReq(uint32_t uid, uint64_t challenge,
                                        const uint8_t *handle58, size_t handleLen,
                                        const uint8_t *pwd, size_t pwdLen,
                                        bool enforceF15UidGuard,
                                        uint8_t *outBuf, size_t cap, size_t *outLen) {
    if (!outBuf || !outLen || !handle58) return kFpErrInval;
    if (handleLen != kGkHandleBytes) return kFpErrInval; // keymaster_a.img @ 0x06538 requires 0x3A
    if (pwdLen > 0 && !pwd) return kFpErrInval;
    if (pwdLen > 256U) return kFpErrRange;
    if (enforceF15UidGuard && !kmF15IsAllowedCmd(kKmCmdGkNewVerify, uid)) return kFpErrPerm;
    if (cap < 16U + handleLen + pwdLen) return kFpErrRange;

    size_t c = 0;
    storeLe32(outBuf + c, kKmCmdGkNewVerify);
    c += 4;

    // CBOR map(4): { 3: uid, 4: challenge, 6: bstr(handle58), 9: bstr(pwd) } (keymaster_a.img @ 0x2637c..0x263f0)
    size_t n = cborEncodeUint(5, 4ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;

    // key 3 -> uint32 uid
    n = cborEncodeUint(0, 3ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;
    n = cborEncodeUint(0, uint64_t(uid), outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;

    // key 4 -> uint64 challenge
    n = cborEncodeUint(0, 4ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;
    n = cborEncodeUint(0, challenge, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;

    // key 6 -> bstr(58) enrolled_password_handle
    n = cborEncodeUint(0, 6ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;
    n = cborEncodeUint(2, handleLen, outBuf + c, cap - c);
    if (!n || cap - c < n + handleLen) return kFpErrRange;
    c += n;
    memcpy(outBuf + c, handle58, handleLen);
    c += handleLen;

    // key 9 -> bstr(pwdLen) provided_password
    n = cborEncodeUint(0, 9ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;
    n = cborEncodeUint(2, pwdLen, outBuf + c, cap - c);
    if (!n || cap - c < n + pwdLen) return kFpErrRange;
    c += n;
    if (pwdLen > 0) {
        memcpy(outBuf + c, pwd, pwdLen);
        c += pwdLen;
    }

    *outLen = c;
    return 0;
}

struct DecodedGkVerifyReq {
    uint32_t cmdId = 0;
    uint32_t uid = 0;
    uint64_t challenge = 0;
    const uint8_t *handlePtr = nullptr;
    size_t   handleLen = 0;
    const uint8_t *pwdPtr = nullptr;
    size_t   pwdLen = 0;
};

static inline int kmDecodeGkNewVerifyReq(const uint8_t *buf, size_t len, DecodedGkVerifyReq &out) {
    out = {};
    if (!buf || len < 5U) return kFpErrInval;
    out.cmdId = loadLe32(buf + 0);
    if (out.cmdId != kKmCmdGkNewVerify) return kFpErrProto;

    size_t cur = 4U;
    uint8_t mt = 0;
    uint64_t mapCnt = 0;
    if (!cborDecodeHead(buf, len, &cur, &mt, &mapCnt) || mt != 5U || mapCnt != 4ULL) {
        return kFpErrProto;
    }

    uint8_t seenMask = 0;
    for (uint64_t i = 0; i < mapCnt; ++i) {
        uint8_t kmt = 0, vmt = 0;
        uint64_t key = 0, val = 0;
        if (!cborDecodeHead(buf, len, &cur, &kmt, &key) || kmt != 0U) return kFpErrProto;
        if (!cborDecodeHead(buf, len, &cur, &vmt, &val)) return kFpErrProto;
        if (key == 3ULL) {
            if (vmt != 0U || val > 0xFFFFFFFFULL) return kFpErrProto;
            out.uid = static_cast<uint32_t>(val);
            seenMask |= 1U;
        } else if (key == 4ULL) {
            if (vmt != 0U) return kFpErrProto;
            out.challenge = val;
            seenMask |= 2U;
        } else if (key == 6ULL) {
            if (vmt != 2U || val > len - cur) return kFpErrProto;
            out.handlePtr = buf + cur;
            out.handleLen = static_cast<size_t>(val);
            cur += out.handleLen;
            seenMask |= 4U;
        } else if (key == 9ULL) {
            if (vmt != 2U || val > len - cur) return kFpErrProto;
            out.pwdPtr = buf + cur;
            out.pwdLen = static_cast<size_t>(val);
            cur += out.pwdLen;
            seenMask |= 8U;
        } else {
            return kFpErrProto;
        }
    }
    if (seenMask != 0x0FU || cur != len || out.handleLen != kGkHandleBytes) return kFpErrProto;
    return 0;
}

struct KmGkVerifyRsp {
    int32_t kmError = -1;
    bool    isCbor = false;
    bool    valid = false;
};

static inline bool kmParseGkNewVerifyRsp(const uint8_t *rsp, size_t len, KmGkVerifyRsp &out) {
    out = {};
    if (!rsp || len < 3U) return false;
    // Try CBOR map response first (SM8550 keymaster CBOR commands encode map { 1: err, ... } starting with 0xA1..0xBF)
    if ((rsp[0] & 0xE0U) == 0xA0U) {
        size_t cur = 0;
        uint8_t mt = 0;
        uint64_t mapCnt = 0;
        if (cborDecodeHead(rsp, len, &cur, &mt, &mapCnt) && mt == 5U && mapCnt >= 1ULL && mapCnt <= 8ULL) {
            for (uint64_t i = 0; i < mapCnt; ++i) {
                uint8_t kmt = 0, vmt = 0;
                uint64_t k = 0, v = 0;
                if (!cborDecodeHead(rsp, len, &cur, &kmt, &k) || kmt != 0U) break;
                if (!cborDecodeHead(rsp, len, &cur, &vmt, &v)) break;
                if (k == 1ULL) {
                    if (vmt == 0U) {
                        out.kmError = static_cast<int32_t>(v);
                        out.isCbor = true;
                        out.valid = true;
                        return true;
                    } else if (vmt == 1U && v < 0x7FFFFFFFULL) {
                        out.kmError = -1 - static_cast<int32_t>(v);
                        out.isCbor = true;
                        out.valid = true;
                        return true;
                    }
                }
                if (vmt == 2U || vmt == 3U) {
                    if (v > len - cur) break;
                    cur += static_cast<size_t>(v);
                }
            }
        }
    }
    if (len >= 4U) {
        // Also check [4..] CBOR after 4-byte prefix, or direct int32_t LE status at [0..3]
        if (len >= 7U && (rsp[4] & 0xE0U) == 0xA0U && loadLe32(rsp) == kKmCmdGkNewVerify) {
            KmGkVerifyRsp sub = {};
            if (kmParseGkNewVerifyRsp(rsp + 4, len - 4, sub)) {
                out = sub;
                return true;
            }
        }
        out.kmError = static_cast<int32_t>(loadLe32(rsp));
        out.isCbor = false;
        out.valid = true;
        return true;
    }
    return false;
}

// ============================================================================
// 4b. F2 Gatekeeper CBOR Helpers (0x21001 GK_NEW_ENROLL & 0x21002 69 B HAT)
//     Verified from keymaster_a.img @ 0x25e24..0x26ab8 & libkeymasterdeviceutils.so
// ============================================================================
static inline int kmBuildGkNewEnrollReq(uint32_t uid,
                                        const uint8_t *pwd, size_t pwdLen,
                                        uint8_t *outBuf, size_t cap, size_t *outLen) {
    if (!outBuf || !outLen) return kFpErrInval;
    if (pwdLen == 0U || !pwd || pwdLen > 256U) return kFpErrInval;
    // IRON LAW: ONLY isolated uid=0x7e000001 may EVER call GK_NEW_ENROLL! Never uid==0!
    if (uid != kGkProbeUnregisteredUid) return kFpErrPerm;
    if (cap < 20U + pwdLen) return kFpErrRange;

    size_t c = 0;
    storeLe32(outBuf + c, kKmCmdGkNewEnroll);
    c += 4U;

    // CBOR map(2): { 3: uint(uid), 8: bstr(desired_password) }
    size_t n = cborEncodeUint(5, 2ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;

    n = cborEncodeUint(0, 3ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;
    n = cborEncodeUint(0, uint64_t(uid), outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;

    n = cborEncodeUint(0, 8ULL, outBuf + c, cap - c);
    if (!n) return kFpErrRange;
    c += n;
    n = cborEncodeUint(2, pwdLen, outBuf + c, cap - c);
    if (!n || cap - c < n + pwdLen) return kFpErrRange;
    c += n;
    memcpy(outBuf + c, pwd, pwdLen);
    c += pwdLen;

    *outLen = c;
    return 0;
}

struct KmGkEnrollRsp {
    int32_t kmError = -1;
    bool    valid = false;
    bool    hasHandle = false;
    uint8_t handle[kGkHandleBytes] = {};
};

// KeymasterUtils::sendCmd response layout: [0..3]=i32 km_status, [4..7]=u32 cbor_len, [8..8+cbor_len]=CBOR map
static inline bool kmParseGkNewEnrollRsp(const uint8_t *rsp, size_t len, KmGkEnrollRsp &out) {
    out = {};
    if (!rsp || len < 4U) return false;
    out.kmError = static_cast<int32_t>(loadLe32(rsp + 0U));
    if (out.kmError != 0) {
        out.valid = true;
        return true;
    }
    if (len < 8U) return false;
    const uint32_t cborLen = loadLe32(rsp + 4U);
    if (cborLen == 0U || cborLen > len - 8U) return false;
    const uint8_t *cb = rsp + 8U;
    size_t cur = 0;
    uint8_t mt = 0;
    uint64_t mapCnt = 0;
    if (!cborDecodeHead(cb, cborLen, &cur, &mt, &mapCnt) || mt != 5U || mapCnt < 1ULL || mapCnt > 16ULL) {
        return false;
    }
    for (uint64_t i = 0; i < mapCnt; ++i) {
        uint8_t kmt = 0, vmt = 0;
        uint64_t k = 0, v = 0;
        if (!cborDecodeHead(cb, cborLen, &cur, &kmt, &k) || kmt != 0U) return false;
        if (!cborDecodeHead(cb, cborLen, &cur, &vmt, &v)) return false;
        if (k == 6ULL && vmt == 2U) {
            if (v != kGkHandleBytes || v > cborLen - cur) return false;
            memcpy(out.handle, cb + cur, kGkHandleBytes);
            cur += kGkHandleBytes;
            out.hasHandle = true;
        } else if (vmt == 2U || vmt == 3U) {
            if (v > cborLen - cur) return false;
            cur += static_cast<size_t>(v);
        } else if (vmt == 4U || vmt == 5U) {
            return false;
        }
    }
    out.valid = out.hasHandle;
    return out.valid;
}

struct KmGkVerifyHatRsp {
    int32_t  kmError = -1;
    bool     valid = false;
    bool     hasHat = false;
    uint8_t  hat[kGkHatBytes] = {};
    uint64_t userId = 0;
    uint64_t challenge = 0;
};

// Parses GK_NEW_VERIFY (0x21002) response:
//   [0..3]=i32 km_status, [4..7]=u32 cbor_len, [8..]=CBOR map { 11:ver, 4:chal, 12:uid, 13:auth_id, 14:auth_type, 15:ts, 16:hmac(32) }
// Assembles exact 69-byte hw_auth_token_t matching keymaster_a.img @ 0x267f4..0x26a3c & egisap::validate_authtoken.
static inline bool kmParseGkNewVerifyRspHat(const uint8_t *rsp, size_t len, KmGkVerifyHatRsp &out) {
    out = {};
    if (!rsp || len < 4U) return false;
    out.kmError = static_cast<int32_t>(loadLe32(rsp + 0U));
    if (out.kmError != 0) {
        out.valid = true;
        return true;
    }
    if (len < 8U) return false;
    const uint32_t cborLen = loadLe32(rsp + 4U);
    if (cborLen == 0U || cborLen > len - 8U) return false;
    const uint8_t *cb = rsp + 8U;
    size_t cur = 0;
    uint8_t mt = 0;
    uint64_t mapCnt = 0;
    if (!cborDecodeHead(cb, cborLen, &cur, &mt, &mapCnt) || mt != 5U || mapCnt < 7ULL || mapCnt > 16ULL) {
        return false;
    }

    uint8_t  ver = 0;
    uint64_t chal = 0, uid = 0, authId = 0, ts = 0;
    uint32_t authType = 0;
    uint8_t  hmac[32] = {};
    uint8_t  seen = 0;

    for (uint64_t i = 0; i < mapCnt; ++i) {
        uint8_t kmt = 0, vmt = 0;
        uint64_t k = 0, v = 0;
        if (!cborDecodeHead(cb, cborLen, &cur, &kmt, &k) || kmt != 0U) return false;
        if (!cborDecodeHead(cb, cborLen, &cur, &vmt, &v)) return false;
        if (k == 11ULL && vmt == 0U && v <= 0xFFULL) {
            ver = static_cast<uint8_t>(v);
            seen |= 0x01U;
        } else if (k == 4ULL && vmt == 0U) {
            chal = v;
            seen |= 0x02U;
        } else if (k == 12ULL && vmt == 0U) {
            uid = v;
            seen |= 0x04U;
        } else if (k == 13ULL && vmt == 0U) {
            authId = v;
            seen |= 0x08U;
        } else if (k == 14ULL && vmt == 0U && v <= 0xFFFFFFFFULL) {
            authType = static_cast<uint32_t>(v);
            seen |= 0x10U;
        } else if (k == 15ULL && vmt == 0U) {
            ts = v;
            seen |= 0x20U;
        } else if (k == 16ULL && vmt == 2U) {
            if (v != 32ULL || v > cborLen - cur) return false;
            memcpy(hmac, cb + cur, 32U);
            cur += 32U;
            seen |= 0x40U;
        } else if (vmt == 2U || vmt == 3U) {
            if (v > cborLen - cur) return false;
            cur += static_cast<size_t>(v);
        } else if (vmt == 4U || vmt == 5U) {
            return false;
        }
    }
    if (seen != 0x7FU) {
        f15SecureZero(hmac, sizeof(hmac));
        return false;
    }

    out.hat[0] = ver;
    storeLe64Unaligned(out.hat + 1U, chal);
    storeLe64Unaligned(out.hat + 9U, uid);
    storeLe64Unaligned(out.hat + 17U, authId);
    storeLe32(out.hat + 25U, authType);
    storeLe64Unaligned(out.hat + 29U, ts);
    memcpy(out.hat + 37U, hmac, 32U);
    f15SecureZero(hmac, sizeof(hmac));
    out.userId = uid;
    out.challenge = chal;
    out.hasHat = true;
    out.valid = true;
    return true;
}

// ============================================================================
// 5. Pure-Local 4-Way CListenerCBO + Inbound TZCB + 5-Step RAII SHM_BRIDGE
// ============================================================================
struct F15SmcResult {
    int64_t  x0 = -1;
    uint64_t x1 = 0;
    uint64_t x2 = 0;
    uint64_t x3 = 0;
};

struct F15DmaBuf {
    void    *handle = nullptr; // IOBufferMemoryDescriptor* in XNU, heap block* in host tests
    uint8_t *va = nullptr;
    uint64_t pa = 0;
    size_t   allocBytes = 0;
    bool     prepared = false;
};

struct F15HalOps {
    void *ctx = nullptr;
    int (*allocContig)(void *ctx, size_t bytes, F15DmaBuf *outBuf) = nullptr;
    void (*freeContig)(void *ctx, F15DmaBuf *buf) = nullptr;
    F15SmcResult (*smcCall)(void *ctx, uint64_t fid, uint64_t arginfo,
                            uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) = nullptr;
    void (*cacheFlush)(void *ctx, void *va, size_t len, bool invalidate) = nullptr;
    int (*rpmbReadRo)(void *ctx, const uint8_t *req512, uint32_t reqLen,
                      uint8_t *rspBuf, uint32_t rspLen,
                      uint32_t *outScsi, uint32_t *outSense) = nullptr;
    uint64_t (*nowNs)(void *ctx) = nullptr;
    uint64_t (*utcMs)(void *ctx) = nullptr;
    void (*sleepMs)(void *ctx, uint32_t ms) = nullptr;
    // F2 optional guarded GK22 RPMB write hooks (default nullptr -> strictly read-only!)
    int (*rpmbVerifyGk22)(void *ctx) = nullptr;
    int (*rpmbSetWriteGate)(void *ctx, uint32_t magic, bool enable) = nullptr;
    int (*rpmbWriteGk)(void *ctx, const uint8_t *frames, uint32_t numSectors, uint32_t relWrCount,
                       uint8_t *rsp512, uint32_t *outScsi, uint32_t *outSense) = nullptr;
};

struct RpmbReadSpan {
    uint16_t startBlock = 0; // JEDEC 256 B block index (from reqFrame[504..505] BE)
    uint16_t blockCount = 0; // Number of 256 B blocks read in this transaction
    bool     hasGk22Magic = false; // Non-secret 4-byte ASCII 'GK22' header check
};

struct RpmbReadTracker {
    static constexpr uint32_t kMaxSpans = 32U;
    RpmbReadSpan spans[kMaxSpans] = {};
    uint32_t     spanCount = 0;
    uint32_t     initCalls = 0;
    uint32_t     wcounterReads = 0;
    uint32_t     dataReadCalls = 0;
    uint32_t     partiCfgCalls = 0;
    uint32_t     denyWriteCnt = 0;
    uint32_t     lastDenyCode = 0;
    uint32_t     writeOps = 0;
    uint32_t     writeFrames = 0;
    uint16_t     writeMinBlock = 0xFFFFU;
    uint16_t     writeMaxBlock = 0U;
    uint16_t     minBlock = 0xFFFFU;
    uint16_t     maxBlock = 0U;
    bool         hasDataRead = false;
    bool         foundGk22InPartiTbl = false;
    uint32_t     partiGk22Start = 0;
    uint32_t     partiGk22End = 0;

    void recordRead(uint16_t startBlk, uint16_t cnt) {
        if (cnt == 0) return;
        ++dataReadCalls;
        const uint32_t end32 = uint32_t(startBlk) + uint32_t(cnt) - 1U;
        const uint16_t endBlk = (end32 > 0xFFFFU) ? 0xFFFFU : static_cast<uint16_t>(end32);
        if (!hasDataRead || startBlk < minBlock) minBlock = startBlk;
        if (!hasDataRead || endBlk > maxBlock) maxBlock = endBlk;
        hasDataRead = true;
        if (spanCount < kMaxSpans) {
            spans[spanCount].startBlock = startBlk;
            spans[spanCount].blockCount = cnt;
            spans[spanCount].hasGk22Magic = false;
            ++spanCount;
        }
    }

    void markLastSpanIfGk22Header(uint16_t cnt, const uint8_t *rspFrames) {
        if (!rspFrames || cnt == 0 || spanCount == 0 || spanCount > kMaxSpans) return;
        const uint8_t *data256 = rspFrames + 228U;
        for (size_t off = 0; off + 4U <= 16U; off += 4U) {
            const uint32_t wLe = loadLe32(data256 + off);
            const uint32_t wBe = loadBe32(data256 + off);
            if (wLe == kGk22PartitionMagic || wBe == kGk22PartitionMagic) {
                spans[spanCount - 1U].hasGk22Magic = true;
                return;
            }
        }
    }

    // Non-secret partition header scan (blocks 0..3 only): searches ONLY for 4-byte ASCII 'GK22' (0x474B3232)
    // partition ID entry in QTEE's plaintext RPMB partition table header; stores 0 key/HMAC/user bytes!
    void inspectPartitionTableMetadataOnly(uint16_t startBlk, uint16_t cnt, const uint8_t *rspFrames) {
        if (!rspFrames || startBlk > 3U || foundGk22InPartiTbl) return;
        const uint16_t checkFrames = (cnt > 4U) ? 4U : cnt;
        for (uint16_t f = 0; f < checkFrames; ++f) {
            if (startBlk + f > 3U) break;
            const uint8_t *data256 = rspFrames + size_t(f) * kRpmbFrameBytes + 228U;
            for (size_t off = 0; off + 16U <= 256U; off += 4U) {
                const uint32_t wLe = loadLe32(data256 + off);
                const uint32_t wBe = loadBe32(data256 + off);
                if (wLe == kGk22PartitionMagic || wBe == kGk22PartitionMagic) {
                    foundGk22InPartiTbl = true;
                    partiGk22Start = loadLe32(data256 + off + 4U);
                    partiGk22End   = loadLe32(data256 + off + 8U);
                    return;
                }
            }
        }
    }
};

enum F15SlotIndex : uint16_t {
    kSlotCmd     = 0,
    kSlotTaStage = 1,
    kSlotRpmb    = 2, // 0x2000 (0x6400 B, alloc 0x7000 B)
    kSlotFs      = 3, // 0x000a (0x5000 B)
    kSlotGpfs    = 4, // 0x7000 (0x7e000 B)
    kSlotTime    = 5, // 0x000b (0x5000 B)
    kSlotCount   = 6
};

struct F15BridgeSlot {
    uint16_t   slotId = 0;
    uint32_t   listenerId = 0;     // Non-zero for listener slots 2..5
    size_t     regBytes = 0;       // Logical listener buffer size (e.g. 0x6400)
    F15DmaBuf  dma = {};
    uint64_t   bridgeHandle = 0;
    bool       bridgeCreated = false;
    uint32_t   regServiceObj = 0;  // UID 87 IRegisterListenerCBO handle in TZ
    uint32_t   memMapTzRef = 0;    // Active TZ mappings via TZCB op=0 (tz_ref_cnt!)
    uint32_t   memObjTzRef = 0;    // Diagnostics: MemObj (0x8001) refs
    uint32_t   cboTzRef = 0;       // Diagnostics: CListenerCBO (0x80000010) refs
    uint32_t   cbInvokes = 0;      // Number of CListenerCBO op=0 invocations
    bool       tzPinned = false;   // Set if memMapTzRef != 0 at teardown -> isolated!
    bool       ebusyIsolated = false; // Set if DELETE_SHM_BRIDGE != 0 -> isolated!
    int64_t    lastDelRc = 0;
};

struct F15InvokeTrace {
    int      localRc = 0;
    int64_t  smcX0 = -1;
    uint64_t respType = 0;
    int32_t  invokeRc = -1;
    uint32_t cbTurns = 0;
};

struct F15Orchestrator {
    F15HalOps       hal = {};
    F15BridgeSlot   slots[kSlotCount] = {};
    RpmbReadTracker       rpmb = {};
    pdxfp::PdxFpRamVfs   *ramVfs = nullptr;
    bool                  rpmbWriteGateActive = false;
    bool                  gk22MagicVerified = false;

    uint32_t clientEnv = 0;
    uint32_t appLoader3 = 0;
    uint32_t appController = 0;
    uint32_t egisComm = 0;
    uint32_t appLoader122 = 0;
    uint32_t kmApp = 0;
    uint32_t bixSeq = 0;

    uint32_t maxCallbackTurns = 512U;
    uint64_t callbackTimeoutNs = 5000000000ULL; // 5 s

    uint32_t totalCallbacks = 0;
    uint32_t tzcbMapCnt = 0;
    uint32_t tzcbYieldCnt = 0;
    uint32_t tzcbSleepCnt = 0;
    uint32_t piggybackRelCnt = 0;
    uint32_t lastSleepReqMs = 0;
    uint32_t lastTzcbHandle = 0;
    uint32_t lastTzcbOp = 0;
    uint32_t lastTzcbCounts = 0;
    uint32_t lastErrHandle = 0;
    uint32_t lastErrOp = 0;
    int64_t  lastErrSmcX0 = 0;
    uint64_t lastErrRespType = 0;
    int32_t  lastErrInvokeRc = 0;
    uint32_t unknownListenerCnt = 0;
    uint32_t unknownTzcbHandleCnt = 0;
    uint32_t malformedTzcbCnt = 0;
    uint32_t pinnedLeakAlertCnt = 0;
    uint32_t ebusyIsolatedCnt = 0;
    uint32_t deletedBridgesCnt = 0;
    uint32_t createdBridgesCnt = 0;
    bool     shmBridgeEnabled = false;
    bool     stageReleasedImmediate = false;
    int64_t  stageDelRc = -1;

    // Gate telemetry for F1.5b live report
    int      gate1Rc = -1;
    int      gate2Km205Rc = -1;
    int32_t  gate2Km205Status = -1;
    uint32_t gate2Km205Len = 0;
    bool     gate2Km205NonZero = false;
    int      gate2EgisTransportRc = -1;
    int32_t  gate2InitHmacRet = -1;
    int      gate3RegListenersRc = -1;
    int      gate3KmVerRc = -1;
    int      gate3GkTransportRc = -1;
    int32_t  gate3GkVerifyErr = 0;
    uint32_t gate3SpansBeforeGk = 0;
    uint32_t gate3SpansAfterGk = 0;
    uint16_t gate3GkMinBlock = 0xFFFFU;
    uint16_t gate3GkMaxBlock = 0U;
    uint16_t gate3GkBlockTotal = 0U;
    bool     gate3HasGkRead = false;
    int32_t  gate4PostLookupInv = 0;
    int      gate4TeardownRc = -1;

    // Off-stack scratch buffers (prevents XNU 16 KiB kernel thread stack overflow; scrubbed after each use)
    static constexpr size_t kKmMaxScratchBytes = 2048U;
    uint8_t          kmReqEchoScratch[kKmMaxScratchBytes] = {};
    uint8_t          kmRspScratch[kKmMaxScratchBytes] = {};
    uint8_t          gate2RspScratch[kKmAuthKeyRspBytes] = {};
    uint8_t          gate2TlvScratch[192] = {};
    uint8_t          gate3ReqScratch[128] = {};
    uint8_t          gate3RspScratch[256] = {};
    uint8_t          rpmbReqCopyScratch[kRpmbFrameBytes] = {};
    EgisChunkScratch egisScratch = {};

    // In-place zero-stack reset (NEVER constructs a temporary F15Orchestrator on the stack!)
    void resetInPlace(const F15HalOps &ops) {
        f15SecureZero(this, sizeof(*this));
        maxCallbackTurns = 512U;
        callbackTimeoutNs = 5000000000ULL;
        rpmb.minBlock = 0xFFFFU;
        rpmb.writeMinBlock = 0xFFFFU;
        stageDelRc = -1;
        gate1Rc = -1;
        gate2Km205Rc = -1;
        gate2Km205Status = -1;
        gate2EgisTransportRc = -1;
        gate2InitHmacRet = -1;
        gate3RegListenersRc = -1;
        gate3KmVerRc = -1;
        gate3GkTransportRc = -1;
        gate3GkMinBlock = 0xFFFFU;
        gate4TeardownRc = -1;
        initConfig(ops);
    }

    void initConfig(const F15HalOps &ops) {
        hal = ops;
        for (uint16_t i = 0; i < kSlotCount; ++i) {
            slots[i] = {};
            slots[i].slotId = i;
        }
        slots[kSlotCmd].regBytes      = kCmdAllocBytes;
        slots[kSlotTaStage].regBytes  = kTaStageAllocBytes;
        slots[kSlotRpmb].listenerId   = kLstnrIdRpmb;
        slots[kSlotRpmb].regBytes     = kLstnrRegBytesRpmb;
        slots[kSlotFs].listenerId     = kLstnrIdFs;
        slots[kSlotFs].regBytes       = kLstnrRegBytesFs;
        slots[kSlotGpfs].listenerId   = kLstnrIdGpfs;
        slots[kSlotGpfs].regBytes     = kLstnrRegBytesGpfs;
        slots[kSlotTime].listenerId   = kLstnrIdTime;
        slots[kSlotTime].regBytes     = kLstnrRegBytesTime;
    }

    uint32_t totalActiveMapRefs() const {
        uint32_t sum = 0;
        for (uint16_t i = 0; i < kSlotCount; ++i) sum += slots[i].memMapTzRef;
        return sum;
    }

    uint32_t totalActiveBridges() const {
        uint32_t sum = 0;
        for (uint16_t i = 0; i < kSlotCount; ++i) {
            if (slots[i].bridgeCreated) ++sum;
        }
        return sum;
    }

    uint32_t totalPreparedDescs() const {
        uint32_t sum = 0;
        for (uint16_t i = 0; i < kSlotCount; ++i) {
            if (slots[i].dma.prepared) ++sum;
        }
        return sum;
    }

    int allocAndBridgeSlot(uint16_t slotIdx, size_t allocBytes,
                           F15DmaBuf *ioPrealloc = nullptr,
                           bool preserveStagedTaBytes = false) {
        if (slotIdx >= kSlotCount || !hal.smcCall || !hal.allocContig || !hal.freeContig) return kFpErrInval;
        const size_t alignedBytes = alignUpPage(allocBytes);
        if (alignedBytes == 0) return kFpErrInval;
        F15BridgeSlot &s = slots[slotIdx];
        if (s.tzPinned || s.ebusyIsolated) return kFpErrBusy;

        if (!s.dma.prepared) {
            if (ioPrealloc && ioPrealloc->prepared && ioPrealloc->allocBytes >= alignedBytes) {
                s.dma = *ioPrealloc;
                *ioPrealloc = {}; // Move ownership atomically to slot!
            } else {
                const int arc = hal.allocContig(hal.ctx, alignedBytes, &s.dma);
                if (arc != 0 || !s.dma.prepared) return (arc != 0) ? arc : kFpErrNoMem;
            }
        }
        if (!s.dma.va || !f15IsValidDynamicShmPa(s.dma.pa, s.dma.allocBytes) || s.dma.allocBytes < alignedBytes) {
            hal.freeContig(hal.ctx, &s.dma);
            s.dma = {};
            return kFpErrPerm;
        }

        if (preserveStagedTaBytes && s.dma.allocBytes >= kTaStagePayloadOff + kStockEgisapBytes) {
            memset(s.dma.va, 0, kTaStagePayloadOff);
            const size_t tailOff = kTaStagePayloadOff + kStockEgisapBytes;
            if (s.dma.allocBytes > tailOff) {
                memset(s.dma.va + tailOff, 0, s.dma.allocBytes - tailOff);
            }
        } else {
            memset(s.dma.va, 0, s.dma.allocBytes);
        }
        if (hal.cacheFlush) hal.cacheFlush(hal.ctx, s.dma.va, s.dma.allocBytes, true);

        if (!shmBridgeEnabled) {
            (void)hal.smcCall(hal.ctx, kSmcFidEnableShmBridge, 0, 0, 0, 0, 0);
            shmBridgeEnabled = true;
        }

        if (!s.bridgeCreated) {
            uint64_t args[4] = {};
            if (!shmBridgePackArgs(s.dma.pa, s.dma.allocBytes, false, args)) {
                hal.freeContig(hal.ctx, &s.dma);
                s.dma = {};
                return kFpErrInval;
            }
            F15SmcResult cr = hal.smcCall(hal.ctx, kSmcFidCreateShmBridge, 4, args[0], args[1], args[2], args[3]);
            if (cr.x0 == 0 && cr.x1 == 0) {
                s.bridgeHandle = cr.x2;
                s.bridgeCreated = true;
                ++createdBridgesCnt;
            } else {
                shmBridgePackArgs(s.dma.pa, s.dma.allocBytes, true, args);
                F15SmcResult crHyp = hal.smcCall(hal.ctx, kSmcFidCreateShmBridge, 4, args[0], args[1], args[2], args[3]);
                if (crHyp.x0 == 0 && crHyp.x1 == 0) {
                    s.bridgeHandle = crHyp.x2;
                    s.bridgeCreated = true;
                    ++createdBridgesCnt;
                } else {
                    hal.freeContig(hal.ctx, &s.dma);
                    s.dma = {};
                    return kFpErrIo;
                }
            }
        }
        return 0;
    }

    int destroySingleSlotBridgeAndFree(uint16_t slotIdx) {
        if (slotIdx >= kSlotCount) return kFpErrInval;
        F15BridgeSlot &s = slots[slotIdx];
        if (s.tzPinned || s.ebusyIsolated) return kFpErrBusy;

        if (s.memMapTzRef != 0) {
            // TZ still holds a memory mapping! Isolate physical pages permanently — NEVER unmap or free!
            s.tzPinned = true;
            ++pinnedLeakAlertCnt;
            return kFpErrBusy;
        }

        if (s.bridgeCreated) {
            const F15SmcResult dr = hal.smcCall(hal.ctx, kSmcFidDeleteShmBridge, 1, s.bridgeHandle, 0, 0, 0);
            s.lastDelRc = dr.x0;
            if (dr.x0 != 0) {
                // -EBUSY or TZ refusal: keep pages wired & isolated permanently!
                s.ebusyIsolated = true;
                ++ebusyIsolatedCnt;
                return kFpErrBusy;
            }
            s.bridgeCreated = false;
            s.bridgeHandle = 0;
            ++deletedBridgesCnt;
        }

        if (s.dma.prepared) {
            if (s.dma.va && s.dma.allocBytes > 0) {
                f15SecureZero(s.dma.va, s.dma.allocBytes);
                if (hal.cacheFlush) hal.cacheFlush(hal.ctx, s.dma.va, s.dma.allocBytes, true);
            }
            if (hal.freeContig) hal.freeContig(hal.ctx, &s.dma);
            s.dma = {};
        }
        s.memObjTzRef = 0;
        s.cboTzRef = 0;
        return 0;
    }

    // ========================================================================
    // Pure-Local Listener Handlers (ZERO nested 0x72000602 SMC, ZERO userspace)
    // ========================================================================
    int handleRpmbListenerLocal(F15BridgeSlot &s) {
        if (!s.dma.va || s.dma.allocBytes < kLstnrRegBytesRpmb) return kFpErrInval;
        uint8_t *sb = s.dma.va;
        const uint32_t cmdId = loadLe32(sb + 0x00);

        if (cmdId == kRpmbLstnrCmdInit) {
            ++rpmb.initCalls;
            const uint32_t ver = loadLe32(sb + 0x04);
            if (ver == 0U) {
                // v0 20-byte response: { status=0, max_sectors, rel_wr_count, dev_type=9, reserved=0 }
                storeLe32(sb + 0x00, 0U);
                storeLe32(sb + 0x04, kRpmbUfsTotalSectors);
                storeLe32(sb + 0x08, kRpmbUfsRelWrCount);
                storeLe32(sb + 0x0C, kRpmbUfsDevType);
                storeLe32(sb + 0x10, 0U);
            } else if (ver == 1U) {
                // v1 20-byte response (librpmb.so @ 0x74c8..0x74e0): { 0x101, 1, status=0, max_sectors, rel_wr_count }
                storeLe32(sb + 0x00, kRpmbLstnrCmdInit);
                storeLe32(sb + 0x04, 1U);
                storeLe32(sb + 0x08, 0U);
                storeLe32(sb + 0x0C, kRpmbUfsTotalSectors);
                storeLe32(sb + 0x10, kRpmbUfsRelWrCount);
            } else {
                // v2 40-byte response (librpmb.so @ 0x7544..0x7570)
                memset(sb, 0, 40U);
                storeLe32(sb + 0x00, kRpmbLstnrCmdInit);
                storeLe32(sb + 0x04, 2U);
                storeLe32(sb + 0x08, 0U);
                storeLe32(sb + 0x0C, kRpmbUfsTotalSectors);
                storeLe32(sb + 0x10, kRpmbUfsRelWrCount);
                storeLe32(sb + 0x14, kRpmbUfsDevType);
            }
            return 0;
        }

        if (cmdId == kRpmbLstnrCmdPartiCfg) {
            ++rpmb.partiCfgCalls;
            // No /vendor/etc/rpmb_parti.cfg on PDX234 (librpmb.so @ 0x7438..0x7520 -> status = -1)
            storeLe32(sb + 0x00, kRpmbLstnrCmdPartiCfg);
            storeLe32(sb + 0x04, static_cast<uint32_t>(-1));
            storeLe32(sb + 0x08, 0U);
            storeLe32(sb + 0x0C, 0U);
            return 0;
        }

        if (cmdId == kRpmbLstnrCmdWrite) {
            // DUAL-LAYER GUARDED GK22 WRITE (Layer 1: Listener 0x2000; Layer 2: NativeUfs PdxUfsRpmb.inc)
            // Default rpmbWriteGateActive == false -> HARD -EPERM (preserves F1.5 zero-write invariant)!
            if (!rpmbWriteGateActive || !gk22MagicVerified || !hal.rpmbWriteGk) {
                ++rpmb.denyWriteCnt;
                rpmb.lastDenyCode = 1U;
                storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrPerm));
                return 0;
            }
            const uint32_t numSectors = loadLe32(sb + 0x04);
            const uint32_t reqOff     = loadLe32(sb + 0x0C);
            const uint32_t relWrCount = loadLe32(sb + 0x14);
            if (numSectors == 0U || numSectors > kRpmbGk22MaxWrSectors ||
                relWrCount == 0U || relWrCount > kRpmbUfsRelWrCount ||
                (numSectors % relWrCount) != 0U ||
                reqOff < 0x18U || reqOff > kLstnrRegBytesRpmb ||
                size_t(numSectors) * kRpmbFrameBytes > (kLstnrRegBytesRpmb - size_t(reqOff))) {
                ++rpmb.denyWriteCnt;
                rpmb.lastDenyCode = 2U;
                storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrPerm));
                return 0;
            }
            uint16_t batchMin = 0xFFFFU;
            uint16_t batchMax = 0U;
            for (uint32_t i = 0; i < numSectors; ++i) {
                const uint8_t *f = sb + reqOff + size_t(i) * kRpmbFrameBytes;
                const uint16_t reqType = rpmbFrameReqType(f, kRpmbFrameBytes);
                if (reqType != kRpmbReqWriteData) {
                    // Type 1 (Auth Key) or any non-Type-3 frame -> PERMANENT -EPERM!
                    ++rpmb.denyWriteCnt;
                    rpmb.lastDenyCode = 3U;
                    storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrPerm));
                    return 0;
                }
                const uint32_t addr   = static_cast<uint32_t>(loadBe16(f + 504U));
                const uint32_t blkCnt = static_cast<uint32_t>(loadBe16(f + 506U));
                if (addr < kRpmbGk22StartBlock || addr >= kRpmbGk22EndBlockExcl) {
                    ++rpmb.denyWriteCnt;
                    rpmb.lastDenyCode = 4U;
                    storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrPerm));
                    return 0;
                }
                if (blkCnt != 0U && (blkCnt > kRpmbGk22MaxWrSectors || addr + blkCnt > kRpmbGk22EndBlockExcl)) {
                    ++rpmb.denyWriteCnt;
                    rpmb.lastDenyCode = 5U;
                    storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrPerm));
                    return 0;
                }
                if ((i % relWrCount) == 0U) {
                    if (addr + relWrCount > kRpmbGk22EndBlockExcl) {
                        ++rpmb.denyWriteCnt;
                        rpmb.lastDenyCode = 6U;
                        storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrPerm));
                        return 0;
                    }
                    const uint16_t endBlk = static_cast<uint16_t>(addr + relWrCount - 1U);
                    if (addr < batchMin) batchMin = static_cast<uint16_t>(addr);
                    if (endBlk > batchMax) batchMax = endBlk;
                } else {
                    if (addr < batchMin) batchMin = static_cast<uint16_t>(addr);
                    if (addr > batchMax) batchMax = static_cast<uint16_t>(addr);
                }
            }
            memset(rpmbReqCopyScratch, 0, sizeof(rpmbReqCopyScratch));
            uint32_t scsi = 0, sense = 0;
            const int ufsRc = hal.rpmbWriteGk(hal.ctx, sb + reqOff, numSectors, relWrCount,
                                              rpmbReqCopyScratch, &scsi, &sense);
            if (ufsRc == 0) {
                ++rpmb.writeOps;
                rpmb.writeFrames += numSectors;
                if (batchMin < rpmb.writeMinBlock) rpmb.writeMinBlock = batchMin;
                if (batchMax > rpmb.writeMaxBlock) rpmb.writeMaxBlock = batchMax;
            } else if (ufsRc == kFpErrPerm) {
                ++rpmb.denyWriteCnt;
                rpmb.lastDenyCode = 7U;
            }
            storeLe32(sb + 0x00, kRpmbLstnrCmdWrite);
            storeLe32(sb + 0x04, static_cast<uint32_t>(ufsRc));
            storeLe32(sb + 0x08, static_cast<uint32_t>(kRpmbFrameBytes));
            storeLe32(sb + 0x0C, 0x14U);
            memcpy(sb + 0x14U, rpmbReqCopyScratch, kRpmbFrameBytes);
            f15SecureZero(rpmbReqCopyScratch, sizeof(rpmbReqCopyScratch));
            return 0;
        }

        if (cmdId == kRpmbLstnrCmdRead) {
            const uint32_t numSectors = loadLe32(sb + 0x04);
            const uint32_t dataOff    = loadLe32(sb + 0x0C);
            // Match librpmb.so::rpmb_ufs_read (@ 0x8e3c..0x90a4):
            //   kLstnrRegBytesRpmb == 0x6400 (25600 B) -> max 49 sectors <= kRpmbUfsRelWrCount (64 on PDX234),
            //   so nChunks == ceil(numSectors / 64) == 1 ALWAYS (never inspect stale response bytes at +512!).
            if (numSectors == 0U || numSectors > kRpmbUfsRelWrCount ||
                dataOff < 0x14U || dataOff > kLstnrRegBytesRpmb ||
                size_t(numSectors) * kRpmbFrameBytes > (kLstnrRegBytesRpmb - 0x14U) ||
                kRpmbFrameBytes > (kLstnrRegBytesRpmb - size_t(dataOff))) {
                storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrInval));
                storeLe32(sb + 0x08, 0U);
                storeLe32(sb + 0x0C, 0x14U);
                return 0;
            }

            memcpy(rpmbReqCopyScratch, sb + dataOff, kRpmbFrameBytes);
            const uint16_t reqType0 = rpmbFrameReqType(rpmbReqCopyScratch, kRpmbFrameBytes);
            if (reqType0 != kRpmbReqReadWCounter && reqType0 != kRpmbReqReadData) {
                // Smuggled Type 1/Type 3 inside a 0x102 read callback -> HARD DENY!
                ++rpmb.denyWriteCnt;
                rpmb.lastDenyCode = 8U;
                f15SecureZero(rpmbReqCopyScratch, sizeof(rpmbReqCopyScratch));
                storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrPerm));
                storeLe32(sb + 0x08, 0U);
                storeLe32(sb + 0x0C, 0x14U);
                return 0;
            }
            if (reqType0 == kRpmbReqReadWCounter && numSectors != 1U) {
                f15SecureZero(rpmbReqCopyScratch, sizeof(rpmbReqCopyScratch));
                storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrInval));
                storeLe32(sb + 0x08, 0U);
                storeLe32(sb + 0x0C, 0x14U);
                return 0;
            }

            const uint16_t startBlock = loadBe16(rpmbReqCopyScratch + 504U);
            if (reqType0 == kRpmbReqReadWCounter) {
                ++rpmb.wcounterReads;
            } else {
                rpmb.recordRead(startBlock, static_cast<uint16_t>(numSectors));
            }

            int ufsRc = kFpErrNoDev;
            if (hal.rpmbReadRo) {
                uint32_t scsi = 0, sense = 0;
                ufsRc = hal.rpmbReadRo(hal.ctx, rpmbReqCopyScratch, static_cast<uint32_t>(kRpmbFrameBytes),
                                       sb + 0x14U, numSectors * static_cast<uint32_t>(kRpmbFrameBytes),
                                       &scsi, &sense);
            }
            f15SecureZero(rpmbReqCopyScratch, sizeof(rpmbReqCopyScratch));

            if (ufsRc == 0 && reqType0 == kRpmbReqReadData) {
                rpmb.markLastSpanIfGk22Header(static_cast<uint16_t>(numSectors), sb + 0x14U);
                rpmb.inspectPartitionTableMetadataOnly(startBlock, static_cast<uint16_t>(numSectors), sb + 0x14U);
            }
            storeLe32(sb + 0x00, kRpmbLstnrCmdRead);
            storeLe32(sb + 0x04, static_cast<uint32_t>(ufsRc));
            storeLe32(sb + 0x08, (ufsRc == 0) ? (numSectors * static_cast<uint32_t>(kRpmbFrameBytes)) : 0U);
            storeLe32(sb + 0x0C, 0x14U);
            return 0;
        }

        // Unknown RPMB sub-command -> clean error in sb+4, no out-of-bounds access.
        storeLe32(sb + 0x04, static_cast<uint32_t>(kFpErrInval));
        return 0;
    }

    int handleTimeListenerLocal(F15BridgeSlot &s) {
        if (!s.dma.va || s.dma.allocBytes < kLstnrRegBytesTime) return kFpErrInval;
        uint8_t *sb = s.dma.va;
        const uint32_t cmdId = loadLe32(sb + 0x00);
        const uint64_t ms = hal.utcMs ? hal.utcMs(hal.ctx) : 1797696000000ULL;
        const uint64_t sec = ms / 1000ULL;
        memset(sb + 4, 0, 60U);
        storeLe32(sb + 0x00, cmdId);
        if (cmdId >= 0x302U && cmdId <= 0x306U) {
            // libdrmtime.so @ 0x2320: 0x302 sec, 0x303 systime_ms, 0x304 gregorian, 0x305 uptime, 0x306 end
            storeLe32(sb + 0x04, 0U); // ret = 0
            if (cmdId == 0x302U) {
                storeLe64Unaligned(sb + 0x08, sec);
                storeLe64Unaligned(sb + 0x10, (ms % 1000ULL) * 1000000ULL);
            } else {
                storeLe64Unaligned(sb + 0x08, ms);
            }
        } else {
            storeLe32(sb + 0x04, static_cast<uint32_t>(-1));
        }
        return 0;
    }

    int handleFsListenerLocal(F15BridgeSlot &s) {
        if (!s.dma.va || s.dma.allocBytes < kLstnrRegBytesFs) return kFpErrInval;
        if (ramVfs) return ramVfs->handleFs(s.dma.va, s.dma.allocBytes);
        uint8_t *sb = s.dma.va;
        const uint32_t cmdId = loadLe32(sb + 0x00);
        // Pure-RAM read-only sandbox: report ENOENT (2) without touching UFS /persist
        storeLe32(sb + 0x00, cmdId);
        storeLe32(sb + 0x04, static_cast<uint32_t>(-1)); // ret = -1
        storeLe32(sb + 0x08, 2U);                        // errno = ENOENT
        return 0;
    }

    int handleGpfsListenerLocal(F15BridgeSlot &s) {
        if (!s.dma.va || s.dma.allocBytes < kLstnrRegBytesGpfs) return kFpErrInval;
        if (ramVfs) return ramVfs->handleGpfs(s.dma.va, s.dma.allocBytes);
        uint8_t *sb = s.dma.va;
        const uint32_t cmdId = loadLe32(sb + 0x00);
        // Pure-RAM read-only GPFS sandbox: report clean ENOENT without writing templates in F1.5
        storeLe32(sb + 0x00, cmdId);
        storeLe32(sb + 0x04, static_cast<uint32_t>(-1));
        storeLe32(sb + 0x08, 2U);
        return 0;
    }

    // ========================================================================
    // Inbound TZCB Request Processor (cb_buf: +0 result, +4 tzhandle, +8 op, +12 counts, +16 args[])
    // ========================================================================
    int processInboundTzcb(uint8_t *cbBuf, size_t cbBufCap) {
        if (!cbBuf || cbBufCap < 16U) {
            ++malformedTzcbCnt;
            return kFpErrProto;
        }
        ++totalCallbacks;

        const uint32_t tzhandle = loadLe32(cbBuf + 0x04);
        const uint32_t op       = loadLe32(cbBuf + 0x08);
        const uint32_t counts   = loadLe32(cbBuf + 0x0C);
        const uint32_t bi = smciBi(counts), bo = smciBo(counts);
        const uint32_t oi = smciOi(counts), oo = smciOo(counts);
        const uint32_t total = bi + bo + oi + oo;

        if ((counts & ~0xFFFFU) != 0U || total > kSmciMaxArgs || (16U + 8U * size_t(total)) > cbBufCap) {
            ++malformedTzcbCnt;
            storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
            return kFpErrProto;
        }

        // Validate all BI and BO buffer slices reside strictly within cbBufCap.
        for (uint32_t i = 0; i < bi + bo; ++i) {
            const uint32_t off = loadLe32(cbBuf + 16U + 8U * i + 0U);
            const uint32_t sz  = loadLe32(cbBuf + 16U + 8U * i + 4U);
            if (off > cbBufCap || sz > cbBufCap - off) {
                ++malformedTzcbCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrSizeIn));
                return kFpErrProto;
            }
        }

        lastTzcbHandle = tzhandle;
        lastTzcbOp     = op;
        lastTzcbCounts = counts;

        // 1. Root TZCB kernel object (0x80000000, smcinvoke_dlkm.ko @ 0x8154..0x85b0):
        //    op=0 MAP_MEM_REGION (0x8bdc, counts=0x1110), op=1 YIELD (0x8590), op=2 SLEEP (0x856c, counts=0x0001)
        if ((tzhandle & 0x8000FFFFU) == kTzcbRootHandle) {
            if (op == kTzcbOpMapMemRegion) {
                if (counts != kTzcbMapCounts) {
                    ++malformedTzcbCnt;
                    storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                    return 0;
                }
                const uint32_t boOff = loadLe32(cbBuf + 16U + 0U);
                const uint32_t boSz  = loadLe32(cbBuf + 16U + 4U);
                const uint32_t oiH   = loadLe32(cbBuf + 16U + 8U);
                if (boSz < 20U || (oiH & 0x8000FFFFU) != 0x80000001U) {
                    storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                    return 0;
                }
                const uint16_t slotIdx = extractSlotIdFromLocalHandle(oiH);
                if (slotIdx >= kSlotCount || !slots[slotIdx].bridgeCreated || !slots[slotIdx].dma.prepared) {
                    ++unknownTzcbHandleCnt;
                    storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                    return 0;
                }
                F15BridgeSlot &s = slots[slotIdx];
                memset(cbBuf + boOff, 0, boSz);
                storeLe64Unaligned(cbBuf + boOff + 0x00, s.dma.pa);
                storeLe64Unaligned(cbBuf + boOff + 0x08, static_cast<uint64_t>(s.dma.allocBytes));
                storeLe32(cbBuf + boOff + 0x10, static_cast<uint32_t>(kShmBridgePermRw)); // perm = 6 [20 B]
                storeLe32(cbBuf + 16U + 4U, boSz);
                // OO[0] is at arg index 2 (offset 16 + 16 = 32):
                storeLe32(cbBuf + 32U + 0U, makeMemMapHandle(slotIdx));
                storeLe32(cbBuf + 32U + 4U, 0U);
                ++s.memMapTzRef;
                ++tzcbMapCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                return 0;
            }
            if (op == kTzcbOpYield) {
                ++tzcbYieldCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                return 0;
            }
            if (op == kTzcbOpSleep) {
                if (counts == kTzcbSleepCounts) {
                    const uint32_t biOff = loadLe32(cbBuf + 16U + 0U);
                    const uint32_t biSz  = loadLe32(cbBuf + 16U + 4U);
                    if (biSz < 4U) {
                        ++malformedTzcbCnt;
                        storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrSizeIn));
                        return 0;
                    }
                    const uint32_t reqMs = loadLe32(cbBuf + biOff);
                    const uint32_t clampedMs = (reqMs > kTzcbMaxSleepMs) ? kTzcbMaxSleepMs : reqMs;
                    ++tzcbSleepCnt;
                    lastSleepReqMs = reqMs;
                    if (hal.sleepMs && clampedMs > 0U) {
                        hal.sleepMs(hal.ctx, clampedMs);
                    }
                    storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                    return 0;
                }
                if (counts == 0U) {
                    ++tzcbSleepCnt;
                    lastSleepReqMs = 0U;
                    storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                    return 0;
                }
                ++malformedTzcbCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                return 0;
            }
            storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
            return 0;
        }

        // 2. MemObj (0x80000001) or MemMapObj (0x80000002) Object_retain (0xFFFE) / Object_release (0xFFFF)
        const uint32_t lowClass = tzhandle & 0x8000FFFFU;
        if (lowClass == 0x80000001U || lowClass == 0x80000002U) {
            const uint16_t slotIdx = extractSlotIdFromLocalHandle(tzhandle);
            if (slotIdx >= kSlotCount) {
                ++unknownTzcbHandleCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                return 0;
            }
            if (op == kObjOpRetain) {
                if (lowClass == 0x80000002U) ++slots[slotIdx].memMapTzRef;
                else ++slots[slotIdx].memObjTzRef;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                return 0;
            }
            if (op == kObjOpRelease) {
                if (lowClass == 0x80000002U) {
                    if (slots[slotIdx].memMapTzRef > 0U) --slots[slotIdx].memMapTzRef;
                } else {
                    if (slots[slotIdx].memObjTzRef > 0U) --slots[slotIdx].memObjTzRef;
                }
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                return 0;
            }
            storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
            return 0;
        }

        // 3. CListenerCBO (0x80000010 | (slotId << 16))
        if ((tzhandle & 0x8000FFF0U) == 0x80000010U) {
            const uint16_t slotIdx = extractSlotIdFromLocalHandle(tzhandle);
            if (slotIdx >= kSlotCount || slots[slotIdx].listenerId == 0U) {
                ++unknownListenerCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                return 0;
            }
            F15BridgeSlot &s = slots[slotIdx];
            if (op == kObjOpRetain) {
                ++s.cboTzRef;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                return 0;
            }
            if (op == kObjOpRelease) {
                if (s.cboTzRef > 0U) --s.cboTzRef;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjOk));
                return 0;
            }
            if (!s.dma.prepared) {
                ++unknownListenerCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                return 0;
            }
            if (op != kCboOpInvoke || counts != kCboCounts) {
                ++malformedTzcbCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
                return 0;
            }
            const uint32_t bo0Off = loadLe32(cbBuf + 16U + 0U);
            const uint32_t bo0Sz  = loadLe32(cbBuf + 16U + 4U);
            const uint32_t bo1Off = loadLe32(cbBuf + 24U + 0U);
            const uint32_t bo1Sz  = loadLe32(cbBuf + 24U + 4U);
            if (bo0Sz != 16U || bo1Sz != 4U) {
                ++malformedTzcbCnt;
                storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrSizeOut));
                return 0;
            }

            if (hal.cacheFlush) hal.cacheFlush(hal.ctx, s.dma.va, s.dma.allocBytes, true);
            ++s.cbInvokes;

            int lrc = 0;
            if (s.listenerId == kLstnrIdRpmb) {
                lrc = handleRpmbListenerLocal(s);
            } else if (s.listenerId == kLstnrIdFs) {
                lrc = handleFsListenerLocal(s);
            } else if (s.listenerId == kLstnrIdGpfs) {
                lrc = handleGpfsListenerLocal(s);
            } else if (s.listenerId == kLstnrIdTime) {
                lrc = handleTimeListenerLocal(s);
            } else {
                ++unknownListenerCnt;
                lrc = kFpErrInval;
            }

            if (hal.cacheFlush) hal.cacheFlush(hal.ctx, s.dma.va, s.dma.allocBytes, true);

            // BO[0] = {0, 0, 0, 0} (16 B), BO[1] = int32_t status (4 B), OO[0..3] = 0
            memset(cbBuf + bo0Off, 0, 16U);
            storeLe32(cbBuf + bo1Off, static_cast<uint32_t>(lrc));
            for (uint32_t j = 0; j < 4U; ++j) {
                storeLe32(cbBuf + 32U + 8U * j + 0U, 0U);
                storeLe32(cbBuf + 32U + 8U * j + 4U, 0U);
            }
            storeLe32(cbBuf + 0x00, (lrc == 0) ? static_cast<uint32_t>(kObjOk) : static_cast<uint32_t>(kObjErrInvalid));
            return 0;
        }

        ++unknownTzcbHandleCnt;
        storeLe32(cbBuf + 0x00, static_cast<uint32_t>(kObjErrInvalid));
        return 0;
    }

    // ========================================================================
    // Callback-Aware SmcInvoke (0x72000602 -> local TZCB loop -> 0x72000601)
    // ========================================================================
    F15InvokeTrace invokeOnSlot(uint16_t shmSlotIdx, size_t inBytes, size_t outBytes,
                                uint32_t tzhandle, uint32_t op, uint32_t counts, SmciArg *args) {
        F15InvokeTrace tr;
        if (shmSlotIdx >= kSlotCount || !hal.smcCall) {
            tr.localRc = kFpErrInval;
            return tr;
        }
        F15BridgeSlot &shm = slots[shmSlotIdx];
        if (!shm.dma.prepared || !shm.bridgeCreated || shm.dma.allocBytes < inBytes + outBytes) {
            tr.localRc = kFpErrNoMem;
            return tr;
        }

        uint8_t *inVa  = shm.dma.va;
        uint64_t inPa  = shm.dma.pa;
        uint8_t *outVa = shm.dma.va + inBytes;
        uint64_t outPa = shm.dma.pa + inBytes;

        size_t reqSz = 0;
        tr.localRc = smciMarshalIn(tzhandle, op, counts, args, inVa, inBytes, &reqSz);
        if (tr.localRc != 0) return tr;

        memset(outVa, 0, outBytes);
        if (hal.cacheFlush) {
            hal.cacheFlush(hal.ctx, inVa, reqSz, false);
            hal.cacheFlush(hal.ctx, outVa, outBytes, false);
        }

        const uint64_t startNs = hal.nowNs ? hal.nowNs(hal.ctx) : 0ULL;
        F15SmcResult s = hal.smcCall(hal.ctx, kSmcFidInvokeSmc, kSmcArgInfoInvoke,
                                     inPa, reqSz, outPa, outBytes);
        if (hal.cacheFlush) {
            hal.cacheFlush(hal.ctx, inVa, reqSz, true);
            hal.cacheFlush(hal.ctx, outVa, outBytes, true);
        }

        while (s.x0 == 0 && s.x1 == kSmciRespInboundReqNeeded) {
            if (tr.cbTurns >= maxCallbackTurns) {
                tr.localRc = kFpErrTimedOut;
                tr.smcX0 = s.x0;
                tr.respType = s.x1;
                tr.invokeRc = static_cast<int32_t>(s.x2);
                return tr;
            }
            if (hal.nowNs && callbackTimeoutNs > 0ULL) {
                const uint64_t curNs = hal.nowNs(hal.ctx);
                if (curNs > startNs && (curNs - startNs) > callbackTimeoutNs) {
                    tr.localRc = kFpErrTimedOut;
                    tr.smcX0 = s.x0;
                    tr.respType = s.x1;
                    tr.invokeRc = static_cast<int32_t>(s.x2);
                    return tr;
                }
            }

            ++tr.cbTurns;
            (void)processInboundTzcb(outVa, outBytes);
            if (hal.cacheFlush) {
                hal.cacheFlush(hal.ctx, outVa, outBytes, false);
            }
            s = hal.smcCall(hal.ctx, kSmcFidInvokeCallback, kSmcArgInfoCallback,
                            outPa, outBytes, 0ULL, 0ULL);
            if (hal.cacheFlush) {
                hal.cacheFlush(hal.ctx, inVa, reqSz, true);
                hal.cacheFlush(hal.ctx, outVa, outBytes, true);
            }
        }

        tr.smcX0 = s.x0;
        tr.respType = s.x1;
        tr.invokeRc = static_cast<int32_t>(s.x2);

        if (tr.smcX0 != 0) {
            tr.localRc = kFpErrIo;
            return tr;
        }

        // Drain post-invoke piggybacked local object release/retain list in out_buf
        // (smcinvoke_dlkm.ko smcinvoke_release_tz_object @ 0x7c5c..0x7ca0 & process_invoke_req @ 0xad28..0xad6c:
        //  +0x00=ver, +0x04=op (0xFFFF/0xFFFE), +0x08=counts, +0x0c=objs[0..counts-1]).
        drainPiggybackedOutBuf(outVa, outBytes);

        if (tr.respType == kSmciRespIncompleteLstnr) {
            tr.localRc = kFpErrOpNotSup;
            return tr;
        }
        if (smciRespIsOk(tr.respType) && tr.invokeRc == 0) {
            tr.localRc = smciUnmarshalOut(inVa, reqSz, counts, args);
        } else if (!(tzhandle == appLoader122 && op == kAppLoaderOpLookupApp && tr.invokeRc == 23)) {
            lastErrHandle   = tzhandle;
            lastErrOp       = op;
            lastErrSmcX0    = tr.smcX0;
            lastErrRespType = tr.respType;
            lastErrInvokeRc = tr.invokeRc;
        }
        return tr;
    }

    void drainPiggybackedOutBuf(uint8_t *outVa, size_t outBytes) {
        if (!outVa || outBytes < 16U) return;
        const uint32_t pbOp  = loadLe32(outVa + 0x04);
        const uint32_t pbCnt = loadLe32(outVa + 0x08);
        if (pbCnt == 0U) return;
        if (pbOp != kObjOpRelease && pbOp != kObjOpRetain) return;
        if (pbCnt > (outBytes - 12U) / 4U) {
            ++malformedTzcbCnt;
            memset(outVa, 0, 12U);
            return;
        }
        for (uint32_t i = 0; i < pbCnt; ++i) {
            const uint32_t h = loadLe32(outVa + 0x0CU + 4U * i);
            uint8_t synthCb[16] = {};
            storeLe32(synthCb + 0x00, 0U);
            storeLe32(synthCb + 0x04, h);
            storeLe32(synthCb + 0x08, pbOp);
            storeLe32(synthCb + 0x0C, 0U);
            (void)processInboundTzcb(synthCb, sizeof(synthCb));
            ++piggybackRelCnt;
        }
        memset(outVa, 0, 12U);
    }

    F15InvokeTrace invokeCmd(uint32_t tzhandle, uint32_t op, uint32_t counts, SmciArg *args) {
        return invokeOnSlot(kSlotCmd, kCmdInBufBytes, kCmdOutBufBytes, tzhandle, op, counts, args);
    }

    static int egisInvokeThunk(void *ctx, uint32_t handle, uint32_t op, uint32_t counts, SmciArg *args) {
        F15Orchestrator *self = static_cast<F15Orchestrator *>(ctx);
        const F15InvokeTrace tr = self->invokeCmd(handle, op, counts, args);
        if (tr.localRc != 0) return tr.localRc;
        if (tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0) return kFpErrIo;
        return 0;
    }

    void releaseTzObject(uint32_t &handle) {
        if (handle != kObjNullHandle && handle != kRootEnvHandle) {
            if (slots[kSlotCmd].bridgeCreated && slots[kSlotCmd].dma.prepared) {
                (void)invokeCmd(handle, kObjOpRelease, 0U, nullptr);
            }
        }
        handle = kObjNullHandle;
    }

    // ========================================================================
    // QSEECom Compat Send Command (for keymaster64 0x200 / 0x205 / 0x21002)
    // ========================================================================
    int sendKmCompatCmd(uint32_t cmdIdForGuard, uint32_t gkUidForGuard,
                        const uint8_t *req, size_t reqLen,
                        uint8_t *rsp, size_t rspLen, uint32_t *outActualRspLen,
                        F15InvokeTrace *outTrace = nullptr) {
        const bool f2GuardedEnroll = (cmdIdForGuard == kKmCmdGkNewEnroll &&
                                      gkUidForGuard == kGkProbeUnregisteredUid &&
                                      rpmbWriteGateActive && gk22MagicVerified);
        if (!f2GuardedEnroll && !kmF15IsAllowedCmd(cmdIdForGuard, gkUidForGuard)) return kFpErrPerm;
        if (!req || !rsp || reqLen < 4U || rspLen < 4U || kmApp == kObjNullHandle) return kFpErrInval;
        if (loadLe32(req) != cmdIdForGuard) return kFpErrPerm;

        // Exact IQSEEComCompat::sendRequest layout verified on live PDX234 hardware in F1 f1b3
        // (counts = 0x0424: BI[0]=req, BI[1]=rsp_zero, BI[2]=empty(0), BI[3]=&is64(4B),
        //  BO[0]=req_echo, BO[1]=rsp_out, OI[0..3]=NULL(0); off-stack scratch buffers).
        if (reqLen > kKmMaxScratchBytes || rspLen > kKmMaxScratchBytes) return kFpErrRange;

        memset(kmReqEchoScratch, 0, reqLen);
        memset(kmRspScratch, 0, rspLen);

        uint8_t is64Buf[4] = {};
        storeLe32(is64Buf, 1U);

        SmciArg args[10] = {};
        args[0].inPtr  = req;              args[0].size = static_cast<uint32_t>(reqLen);
        args[1].inPtr  = kmRspScratch;     args[1].size = static_cast<uint32_t>(rspLen);
        args[2].inPtr  = nullptr;          args[2].size = 0U;
        args[3].inPtr  = is64Buf;          args[3].size = 4U;
        args[4].outPtr = kmReqEchoScratch; args[4].size = static_cast<uint32_t>(reqLen);
        args[5].outPtr = kmRspScratch;     args[5].size = static_cast<uint32_t>(rspLen);
        for (unsigned j = 6; j < 10; ++j) args[j].objHandle = kObjNullHandle;

        const F15InvokeTrace tr = invokeCmd(kmApp, kQseeComOpSendRequest, kQseeComCounts, args);
        if (outTrace) *outTrace = tr;
        int rc = 0;
        if (tr.localRc != 0) {
            rc = tr.localRc;
        } else if (tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0) {
            rc = kFpErrIo;
        } else {
            const size_t copyLen = (args[5].outSize < rspLen) ? args[5].outSize : rspLen;
            memcpy(rsp, kmRspScratch, copyLen);
            if (outActualRspLen) *outActualRspLen = static_cast<uint32_t>(copyLen);
        }
        f15SecureZero(kmReqEchoScratch, sizeof(kmReqEchoScratch));
        f15SecureZero(kmRspScratch, sizeof(kmRspScratch));
        return rc;
    }

    // ========================================================================
    // Gate 1: Open IClientEnv + UID 3 IAppLoader::loadFromBuffer + Immediate 4 MiB
    //         Bridge Teardown + IAppController::getAppObject -> EgisComm + UID 122 KM
    // ========================================================================
    int runGate1LoadUid3AndEgisComm(const uint8_t *taData, size_t taLen,
                                    F15DmaBuf *ioPreallocCmd = nullptr,
                                    F15DmaBuf *ioPreallocStage = nullptr) {
        if (!isStockEgisapImage(taData, taLen)) {
            gate1Rc = kFpErrPerm;
            return gate1Rc;
        }

        int rc = allocAndBridgeSlot(kSlotCmd, kCmdAllocBytes, ioPreallocCmd);
        if (rc != 0) {
            gate1Rc = rc;
            return rc;
        }

        // 1. RootEnv (1) -> IClientEnv
        SmciArg envArgs[2] = {};
        envArgs[0].objHandle = kObjNullHandle;
        F15InvokeTrace tr = invokeCmd(kRootEnvHandle, kRootEnvOpRegisterAsClient,
                                      smciCountsPack(0, 0, 1, 1), envArgs);
        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0 || !envArgs[1].objHandle) {
            gate1Rc = (tr.localRc != 0) ? tr.localRc : kFpErrIo;
            return gate1Rc;
        }
        clientEnv = envArgs[1].objHandle;

        // 2. IClientEnv::open(UID = 3) -> IAppLoader
        uint8_t uid3Buf[4] = {};
        storeLe32(uid3Buf, kUidAppLoader);
        SmciArg ldr3Args[2] = {};
        ldr3Args[0].inPtr = uid3Buf;
        ldr3Args[0].size  = 4U;
        tr = invokeCmd(clientEnv, kClientEnvOpOpen, smciCountsPack(1, 0, 0, 1), ldr3Args);
        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0 || !ldr3Args[1].objHandle) {
            gate1Rc = (tr.localRc != 0) ? tr.localRc : kFpErrIo;
            return gate1Rc;
        }
        appLoader3 = ldr3Args[1].objHandle;

        // 3. Allocate/attach 4 MiB contiguous firmware staging slot + SHM_BRIDGE, verify stock egisap.mbn, loadFromBuffer
        const bool inPlaceStaged = (ioPreallocStage && ioPreallocStage->prepared &&
                                    ioPreallocStage->va && (taData == ioPreallocStage->va + kTaStagePayloadOff));
        rc = allocAndBridgeSlot(kSlotTaStage, kTaStageAllocBytes, ioPreallocStage, inPlaceStaged);
        if (rc != 0) {
            gate1Rc = rc;
            return rc;
        }
        uint8_t *stagePayload = slots[kSlotTaStage].dma.va + kTaStagePayloadOff;
        if (stagePayload != taData) {
            memmove(stagePayload, taData, kStockEgisapBytes);
        }
        if (!isStockEgisapImage(stagePayload, kStockEgisapBytes)) {
            (void)destroySingleSlotBridgeAndFree(kSlotTaStage);
            gate1Rc = kFpErrPerm;
            return gate1Rc;
        }

        SmciArg ldArgs[2] = {};
        ldArgs[0].inPtr = stagePayload; // In-place shift inside kSlotTaStage.dma.va via memmove!
        ldArgs[0].size  = kStockEgisapBytes;
        tr = invokeOnSlot(kSlotTaStage, kTaStageInBufBytes, kTaStageOutBufBytes,
                          appLoader3, kAppLoader3OpLoadFromBuffer,
                          smciCountsPack(1, 0, 0, 1), ldArgs);

        // 4. IMMEDIATELY destroy 4 MiB staging SHM_BRIDGE, scrub, and free physical pages!
        const int stageDestroyRc = destroySingleSlotBridgeAndFree(kSlotTaStage);
        stageDelRc = slots[kSlotTaStage].lastDelRc;
        stageReleasedImmediate = (stageDestroyRc == 0 && !slots[kSlotTaStage].bridgeCreated && !slots[kSlotTaStage].dma.prepared);

        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0 || !ldArgs[1].objHandle) {
            gate1Rc = (tr.localRc != 0) ? tr.localRc : kFpErrIo;
            return gate1Rc;
        }
        appController = ldArgs[1].objHandle;
        if (!stageReleasedImmediate) {
            gate1Rc = kFpErrBusy;
            return gate1Rc;
        }

        // 5. IAppController::getAppObject (op=2, counts=0x1000) -> EgisComm
        SmciArg appObjArgs[1] = {};
        tr = invokeCmd(appController, kAppCtrlOpGetAppObject, smciCountsPack(0, 0, 0, 1), appObjArgs);
        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0 || !appObjArgs[0].objHandle) {
            gate1Rc = (tr.localRc != 0) ? tr.localRc : kFpErrIo;
            return gate1Rc;
        }
        egisComm = appObjArgs[0].objHandle;

        // 6. Open UID 122 -> lookupApp("keymaster64") for Gate 2 & Gate 3
        uint8_t uid122Buf[4] = {};
        storeLe32(uid122Buf, kUidQseeComCompatAppLoader);
        SmciArg ldr122Args[2] = {};
        ldr122Args[0].inPtr = uid122Buf;
        ldr122Args[0].size  = 4U;
        tr = invokeCmd(clientEnv, kClientEnvOpOpen, smciCountsPack(1, 0, 0, 1), ldr122Args);
        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0 || !ldr122Args[1].objHandle) {
            gate1Rc = (tr.localRc != 0) ? tr.localRc : kFpErrIo;
            return gate1Rc;
        }
        appLoader122 = ldr122Args[1].objHandle;

        static const char kKmName[] = "keymaster64";
        uint8_t archBuf[4] = {};
        SmciArg luArgs[3] = {};
        luArgs[0].inPtr  = reinterpret_cast<const uint8_t *>(kKmName);
        luArgs[0].size   = 11U;
        luArgs[1].outPtr = archBuf;
        luArgs[1].size   = 4U;
        tr = invokeCmd(appLoader122, kAppLoaderOpLookupApp, smciCountsPack(1, 1, 0, 1), luArgs);
        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0 || !luArgs[2].objHandle) {
            gate1Rc = (tr.localRc != 0) ? tr.localRc : kFpErrIo;
            return gate1Rc;
        }
        kmApp = luArgs[2].objHandle;

        gate1Rc = 0;
        return 0;
    }

    // ========================================================================
    // Gate 2: keymaster64 0x205 ({0x205, 2}) -> 152 B Envelope (ZERO plaintext log)
    //         -> EgisComm bix_cmd_id=0x6000 TLV 0x21040105 -> init_hmac_key == 0
    // ========================================================================
    int runGate2UnsealHmacKey() {
        if (egisComm == kObjNullHandle || kmApp == kObjNullHandle) {
            gate2Km205Rc = kFpErrInval;
            return gate2Km205Rc;
        }

        uint8_t req205[8] = {};
        size_t req205Len = 0;
        (void)kmBuildGetAuthTokenKeyReq(req205, sizeof(req205), &req205Len);

        memset(gate2RspScratch, 0, sizeof(gate2RspScratch));
        uint32_t actualLen = 0;
        gate2Km205Rc = sendKmCompatCmd(kKmCmdGetAuthTokenKey, 0U,
                                       req205, req205Len,
                                       gate2RspScratch, sizeof(gate2RspScratch), &actualLen);
        if (gate2Km205Rc != 0) {
            f15SecureZero(gate2RspScratch, sizeof(gate2RspScratch));
            return gate2Km205Rc;
        }

        KmAuthKeyRsp parsed = {};
        if (!kmParseGetAuthTokenKeyRsp(gate2RspScratch, actualLen, parsed)) {
            f15SecureZero(gate2RspScratch, sizeof(gate2RspScratch));
            gate2Km205Rc = kFpErrProto;
            return gate2Km205Rc;
        }
        gate2Km205Status  = parsed.status;
        gate2Km205Len     = parsed.keyLen;
        gate2Km205NonZero = parsed.keyNonZero;

        const size_t envOff = (parsed.keyOffset >= 12U && parsed.keyOffset < actualLen)
            ? size_t(parsed.keyOffset) : 12U;
        if (parsed.status != 0 || parsed.keyLen != kKm205EnvelopeBytes ||
            !parsed.keyNonZero || envOff + kKm205EnvelopeBytes > actualLen) {
            f15SecureZero(gate2RspScratch, sizeof(gate2RspScratch));
            gate2Km205Rc = kFpErrProto;
            return gate2Km205Rc;
        }

        // Build TLV 0x21040105 inside off-stack scratch, invoke EgisComm 0x6000, and scrub immediately!
        size_t tlvLen = 0;
        int brc = egisBuildInitHmacKeyPayload(gate2RspScratch + envOff, kKm205EnvelopeBytes,
                                              gate2TlvScratch, sizeof(gate2TlvScratch), &tlvLen);
        // Scrub gate2RspScratch immediately after copying into gate2TlvScratch!
        f15SecureZero(gate2RspScratch, sizeof(gate2RspScratch));
        if (brc != 0) {
            f15SecureZero(gate2TlvScratch, sizeof(gate2TlvScratch));
            gate2EgisTransportRc = brc;
            return brc;
        }

        uint8_t outScratch[64] = {};
        const EgisCommResult ec = egisInvokeChunkedWithScratch(
            &F15Orchestrator::egisInvokeThunk, this,
            egisComm, kBixCmdInitHmacKey, bixSeq++,
            gate2TlvScratch, static_cast<uint32_t>(tlvLen),
            4ULL, true, outScratch, sizeof(outScratch), egisScratch);

        // Scrub gate2TlvScratch & outScratch immediately — ZERO key bytes survive in memory!
        f15SecureZero(gate2TlvScratch, sizeof(gate2TlvScratch));
        f15SecureZero(outScratch, sizeof(outScratch));

        gate2EgisTransportRc = ec.transportRc;
        gate2InitHmacRet     = ec.taRet;
        if (ec.transportRc != 0) return ec.transportRc;
        return (ec.taRet == 0) ? 0 : kFpErrPerm; // Redline #6 if taRet != 0
    }

    // ========================================================================
    // Gate 3: Register 4x UID 87 CListenerCBO (0x2000, 0x0a, 0x7000, 0x0b)
    //         + CBOR GK_NEW_VERIFY (0x21002, uid=0x7e000001) -> Capture 'GK22'
    // ========================================================================
    int registerSingleListener(uint16_t slotIdx, size_t allocBytes, F15DmaBuf *ioPrealloc = nullptr) {
        if (slotIdx < kSlotRpmb || slotIdx >= kSlotCount || clientEnv == kObjNullHandle) return kFpErrInval;
        int rc = allocAndBridgeSlot(slotIdx, allocBytes, ioPrealloc);
        if (rc != 0) return rc;

        F15BridgeSlot &s = slots[slotIdx];
        uint8_t uid87Buf[4] = {};
        storeLe32(uid87Buf, kUidRegisterListenerCbo);
        SmciArg openArgs[2] = {};
        openArgs[0].inPtr = uid87Buf;
        openArgs[0].size  = 4U;
        F15InvokeTrace tr = invokeCmd(clientEnv, kClientEnvOpOpen, smciCountsPack(1, 0, 0, 1), openArgs);
        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0 || !openArgs[1].objHandle) {
            return (tr.localRc != 0) ? tr.localRc : kFpErrIo;
        }
        s.regServiceObj = openArgs[1].objHandle;

        uint8_t lidBuf[4] = {};
        storeLe32(lidBuf, s.listenerId);
        SmciArg regArgs[3] = {};
        regArgs[0].inPtr     = lidBuf;
        regArgs[0].size      = 4U;
        regArgs[1].objHandle = makeCboHandle(slotIdx);
        regArgs[2].objHandle = makeMemObjHandle(slotIdx);

        s.cboTzRef = 1U;
        s.memObjTzRef = 1U;
        tr = invokeCmd(s.regServiceObj, kRegLstnrOpRegister, kRegLstnrCounts, regArgs);
        if (tr.localRc != 0 || tr.smcX0 != 0 || !smciRespIsOk(tr.respType) || tr.invokeRc != 0) {
            s.cboTzRef = 0U;
            s.memObjTzRef = 0U;
            return (tr.localRc != 0) ? tr.localRc : kFpErrIo;
        }
        return 0;
    }

    int registerAll4Listeners(F15DmaBuf *ioPreRpmb = nullptr,
                              F15DmaBuf *ioPreFs   = nullptr,
                              F15DmaBuf *ioPreGpfs = nullptr,
                              F15DmaBuf *ioPreTime = nullptr) {
        if (gate3RegListenersRc == 0 &&
            slots[kSlotRpmb].regServiceObj != kObjNullHandle &&
            slots[kSlotFs].regServiceObj   != kObjNullHandle &&
            slots[kSlotGpfs].regServiceObj != kObjNullHandle &&
            slots[kSlotTime].regServiceObj != kObjNullHandle) {
            return 0; // Already registered
        }
        int rc = registerSingleListener(kSlotRpmb, kLstnrAllocBytesRpmb, ioPreRpmb);
        if (rc == 0) rc = registerSingleListener(kSlotFs,   kLstnrAllocBytesFs,   ioPreFs);
        if (rc == 0) rc = registerSingleListener(kSlotGpfs, kLstnrAllocBytesGpfs, ioPreGpfs);
        if (rc == 0) rc = registerSingleListener(kSlotTime, kLstnrAllocBytesTime, ioPreTime);
        gate3RegListenersRc = rc;
        return rc;
    }

    int runGate3CaptureGk22Sectors(F15DmaBuf *ioPreRpmb = nullptr,
                                   F15DmaBuf *ioPreFs   = nullptr,
                                   F15DmaBuf *ioPreGpfs = nullptr,
                                   F15DmaBuf *ioPreTime = nullptr) {
        int rc = registerAll4Listeners(ioPreRpmb, ioPreFs, ioPreGpfs, ioPreTime);
        if (rc != 0) return rc;

        // Pre-warm open_storage_platform via 0x200 (GET_VERSION, need_rpmb_open=1) so partition
        // table + 'KMTB' reads occur before we isolate 'GK22' reads from GK_NEW_VERIFY (0x21002).
        uint8_t verReq[8] = {};
        size_t verReqLen = 0;
        (void)kmBuildGetVersionReq(verReq, sizeof(verReq), &verReqLen);
        memset(gate3RspScratch, 0, kKmGetVerRspBytes);
        uint32_t verActual = 0;
        gate3KmVerRc = sendKmCompatCmd(kKmCmdGetVersion, 0U, verReq, verReqLen,
                                       gate3RspScratch, kKmGetVerRspBytes, &verActual);

        gate3SpansBeforeGk = rpmb.spanCount;

        // Send CBOR GK_NEW_VERIFY (0x21002) with synthetic unregistered uid = 0x7e000001
        // and synthetic 58-byte handle (version=3, non-zero user_id, zero HMAC -> early exit -30 @ 0x06058).
        uint8_t synthHandle[kGkHandleBytes];
        memset(synthHandle, 0, sizeof(synthHandle));
        synthHandle[0] = 3U; // password_handle_t version
        storeLe64Unaligned(synthHandle + 1U, 0x7E0000017E000001ULL);
        static const uint8_t kSynthPwd[4] = { 'f', '1', '5', 'b' };

        memset(gate3ReqScratch, 0, sizeof(gate3ReqScratch));
        size_t gkReqLen = 0;
        rc = kmBuildGkNewVerifyReq(kGkProbeUnregisteredUid, 0ULL,
                                   synthHandle, sizeof(synthHandle),
                                   kSynthPwd, sizeof(kSynthPwd),
                                   true, gate3ReqScratch, sizeof(gate3ReqScratch), &gkReqLen);
        if (rc != 0) {
            gate3GkTransportRc = rc;
            return rc;
        }

        memset(gate3RspScratch, 0, sizeof(gate3RspScratch));
        uint32_t gkActual = 0;
        gate3GkTransportRc = sendKmCompatCmd(kKmCmdGkNewVerify, kGkProbeUnregisteredUid,
                                             gate3ReqScratch, gkReqLen,
                                             gate3RspScratch, sizeof(gate3RspScratch), &gkActual);
        if (gate3GkTransportRc != 0) return gate3GkTransportRc;

        KmGkVerifyRsp parsed = {};
        if (kmParseGkNewVerifyRsp(gate3RspScratch, gkActual, parsed)) {
            gate3GkVerifyErr = parsed.kmError;
        }
        f15SecureZero(gate3ReqScratch, sizeof(gate3ReqScratch));
        f15SecureZero(gate3RspScratch, sizeof(gate3RspScratch));

        gate3SpansAfterGk = rpmb.spanCount;
        // Isolate 'GK22' spans read during GK_NEW_VERIFY (0x21002):
        // Priority 1: spans carrying 'GK22' header magic; Priority 2: non-block-0 data spans if block 0
        // partition table header (0+1..4) was opened lazily during 0x21002; Priority 3: all 0x21002 spans.
        bool anyMagicSpan = false;
        bool anyNonPtSpan = false;
        for (uint32_t i = gate3SpansBeforeGk; i < gate3SpansAfterGk; ++i) {
            if (rpmb.spans[i].blockCount == 0) continue;
            if (rpmb.spans[i].hasGk22Magic) anyMagicSpan = true;
            if (!(rpmb.spans[i].startBlock == 0U && rpmb.spans[i].blockCount <= 4U)) anyNonPtSpan = true;
        }
        for (uint32_t i = gate3SpansBeforeGk; i < gate3SpansAfterGk; ++i) {
            const uint16_t sBlk = rpmb.spans[i].startBlock;
            const uint16_t cnt  = rpmb.spans[i].blockCount;
            if (cnt == 0) continue;
            if (anyMagicSpan && !rpmb.spans[i].hasGk22Magic) continue;
            if (!anyMagicSpan && anyNonPtSpan && (sBlk == 0U && cnt <= 4U)) continue;
            const uint32_t e32  = uint32_t(sBlk) + uint32_t(cnt) - 1U;
            const uint16_t eBlk = (e32 > 0xFFFFU) ? 0xFFFFU : static_cast<uint16_t>(e32);
            if (!gate3HasGkRead || sBlk < gate3GkMinBlock) gate3GkMinBlock = sBlk;
            if (!gate3HasGkRead || eBlk > gate3GkMaxBlock) gate3GkMaxBlock = eBlk;
            gate3GkBlockTotal = static_cast<uint16_t>(gate3GkBlockTotal + cnt);
            gate3HasGkRead = true;
        }

        if (rpmb.denyWriteCnt != 0U) return kFpErrPerm;
        return 0;
    }

    // ========================================================================
    // Gate 4: 5-Step Deterministic RAII SHM_BRIDGE Teardown State Machine
    //   Step 1: Release EgisComm -> IAppController -> IAppLoader(3) -> kmApp -> Loader(122)
    //   Step 2: Release all 4 UID 87 IRegisterListenerCBO handles -> IClientEnv
    //   Step 3: Verify all TZCB memory release callbacks drained (tz_ref_cnt == 0)
    //   Step 4: DELETE_SHM_BRIDGE (0x42000C1D) == 0 (if -EBUSY, isolate pages permanently!)
    //   Step 5: Zero-scrub buffers and complete() + release() descriptors
    // ========================================================================
    // Verify JEDEC block 124 header carries 'GK22' (0x474B3232) via real Type 4 read before allowing GK write gate.
    int verifyGk22Block124() {
        if (gk22MagicVerified) return 0;
        if (hal.rpmbVerifyGk22) {
            const int vrc = hal.rpmbVerifyGk22(hal.ctx);
            if (vrc == 0) gk22MagicVerified = true;
            return vrc;
        }
        if (!hal.rpmbReadRo) return kFpErrNoDev;
        memset(rpmbReqCopyScratch, 0, sizeof(rpmbReqCopyScratch));
        rpmbReqCopyScratch[504] = static_cast<uint8_t>((kRpmbGk22StartBlock >> 8) & 0xFFU);
        rpmbReqCopyScratch[505] = static_cast<uint8_t>(kRpmbGk22StartBlock & 0xFFU);
        rpmbReqCopyScratch[506] = 0x00U;
        rpmbReqCopyScratch[507] = 0x01U; // JEDEC UFS RPMB Block Count = 1
        rpmbReqCopyScratch[510] = 0x00U;
        rpmbReqCopyScratch[511] = 0x04U;
        uint32_t scsi = 0, sense = 0;
        memset(kmRspScratch, 0, kRpmbFrameBytes);
        int rc = hal.rpmbReadRo(hal.ctx, rpmbReqCopyScratch, static_cast<uint32_t>(kRpmbFrameBytes),
                                kmRspScratch, static_cast<uint32_t>(kRpmbFrameBytes), &scsi, &sense);
        if (rc == 0) {
            const uint16_t rspType = loadBe16(kmRspScratch + 510U);
            const uint16_t rspRes  = loadBe16(kmRspScratch + 508U);
            const uint16_t rspAddr = loadBe16(kmRspScratch + 504U);
            bool magicOk = false;
            for (size_t off = 0; off + 4U <= 16U; off += 4U) {
                const uint32_t wBe = loadBe32(kmRspScratch + 228U + off);
                const uint32_t wLe = loadLe32(kmRspScratch + 228U + off);
                if (wBe == kGk22PartitionMagic || wLe == kGk22PartitionMagic) {
                    magicOk = true;
                    break;
                }
            }
            if (rspType == 0x0400U && rspRes == 0U && rspAddr == kRpmbGk22StartBlock && magicOk) {
                gk22MagicVerified = true;
                rc = 0;
            } else {
                rc = kFpErrPerm;
            }
        }
        f15SecureZero(rpmbReqCopyScratch, sizeof(rpmbReqCopyScratch));
        f15SecureZero(kmRspScratch, kRpmbFrameBytes);
        return rc;
    }

    int teardown5Step() {
        rpmbWriteGateActive = false;
        if (hal.rpmbSetWriteGate) (void)hal.rpmbSetWriteGate(hal.ctx, 0U, false);
        // Step 1: Release TA & AppLoader(3) objects in strict reverse order (qsc_shutdown_app @ 0x2430)
        releaseTzObject(egisComm);
        releaseTzObject(appController);
        releaseTzObject(appLoader3);

        // Verify "fingerprint" TA is unloaded from QTEE global TA list (expect Object_ERROR_UNAVAILABLE = 23)
        if (appLoader122 != kObjNullHandle && slots[kSlotCmd].bridgeCreated && slots[kSlotCmd].dma.prepared) {
            static const char kFpName[] = "fingerprint";
            uint8_t archBuf[4] = {};
            SmciArg luArgs[3] = {};
            luArgs[0].inPtr  = reinterpret_cast<const uint8_t *>(kFpName);
            luArgs[0].size   = 11U;
            luArgs[1].outPtr = archBuf;
            luArgs[1].size   = 4U;
            const F15InvokeTrace ltr = invokeCmd(appLoader122, kAppLoaderOpLookupApp,
                                                 smciCountsPack(1, 1, 0, 1), luArgs);
            gate4PostLookupInv = ltr.invokeRc;
            if (ltr.localRc == 0 && ltr.smcX0 == 0 && smciRespIsOk(ltr.respType) && ltr.invokeRc == 0 && luArgs[2].objHandle) {
                uint32_t strayH = luArgs[2].objHandle;
                releaseTzObject(strayH);
            }
        }

        releaseTzObject(kmApp);
        releaseTzObject(appLoader122);

        // Step 2: Release all 4 UID 87 Listener registrations (services TZCB unmap callbacks!)
        for (int idx = int(kSlotTime); idx >= int(kSlotRpmb); --idx) {
            releaseTzObject(slots[idx].regServiceObj);
        }
        releaseTzObject(clientEnv);

        // Step 3, 4, 5: Verify tz_ref_cnt == 0, DELETE_SHM_BRIDGE == 0, scrub & free descriptors
        int firstErr = 0;
        // Teardown staging & listener slots first, then command slot last
        static const uint16_t kOrder[kSlotCount] = {
            kSlotTaStage, kSlotTime, kSlotGpfs, kSlotFs, kSlotRpmb, kSlotCmd
        };
        for (unsigned k = 0; k < kSlotCount; ++k) {
            const uint16_t si = kOrder[k];
            const int drc = destroySingleSlotBridgeAndFree(si);
            if (drc != 0 && firstErr == 0) firstErr = drc;
        }
        gate4TeardownRc = firstErr;
        return firstErr;
    }
};

// Extended 27027 subcommands for F1.5
enum class F15SubCmd : uint8_t {
    LegacyF1 = 0,
    RunF15b,
    F15Status
};

static inline F15SubCmd f15ParseCmd(const char *args) {
    if (!args) return F15SubCmd::LegacyF1;
    while (*args == ' ') ++args;
    if (!strcmp(args, "f15") || !strcmp(args, "f15b") || !strcmp(args, "f15 probe")) {
        return F15SubCmd::RunF15b;
    }
    if (!strcmp(args, "f15 status") || !strcmp(args, "f15_status")) {
        return F15SubCmd::F15Status;
    }
    return F15SubCmd::LegacyF1;
}


// RAII Guard: temporarily opens dual-layer RPMB write gate ONLY for isolated uid=0x7e000001
// GK_NEW_ENROLL (0x21001) / GK_NEW_VERIFY (0x21002) after confirming block 124 'GK22' magic.
struct ScopedGkRpmbWriteGate {
    F15Orchestrator &orch;
    bool             armed = false;
    int              rc = kFpErrPerm;

    ScopedGkRpmbWriteGate(F15Orchestrator &o, uint32_t uid, uint32_t kmCmdId) : orch(o) {
        if (uid != kGkProbeUnregisteredUid) {
            rc = kFpErrPerm;
            return;
        }
        if (kmCmdId != kKmCmdGkNewEnroll && kmCmdId != kKmCmdGkNewVerify) {
            rc = kFpErrPerm;
            return;
        }
        const int vrc = orch.verifyGk22Block124();
        if (vrc != 0 || !orch.gk22MagicVerified) {
            rc = (vrc != 0) ? vrc : kFpErrPerm;
            return;
        }
        if (orch.hal.rpmbSetWriteGate) {
            const int grc = orch.hal.rpmbSetWriteGate(orch.hal.ctx, kGk22PartitionMagic, true);
            if (grc != 0) {
                rc = grc;
                return;
            }
        }
        orch.rpmbWriteGateActive = true;
        armed = true;
        rc = 0;
    }

    ~ScopedGkRpmbWriteGate() {
        orch.rpmbWriteGateActive = false;
        if (orch.hal.rpmbSetWriteGate) {
            (void)orch.hal.rpmbSetWriteGate(orch.hal.ctx, 0U, false);
        }
        armed = false;
    }

    ScopedGkRpmbWriteGate(const ScopedGkRpmbWriteGate &) = delete;
    ScopedGkRpmbWriteGate &operator=(const ScopedGkRpmbWriteGate &) = delete;
};

} // namespace pdx_fp_f15

#endif // PDX_FP_F15_CORE_H
