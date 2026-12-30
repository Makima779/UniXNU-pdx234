// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 Fingerprint F1 Zero-Write Go/No-Go Probe Core (pure C++, host-testable & kernel-shared).
#ifndef PDX_FP_F1_CORE_H
#define PDX_FP_F1_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace pdx_fp_f1 {

// ============================================================================
// 1. GPIO 40 IRQ Storm Protection (100 ms window, >100 IRQs -> auto-mask)
// ============================================================================
static constexpr uint64_t kStormWindowNs = 100000000ULL;
static constexpr uint32_t kStormLimit = 100U;

struct IrqStormState {
    uint64_t windowStartNs = 0;
    uint32_t windowCount = 0;
    uint32_t totalIrqs = 0;
    uint32_t stormEvents = 0;
    bool maskedStorm = false;

    void reset() {
        windowStartNs = 0;
        windowCount = 0;
        totalIrqs = 0;
        stormEvents = 0;
        maskedStorm = false;
    }

    void clearStorm() {
        windowStartNs = 0;
        windowCount = 0;
        maskedStorm = false;
    }

    // Returns true if this IRQ exceeded kStormLimit within kStormWindowNs and caller MUST mask GPIO40 IRQ.
    bool onIrq(uint64_t nowNs) {
        ++totalIrqs;
        if (maskedStorm) return true;
        if (windowStartNs == 0 || nowNs < windowStartNs || (nowNs - windowStartNs) >= kStormWindowNs) {
            windowStartNs = nowNs;
            windowCount = 1;
            return false;
        }
        ++windowCount;
        if (windowCount > kStormLimit) {
            maskedStorm = true;
            ++stormEvents;
            return true;
        }
        return false;
    }
};

// ============================================================================
// 2. UFS RPMB Strict Read-Only Guard, Frame Codec & Descriptor Parser
// ============================================================================
static constexpr uint8_t  kUfsWlunRpmb          = 0xC4U;
static constexpr uint8_t  kUfsQueryOpReadDesc   = 0x01U;
static constexpr uint8_t  kUfsDescIdnUnit       = 0x02U;
static constexpr uint8_t  kUfsDescIdnGeometry   = 0x07U;
static constexpr uint8_t  kScsiSecProtOut       = 0xB5U;
static constexpr uint8_t  kScsiSecProtIn        = 0xA2U;
static constexpr uint8_t  kUfsSecProtocol       = 0xECU;
static constexpr uint16_t kUfsSecProtSpecRpmb   = 0x0001U;

static constexpr size_t   kRpmbFrameBytes       = 512U;
static constexpr uint16_t kRpmbReqAuthKeyProg   = 0x0001U; // PERMANENTLY DENIED
static constexpr uint16_t kRpmbReqReadWCounter  = 0x0002U; // ALLOWED (read-only)
static constexpr uint16_t kRpmbReqWriteData     = 0x0003U; // PERMANENTLY DENIED
static constexpr uint16_t kRpmbReqReadData      = 0x0004U; // ALLOWED (read-only)
static constexpr uint16_t kRpmbReqReadResult    = 0x0005U; // DENIED in F1
static constexpr uint16_t kRpmbRespReadWCounter = 0x0200U;
static constexpr uint16_t kRpmbRespReadData     = 0x0400U;

static constexpr int kFpErrPerm     = -1;   // -EPERM
static constexpr int kFpErrInval    = -22;  // -EINVAL
static constexpr int kFpErrNoMem    = -12;  // -ENOMEM
static constexpr int kFpErrBusy     = -16;  // -EBUSY
static constexpr int kFpErrIo       = -5;   // -EIO
static constexpr int kFpErrNoDev    = -19;  // -ENODEV
static constexpr int kFpErrRange    = -34;  // -ERANGE

static inline uint16_t loadBe16(const uint8_t *p) {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | uint16_t(p[1]));
}
static inline uint32_t loadBe32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}
static inline uint64_t loadBe64(const uint8_t *p) {
    return (uint64_t(loadBe32(p)) << 32) | uint64_t(loadBe32(p + 4));
}
static inline void storeBe16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}
static inline void storeBe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}
static inline uint32_t loadLe32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
static inline void storeLe32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[3] = static_cast<uint8_t>(v >> 24);
}

static inline uint16_t rpmbFrameReqType(const uint8_t *frame, size_t len) {
    if (!frame || len != kRpmbFrameBytes) return 0xFFFFU;
    return loadBe16(frame + 510);
}

// HARD READ-ONLY IRON LAW: permanently refuses Type 1 (Auth Key Programming), Type 3 (Write Data),
// and anything outside {Type 2 Read Write Counter, Type 4 Authenticated Read}.
static inline bool rpmbIsReadOnlyAllowed(const uint8_t *frame, size_t len) {
    const uint16_t req = rpmbFrameReqType(frame, len);
    return req == kRpmbReqReadWCounter || req == kRpmbReqReadData;
}

static inline bool rpmbBuildReadWCounterReq(uint8_t frame[kRpmbFrameBytes], const uint8_t nonce[16]) {
    if (!frame || !nonce) return false;
    memset(frame, 0, kRpmbFrameBytes);
    memcpy(frame + 484, nonce, 16);
    storeBe16(frame + 510, kRpmbReqReadWCounter);
    return true;
}

static inline bool rpmbBuildScsiCdb(uint8_t cdb[12], bool isIn, uint32_t xferBytes) {
    if (!cdb || xferBytes == 0 || (xferBytes % kRpmbFrameBytes) != 0) return false;
    memset(cdb, 0, 12);
    cdb[0] = isIn ? kScsiSecProtIn : kScsiSecProtOut;
    cdb[1] = kUfsSecProtocol;
    storeBe16(cdb + 2, kUfsSecProtSpecRpmb);
    storeBe32(cdb + 6, xferBytes);
    return true;
}

struct RpmbWCounterResult {
    uint16_t respType = 0;
    uint16_t result = 0xFFFFU;
    uint32_t writeCounter = 0;
    bool nonceMatch = false;
    bool valid = false;
};

static inline bool rpmbParseWCounterResp(const uint8_t frame[kRpmbFrameBytes],
                                         const uint8_t expectedNonce[16],
                                         RpmbWCounterResult &out) {
    out = {};
    if (!frame || !expectedNonce) return false;
    out.respType = loadBe16(frame + 510);
    out.result = loadBe16(frame + 508);
    out.writeCounter = loadBe32(frame + 500);
    out.nonceMatch = (memcmp(frame + 484, expectedNonce, 16) == 0);
    out.valid = (out.respType == kRpmbRespReadWCounter) && out.nonceMatch;
    return out.valid;
}

struct RpmbUnitDesc {
    uint8_t  bLength = 0;
    uint8_t  bDescIdn = 0;
    uint8_t  bUnitIndex = 0;
    uint8_t  bLUEnable = 0;
    uint8_t  bLogBlkSizeShift = 0;
    uint32_t logicalBlockBytes = 0;
    uint64_t logicalBlockCount = 0;
    uint64_t totalBytes = 0;
    uint8_t  regionEnable = 0;
    uint32_t regionKiB[4] = {0, 0, 0, 0};
    bool     valid = false;
};

static inline bool rpmbParseUnitDescriptor(const uint8_t *desc, size_t len, RpmbUnitDesc &out) {
    out = {};
    if (!desc || len < 19) return false;
    if (desc[1] != kUfsDescIdnUnit || desc[2] != kUfsWlunRpmb) return false;
    out.bLength = desc[0];
    out.bDescIdn = desc[1];
    out.bUnitIndex = desc[2];
    out.bLUEnable = desc[3];
    out.bLogBlkSizeShift = desc[10];
    if (out.bLogBlkSizeShift < 31) {
        out.logicalBlockBytes = 1U << out.bLogBlkSizeShift;
    }
    out.logicalBlockCount = loadBe64(desc + 11);
    if (out.logicalBlockBytes > 0 && out.logicalBlockCount <= (UINT64_MAX / out.logicalBlockBytes)) {
        out.totalBytes = out.logicalBlockCount * uint64_t(out.logicalBlockBytes);
    }
    if (len >= 29) {
        out.regionEnable = desc[24];
        for (unsigned i = 0; i < 4; ++i) {
            out.regionKiB[i] = uint32_t(desc[25 + i]) * 128U;
        }
    }
    out.valid = true;
    return true;
}

// ============================================================================
// 3. SM8550 SHM_BRIDGE + SmcInvoke Protocol Codec (verified vs qcom-scm.ko & smcinvoke_dlkm.ko)
// ============================================================================
static constexpr uint64_t kSmcFidIsCallAvail     = 0xC2000601ULL; // FAST SMC64 owner=2 svc=6 cmd=1 arginfo=1
static constexpr uint64_t kSmcFidGetFeatVer      = 0x42000603ULL; // STD  SMC64 owner=2 svc=6 cmd=3 arginfo=1
static constexpr uint64_t kSmcFidEnableShmBridge = 0x42000C1CULL; // STD  SMC64 owner=2 svc=0xc cmd=0x1c arginfo=0
static constexpr uint64_t kSmcFidDeleteShmBridge = 0x42000C1DULL; // STD  SMC64 owner=2 svc=0xc cmd=0x1d arginfo=1
static constexpr uint64_t kSmcFidCreateShmBridge = 0x42000C1EULL; // STD  SMC64 owner=2 svc=0xc cmd=0x1e arginfo=4
static constexpr uint64_t kSmcFidInvokeLegacy    = 0x72000600ULL; // STD  SMC64 owner=0x32 svc=6 cmd=0 arginfo=0x224
static constexpr uint64_t kSmcFidInvokeCallback  = 0x72000601ULL; // STD  SMC64 owner=0x32 svc=6 cmd=1 arginfo=0x22
static constexpr uint64_t kSmcFidInvokeSmc       = 0x72000602ULL; // STD  SMC64 owner=0x32 svc=6 cmd=2 arginfo=0x224

static constexpr uint32_t kSmcArgInfoInvoke      = 0x224U; // 4 args: RW, VAL, RW, VAL
static constexpr uint64_t kShmBridgePermRw       = 6ULL;   // PERM_R | PERM_W
static constexpr uint64_t kShmBridgeVmidHlos     = 3ULL;   // VMID_HLOS

static constexpr uint32_t kRootEnvHandle              = 1U;
static constexpr uint32_t kObjNullHandle              = 0U;
static constexpr uint32_t kRootEnvOpRegisterAsClient  = 5U;
static constexpr uint32_t kClientEnvOpOpen            = 0U;
static constexpr uint32_t kUidAppLoader               = 3U;   // CAppLoader (verified in tz_a.img 0x156a14b8)
static constexpr uint32_t kUidQseeComCompatAppLoader  = 122U; // 0x7a (verified in smcinvoke_dlkm.ko & libQSEEComAPI.so)
static constexpr uint32_t kAppLoader3OpLoadFromBuffer = 0U;   // CAppLoader::loadFromBuffer (counts=0x1001)
static constexpr uint32_t kAppCtrlOpUnload            = 4U;   // IAppController::unload (counts=0, tz_a.img 0x15734618)
static constexpr uint32_t kCompatLoaderOpLoadFromBuf  = 1U;   // CQSEEComCompatAppLoader::loadFromBuffer (counts=0x1012)
static constexpr uint32_t kAppLoaderOpLookupApp       = 2U;
static constexpr uint32_t kQseeComOpSendRequest       = 0U;
static constexpr uint32_t kQseeComCounts              = 0x0424U; // BI=4, BO=2, OI=4, OO=0
static constexpr uint32_t kObjOpRelease               = 0xFFFFU;

// Stock unmodified Sony Xperia 1 V (PDX234) egisap.mbn identity (hardcoded anti-tamper guard).
static constexpr uint32_t kStockEgisapBytes = 3563608U; // 0x366058 B
static constexpr uint8_t  kStockEgisapSha256[32] = {
    0x4e, 0x03, 0x77, 0xb3, 0x40, 0x78, 0xc1, 0xb2,
    0x02, 0x15, 0x07, 0xa3, 0x54, 0xce, 0x75, 0xcd,
    0x57, 0xbd, 0xc5, 0x41, 0xc8, 0x88, 0xf8, 0xdf,
    0x07, 0xb8, 0xe5, 0x45, 0x3c, 0xde, 0x79, 0xb0,
};

// Pure-C++ FIPS 180-4 SHA-256 (zero external deps, used solely to verify stock unmodified egisap.mbn).
static inline uint32_t sha256Rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static inline void sha256Transform(uint32_t state[8], const uint8_t blk[64]) {
    static constexpr uint32_t kK[64] = {
        0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
        0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
        0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
        0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
        0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
        0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
        0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
        0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
    };
    uint32_t w[64];
    for (unsigned i = 0; i < 16; ++i) w[i] = loadBe32(blk + 4 * i);
    for (unsigned i = 16; i < 64; ++i) {
        const uint32_t s0 = sha256Rotr(w[i - 15], 7) ^ sha256Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = sha256Rotr(w[i - 2], 17) ^ sha256Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (unsigned i = 0; i < 64; ++i) {
        const uint32_t S1 = sha256Rotr(e, 6) ^ sha256Rotr(e, 11) ^ sha256Rotr(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t t1 = h + S1 + ch + kK[i] + w[i];
        const uint32_t S0 = sha256Rotr(a, 2) ^ sha256Rotr(a, 13) ^ sha256Rotr(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static inline void sha256Compute(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    size_t off = 0;
    while (len - off >= 64) {
        sha256Transform(st, data + off);
        off += 64;
    }
    uint8_t tail[128] = {};
    const size_t rem = len - off;
    if (rem > 0 && data) {
        for (size_t i = 0; i < rem; ++i) tail[i] = data[off + i];
    }
    tail[rem] = 0x80U;
    const size_t padLen = (rem < 56) ? 64U : 128U;
    const uint64_t bitLen = uint64_t(len) * 8ULL;
    storeBe32(tail + padLen - 8, static_cast<uint32_t>(bitLen >> 32));
    storeBe32(tail + padLen - 4, static_cast<uint32_t>(bitLen & 0xFFFFFFFFULL));
    sha256Transform(st, tail);
    if (padLen == 128U) sha256Transform(st, tail + 64);
    for (unsigned i = 0; i < 8; ++i) storeBe32(out + 4 * i, st[i]);
}

static inline bool isStockEgisapImage(const uint8_t *data, size_t len) {
    if (!data || len != kStockEgisapBytes) return false;
    uint8_t digest[32] = {};
    sha256Compute(data, len, digest);
    uint8_t diff = 0;
    for (unsigned i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(digest[i] ^ kStockEgisapSha256[i]);
    return diff == 0;
}

static constexpr uint32_t kSmciMaxArgs = 16U;

static inline uint32_t smciCountsPack(uint32_t bi, uint32_t bo, uint32_t oi, uint32_t oo) {
    return (bi & 0xFU) | ((bo & 0xFU) << 4) | ((oi & 0xFU) << 8) | ((oo & 0xFU) << 12);
}
static inline uint32_t smciBi(uint32_t counts) { return counts & 0xFU; }
static inline uint32_t smciBo(uint32_t counts) { return (counts >> 4) & 0xFU; }
static inline uint32_t smciOi(uint32_t counts) { return (counts >> 8) & 0xFU; }
static inline uint32_t smciOo(uint32_t counts) { return (counts >> 12) & 0xFU; }
static inline uint32_t smciTotalArgs(uint32_t counts) {
    return smciBi(counts) + smciBo(counts) + smciOi(counts) + smciOo(counts);
}

static inline bool shmBridgePackArgs(uint64_t paddr, uint64_t size, bool hypFlag, uint64_t outArgs[4]) {
    if (!outArgs || paddr == 0 || size == 0) return false;
    if ((paddr & 0xFFFULL) != 0 || (size & 0xFFFULL) != 0) return false;
    if (paddr > UINT64_MAX - size) return false;
    outArgs[0] = paddr | kShmBridgePermRw;
    outArgs[1] = paddr | kShmBridgePermRw;
    outArgs[2] = size | (1ULL << 9) | (hypFlag ? 0x1AULL : 0ULL);
    outArgs[3] = kShmBridgeVmidHlos;
    return true;
}

struct SmciArg {
    const uint8_t *inPtr = nullptr;
    uint8_t       *outPtr = nullptr;
    uint32_t       size = 0;      // BI len or BO capacity
    uint32_t       outSize = 0;   // BO actual returned len
    uint32_t       objHandle = 0; // OI input handle or OO output handle
};

static inline uint64_t alignUp8(uint64_t v) {
    return (v + 7ULL) & ~7ULL;
}

static inline uint64_t alignUp4096(uint64_t v) {
    return (v + 4095ULL) & ~4095ULL;
}

// Mirrors smcinvoke_dlkm.ko process_invoke_req buffer sizing (returns 0 on invalid/overflow).
static inline size_t smciCalcInbufSize(uint32_t counts, const SmciArg *args) {
    if ((counts & ~0xFFFFU) != 0) return 0;
    const uint32_t bi = smciBi(counts), bo = smciBo(counts);
    const uint32_t oi = smciOi(counts), oo = smciOo(counts);
    const uint32_t total = bi + bo + oi + oo;
    if (total > kSmciMaxArgs) return 0;
    if (total > 0 && !args) return 0;

    uint64_t off = alignUp8(12ULL + 8ULL * uint64_t(total));
    for (uint32_t i = 0; i < bi + bo; ++i) {
        const uint64_t sz = alignUp8(uint64_t(args[i].size));
        if (sz > (1ULL << 24) || off > (1ULL << 24) - sz) return 0;
        off += sz;
    }
    const uint64_t aligned = alignUp4096(off);
    return (aligned == 0 || aligned > (1ULL << 24)) ? 0 : static_cast<size_t>(aligned);
}

// Marshal into page-aligned SHM inbuf: [0..11] hdr, [12..12+8*N) args, 8B-aligned BI/BO payloads.
// Supports in-place BI[0] aliasing inside inbuf (when inPtr >= inbuf + cursor) via memmove + selective zeroing.
static inline int smciMarshalIn(uint32_t tzhandle, uint32_t op, uint32_t counts,
                                const SmciArg *args, uint8_t *inbuf, size_t inbufCap,
                                size_t *outReqSize) {
    if (!inbuf || inbufCap < 4096 || (inbufCap & 4095U) != 0) return kFpErrInval;
    if ((counts & ~0xFFFFU) != 0) return kFpErrInval;
    const uint32_t bi = smciBi(counts), bo = smciBo(counts);
    const uint32_t oi = smciOi(counts), oo = smciOo(counts);
    const uint32_t total = bi + bo + oi + oo;
    if (total > kSmciMaxArgs) return kFpErrInval;
    if (total > 0 && !args) return kFpErrInval;

    const size_t need = smciCalcInbufSize(counts, args);
    if (need == 0 || need > inbufCap) return kFpErrRange;

    const size_t hdrBytes = static_cast<size_t>(alignUp8(12ULL + 8ULL * uint64_t(total)));
    memset(inbuf, 0, hdrBytes);
    storeLe32(inbuf + 0, tzhandle);
    storeLe32(inbuf + 4, op);
    storeLe32(inbuf + 8, counts);

    size_t cursor = hdrBytes;
    for (uint32_t i = 0; i < bi; ++i) {
        const size_t aligned = static_cast<size_t>(alignUp8(cursor));
        if (aligned > cursor) memset(inbuf + cursor, 0, aligned - cursor);
        cursor = aligned;
        const uint32_t sz = args[i].size;
        if (cursor > need || sz > need - cursor) return kFpErrRange;
        if (sz > 0 && !args[i].inPtr) return kFpErrInval;
        storeLe32(inbuf + 12 + 8 * i + 0, static_cast<uint32_t>(cursor));
        storeLe32(inbuf + 12 + 8 * i + 4, sz);
        if (sz > 0) memmove(inbuf + cursor, args[i].inPtr, sz);
        cursor += sz;
    }
    for (uint32_t j = 0; j < bo; ++j) {
        const uint32_t idx = bi + j;
        const size_t aligned = static_cast<size_t>(alignUp8(cursor));
        if (aligned > cursor) memset(inbuf + cursor, 0, aligned - cursor);
        cursor = aligned;
        const uint32_t sz = args[idx].size;
        if (cursor > need || sz > need - cursor) return kFpErrRange;
        storeLe32(inbuf + 12 + 8 * idx + 0, static_cast<uint32_t>(cursor));
        storeLe32(inbuf + 12 + 8 * idx + 4, sz);
        if (sz > 0) memset(inbuf + cursor, 0, sz);
        cursor += sz;
    }
    if (cursor < need) memset(inbuf + cursor, 0, need - cursor);
    for (uint32_t j = 0; j < oi; ++j) {
        const uint32_t idx = bi + bo + j;
        storeLe32(inbuf + 12 + 8 * idx + 0, args[idx].objHandle);
        storeLe32(inbuf + 12 + 8 * idx + 4, 0);
    }
    for (uint32_t j = 0; j < oo; ++j) {
        const uint32_t idx = bi + bo + oi + j;
        storeLe32(inbuf + 12 + 8 * idx + 0, 0);
        storeLe32(inbuf + 12 + 8 * idx + 4, 0);
    }
    if (outReqSize) *outReqSize = need;
    return 0;
}

// Plain volatile-store memory helpers (immune to ARM64 DC ZVA / SIMD traps on Write-Combine DRAM).
static inline void wcZero(volatile uint8_t *dst, size_t n) {
    while (n && (reinterpret_cast<uintptr_t>(dst) & 7U)) { *dst++ = 0; --n; }
    volatile uint64_t *d64 = reinterpret_cast<volatile uint64_t *>(dst);
    while (n >= 8) { *d64++ = 0ULL; n -= 8; }
    dst = reinterpret_cast<volatile uint8_t *>(d64);
    while (n) { *dst++ = 0; --n; }
}

static inline void wcCopyFromRam(volatile uint8_t *dst, const uint8_t *src, size_t n) {
    while (n && (reinterpret_cast<uintptr_t>(dst) & 7U)) { *dst++ = *src++; --n; }
    volatile uint64_t *d64 = reinterpret_cast<volatile uint64_t *>(dst);
    while (n >= 8) {
        uint64_t w = 0;
        memcpy(&w, src, 8);
        *d64++ = w;
        src += 8;
        n -= 8;
    }
    dst = reinterpret_cast<volatile uint8_t *>(d64);
    while (n) { *dst++ = *src++; --n; }
}

static inline void wcMoveLeft(volatile uint8_t *dst, const volatile uint8_t *src, size_t n) {
    if (dst == src || n == 0) return;
    while (n && ((reinterpret_cast<uintptr_t>(dst) & 7U) || (reinterpret_cast<uintptr_t>(src) & 7U))) {
        *dst++ = *src++;
        --n;
    }
    if (((reinterpret_cast<uintptr_t>(dst) & 7U) == 0) && ((reinterpret_cast<uintptr_t>(src) & 7U) == 0)) {
        volatile uint64_t *d64 = reinterpret_cast<volatile uint64_t *>(dst);
        const volatile uint64_t *s64 = reinterpret_cast<const volatile uint64_t *>(src);
        while (n >= 8) { *d64++ = *s64++; n -= 8; }
        dst = reinterpret_cast<volatile uint8_t *>(d64);
        src = reinterpret_cast<const volatile uint8_t *>(s64);
    }
    while (n) { *dst++ = *src++; --n; }
}

static inline void wcStoreLe32(volatile uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[3] = static_cast<uint8_t>(v >> 24);
}

// Write-Combine-safe marshal (uses only plain volatile stores, never libc memset/memcpy/memmove).
static inline int smciMarshalInWc(uint32_t tzhandle, uint32_t op, uint32_t counts,
                                  const SmciArg *args, volatile uint8_t *inbuf, size_t inbufCap,
                                  size_t *outReqSize) {
    if (!inbuf || inbufCap < 4096 || (inbufCap & 4095U) != 0) return kFpErrInval;
    if ((counts & ~0xFFFFU) != 0) return kFpErrInval;
    const uint32_t bi = smciBi(counts), bo = smciBo(counts);
    const uint32_t oi = smciOi(counts), oo = smciOo(counts);
    const uint32_t total = bi + bo + oi + oo;
    if (total > kSmciMaxArgs) return kFpErrInval;
    if (total > 0 && !args) return kFpErrInval;

    const size_t need = smciCalcInbufSize(counts, args);
    if (need == 0 || need > inbufCap) return kFpErrRange;

    const size_t hdrBytes = static_cast<size_t>(alignUp8(12ULL + 8ULL * uint64_t(total)));
    wcZero(inbuf, hdrBytes);
    wcStoreLe32(inbuf + 0, tzhandle);
    wcStoreLe32(inbuf + 4, op);
    wcStoreLe32(inbuf + 8, counts);

    size_t cursor = hdrBytes;
    const uintptr_t bufBase = reinterpret_cast<uintptr_t>(inbuf);
    const uintptr_t bufEnd  = bufBase + inbufCap;
    for (uint32_t i = 0; i < bi; ++i) {
        const size_t aligned = static_cast<size_t>(alignUp8(cursor));
        if (aligned > cursor) wcZero(inbuf + cursor, aligned - cursor);
        cursor = aligned;
        const uint32_t sz = args[i].size;
        if (cursor > need || sz > need - cursor) return kFpErrRange;
        if (sz > 0 && !args[i].inPtr) return kFpErrInval;
        wcStoreLe32(inbuf + 12 + 8 * i + 0, static_cast<uint32_t>(cursor));
        wcStoreLe32(inbuf + 12 + 8 * i + 4, sz);
        if (sz > 0) {
            const uintptr_t srcAddr = reinterpret_cast<uintptr_t>(args[i].inPtr);
            if (srcAddr >= bufBase && srcAddr < bufEnd) {
                wcMoveLeft(inbuf + cursor, reinterpret_cast<const volatile uint8_t *>(args[i].inPtr), sz);
            } else {
                wcCopyFromRam(inbuf + cursor, args[i].inPtr, sz);
            }
        }
        cursor += sz;
    }
    for (uint32_t j = 0; j < bo; ++j) {
        const uint32_t idx = bi + j;
        const size_t aligned = static_cast<size_t>(alignUp8(cursor));
        if (aligned > cursor) wcZero(inbuf + cursor, aligned - cursor);
        cursor = aligned;
        const uint32_t sz = args[idx].size;
        if (cursor > need || sz > need - cursor) return kFpErrRange;
        wcStoreLe32(inbuf + 12 + 8 * idx + 0, static_cast<uint32_t>(cursor));
        wcStoreLe32(inbuf + 12 + 8 * idx + 4, sz);
        if (sz > 0) wcZero(inbuf + cursor, sz);
        cursor += sz;
    }
    if (cursor < need) wcZero(inbuf + cursor, need - cursor);
    for (uint32_t j = 0; j < oi; ++j) {
        const uint32_t idx = bi + bo + j;
        wcStoreLe32(inbuf + 12 + 8 * idx + 0, args[idx].objHandle);
        wcStoreLe32(inbuf + 12 + 8 * idx + 4, 0);
    }
    for (uint32_t j = 0; j < oo; ++j) {
        const uint32_t idx = bi + bo + oi + j;
        wcStoreLe32(inbuf + 12 + 8 * idx + 0, 0);
        wcStoreLe32(inbuf + 12 + 8 * idx + 4, 0);
    }
    if (outReqSize) *outReqSize = need;
    return 0;
}

// Unmarshal BO payloads and OO handles written back by TZ into inbuf.
static inline int smciUnmarshalOut(const uint8_t *inbuf, size_t inbufSize,
                                   uint32_t expectedCounts, SmciArg *args) {
    if (!inbuf || inbufSize < 12) return kFpErrInval;
    const uint32_t bi = smciBi(expectedCounts), bo = smciBo(expectedCounts);
    const uint32_t oi = smciOi(expectedCounts), oo = smciOo(expectedCounts);
    const uint32_t total = bi + bo + oi + oo;
    if (total > kSmciMaxArgs) return kFpErrInval;
    if (12U + 8U * total > inbufSize) return kFpErrRange;
    if ((bo > 0 || oo > 0) && !args) return kFpErrInval;

    for (uint32_t j = 0; j < bo; ++j) {
        const uint32_t idx = bi + j;
        const uint32_t off = loadLe32(inbuf + 12 + 8 * idx + 0);
        const uint32_t sz  = loadLe32(inbuf + 12 + 8 * idx + 4);
        if (off > inbufSize || sz > inbufSize - off) return kFpErrRange;
        if (sz > args[idx].size) return kFpErrRange;
        args[idx].outSize = sz;
        if (sz > 0) {
            if (!args[idx].outPtr) return kFpErrInval;
            const volatile uint8_t *src = inbuf + off;
            uint8_t *dst = args[idx].outPtr;
            for (uint32_t k = 0; k < sz; ++k) dst[k] = src[k];
        }
    }
    for (uint32_t j = 0; j < oo; ++j) {
        const uint32_t idx = bi + bo + oi + j;
        args[idx].objHandle = loadLe32(inbuf + 12 + 8 * idx + 0);
    }
    return 0;
}

// ============================================================================
// 4. Keymaster64 Strict Read-Only Command Whitelist & Response Parsers
// ============================================================================
static constexpr uint32_t kKmCmdGetVersion      = 0x200U;
static constexpr uint32_t kKmCmdGetAuthTokenKey = 0x205U;
static constexpr uint32_t kKmAuthKeyParamFp     = 2U;      // libree_bix_agent.so VA 0x7b78: {0x205, 2}
static constexpr size_t   kKmAuthKeyRspBytes    = 0x40CU;  // 1036 B (libree_bix_agent.so 0x245c8)
static constexpr size_t   kKmGetVerRspBytes     = 64U;

// HARD ZERO-SIDE-EFFECT WHITELIST: ONLY 0x200 and 0x205 are allowed in F1!
static inline bool kmIsReadOnlyCmd(uint32_t cmdId) {
    return cmdId == kKmCmdGetVersion || cmdId == kKmCmdGetAuthTokenKey;
}

static inline int kmBuildGetVersionReq(uint8_t *buf, size_t cap, size_t *outLen) {
    if (!buf || cap < 8 || !outLen) return kFpErrInval;
    memset(buf, 0, 8);
    storeLe32(buf + 0, kKmCmdGetVersion);
    *outLen = 4;
    return 0;
}

static inline int kmBuildGetAuthTokenKeyReq(uint8_t *buf, size_t cap, size_t *outLen) {
    if (!buf || cap < 8 || !outLen) return kFpErrInval;
    storeLe32(buf + 0, kKmCmdGetAuthTokenKey);
    storeLe32(buf + 4, kKmAuthKeyParamFp);
    *outLen = 8;
    return 0;
}

struct KmVersionRsp {
    int32_t  status = -1;
    uint32_t majorVer = 0;
    uint32_t minorVer = 0;
    uint32_t taMajorVer = 0;
    uint32_t taMinorVer = 0;
    bool     valid = false;
};

static inline bool kmParseGetVersionRsp(const uint8_t *rsp, size_t len, KmVersionRsp &out) {
    out = {};
    if (!rsp || len < 12) return false;
    out.status = static_cast<int32_t>(loadLe32(rsp + 0));
    out.majorVer = loadLe32(rsp + 4);
    out.minorVer = loadLe32(rsp + 8);
    if (len >= 20) {
        out.taMajorVer = loadLe32(rsp + 12);
        out.taMinorVer = loadLe32(rsp + 16);
    }
    out.valid = true;
    return true;
}

struct KmAuthKeyRsp {
    int32_t  status = -1;
    uint32_t keyOffset = 0;
    uint32_t keyLen = 0;
    bool     keyNonZero = false; // ZERO key bytes stored or printed!
    bool     valid = false;
};

static inline bool kmParseGetAuthTokenKeyRsp(const uint8_t *rsp, size_t len, KmAuthKeyRsp &out) {
    out = {};
    if (!rsp || len < 12) return false;
    out.status = static_cast<int32_t>(loadLe32(rsp + 0));
    out.keyOffset = loadLe32(rsp + 4);
    out.keyLen = loadLe32(rsp + 8);
    // libree_bix_agent.so reads key bytes at rsp + 0xc (length = rsp[8..11]).
    const size_t dataOff = (out.keyOffset >= 12U && out.keyOffset < len) ? size_t(out.keyOffset) : 12U;
    if (out.status == 0 && out.keyLen > 0 && out.keyLen <= 1024U && dataOff + out.keyLen <= len) {
        uint8_t acc = 0;
        for (uint32_t i = 0; i < out.keyLen; ++i) {
            acc |= rsp[dataOff + i];
        }
        out.keyNonZero = (acc != 0);
    }
    out.valid = true;
    return true;
}

// ============================================================================
// 5. 27027 FP Command Parser (explicit on-demand trigger only, never at boot)
// ============================================================================
enum class FpSubCmd : uint8_t {
    Status = 0,
    GpioStatus,
    GpioIrqOn,
    GpioIrqOff,
    GpioIrqClear,
    GpioResetLow,
    GpioResetHigh,
    GpioResetPulse,
    GpioVccStatus,
    GpioVccOn,
    GpioVccOff,
    RpmbProbe,
    RpmbDenyTest,
    SmcProbe,
    KmProbe,
    KmProbe64,
    KmProbe32,
    KmProbeLegacy,
    KmProbeWithTa,
    TaFree,
    Unknown
};

static inline FpSubCmd fpParseCmd(const char *args) {
    if (!args) return FpSubCmd::Status;
    while (*args == ' ') ++args;
    if (*args == 0 || !strcmp(args, "status")) return FpSubCmd::Status;
    if (!strcmp(args, "gpio") || !strcmp(args, "gpio status")) return FpSubCmd::GpioStatus;
    if (!strcmp(args, "gpio irq on")) return FpSubCmd::GpioIrqOn;
    if (!strcmp(args, "gpio irq off")) return FpSubCmd::GpioIrqOff;
    if (!strcmp(args, "gpio irq clear")) return FpSubCmd::GpioIrqClear;
    if (!strcmp(args, "gpio reset 0")) return FpSubCmd::GpioResetLow;
    if (!strcmp(args, "gpio reset 1")) return FpSubCmd::GpioResetHigh;
    if (!strcmp(args, "gpio reset pulse")) return FpSubCmd::GpioResetPulse;
    if (!strcmp(args, "gpio vcc") || !strcmp(args, "gpio vcc status")) return FpSubCmd::GpioVccStatus;
    if (!strcmp(args, "gpio vcc on")) return FpSubCmd::GpioVccOn;
    if (!strcmp(args, "gpio vcc off")) return FpSubCmd::GpioVccOff;
    if (!strcmp(args, "rpmb") || !strcmp(args, "rpmb status")) return FpSubCmd::RpmbProbe;
    if (!strcmp(args, "rpmb denytest")) return FpSubCmd::RpmbDenyTest;
    if (!strcmp(args, "smc") || !strcmp(args, "smc probe")) return FpSubCmd::SmcProbe;
    if (!strcmp(args, "km") || !strcmp(args, "km probe")) return FpSubCmd::KmProbe;
    if (!strcmp(args, "km 64")) return FpSubCmd::KmProbe64;
    if (!strcmp(args, "km 32")) return FpSubCmd::KmProbe32;
    if (!strcmp(args, "km legacy")) return FpSubCmd::KmProbeLegacy;
    if (!strcmp(args, "km ta") || !strcmp(args, "km_ta")) return FpSubCmd::KmProbeWithTa;
    if (!strcmp(args, "ta free") || !strcmp(args, "ta_free")) return FpSubCmd::TaFree;
    return FpSubCmd::Unknown;
}

} // namespace pdx_fp_f1

#endif // PDX_FP_F1_CORE_H
