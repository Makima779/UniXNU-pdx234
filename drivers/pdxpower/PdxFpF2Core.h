// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-FP-F2: EgisTec ET603 Real Enrollment + Matching Closed Loop Engine.
//
// HARD INVARIANTS:
//   1. data_persist remains mode=0: templates live strictly in heap-backed PdxFpRamVfs (0 UFS writes).
//   2. RPMB writes allowed ONLY inside RAII ScopedGkRpmbWriteGate for isolated uid=0x7e000001
//      (0x21001 GK_NEW_ENROLL / 0x21002 GK_NEW_VERIFY) on verified 'GK22' JEDEC blocks 124..157.
//   3. Verification (0x0020/0x0021/0x002F) NEVER calls Gatekeeper -> strictly wc_delta == 0.
//   4. ZERO biometric image pixels, raw templates, plaintext secrets, raw HAT bytes, or raw handle
//      bytes are ever logged or exported in text output.
//   5. Single-function stack frame <= 1.5 KiB (all large scratch buffers live inside F2Session).

#ifndef PDX_FP_F2_CORE_H
#define PDX_FP_F2_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "PdxFpF175Core.h"

namespace pdx_fp_f2 {

using namespace pdx_fp_f1;
using namespace pdx_fp_f15;
using namespace pdx_fp_f175;

// ============================================================================
// 1. BIX F2 Command, Property, and TLV Constants (verified from egisap & bix_agent)
// ============================================================================
static constexpr uint32_t kFpIdentityType        = 1U; // Matches kBixTlvTagIdentityType=1 & bix_agent param_1+0x220
static constexpr uint32_t kBixCmdEnrollStart     = 0x0010U;
static constexpr uint32_t kBixCmdEnrollExec      = 0x0011U;
static constexpr uint32_t kBixCmdEnrollClose     = 0x001FU;
static constexpr uint32_t kBixCmdRemoveTemplate  = 0x3003U;
static constexpr uint32_t kBixCmdPreEnroll       = 0x6001U;
static constexpr uint32_t kBixCmdCheckValidity   = 0x8002U;
static constexpr uint32_t kBixCmdSetActiveGroup  = 0x8003U;
static constexpr uint32_t kBixCmdSetProperty     = 0xFFFFFFFEU;

// Enroll / Verify 0x0011 & 0x0021 subcommands
static constexpr uint32_t kBixSubcmdCapture      = 1U;
static constexpr uint32_t kBixSubcmdFingerOff    = 2U;
static constexpr uint32_t kBixSubcmdProcess      = 3U;
static constexpr uint32_t kBixSubcmdCommit       = 6U; // 0x0011 only
static constexpr uint32_t kBixSubcmdVerifyLearn  = 7U; // 0x0021 post-match template learn
static constexpr uint32_t kBixSubcmdDetectArm    = 9U; // 0x0021 WOT detect arm
static constexpr uint32_t kBixSubcmdSkipLearn    = 0xFEU; // 0x0011 dup ack / 0x0021 skip learn -> st_wait
static constexpr uint32_t kBixSubcmdCancel       = 0xFFU;

// BIX Properties (0xFFFFFFFF get / 0xFFFFFFFE set + 4-byte LE propId)
static constexpr uint32_t kBixPropVerifyOpId         = 0x01012006U; // 8 B u64 operation_id (verify HAT challenge)
static constexpr uint32_t kBixPropRegTable           = 0x01022005U; // 0x138 (312 B) registration table
static constexpr uint32_t kBixPropNextFid            = 0x01022006U; // 4 B u32 next fid
static constexpr uint32_t kBixPropAuthId             = 0x01032104U; // 8 B u64 authenticator_id
static constexpr uint32_t kBixPropEnrollPct          = 0x01074004U; // 1 B u8 percentage (0..100)
static constexpr uint32_t kBixPropEnrollTriggerType  = 0x01084004U; // 4 B u32 trigger_type (1 = WOT IRQ)
static constexpr uint32_t kBixPropVerifyTriggerType  = 0x010B4204U; // 4 B u32 trigger_type (1 = WOT IRQ)
static constexpr uint32_t kBixPropSensorVbt          = 0x011A6204U; // 1 B u8 VBT (must be <= 0xD5!)

// Enroll / Verify / Group / Delete TLV tags
static constexpr uint32_t kBixTlvTagAuthToken       = 0x21040101U; // 72 B (69 B HAT + 3 B pad)
static constexpr uint32_t kBixTlvTagEnrollSensor    = 0x40040101U; // {2, 7} or {2, 8}
static constexpr uint32_t kBixTlvTagEnrollStore     = 0x40048102U; // {3, 1}
static constexpr uint32_t kBixTlvTagEnrollCfg       = 0x40040106U; // 36 B [7] or 41 B [8]
static constexpr uint32_t kBixTlvTagAccountInfo     = 0x40040105U; // 269 B (0x10d) packed identity
static constexpr uint32_t kBixTlvTagBindType        = 0x20050101U; // u32 0 (SUID bind)
static constexpr uint32_t kBixTlvTagQualTbl08       = 0x61040108U; // 644 B (0x284)
static constexpr uint32_t kBixTlvTagQualTbl0B       = 0x6104010BU; // 644 B (0x284)
static constexpr uint32_t kBixTlvTagQualParamE      = 0x6104010EU; // u32 0
static constexpr uint32_t kBixTlvTagQualParamF      = 0x6104010FU; // u32 0x0e0e0000
static constexpr uint32_t kBixTlvTagVerifyP05       = 0x42040105U; // u32 1
static constexpr uint32_t kBixTlvTagVerifyP06       = 0x42040106U; // u32 1
static constexpr uint32_t kBixTlvTagVerifyP09       = 0x42040109U; // u32 1
static constexpr uint32_t kBixTlvTagVerifyP0E       = 0x4204010EU; // u32 10
static constexpr uint32_t kBixTlvTagVerifyP0F       = 0x4204010FU; // u32 500
static constexpr uint32_t kBixTlvTagStoreMaxSz      = 0xA0040102U; // u32 0x177000
static constexpr uint32_t kBixTlvTagStorePath       = 0xA0040101U; // "PATH:/data/vendor_de/0/fpdata"
static constexpr uint32_t kBixTlvTagRepoIdType      = 0xA1040102U; // u32 identity_type = 1 (MUST be 1 or 2! egisap L22101)
static constexpr uint32_t kBixTlvTagFileExtFlags    = 0x20040102U; // u32 1 (create_file_extension_akv, egisap L8309)
static constexpr uint32_t kBixTlvTagGroupPath       = 0x20040101U; // 0x8003 path
static constexpr uint32_t kBixTlvTagGroupId         = 0x2004010AU; // 0x8003 u32 gid
static constexpr uint32_t kBixTlvTagFlag8601        = 0x86018101U; // u32 1
static constexpr uint32_t kBixTlvTagFlag8602        = 0x86018102U; // u32 1
static constexpr uint32_t kBixTlvTagNonCapture      = 0x21040104U; // {0, 0} 8 B (bix_agent L17116 non-capture 0x0020)

// Response TLV tags
static constexpr uint32_t kBixTlvTagEnrollRet       = 0x00544552U; // "RET\0", len 0x40 (64 B)
static constexpr uint32_t kBixTlvTagVerifyRvt       = 0x00545652U; // "RVT\0", len 0x15C (348 B)
static constexpr uint32_t kBixTlvTagVerifyHat       = 0x54415441U; // "ATAT", len 0x45 (69 B)

// RVT / RET status enums (verified from libree_bix_agent.so @ 0x107f54..0x107f94)
static constexpr uint32_t kBixImgNone       = 0U;
static constexpr uint32_t kBixImgEmpty      = 1U;
static constexpr uint32_t kBixImgFuzzyEmpty = 2U;
static constexpr uint32_t kBixImgNonFp      = 3U;
static constexpr uint32_t kBixImgWater      = 4U;
static constexpr uint32_t kBixImgSlide      = 5U;
static constexpr uint32_t kBixImgNormal     = 16U;
static constexpr uint32_t kBixImgWet        = 17U;
// Exact bix_agent L2956 & L8200 finger-off acceptance bitmask: {0, 1, 2, 4, 17}
static constexpr uint32_t kBixFingerOffImgMask = 0x00020017U;

static constexpr uint32_t kBixFtcDetectArmed = 2U; // set_detect_mode active, wait GPIO 40 LEVEL_HIGH WOT IRQ
static constexpr uint32_t kBixFtcDone        = 4U;
static constexpr uint32_t kBixFtxNotComp    = 1U;
static constexpr uint32_t kBixFtxDuplicate  = 2U;
static constexpr uint32_t kBixFtxQcFail     = 3U;
static constexpr uint32_t kBixFtxRedundant  = 4U;
static constexpr uint32_t kBixFtxDone       = 5U;
static constexpr uint32_t kBixFtmNotMatch   = 1U;
static constexpr uint32_t kBixFtmMatched    = 2U;

static constexpr uint8_t  kSensorVbtMaxOk   = 0xD5U; // bix_agent: > 0xD5 -> fault!
static constexpr uint32_t kSensorSubtypeEc617 = 7U;
static constexpr uint32_t kSensorSubtypeEc619 = 8U;
static constexpr size_t   kQualTableBytes     = 0x284U; // 644 B
static constexpr size_t   kAccountInfoBytes   = 0x10DU; // 269 B
static constexpr size_t   kRegTableBytes      = 0x138U; // 312 B
static constexpr size_t   kMaxTemplates       = 10U;

static constexpr const char *kFpRamVfsUri     = "PATH:/data/vendor_de/0/fpdata";
// Stock libree_bix_agent.so (rodata 0x044ff: "User-" + gid): MUST NOT contain '_' because egisap
// extract_tag() uses strchr(fn, '_') & bix_account_from_string() rejects '_' (accepts [A-Za-z0-9- ]).
static constexpr const char *kFpDefaultUser   = "User-0";

// ============================================================================
// 2. Pure Sensor Variant Selection & Stock Quality Table Generators
// ============================================================================
static inline uint64_t f2LoadLe64(const uint8_t *p) {
    return uint64_t(loadLe32(p)) | (uint64_t(loadLe32(p + 4U)) << 32);
}

static inline uint32_t f2SelectSensorSubtype(uint8_t devId0, uint8_t devId1) {
    // Stock bix_agent: dev_id = {0x06, 0x13} -> EC619 (subtype 8); {0x06, 0x11} or default -> EC617 (subtype 7).
    return (devId0 == 0x06U && devId1 == 0x13U) ? kSensorSubtypeEc619 : kSensorSubtypeEc617;
}

static inline bool f2IsVbtOk(uint8_t vbt) {
    return vbt <= kSensorVbtMaxOk;
}

static inline bool f2IsFingerOffImg(uint32_t img) {
    return (img < 18U) && (((1U << img) & kBixFingerOffImgMask) != 0U);
}

// Bit-exact generator for libree_bix_agent.so 0x61040108 (644 B) table (subtypes 7 & 8).
static inline void f2FillQualTable08(uint32_t subtype, uint8_t out[kQualTableBytes]) {
    memset(out, 0, kQualTableBytes);
    const bool is619 = (subtype == kSensorSubtypeEc619);
    const uint8_t v8  = is619 ? 50U : 72U;
    const uint8_t v21 = is619 ? 50U : 80U;
    out[0] = 3U;
    static const uint16_t kBases[6] = { 48U, 88U, 168U, 208U, 248U, 408U };
    for (unsigned i = 0; i < 6U; ++i) {
        const uint16_t b = kBases[i];
        out[b + 0U]  = 16U;
        out[b + 2U]  = 97U;
        out[b + 5U]  = 45U;
        out[b + 6U]  = 45U;
        out[b + 8U]  = v8;
        out[b + 20U] = 85U;
        out[b + 21U] = v21;
        out[b + 25U] = 255U;
    }
    out[448] = 30U;
    out[488] = 255U;
    out[489] = 255U;
    out[490] = 255U;
    out[491] = 255U;
}

// Bit-exact generator for libree_bix_agent.so 0x6104010B (644 B) table (subtypes 7 & 8).
static inline void f2FillQualTable0B(uint32_t subtype, uint8_t out[kQualTableBytes]) {
    memset(out, 0, kQualTableBytes);
    const bool is619 = (subtype == kSensorSubtypeEc619);
    const uint8_t v8  = is619 ? 50U : 72U;
    const uint8_t v21 = is619 ? 20U : 40U;
    out[0] = 3U;
    static const uint16_t kBases[5] = { 44U, 84U, 164U, 204U, 404U };
    for (unsigned i = 0; i < 5U; ++i) {
        const uint16_t b = kBases[i];
        out[b + 0U] = 16U;
        out[b + 5U] = 45U;
        out[b + 8U] = v8;
        if (i < 2U) {
            out[b + 21U] = v21;
            out[b + 26U] = 40U;
        } else if (i < 4U) {
            out[b + 10U] = 255U;
            out[b + 26U] = 60U;
        } else {
            out[b + 26U] = 60U;
        }
    }
}

// ============================================================================
// 3. Pure BIX F2 Payload Builders & Response Parsers
// ============================================================================
static inline int f2BuildGetPropPayload(uint32_t propIdLe, uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!outBuf || outCap < 4U) return kFpErrInval;
    storeLe32(outBuf, propIdLe);
    if (outLen) *outLen = 4U;
    return 0;
}

static inline int f2BuildSetPropU32Payload(uint32_t propIdLe, uint32_t valLe,
                                           uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!outBuf || outCap < 8U) return kFpErrInval;
    storeLe32(outBuf + 0U, propIdLe);
    storeLe32(outBuf + 4U, valLe);
    if (outLen) *outLen = 8U;
    return 0;
}

static inline int f2BuildSetPropU64Payload(uint32_t propIdLe, uint64_t valLe,
                                           uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!outBuf || outCap < 12U) return kFpErrInval;
    storeLe32(outBuf + 0U, propIdLe);
    storeLe32(outBuf + 4U, static_cast<uint32_t>(valLe & 0xFFFFFFFFULL));
    storeLe32(outBuf + 8U, static_cast<uint32_t>((valLe >> 32) & 0xFFFFFFFFULL));
    if (outLen) *outLen = 12U;
    return 0;
}

static inline int f2BuildSetActiveGroup8003Payload(const char *pathUri, uint32_t gid,
                                                   uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!pathUri || !outBuf) return kFpErrInval;
    const size_t plen = strlen(pathUri);
    if (plen == 0U || plen >= 255U) return kFpErrInval;
    uint8_t vGid[4] = {};
    storeLe32(vGid, gid);
    const BixTlvItem items[2] = {
        { kBixTlvTagGroupPath, static_cast<uint32_t>(plen + 1U), reinterpret_cast<const uint8_t *>(pathUri) },
        { kBixTlvTagGroupId,   4U,                               vGid },
    };
    return egisBuildBixMultiTlvPacket(items, 2U, outBuf, outCap, outLen);
}

// Builds 269-byte (0x10d) 0x40040105 account/identity payload verified from bix_agent L4017..4052 & L17214..17245.
// NOTE: offset +0x04 is identity_type (1 = Android user, matching 0xA1040102=1 & egisap repo+0x218), NOT gid!
static inline int f2BuildAccountInfoStruct(uint32_t identityType, uint8_t slotIdx, const char *identity,
                                           uint8_t out269[kAccountInfoBytes]) {
    if (!identity || !out269) return kFpErrInval;
    const size_t nlen = strlen(identity);
    if (nlen == 0U || nlen >= 256U) return kFpErrInval;
    memset(out269, 0, kAccountInfoBytes);
    storeLe32(out269 + 0x00U, static_cast<uint32_t>(nlen + 0x0EU)); // total_len = strlen + 14
    storeLe32(out269 + 0x04U, identityType);
    out269[0x08U] = slotIdx;
    storeLe32(out269 + 0x09U, static_cast<uint32_t>(nlen + 1U));    // name_len including NUL
    memcpy(out269 + 0x0DU, identity, nlen + 1U);
    return 0;
}

// Builds 0x0010 (ree_enrollment_start) TLV packet using caller's off-stack 644 B scratch tables.
static inline int f2BuildEnrollStart10Payload(const uint8_t hat69[kGkHatBytes], uint32_t subtype,
                                              uint32_t gid, const char *pathUri,
                                              uint8_t scratch08[kQualTableBytes],
                                              uint8_t scratch0B[kQualTableBytes],
                                              uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!hat69 || !pathUri || !scratch08 || !scratch0B || !outBuf) return kFpErrInval;
    const size_t pathLen = strlen(pathUri);
    if (pathLen == 0U || pathLen >= 255U) return kFpErrInval;

    f2FillQualTable08(subtype, scratch08);
    f2FillQualTable0B(subtype, scratch0B);

    uint8_t vHat72[72] = {};
    memcpy(vHat72, hat69, kGkHatBytes);

    uint8_t vSensor[8] = {}, vStore[8] = {};
    storeLe32(vSensor + 0, 2U);
    storeLe32(vSensor + 4, (subtype == kSensorSubtypeEc619) ? kSensorSubtypeEc619 : kSensorSubtypeEc617);
    storeLe32(vStore + 0, 3U); // repository_egisdb
    storeLe32(vStore + 4, 1U); // datastore_disk (backed by RAM VFS!)

    // Exact stock 0x40040106 enroll config (36 B for ec617 / 41 B for ec619)
    static const uint8_t kEnrollCfg7[36] = {
        0x14,0x00,0x00,0x00, 0x01,0x00,0x00,0x00, 0x1E,0x00,0x00,0x00, 0xFF,0xFF,0xFF,0x7F,
        0x00, 0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64,0x64
    };
    static const uint8_t kEnrollCfg8[41] = {
        0x19,0x00,0x00,0x00, 0x02,0x00,0x00,0x00, 0x1E,0x00,0x00,0x00, 0xFF,0xFF,0xFF,0x7F,
        0x00,0x00,0x00,0x00,0x00, 0x02,0x00,0x00,0x00, 0x02,0x00,0x02,0x00,0x02,0x00,0x02,0x00,0x02,0x00,
        0x00,0x00,0x00,0x00,0x00,0x00
    };
    const uint8_t *cfgPtr = (subtype == kSensorSubtypeEc619) ? kEnrollCfg8 : kEnrollCfg7;
    const uint32_t cfgLen = (subtype == kSensorSubtypeEc619) ? 41U : 36U;

    uint8_t vQualE[4] = {}, vQualF[4] = {};
    uint8_t vCfg0[4] = {}, vCfg1[4] = {}, vCfg2[4] = {}, vCfg3[4] = {};
    uint8_t vCfg4[4] = {}, vCfg5[4] = {}, vCfg6[1] = { 0xFFU };
    uint8_t vRepoIdType[4] = {}, vFileExt[4] = {}, vFlag1[4] = {};
    (void)gid;
    storeLe32(vQualE, 0U);
    storeLe32(vQualF, 0x0E0E0000U);
    storeLe32(vCfg0, 48U);
    storeLe32(vCfg1, 800U);
    storeLe32(vCfg2, 500U);
    storeLe32(vCfg3, 50U);
    storeLe32(vCfg4, 0x0055U);
    storeLe32(vCfg5, 3U);
    storeLe32(vRepoIdType, kFpIdentityType); // 1 (matches bix_agent L1744 & egisap L22101)
    storeLe32(vFileExt, 1U);                 // 1 (matches bix_agent L1750 & L15121)
    storeLe32(vFlag1, 1U);

    const BixTlvItem items[19] = {
        { kBixTlvTagAuthToken,    72U,                              vHat72      },
        { kBixTlvTagEnrollSensor, 8U,                               vSensor     },
        { kBixTlvTagEnrollStore,  8U,                               vStore      },
        { kBixTlvTagEnrollCfg,    cfgLen,                           cfgPtr      },
        { kBixTlvTagQualTbl08,    kQualTableBytes,                  scratch08   },
        { kBixTlvTagQualTbl0B,    kQualTableBytes,                  scratch0B   },
        { kBixTlvTagQualParamE,   4U,                               vQualE      },
        { kBixTlvTagQualParamF,   4U,                               vQualF      },
        { kBixTlvTagSensorCfg0,   4U,                               vCfg0       },
        { kBixTlvTagSensorCfg1,   4U,                               vCfg1       },
        { kBixTlvTagSensorCfg2,   4U,                               vCfg2       },
        { kBixTlvTagSensorCfg3,   4U,                               vCfg3       },
        { kBixTlvTagSensorCfg4,   4U,                               vCfg4       },
        { kBixTlvTagSensorCfg5,   4U,                               vCfg5       },
        { kBixTlvTagSensorCfg6,   1U,                               vCfg6       },
        { kBixTlvTagStorePath,    static_cast<uint32_t>(pathLen+1), reinterpret_cast<const uint8_t *>(pathUri) },
        { kBixTlvTagRepoIdType,   4U,                               vRepoIdType },
        { kBixTlvTagFileExtFlags, 4U,                               vFileExt    },
        { kBixTlvTagFlag8601,     4U,                               vFlag1      },
    };
    const int rc = egisBuildBixMultiTlvPacket(items, 19U, outBuf, outCap, outLen);
    f15SecureZero(vHat72, sizeof(vHat72));
    return rc;
}

// Builds 0x0011 non-commit subcmd payload (1=capture, 2=finger-off, 3=process, 0xFF=cancel).
static inline int f2BuildSubcmdOnlyPayload(uint32_t subcmd, uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!outBuf || outCap < 4U) return kFpErrInval;
    storeLe32(outBuf, subcmd);
    if (outLen) *outLen = 4U;
    return 0;
}

// Builds 0x0011 subcmd 6 (COMMIT) payload: [0..3]=6, [4..7]=tlv_count(2), [8..11]=bodyBytes, [12..]=TLVs.
static inline int f2BuildEnrollCommit11Payload(uint32_t identityType, const char *userName, uint32_t bindType,
                                               uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!userName || !outBuf || outCap < 16U + kAccountInfoBytes + 20U) return kFpErrInval;
    uint8_t acct[kAccountInfoBytes] = {};
    int rc = f2BuildAccountInfoStruct(identityType, 0U, userName, acct);
    if (rc != 0) return rc;
    uint8_t vBind[4] = {};
    storeLe32(vBind, bindType);
    const BixTlvItem items[2] = {
        { kBixTlvTagAccountInfo, kAccountInfoBytes, acct  },
        { kBixTlvTagBindType,    4U,                vBind },
    };
    storeLe32(outBuf, kBixSubcmdCommit);
    size_t bodyLen = 0;
    rc = egisBuildBixMultiTlvPacket(items, 2U, outBuf + 4U, outCap - 4U, &bodyLen);
    if (rc != 0) return rc;
    if (outLen) *outLen = 4U + bodyLen;
    return 0;
}

// Builds 0x0020 (ree_verification_start) TLV packet with 0x42048102={3,1} (RAM VFS storage enabled, NO fod bypass!).
static inline int f2BuildVerifyStart20Payload(uint32_t subtype, uint32_t gid, const char *pathUri,
                                              uint8_t scratch08[kQualTableBytes],
                                              uint8_t scratch0B[kQualTableBytes],
                                              uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!pathUri || !scratch08 || !scratch0B || !outBuf) return kFpErrInval;
    const size_t pathLen = strlen(pathUri);
    if (pathLen == 0U || pathLen >= 255U) return kFpErrInval;

    f2FillQualTable08(subtype, scratch08);
    f2FillQualTable0B(subtype, scratch0B);

    uint8_t vSensor[8] = {}, vStore[8] = {};
    storeLe32(vSensor + 0, 2U);
    storeLe32(vSensor + 4, (subtype == kSensorSubtypeEc619) ? kSensorSubtypeEc619 : kSensorSubtypeEc617);
    storeLe32(vStore + 0, 3U); // repository_egisdb
    storeLe32(vStore + 4, 1U); // datastore_disk (RAM VFS!)

    uint8_t vOne[4] = {}, vTen[4] = {}, v500[4] = {}, vMaxSz[4] = {};
    uint8_t vQualE[4] = {}, vQualF[4] = {};
    uint8_t vCfg0[4] = {}, vCfg1[4] = {}, vCfg2[4] = {}, vCfg3[4] = {};
    uint8_t vCfg4[4] = {}, vCfg5[4] = {}, vCfg6[1] = { 0xFFU };
    uint8_t vRepoIdType[4] = {};
    (void)gid;
    storeLe32(vOne, 1U);
    storeLe32(vTen, 10U);
    storeLe32(v500, 500U);
    storeLe32(vMaxSz, 0x00177000U);
    storeLe32(vQualE, 0U);
    storeLe32(vQualF, 0x0E0E0000U);
    storeLe32(vCfg0, 48U);
    storeLe32(vCfg1, 800U);
    storeLe32(vCfg2, 500U);
    storeLe32(vCfg3, 50U);
    storeLe32(vCfg4, 0x0055U);
    storeLe32(vCfg5, 3U);
    storeLe32(vRepoIdType, kFpIdentityType); // 1 (matches bix_agent L7629 & egisap L22101)

    const BixTlvItem items[24] = {
        { kBixTlvTagSensorInitFlags, 8U,                              vSensor     },
        { kBixTlvTagDataStoreFlags,  8U,                              vStore      },
        { kBixTlvTagVerifyP05,       4U,                              vOne        },
        { kBixTlvTagVerifyP06,       4U,                              vOne        },
        { kBixTlvTagVerifyP09,       4U,                              vOne        },
        { kBixTlvTagVerifyP0E,       4U,                              vTen        },
        { kBixTlvTagVerifyP0F,       4U,                              v500        },
        { kBixTlvTagStoreMaxSz,      4U,                              vMaxSz      },
        { kBixTlvTagQualTbl08,       kQualTableBytes,                 scratch08   },
        { kBixTlvTagQualTbl0B,       kQualTableBytes,                 scratch0B   },
        { kBixTlvTagQualParamE,      4U,                              vQualE      },
        { kBixTlvTagQualParamF,      4U,                              vQualF      },
        { kBixTlvTagSensorCfg0,      4U,                              vCfg0       },
        { kBixTlvTagSensorCfg1,      4U,                              vCfg1       },
        { kBixTlvTagSensorCfg2,      4U,                              vCfg2       },
        { kBixTlvTagSensorCfg3,      4U,                              vCfg3       },
        { kBixTlvTagSensorCfg4,      4U,                              vCfg4       },
        { kBixTlvTagSensorCfg5,      4U,                              vCfg5       },
        { kBixTlvTagSensorCfg6,      1U,                              vCfg6       },
        { kBixTlvTagStorePath,       static_cast<uint32_t>(pathLen+1), reinterpret_cast<const uint8_t *>(pathUri) },
        { kBixTlvTagRepoIdType,      4U,                              vRepoIdType },
        { kBixTlvTagFileExtFlags,    4U,                              vOne        },
        { kBixTlvTagFlag8601,        4U,                              vOne        },
        { kBixTlvTagFlag8602,        4U,                              vOne        },
    };
    return egisBuildBixMultiTlvPacket(items, 24U, outBuf, outCap, outLen);
}

// Builds stock bix_agent::ree_cmd_non_capture_start (L17100..17146) 0x0020 TLV packet for 0x3003 delete.
// Uses non-capture sensor {1, 0} + RAM VFS repository_egisdb {3, 1} so 0x3003 mounts DB without SPI capture.
static inline int f2BuildNonCaptureStart20Payload(const char *pathUri, uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!pathUri || !outBuf) return kFpErrInval;
    const size_t pathLen = strlen(pathUri);
    if (pathLen == 0U || pathLen >= 255U) return kFpErrInval;

    uint8_t vNonCap[8] = {}, vSensor[8] = {}, vStore[8] = {};
    uint8_t vRepoIdType[4] = {}, vFileExt[4] = {};
    storeLe32(vSensor + 0, 1U); // non-capture dummy sensor (bix_agent L17117)
    storeLe32(vSensor + 4, 0U);
    storeLe32(vStore + 0, 3U);  // repository_egisdb / series
    storeLe32(vStore + 4, 1U);  // datastore_disk (RAM VFS)
    storeLe32(vRepoIdType, kFpIdentityType); // 1
    storeLe32(vFileExt, 1U);

    const BixTlvItem items[6] = {
        { kBixTlvTagNonCapture,      8U,                               vNonCap     },
        { kBixTlvTagSensorInitFlags, 8U,                               vSensor     },
        { kBixTlvTagDataStoreFlags,  8U,                               vStore      },
        { kBixTlvTagStorePath,       static_cast<uint32_t>(pathLen+1), reinterpret_cast<const uint8_t *>(pathUri) },
        { kBixTlvTagRepoIdType,      4U,                               vRepoIdType },
        { kBixTlvTagFileExtFlags,    4U,                               vFileExt    },
    };
    return egisBuildBixMultiTlvPacket(items, 6U, outBuf, outCap, outLen);
}

static inline int f2BuildRemoveTemplate3003Payload(uint32_t identityType, uint8_t slotIdx, const char *identity,
                                                   uint8_t *outBuf, size_t outCap, size_t *outLen) {
    if (outLen) *outLen = 0;
    if (!identity || !outBuf || outCap < 16U + kAccountInfoBytes) return kFpErrInval;
    uint8_t acct[kAccountInfoBytes] = {};
    int rc = f2BuildAccountInfoStruct(identityType, slotIdx, identity, acct);
    if (rc != 0) return rc;
    const BixTlvItem items[1] = {
        { kBixTlvTagAccountInfo, kAccountInfoBytes, acct },
    };
    return egisBuildBixMultiTlvPacket(items, 1U, outBuf, outCap, outLen);
}

// ============================================================================
// 4. Response Parsers (RET 0x00544552, RVT 0x00545652, ATAT 0x54415441, 0x01022005)
// ============================================================================
struct F2EnrollStepResult {
    int32_t  errCode   = -1; // RET+0x00
    int32_t  commitErr = 0;  // RET+0x00 from 0x0011(6) commit
    uint32_t imgStatus = 0;  // RET+0x04
    uint32_t ftc       = 0;  // RET+0x2C (2=detect_mode armed, 4=captured)
    uint32_t ftx       = 0;  // RET+0x34 (5 = BIX_FTX_DONE)
    uint32_t pct       = 0;  // From 0x01074004 (0..100)
    bool     hasRet    = false;
    bool     committed = false;
    bool     wotArmed  = false; // True when 0x8004(0) + GPIO 40 LEVEL_HIGH 0x073 armed after ftc==2, img==0
    uint32_t fid       = 0;
};

static inline int f2ParseEnrollRet11Response(const uint8_t *rsp, size_t rlen, F2EnrollStepResult *out) {
    if (out) *out = {};
    if (!rsp) return kFpErrInval;
    static const size_t kStarts[3] = { 16U, 8U, 0U };
    for (unsigned s = 0; s < 3U; ++s) {
        size_t off = kStarts[s];
        while (off + 8U <= rlen) {
            const uint32_t tag  = loadLe32(rsp + off + 0U);
            const uint32_t tlen = loadLe32(rsp + off + 4U);
            if (size_t(tlen) > rlen - (off + 8U)) break;
            if ((tag == kBixTlvTagEnrollRet || tag == kBixTlvTagVerifyRvt) && size_t(tlen) >= 0x40U) {
                const uint8_t *p = rsp + off + 8U;
                if (out) {
                    out->errCode   = static_cast<int32_t>(loadLe32(p + 0x00U));
                    out->imgStatus = loadLe32(p + 0x04U);
                    out->ftc       = loadLe32(p + 0x2CU);
                    out->ftx       = loadLe32(p + 0x34U);
                    out->hasRet    = true;
                }
                return 0;
            }
            off += 8U + size_t(tlen);
        }
    }
    return kFpErrProto;
}

struct F2VerifyStepResult {
    int32_t  errCode     = -1; // RVT+0x00
    int32_t  capErr      = 0;  // RVT+0x00 from 0x0021(1) capture
    uint32_t capImg      = 0;  // RVT+0x04 from 0x0021(1) capture
    uint32_t capFtc      = 0;  // RVT+0x2C from 0x0021(1) capture
    int32_t  matchErr    = 0;  // RVT+0x00 from 0x0021(3) match
    uint32_t imgStatus   = 0;  // RVT+0x04
    uint32_t ftc         = 0;  // RVT+0x2C
    uint32_t ftm         = 0;  // RVT+0x38 (1=NO_MATCH, 2=MATCHED)
    uint32_t ftu         = 0;  // RVT+0x3C
    uint8_t  matchedSlot = 0xFFU; // RVT+0x48
    uint32_t matchedFid  = 0;
    bool     hasRvt      = false;
    bool     matched     = false;
    bool     hasHat      = false;
    bool     wotArmed    = false; // True when 0x8004(0) + GPIO 40 LEVEL_HIGH 0x073 armed after ftc==2, img==0
    uint32_t hatLen      = 0;  // Metadata only (69 B); raw bytes never exposed in logs!
    bool     hatNonZero  = false;
};

static inline int f2ParseVerifyRvt21Response(const uint8_t *rsp, size_t rlen, F2VerifyStepResult *out) {
    if (out) *out = {};
    if (!rsp) return kFpErrInval;
    static const size_t kStarts[3] = { 16U, 8U, 0U };
    for (unsigned s = 0; s < 3U; ++s) {
        size_t off = kStarts[s];
        bool foundRvt = false;
        F2VerifyStepResult tmp = {};
        while (off + 8U <= rlen) {
            const uint32_t tag  = loadLe32(rsp + off + 0U);
            const uint32_t tlen = loadLe32(rsp + off + 4U);
            if (size_t(tlen) > rlen - (off + 8U)) break;
            const uint8_t *p = rsp + off + 8U;
            if (tag == kBixTlvTagVerifyRvt && size_t(tlen) >= 0x50U) {
                tmp.errCode     = static_cast<int32_t>(loadLe32(p + 0x00U));
                tmp.imgStatus   = loadLe32(p + 0x04U);
                tmp.ftc         = loadLe32(p + 0x2CU);
                tmp.ftm         = loadLe32(p + 0x38U);
                tmp.ftu         = loadLe32(p + 0x3CU);
                tmp.matchedSlot = p[0x48U];
                tmp.matched     = (tmp.ftm == kBixFtmMatched);
                tmp.hasRvt      = true;
                foundRvt        = true;
            } else if (tag == kBixTlvTagVerifyHat && size_t(tlen) >= kGkHatBytes) {
                tmp.hasHat = true;
                tmp.hatLen = tlen;
                uint8_t orAcc = 0;
                for (size_t i = 0; i < kGkHatBytes; ++i) orAcc |= p[i];
                tmp.hatNonZero = (orAcc != 0U);
            }
            off += 8U + size_t(tlen);
        }
        if (foundRvt) {
            // egisap verification_cmd_handler (L8609..8635) returns cached ATAT even when ftm!=2;
            // strictly gate HAT validity on ftm == kBixFtmMatched (2)!
            if (!tmp.matched) {
                tmp.hasHat = false;
                tmp.hatLen = 0U;
                tmp.hatNonZero = false;
            }
            if (out) *out = tmp;
            return 0;
        }
    }
    return kFpErrProto;
}

struct F2RegTable {
    uint32_t fids[kMaxTemplates] = {};
    uint8_t  slotFlags[kMaxTemplates] = {};
    int32_t  validFlag = 0;
    uint32_t count = 0;
    char     identity[256] = {};
};

static inline int f2ParseRegTable01022005(const uint8_t *rsp, size_t rlen, F2RegTable *out) {
    if (out) *out = {};
    if (!rsp || !out) return kFpErrInval;
    if (rlen < 0x38U) return 0; // Empty/unregistered -> count=0
    for (size_t i = 0; i < kMaxTemplates; ++i) {
        out->fids[i] = loadLe32(rsp + i * 4U);
        out->slotFlags[i] = rsp[0x28U + i];
    }
    out->validFlag = static_cast<int32_t>(loadLe32(rsp + 0x32U));
    const size_t idAvail = (rlen > 0x36U) ? (rlen - 0x36U) : 0U;
    const size_t idCopy  = (idAvail < 255U) ? idAvail : 255U;
    if (idCopy > 0U) {
        memcpy(out->identity, rsp + 0x36U, idCopy);
    }
    out->identity[idCopy] = '\0';
    if (out->validFlag != 0) {
        uint32_t cnt = 0;
        for (size_t i = 0; i < kMaxTemplates; ++i) {
            if (out->fids[i] != 0U) ++cnt;
        }
        out->count = cnt;
    }
    return 0;
}

// ============================================================================
// 5. F2 Subcommand Parser
// ============================================================================
enum class F2SubCmd : uint8_t {
    NotF2 = 0,
    Init,
    PreEnroll,
    GkEnroll,
    GkVerify,
    EnrollStart,
    EnrollStepArm,
    EnrollStepCap,
    EnrollStepProc,
    EnrollStepOff,
    EnrollStepCommit,
    EnrollStepAuto,
    EnrollEnd,
    VerifyStart,
    VerifyStepArm,
    VerifyStepCap,
    VerifyStepMatch,
    VerifyStepOff,
    VerifyStepAuto,
    VerifyEnd,
    List,
    DelOne,
    DelAll,
    WotArm,
    WotStat,
    VfsStat,
    VfsClear,
    Stat,
    Disarm,
    DisarmClear,
};

struct F2ParsedCmd {
    F2SubCmd sub = F2SubCmd::NotF2;
    uint32_t argU32 = 0;
};

static inline F2ParsedCmd f2ParseCmd(const char *args) {
    F2ParsedCmd res = {};
    if (!args) return res;
    while (*args == ' ' || *args == '\t') ++args;
    if (args[0] != 'f' || args[1] != '2' || (args[2] != '\0' && args[2] != ' ' && args[2] != '\t')) {
        return res;
    }
    const char *p = args + 2;
    while (*p == ' ' || *p == '\t') ++p;
    if (*p == '\0' || strcmp(p, "stat") == 0 || strcmp(p, "status") == 0) { res.sub = F2SubCmd::Stat; return res; }
    if (strcmp(p, "init") == 0) { res.sub = F2SubCmd::Init; return res; }
    if (strcmp(p, "pre_enroll") == 0) { res.sub = F2SubCmd::PreEnroll; return res; }
    if (strcmp(p, "gk_enroll") == 0) { res.sub = F2SubCmd::GkEnroll; return res; }
    if (strcmp(p, "gk_verify") == 0) { res.sub = F2SubCmd::GkVerify; return res; }
    if (strcmp(p, "enroll_start") == 0) { res.sub = F2SubCmd::EnrollStart; return res; }
    if (strcmp(p, "enroll_end") == 0) { res.sub = F2SubCmd::EnrollEnd; return res; }
    if (strcmp(p, "enroll_step") == 0 || strcmp(p, "enroll_step auto") == 0) { res.sub = F2SubCmd::EnrollStepAuto; return res; }
    if (strcmp(p, "enroll_step arm") == 0) { res.sub = F2SubCmd::EnrollStepArm; return res; }
    if (strcmp(p, "enroll_step cap") == 0) { res.sub = F2SubCmd::EnrollStepCap; return res; }
    if (strcmp(p, "enroll_step proc") == 0) { res.sub = F2SubCmd::EnrollStepProc; return res; }
    if (strcmp(p, "enroll_step off") == 0) { res.sub = F2SubCmd::EnrollStepOff; return res; }
    if (strcmp(p, "enroll_step commit") == 0) { res.sub = F2SubCmd::EnrollStepCommit; return res; }
    if (strcmp(p, "verify_start") == 0) { res.sub = F2SubCmd::VerifyStart; return res; }
    if (strcmp(p, "verify_end") == 0) { res.sub = F2SubCmd::VerifyEnd; return res; }
    if (strcmp(p, "verify_step") == 0 || strcmp(p, "verify_step auto") == 0) { res.sub = F2SubCmd::VerifyStepAuto; return res; }
    if (strcmp(p, "verify_step arm") == 0) { res.sub = F2SubCmd::VerifyStepArm; return res; }
    if (strcmp(p, "verify_step cap") == 0) { res.sub = F2SubCmd::VerifyStepCap; return res; }
    if (strcmp(p, "verify_step match") == 0) { res.sub = F2SubCmd::VerifyStepMatch; return res; }
    if (strcmp(p, "verify_step off") == 0) { res.sub = F2SubCmd::VerifyStepOff; return res; }
    if (strcmp(p, "list") == 0) { res.sub = F2SubCmd::List; return res; }
    if (strcmp(p, "del all") == 0 || strcmp(p, "del 0") == 0) { res.sub = F2SubCmd::DelAll; return res; }
    if (strncmp(p, "del ", 4) == 0) {
        const char *q = p + 4;
        while (*q == ' ' || *q == '\t') ++q;
        uint32_t v = 0;
        bool any = false;
        while (*q >= '0' && *q <= '9') {
            v = v * 10U + static_cast<uint32_t>(*q - '0');
            ++q;
            any = true;
        }
        if (any && *q == '\0') {
            res.sub = (v == 0U) ? F2SubCmd::DelAll : F2SubCmd::DelOne;
            res.argU32 = v;
            return res;
        }
    }
    if (strcmp(p, "wot_arm") == 0) { res.sub = F2SubCmd::WotArm; return res; }
    if (strcmp(p, "wot_stat") == 0) { res.sub = F2SubCmd::WotStat; return res; }
    if (strcmp(p, "vfs_stat") == 0) { res.sub = F2SubCmd::VfsStat; return res; }
    if (strcmp(p, "vfs_clear") == 0) { res.sub = F2SubCmd::VfsClear; return res; }
    if (strcmp(p, "disarm") == 0) { res.sub = F2SubCmd::Disarm; return res; }
    if (strcmp(p, "disarm clear") == 0) { res.sub = F2SubCmd::DisarmClear; return res; }
    return res;
}

// ============================================================================
// 6. F2 Session Orchestrator (lives in BSS/heap, NEVER on stack!)
// ============================================================================
struct F2Session {
    F175PowerState       pwr;
    F15Orchestrator      orch;
    pdxfp::PdxFpRamVfs   vfs;
    F175IrqTimestampRing wotRing;

    bool                 initialized = false;
    bool                 spiOpened = false;
    bool                 enrollActive = false;
    bool                 verifyActive = false;
    bool                 wotStandbyActive = false;
    bool                 sessionWotWaiting = false; // True when active enroll/verify session has 0x8004(0) + GPIO 40 LEVEL_HIGH armed
    bool                 hasGkHandle = false;
    bool                 hasGkHat = false;

    uint8_t              devId0 = 0x06U;
    uint8_t              devId1 = 0x11U;
    uint32_t             sensorSubtype = kSensorSubtypeEc617;
    uint8_t              lastVbt = 0U;
    uint64_t             authId = 0ULL;
    uint64_t             preEnrollChallenge = 0ULL;
    uint32_t             nextEnrollFid = 0U;

    int                  lastRc = 0;
    int                  lastTrigRc = 0;
    int32_t              lastTaRet = 0;
    int32_t              lastKmErr = 0;
    int32_t              lastVfsErr = 0;
    const char          *lastStage = "idle";

    F2RegTable           regTable = {};
    bool                 regTableLoaded = false; // P1-18 (R6): regTable reflects a successful 0x01022005 read
    uint32_t             preEnrollFids[kMaxTemplates] = {};
    F2EnrollStepResult   lastEnroll = {};
    F2VerifyStepResult   lastVerify = {};

    // Off-stack scratch & secret buffers (NEVER printed in logs, scrubbed on disarm!)
    uint8_t              gkHandle[kGkHandleBytes] = {};
    uint8_t              gkHat[kGkHatBytes] = {};
    uint8_t              reqBuf[2048] = {};
    uint8_t              rspBuf[2048] = {};
    uint8_t              tbl08[kQualTableBytes] = {};
    uint8_t              tbl0B[kQualTableBytes] = {};
    uint8_t              gkReqBuf[192] = {};
    uint8_t              gkRspBuf[512] = {};

    // Fixed internal non-logged test secret for isolated uid=0x7e000001 Gatekeeper verification.
    static inline const uint8_t *internalSecret(size_t *outLen) {
        static const uint8_t kSecret[32] = {
            0x50,0x44,0x58,0x32,0x33,0x34,0x2D,0x4E,0x4D,0x2D,0x46,0x50,0x2D,0x46,0x32,0x2D,
            0x37,0x45,0x30,0x30,0x30,0x30,0x30,0x31,0x2D,0x49,0x53,0x4F,0x4C,0x41,0x54,0x45
        };
        if (outLen) *outLen = sizeof(kSecret);
        return kSecret;
    }

    int setGkHandle(const uint8_t *src, size_t len) {
        if (!src || len != kGkHandleBytes) return kFpErrInval;
        memcpy(gkHandle, src, kGkHandleBytes);
        hasGkHandle = true;
        return 0;
    }

    int getGkHandle(uint8_t *dst, size_t cap) const {
        if (!hasGkHandle) return kFpErrNoDev;
        if (!dst || cap < kGkHandleBytes) return kFpErrInval;
        memcpy(dst, gkHandle, kGkHandleBytes);
        return 0;
    }

    int sendEgisCmd(uint32_t bixCmdId, const uint8_t *inBuf, uint32_t inLen,
                    uint64_t expectedOutLen, size_t *outLen, int32_t *outTaRet) {
        if (outLen) *outLen = 0;
        if (outTaRet) *outTaRet = -1;
        if (!initialized || orch.egisComm == kObjNullHandle) return kFpErrNoDev;
        memset(rspBuf, 0, sizeof(rspBuf));
        // Align small commands to 1024 B (matching ree_opm_do_command); for 0x0010/0x0020 (~1.65 KiB)
        // use exact raw TCI size so bi0Size (~1695 B) + bo0Size (2048 B) = 3743 B <= 4096 B SMCI window!
        const bool align1024 = (inLen <= 1000U);
        const EgisCommResult ec = egisInvokeChunkedWithScratch(
            &F15Orchestrator::egisInvokeThunk, &orch,
            orch.egisComm, bixCmdId, orch.bixSeq++,
            inBuf, inLen, expectedOutLen, align1024,
            rspBuf, sizeof(rspBuf), orch.egisScratch);
        lastTaRet = ec.taRet;
        if (outTaRet) *outTaRet = ec.taRet;
        if (outLen) *outLen = ec.outBytes;
        if (ec.transportRc != 0) return ec.transportRc;
        return (ec.taRet == 0) ? 0 : kFpErrIo;
    }

    int ensureSpiPower(bool on) {
        if (!initialized) return kFpErrNoDev;
        if (spiOpened == on) return 0;
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        int rc = egisBuildSpiPowerStatePayload(on, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) return rc;
        rc = sendEgisCmd(kBixCmdNotifySpiPower, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        if (rc != 0) return rc;
        spiOpened = on;
        if (on) {
            rc = pwr.verifyActiveAhbCbcr();
            if (rc != 0) return rc;
        }
        return 0;
    }

    void disarmSessionWotBeforeSpi() {
        if (!sessionWotWaiting) return;
        // Mask GPIO 40 TLMM IRQ (INTR_CFG=0, INTR_STATUS=0, gIrqArmed=0) while keeping GPIO 40 in
        // PULL_UP (0x003) so the powered ET603 INT line is never pulled down mid-session.
        if (pwr.hw.prepGpio40Input) {
            (void)pwr.hw.prepGpio40Input(pwr.hw.ctx);
        } else if (pwr.hw.setGpio40Irq) {
            (void)pwr.hw.setGpio40Irq(pwr.hw.ctx, false, false, true);
        }
        sessionWotWaiting = false;
    }

    // Stock bix_agent WOT handoff after 0x0011(1)/0x0021(1) returns ftc==2, img==0 (set_detect_mode):
    //   1. 0x8004(0) turn OFF SPI clocks so no SPI traffic disturbs ET603 WOT detection;
    //   2. settle 50 ms for ET603 INT pin to pull LOW;
    //   3. refuse with -EBUSY if GPIO 40 is already HIGH (no storm);
    //   4. arm GPIO 40 LEVEL_HIGH one-shot IRQ (g40_cfg=0x003, g40_icfg=0x073, irq_armed=1).
    // Caller MUST NOT send any TA/SPI commands after this succeeds until GPIO 40 triggers or is disarmed!
    int armSessionWotAfterDetect(bool *outArmed) {
        if (outArmed) *outArmed = false;
        int rc = ensureSpiPower(false);
        if (rc != 0) {
            lastStage = "wot_spi_off";
            return rc;
        }
        pwr.sleepMs(kWotDetectSettleMs);
        if (pwr.hw.readGpio40Level && pwr.hw.readGpio40Level(pwr.hw.ctx) != 0U) {
            lastStage = "wot_g40_high";
            return kFpErrBusy;
        }
        if (pwr.hw.setGpio40Irq) {
            rc = pwr.hw.setGpio40Irq(pwr.hw.ctx, /*enable=*/true, /*resetCounters=*/false, /*levelHigh=*/true);
            if (rc != 0) {
                lastStage = "wot_irq_arm";
                return rc;
            }
        }
        sessionWotWaiting = true;
        if (outArmed) *outArmed = true;
        return 0;
    }

    int closeWotStandbyIfNeeded() {
        disarmSessionWotBeforeSpi();
        if (!wotStandbyActive) return 0;
        if (pwr.hw.setGpio40Irq) {
            (void)pwr.hw.setGpio40Irq(pwr.hw.ctx, false, false, true);
        }
        int rc = ensureSpiPower(true);
        if (rc == 0) {
            size_t plen = 0, rlen = 0;
            int32_t nret = 0;
            if (f2BuildSubcmdOnlyPayload(kBixSubcmdCancel, reqBuf, sizeof(reqBuf), &plen) == 0) {
                (void)sendEgisCmd(kBixCmdVerifyExec, reqBuf, static_cast<uint32_t>(plen), 256ULL, &rlen, &nret);
            }
            if (egisBuildVerifyClose2fPayload(reqBuf, sizeof(reqBuf), &plen) == 0) {
                (void)sendEgisCmd(kBixCmdVerifyClose, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
            }
        }
        wotStandbyActive = false;
        return rc;
    }

    int queryProp(uint32_t propId, uint64_t expectedOut, size_t *outLen) {
        size_t plen = 0;
        int32_t nret = -1;
        int rc = f2BuildGetPropPayload(propId, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) return rc;
        return sendEgisCmd(kBixCmdGetProperty, reqBuf, static_cast<uint32_t>(plen), expectedOut, outLen, &nret);
    }

    int setPropU32(uint32_t propId, uint32_t val) {
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        int rc = f2BuildSetPropU32Payload(propId, val, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) return rc;
        return sendEgisCmd(kBixCmdSetProperty, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
    }

    int setPropU64(uint32_t propId, uint64_t val) {
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        int rc = f2BuildSetPropU64Payload(propId, val, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) return rc;
        return sendEgisCmd(kBixCmdSetProperty, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
    }

    int refreshPreEnrollAndVbt() {
        if (!initialized) return kFpErrNoDev;
        int rc = closeWotStandbyIfNeeded();
        if (rc != 0) return rc;
        rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        // 0x6001 pre_enroll -> 8 B non-zero challenge
        lastStage = "pre_enroll";
        size_t rlen = 0;
        int32_t nret = -1;
        rc = sendEgisCmd(kBixCmdPreEnroll, nullptr, 0U, 8ULL, &rlen, &nret);
        if (rc != 0 || rlen < 8U) {
            lastRc = (rc != 0) ? rc : kFpErrProto;
            return lastRc;
        }
        preEnrollChallenge = f2LoadLe64(rspBuf);
        if (preEnrollChallenge == 0ULL) {
            lastRc = kFpErrProto;
            return lastRc;
        }

        // 0x01032104 authenticator_id (8 B)
        lastStage = "auth_id";
        if (queryProp(kBixPropAuthId, 8ULL, &rlen) == 0 && rlen >= 8U) {
            authId = f2LoadLe64(rspBuf);
        }

        // 0x011A6204 VBT (1 B, must be <= 0xD5)
        lastStage = "vbt";
        if (queryProp(kBixPropSensorVbt, 1ULL, &rlen) == 0 && rlen >= 1U) {
            lastVbt = rspBuf[0];
            if (!f2IsVbtOk(lastVbt)) {
                lastRc = kFpErrIo;
                return lastRc;
            }
        }
        lastStage = "ready";
        lastRc = 0;
        return 0;
    }

    int initSession(const F175HwOps &hwOps, const F15HalOps &f15Ops,
                    const pdxfp::RamVfsAllocOps &vfsOps,
                    const uint8_t *taData, size_t taBytes,
                    F15DmaBuf *preCmd, F15DmaBuf *preStage,
                    F15DmaBuf *preRpmb, F15DmaBuf *preFs,
                    F15DmaBuf *preGpfs, F15DmaBuf *preTime,
                    bool resetVfs) {
        if (initialized) {
            (void)disarm(/*clearVfs=*/false);
        }
        if (!taData || taBytes != kStockEgisapBytes) {
            lastStage = "no_ta";
            lastRc = kFpErrNoDev;
            return lastRc;
        }

        if (resetVfs || vfs.allocOps.alloc == nullptr) {
            vfs.init(vfsOps);
        }
        wotRing.reset();
        enrollActive = false;
        verifyActive = false;
        wotStandbyActive = false;
        sessionWotWaiting = false;
        spiOpened = false;
        hasGkHat = false;
        f15SecureZero(gkHat, sizeof(gkHat));
        preEnrollChallenge = 0ULL;
        authId = 0ULL;
        lastVbt = 0U;
        lastTrigRc = 0;
        nextEnrollFid = 0U;

        // 1. Power up ET603 (3.80 V bob1 + GPIO 9 HIGH + GPIO 42 HIGH)
        lastStage = "pwr_up";
        pwr.reset(hwOps);
        int rc = pwr.powerUp();
        if (rc != 0) {
            (void)pwr.powerDown();
            lastRc = rc;
            return rc;
        }

        // 2. Load egisap.mbn + keymaster64 + register 4 listeners with RAM VFS attached
        lastStage = "load_ta";
        orch.resetInPlace(f15Ops);
        orch.ramVfs = &vfs;
        rc = orch.runGate1LoadUid3AndEgisComm(taData, taBytes, preCmd, preStage);
        if (rc == 0) {
            lastStage = "reg_lstnr";
            rc = orch.registerAll4Listeners(preRpmb, preFs, preGpfs, preTime);
        }
        if (rc == 0) {
            lastStage = "init_hmac";
            rc = orch.runGate2UnsealHmacKey();
        }
        if (rc != 0) {
            (void)orch.teardown5Step();
            (void)pwr.powerDown();
            lastRc = rc;
            return rc;
        }

        initialized = true;

        // 3. Open TZ SPI clocks (0x8004 state=1) + verify QUPv3_1 AHB CBCR + 0x8001 init_sensor
        lastStage = "spi_on";
        rc = ensureSpiPower(true);
        if (rc == 0) {
            lastStage = "init_sensor";
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            rc = egisBuildInitSensor8001Payload(reqBuf, sizeof(reqBuf), &plen);
            if (rc == 0) {
                rc = sendEgisCmd(kBixCmdInitSensor, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
            }
        }
        // Query 0x01256204 sensor info (non-fatal if unavailable; defaults to EC617 {2,7})
        if (rc == 0) {
            size_t rlen = 0;
            if (queryProp(kBixPropSensorInfo128, 128ULL, &rlen) == 0 && rlen >= 8U) {
                devId0 = rspBuf[6];
                devId1 = rspBuf[7];
                sensorSubtype = f2SelectSensorSubtype(devId0, devId1);
            } else {
                sensorSubtype = kSensorSubtypeEc617;
            }
        }
        // 4. Stock bix_set_active_group order (bix_agent L15944..16021):
        //    0x0020 (mounts repository_egisdb RAM VFS & initializes sensor VBT) ->
        //    VBT <= 0xD5 -> 0x8003 (set_active_group / update_registration) ->
        //    0x002F (cleanly closes bootstrap session & saves calibration cache).
        if (rc == 0) {
            rc = verifyStart();
        }
        if (rc == 0) {
            lastStage = "active_group";
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            rc = f2BuildSetActiveGroup8003Payload(kFpRamVfsUri, 0U, reqBuf, sizeof(reqBuf), &plen);
            if (rc == 0) {
                rc = sendEgisCmd(kBixCmdSetActiveGroup, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
            }
        }
        if (rc == 0) {
            rc = verifyEnd();
        } else if (verifyActive) {
            const char *savedStage = lastStage;
            const int32_t savedTaRet = lastTaRet;
            (void)verifyEnd();
            lastStage = savedStage;
            lastTaRet = savedTaRet;
        }
        // 5. 0x6001 pre_enroll + 0x01032104 auth_id + VBT recheck
        if (rc == 0) {
            rc = refreshPreEnrollAndVbt();
        }
        if (rc != 0) {
            const char *failStage = lastStage;
            const int32_t failTaRet = lastTaRet;
            (void)disarm(/*clearVfs=*/false);
            lastStage = failStage;
            lastTaRet = failTaRet;
            lastRc = rc;
            return rc;
        }
        lastStage = "ready";
        lastRc = 0;
        return 0;
    }

    // One-time isolated uid=0x7e000001 GK_NEW_ENROLL (0x21001) inside dual-layer RAII RPMB write gate.
    int gkEnroll() {
        if (!initialized || orch.kmApp == kObjNullHandle) return kFpErrNoDev;
        lastStage = "gk_enroll";
        lastKmErr = -1;

        size_t secLen = 0;
        const uint8_t *sec = internalSecret(&secLen);
        size_t reqLen = 0;
        int rc = kmBuildGkNewEnrollReq(kGkProbeUnregisteredUid, sec, secLen,
                                       gkReqBuf, sizeof(gkReqBuf), &reqLen);
        if (rc != 0) {
            f15SecureZero(gkReqBuf, sizeof(gkReqBuf));
            lastRc = rc;
            return rc;
        }

        uint32_t actual = 0;
        {
            ScopedGkRpmbWriteGate gate(orch, kGkProbeUnregisteredUid, kKmCmdGkNewEnroll);
            if (!gate.armed || gate.rc != 0) {
                f15SecureZero(gkReqBuf, sizeof(gkReqBuf));
                lastRc = gate.rc;
                return lastRc;
            }
            memset(gkRspBuf, 0, sizeof(gkRspBuf));
            rc = orch.sendKmCompatCmd(kKmCmdGkNewEnroll, kGkProbeUnregisteredUid,
                                      gkReqBuf, reqLen, gkRspBuf, sizeof(gkRspBuf), &actual);
        }
        f15SecureZero(gkReqBuf, sizeof(gkReqBuf));

        if (rc != 0) {
            f15SecureZero(gkRspBuf, sizeof(gkRspBuf));
            lastRc = rc;
            return rc;
        }
        KmGkEnrollRsp parsed = {};
        const bool ok = kmParseGkNewEnrollRsp(gkRspBuf, actual, parsed);
        f15SecureZero(gkRspBuf, sizeof(gkRspBuf));
        if (!ok) {
            lastRc = kFpErrProto;
            return lastRc;
        }
        lastKmErr = parsed.kmError;
        if (parsed.kmError != 0 || !parsed.hasHandle) {
            lastRc = kFpErrIo;
            return lastRc;
        }
        memcpy(gkHandle, parsed.handle, kGkHandleBytes);
        f15SecureZero(parsed.handle, sizeof(parsed.handle));
        hasGkHandle = true;
        lastStage = "gk_enrolled";
        lastRc = 0;
        return 0;
    }

    // Isolated uid=0x7e000001 GK_NEW_VERIFY (0x21002) using cached 58 B handle + 0x6001 challenge -> 69 B HAT.
    int gkVerify() {
        if (!initialized || orch.kmApp == kObjNullHandle) return kFpErrNoDev;
        if (!hasGkHandle || preEnrollChallenge == 0ULL) return kFpErrInval;
        lastStage = "gk_verify";
        lastKmErr = -1;

        size_t secLen = 0;
        const uint8_t *sec = internalSecret(&secLen);
        size_t reqLen = 0;
        int rc = kmBuildGkNewVerifyReq(kGkProbeUnregisteredUid, preEnrollChallenge,
                                       gkHandle, kGkHandleBytes, sec, secLen,
                                       true, gkReqBuf, sizeof(gkReqBuf), &reqLen);
        if (rc != 0) {
            f15SecureZero(gkReqBuf, sizeof(gkReqBuf));
            lastRc = rc;
            return rc;
        }

        uint32_t actual = 0;
        {
            ScopedGkRpmbWriteGate gate(orch, kGkProbeUnregisteredUid, kKmCmdGkNewVerify);
            if (!gate.armed || gate.rc != 0) {
                f15SecureZero(gkReqBuf, sizeof(gkReqBuf));
                lastRc = gate.rc;
                return lastRc;
            }
            memset(gkRspBuf, 0, sizeof(gkRspBuf));
            rc = orch.sendKmCompatCmd(kKmCmdGkNewVerify, kGkProbeUnregisteredUid,
                                      gkReqBuf, reqLen, gkRspBuf, sizeof(gkRspBuf), &actual);
        }
        f15SecureZero(gkReqBuf, sizeof(gkReqBuf));

        if (rc != 0) {
            f15SecureZero(gkRspBuf, sizeof(gkRspBuf));
            lastRc = rc;
            return rc;
        }
        KmGkVerifyHatRsp parsed = {};
        const bool ok = kmParseGkNewVerifyRspHat(gkRspBuf, actual, parsed);
        f15SecureZero(gkRspBuf, sizeof(gkRspBuf));
        if (!ok) {
            lastRc = kFpErrProto;
            return lastRc;
        }
        lastKmErr = parsed.kmError;
        if (parsed.kmError != 0 || !parsed.hasHat) {
            lastRc = kFpErrIo;
            return lastRc;
        }
        memcpy(gkHat, parsed.hat, kGkHatBytes);
        f15SecureZero(parsed.hat, sizeof(parsed.hat));
        hasGkHat = true;
        lastStage = "gk_verified";
        lastRc = 0;
        return 0;
    }

    int enrollStart() {
        if (!initialized) return kFpErrNoDev;
        if (!hasGkHat) return kFpErrPerm;
        if (verifyActive) (void)verifyEnd();
        if (enrollActive) (void)enrollEnd();
        int rc = closeWotStandbyIfNeeded();
        if (rc != 0) return rc;
        if (pwr.hw.prepGpio40Input) (void)pwr.hw.prepGpio40Input(pwr.hw.ctx);
        rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        // P1-13: Snapshot existing 0x01022005 registration table BEFORE enroll so reused
        // lower slots can be identified by exact set-difference after commit!
        (void)listTemplates();
        memcpy(preEnrollFids, regTable.fids, sizeof(preEnrollFids));

        lastStage = "enroll_start";
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        rc = f2BuildEnrollStart10Payload(gkHat, sensorSubtype, 0U, kFpRamVfsUri,
                                         tbl08, tbl0B, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) {
            lastRc = rc;
            return rc;
        }
        rc = sendEgisCmd(kBixCmdEnrollStart, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        f15SecureZero(reqBuf, plen);
        if (rc != 0) {
            lastRc = rc;
            return rc;
        }
        enrollActive = true;
        lastEnroll = {};
        nextEnrollFid = 0U;
        // Stock bix_agent checks 0x011A6204 VBT <= 0xD5 immediately after 0x0010/0x0020 session open
        if (queryProp(kBixPropSensorVbt, 1ULL, &rlen) == 0 && rlen >= 1U) {
            lastVbt = rspBuf[0];
            if (!f2IsVbtOk(lastVbt)) {
                (void)enrollEnd();
                lastStage = "vbt_fault";
                lastRc = kFpErrIo;
                return lastRc;
            }
        }
        // Stock bix_agent L2569 (ree_set_enrollment_trigger_type): set 0x01084004 = 1 (hardware WOT IRQ)
        lastTrigRc = setPropU32(kBixPropEnrollTriggerType, 1U);
        // Stock bix_agent L2658 (ree_get_enrollment_fid): query 0x01022006 (non-fatal)
        if (queryProp(kBixPropNextFid, 4ULL, &rlen) == 0 && rlen >= 4U) {
            nextEnrollFid = loadLe32(rspBuf);
        }
        lastTaRet = 0;
        lastStage = "enrolling";
        lastRc = 0;
        return 0;
    }

    int enrollStep(F2SubCmd stepCmd) {
        if (!initialized || !enrollActive) return kFpErrNoDev;
        disarmSessionWotBeforeSpi();
        if (pwr.hw.prepGpio40Input) (void)pwr.hw.prepGpio40Input(pwr.hw.ctx);
        int rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        F2EnrollStepResult res = {};

        auto runSubInto = [&](uint32_t subcmd, F2EnrollStepResult *dst) -> int {
            int s = f2BuildSubcmdOnlyPayload(subcmd, reqBuf, sizeof(reqBuf), &plen);
            if (s != 0) return s;
            s = sendEgisCmd(kBixCmdEnrollExec, reqBuf, static_cast<uint32_t>(plen), 1024ULL, &rlen, &nret);
            if (s != 0) return s;
            if (dst) (void)f2ParseEnrollRet11Response(rspBuf, rlen, dst);
            return 0;
        };

        auto runCommit = [&]() -> int {
            int s = f2BuildEnrollCommit11Payload(kFpIdentityType, kFpDefaultUser, 0U, reqBuf, sizeof(reqBuf), &plen);
            if (s != 0) return s;
            s = sendEgisCmd(kBixCmdEnrollExec, reqBuf, static_cast<uint32_t>(plen), 1024ULL, &rlen, &nret);
            if (s != 0) return s;
            // Stock bix_agent L4083 + P1-14: fail-closed commit verification.
            // Missing/malformed RET TLV OR non-zero RET+0x00 errCode MUST fail & refresh regTable!
            F2EnrollStepResult commitRet = {};
            const int parseRc = f2ParseEnrollRet11Response(rspBuf, rlen, &commitRet);
            if (parseRc != 0 || !commitRet.hasRet) {
                res.commitErr = kFpErrProto;
                res.errCode   = kFpErrProto;
                res.committed = false;
                (void)listTemplates();
                return kFpErrProto;
            }
            res.commitErr = commitRet.errCode;
            if (commitRet.errCode != 0) {
                res.errCode   = commitRet.errCode;
                res.committed = false;
                (void)listTemplates();
                return kFpErrProto;
            }
            const int listRc = listTemplates();
            if (listRc != 0) {
                res.commitErr = listRc;
                res.errCode   = listRc;
                res.committed = false;
                return listRc;
            }
            // P1-13: Identify newly committed fid via exact set-difference vs preEnrollFids
            // (prevents mis-binding an older fid in a higher slot when a lower slot is reused!).
            uint32_t newFid = 0U;
            for (size_t i = 0; i < kMaxTemplates; ++i) {
                const uint32_t cand = regTable.fids[i];
                if (cand == 0U) continue;
                bool existed = false;
                for (size_t j = 0; j < kMaxTemplates; ++j) {
                    if (preEnrollFids[j] == cand) { existed = true; break; }
                }
                if (!existed) {
                    if (nextEnrollFid != 0U && cand == nextEnrollFid) { newFid = cand; break; }
                    newFid = cand;
                }
            }
            if (newFid == 0U && nextEnrollFid != 0U) {
                for (size_t i = 0; i < kMaxTemplates; ++i) {
                    if (regTable.fids[i] == nextEnrollFid) { newFid = nextEnrollFid; break; }
                }
            }
            if (newFid == 0U) {
                // State inconsistency: TA returned RET err==0 yet 0x01022005 shows no new fid!
                res.commitErr = kFpErrProto;
                res.errCode   = kFpErrProto;
                res.committed = false;
                return kFpErrProto;
            }
            res.fid = newFid;
            res.committed = true;
            return 0;
        };

        if (stepCmd == F2SubCmd::EnrollStepArm) {
            // Stock WOT arm path: 1st 0x0011(1) -> ftc==2, img==0 (set_detect_mode) ->
            // 0x8004(0) SPI OFF + settle 50 ms + GPIO 40 LEVEL_HIGH 0x073 one-shot IRQ.
            lastStage = "enroll_wot_arm";
            rc = runSubInto(kBixSubcmdCapture, &res);
            if (rc == 0 && res.hasRet && res.ftc == kBixFtcDetectArmed && res.imgStatus == kBixImgNone) {
                rc = armSessionWotAfterDetect(&res.wotArmed);
                if (rc == 0) lastStage = "enroll_wot_armed";
            }
        } else if (stepCmd == F2SubCmd::EnrollStepCap) {
            lastStage = "enroll_cap";
            rc = runSubInto(kBixSubcmdCapture, &res);
        } else if (stepCmd == F2SubCmd::EnrollStepOff) {
            lastStage = "enroll_off";
            rc = runSubInto(kBixSubcmdFingerOff, &res);
        } else if (stepCmd == F2SubCmd::EnrollStepProc) {
            lastStage = "enroll_proc";
            rc = runSubInto(kBixSubcmdProcess, &res);
            if (rc == 0 && res.ftx == kBixFtxDuplicate) {
                // Stock bix_agent L3125: acknowledge duplicate via 0x0011(0xFE) to return FSM to st_wait
                (void)runSubInto(kBixSubcmdSkipLearn, nullptr);
            }
        } else if (stepCmd == F2SubCmd::EnrollStepCommit) {
            lastStage = "enroll_commit";
            rc = runCommit();
        } else {
            // Auto (post-WOT-IRQ or direct):
            //   1. 0x0011(1) capture:
            //      - If ftc==2, img==0 (initial or THL recalibration): auto-arm WOT (0x8004(0) + GPIO 40 0x073)
            //      - If ftc==4 (THH real image captured): run 0x0011(3) process ->
            //        if ftx==2 (duplicate) send 0x0011(0xFE); if ftx==5 (done) send 0x0011(6) commit!
            lastStage = "enroll_auto_cap";
            rc = runSubInto(kBixSubcmdCapture, &res);
            if (rc == 0 && res.hasRet && res.ftc == kBixFtcDetectArmed && res.imgStatus == kBixImgNone) {
                rc = armSessionWotAfterDetect(&res.wotArmed);
                if (rc == 0) lastStage = "enroll_wot_armed";
            } else if (rc == 0 && res.ftc == kBixFtcDone) {
                lastStage = "enroll_auto_proc";
                rc = runSubInto(kBixSubcmdProcess, &res);
                if (rc == 0 && res.ftx == kBixFtxDuplicate) {
                    (void)runSubInto(kBixSubcmdSkipLearn, nullptr);
                } else if (rc == 0 && res.ftx == kBixFtxDone) {
                    lastStage = "enroll_auto_commit";
                    rc = runCommit();
                }
            }
        }

        // CRITICAL: Never send ANY TA/SPI command (such as 0x01074004 pct query) once WOT is armed (SPI OFF)!
        if (rc == 0 && !res.wotArmed) {
            size_t pctLen = 0;
            if (queryProp(kBixPropEnrollPct, 1ULL, &pctLen) == 0 && pctLen >= 1U) {
                res.pct = rspBuf[0];
            }
            if (res.committed) res.pct = 100U;
        }
        lastEnroll = res;
        lastRc = rc;
        return rc;
    }

    int enrollEnd() {
        if (!initialized) return kFpErrNoDev;
        disarmSessionWotBeforeSpi();
        if (!enrollActive) return 0;
        lastStage = "enroll_end";
        (void)ensureSpiPower(true);
        size_t plen = 0, rlen = 0;
        int32_t nret = 0;
        if (f2BuildSubcmdOnlyPayload(kBixSubcmdCancel, reqBuf, sizeof(reqBuf), &plen) == 0) {
            (void)sendEgisCmd(kBixCmdEnrollExec, reqBuf, static_cast<uint32_t>(plen), 256ULL, &rlen, &nret);
        }
        int rc = egisBuildVerifyClose2fPayload(reqBuf, sizeof(reqBuf), &plen); // empty TLV {0,0}
        if (rc == 0) {
            rc = sendEgisCmd(kBixCmdEnrollClose, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        }
        enrollActive = false;
        lastRc = rc;
        return rc;
    }

    // ZERO Gatekeeper calls, ZERO RPMB writes!
    int verifyStart() {
        if (!initialized) return kFpErrNoDev;
        if (enrollActive) (void)enrollEnd();
        if (verifyActive) (void)verifyEnd();
        int rc = closeWotStandbyIfNeeded();
        if (rc != 0) return rc;
        if (pwr.hw.prepGpio40Input) (void)pwr.hw.prepGpio40Input(pwr.hw.ctx);
        rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        lastStage = "verify_start";
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        rc = f2BuildVerifyStart20Payload(sensorSubtype, 0U, kFpRamVfsUri,
                                         tbl08, tbl0B, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) {
            lastRc = rc;
            return rc;
        }
        rc = sendEgisCmd(kBixCmdVerifyStart, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        if (rc != 0) {
            lastRc = rc;
            return rc;
        }
        verifyActive = true;
        lastVerify = {};
        if (queryProp(kBixPropSensorVbt, 1ULL, &rlen) == 0 && rlen >= 1U) {
            lastVbt = rspBuf[0];
            if (!f2IsVbtOk(lastVbt)) {
                (void)verifyEnd();
                lastStage = "vbt_fault";
                lastRc = kFpErrIo;
                return lastRc;
            }
        }
        // Stock bix_agent L8140..L8144: set 0x010B4204 = 1 (hardware WOT IRQ) & 0x01012006 operation_id
        lastTrigRc = setPropU32(kBixPropVerifyTriggerType, 1U);
        const uint64_t verifyOpId = (preEnrollChallenge != 0ULL) ? preEnrollChallenge : 0x4632564552494659ULL;
        (void)setPropU64(kBixPropVerifyOpId, verifyOpId);
        lastTaRet = 0;
        lastStage = "verifying";
        lastRc = 0;
        return 0;
    }

    int verifyStep(F2SubCmd stepCmd) {
        if (!initialized || !verifyActive) return kFpErrNoDev;
        disarmSessionWotBeforeSpi();
        if (pwr.hw.prepGpio40Input) (void)pwr.hw.prepGpio40Input(pwr.hw.ctx);
        int rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        F2VerifyStepResult res = {};

        auto runSubInto = [&](uint32_t subcmd, F2VerifyStepResult *dst) -> int {
            int s = f2BuildSubcmdOnlyPayload(subcmd, reqBuf, sizeof(reqBuf), &plen);
            if (s != 0) return s;
            s = sendEgisCmd(kBixCmdVerifyExec, reqBuf, static_cast<uint32_t>(plen), 1024ULL, &rlen, &nret);
            if (s != 0) return s;
            if (dst) (void)f2ParseVerifyRvt21Response(rspBuf, rlen, dst);
            f15SecureZero(rspBuf, sizeof(rspBuf)); // Scrub any 0x54415441 HAT bytes immediately!
            return 0;
        };

        auto finalizeMatchedFsm = [&]() -> void {
            // Stock bix_agent L8364..L8427 & egisap bix_fsm_verification_impl.c L7083/L7397:
            // After MATCH (ftm==2), FSM enters st_finalizing(4) and requires 0x0021(0xFE) (skip learn)
            // or 0x0021(7) (learn) to advance through st_final -> st_wait(0) for subsequent trials!
            (void)runSubInto(kBixSubcmdSkipLearn, nullptr);
            if (res.matchedSlot < kMaxTemplates) {
                const uint32_t cachedFid = regTable.fids[res.matchedSlot];
                (void)listTemplates();
                res.matchedFid = (regTable.fids[res.matchedSlot] != 0U) ? regTable.fids[res.matchedSlot] : cachedFid;
            }
        };

        if (stepCmd == F2SubCmd::VerifyStepArm) {
            // Stock WOT arm path: 1st 0x0021(1) -> ftc==2, img==0 (set_detect_mode) ->
            // 0x8004(0) SPI OFF + settle 50 ms + GPIO 40 LEVEL_HIGH 0x073 one-shot IRQ.
            lastStage = "verify_wot_arm";
            rc = runSubInto(kBixSubcmdCapture, &res);
            res.capErr = res.errCode;
            res.capImg = res.imgStatus;
            res.capFtc = res.ftc;
            if (rc == 0 && res.hasRvt && res.ftc == kBixFtcDetectArmed && res.imgStatus == kBixImgNone) {
                rc = armSessionWotAfterDetect(&res.wotArmed);
                if (rc == 0) lastStage = "verify_wot_armed";
            }
        } else if (stepCmd == F2SubCmd::VerifyStepCap) {
            lastStage = "verify_cap";
            rc = runSubInto(kBixSubcmdCapture, &res);
            res.capErr = res.errCode;
            res.capImg = res.imgStatus;
            res.capFtc = res.ftc;
        } else if (stepCmd == F2SubCmd::VerifyStepOff) {
            lastStage = "verify_off";
            rc = runSubInto(kBixSubcmdFingerOff, &res);
            res.capErr = res.errCode;
            res.capImg = res.imgStatus;
            res.capFtc = res.ftc;
        } else if (stepCmd == F2SubCmd::VerifyStepMatch) {
            lastStage = "verify_match";
            rc = runSubInto(kBixSubcmdProcess, &res);
            res.matchErr = res.errCode;
            if (rc == 0 && res.matched) {
                finalizeMatchedFsm();
            }
        } else {
            // Auto (post-WOT-IRQ or direct):
            //   1. 0x0021(1) capture:
            //      - If ftc==2, img==0 (initial or THL recalibration): auto-arm WOT (0x8004(0) + GPIO 40 0x073)
            //      - If ftc==4 (THH real image captured): run 0x0021(3) match ->
            //        if ftm==2 (MATCHED) send 0x0021(0xFE) to return FSM to st_wait + resolve fid!
            lastStage = "verify_auto_cap";
            rc = runSubInto(kBixSubcmdCapture, &res);
            const int32_t  savedCapErr = res.errCode;
            const uint32_t savedCapImg = res.imgStatus;
            const uint32_t savedCapFtc = res.ftc;
            if (rc == 0 && res.hasRvt && res.ftc == kBixFtcDetectArmed && res.imgStatus == kBixImgNone) {
                res.capErr = savedCapErr;
                res.capImg = savedCapImg;
                res.capFtc = savedCapFtc;
                rc = armSessionWotAfterDetect(&res.wotArmed);
                if (rc == 0) lastStage = "verify_wot_armed";
            } else if (rc == 0 && res.ftc == kBixFtcDone) {
                lastStage = "verify_auto_match";
                rc = runSubInto(kBixSubcmdProcess, &res);
                res.capErr   = savedCapErr;
                res.capImg   = savedCapImg;
                res.capFtc   = savedCapFtc;
                res.matchErr = res.errCode;
                if (rc == 0 && res.matched) {
                    finalizeMatchedFsm();
                }
            } else {
                res.capErr = savedCapErr;
                res.capImg = savedCapImg;
                res.capFtc = savedCapFtc;
            }
        }

        lastVerify = res;
        lastRc = rc;
        return rc;
    }

    int verifyEnd() {
        if (!initialized) return kFpErrNoDev;
        disarmSessionWotBeforeSpi();
        if (!verifyActive) return 0;
        lastStage = "verify_end";
        (void)ensureSpiPower(true);
        size_t plen = 0, rlen = 0;
        int32_t nret = 0;
        if (f2BuildSubcmdOnlyPayload(kBixSubcmdCancel, reqBuf, sizeof(reqBuf), &plen) == 0) {
            (void)sendEgisCmd(kBixCmdVerifyExec, reqBuf, static_cast<uint32_t>(plen), 256ULL, &rlen, &nret);
        }
        int rc = egisBuildVerifyClose2fPayload(reqBuf, sizeof(reqBuf), &plen);
        if (rc == 0) {
            rc = sendEgisCmd(kBixCmdVerifyClose, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        }
        verifyActive = false;
        lastRc = rc;
        return rc;
    }

    int listTemplates() {
        if (!initialized) return kFpErrNoDev;
        disarmSessionWotBeforeSpi();
        (void)ensureSpiPower(true);
        lastStage = "list";
        size_t rlen = 0;
        int rc = queryProp(kBixPropRegTable, kRegTableBytes, &rlen);
        if (rc != 0) {
            // Empty DB may return non-zero from TZ before first enroll; treat as empty table if 0 files
            if (vfs.stats().fileCount == 0U) {
                regTable = {};
                regTableLoaded = true;
                lastRc = 0;
                return 0;
            }
            regTableLoaded = false;
            lastRc = rc;
            return rc;
        }
        rc = f2ParseRegTable01022005(rspBuf, rlen, &regTable);
        regTableLoaded = (rc == 0);
        lastRc = rc;
        return rc;
    }

    int nonCaptureStart20() {
        if (!initialized) return kFpErrNoDev;
        if (enrollActive) (void)enrollEnd();
        if (verifyActive) (void)verifyEnd();
        int rc = closeWotStandbyIfNeeded();
        if (rc != 0) return rc;
        rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        lastStage = "del_20";
        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        rc = f2BuildNonCaptureStart20Payload(kFpRamVfsUri, reqBuf, sizeof(reqBuf), &plen);
        if (rc != 0) {
            lastRc = rc;
            return rc;
        }
        rc = sendEgisCmd(kBixCmdVerifyStart, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        if (rc != 0) {
            lastVfsErr = vfs.stats().lastErrno;
            lastRc = rc;
            return rc;
        }
        verifyActive = true;
        return 0;
    }

    int nonCaptureEnd2f() {
        if (!initialized || !verifyActive) return 0;
        size_t plen = 0, rlen = 0;
        int32_t nret = 0;
        int rc = egisBuildVerifyClose2fPayload(reqBuf, sizeof(reqBuf), &plen);
        if (rc == 0) {
            rc = sendEgisCmd(kBixCmdVerifyClose, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        }
        verifyActive = false;
        return rc;
    }

    int deleteTemplates(uint32_t fid, bool deleteAll, uint32_t *outDeleted) {
        if (outDeleted) *outDeleted = 0U;
        lastVfsErr = 0;
        if (!initialized) return kFpErrNoDev;
        if (enrollActive) (void)enrollEnd();
        if (verifyActive) (void)verifyEnd();
        int rc = closeWotStandbyIfNeeded();
        if (rc != 0) return rc;
        rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        lastStage = "del_list";
        rc = listTemplates();
        if (rc != 0) {
            lastVfsErr = vfs.stats().lastErrno;
            return rc;
        }

        // Stock bix_remove (bix_agent L17100..17252): always open non-capture 0x0020 workflow
        // (0x21040104={0,0}, 0x42040101={1,0}, 0x42048102={3,1}, 0xA0040101, 0xA1040102=1, 0x20040102=1)
        // so repository_egisdb is mounted for 0x3003 without touching sensor capture state.
        rc = nonCaptureStart20();
        if (rc != 0) {
            lastVfsErr = vfs.stats().lastErrno;
            return rc;
        }

        const char *idStr = (regTable.identity[0] != '\0') ? regTable.identity : kFpDefaultUser;
        uint32_t deleted = 0;
        for (uint8_t slot = 0; slot < kMaxTemplates; ++slot) {
            if (regTable.fids[slot] == 0U) continue;
            if (!deleteAll && regTable.fids[slot] != fid) continue;
            lastStage = "del_3003";
            size_t plen = 0, rlen = 0;
            int32_t nret = -1;
            rc = f2BuildRemoveTemplate3003Payload(kFpIdentityType, slot, idStr, reqBuf, sizeof(reqBuf), &plen);
            if (rc != 0) {
                const int32_t failVfsErr = vfs.stats().lastErrno;
                (void)nonCaptureEnd2f();
                lastStage = "del_3003";
                lastVfsErr = failVfsErr;
                lastRc = rc;
                return rc;
            }
            // Match bix_agent::ree_execute_non_capture_task (L14101): pass non-zero output capacity.
            rc = sendEgisCmd(kBixCmdRemoveTemplate, reqBuf, static_cast<uint32_t>(plen), 64ULL, &rlen, &nret);
            if (rc != 0) {
                const int32_t failTaRet = lastTaRet;
                const int32_t failVfsErr = vfs.stats().lastErrno;
                (void)nonCaptureEnd2f();
                lastStage = "del_3003";
                lastTaRet = failTaRet;
                lastVfsErr = failVfsErr;
                lastRc = rc;
                return rc;
            }
            ++deleted;
        }
        (void)nonCaptureEnd2f();
        if (outDeleted) *outDeleted = deleted;
        (void)listTemplates();
        lastVfsErr = vfs.stats().lastErrno;
        lastStage = "del_done";
        lastTaRet = 0;
        lastRc = 0;
        return 0;
    }

    // Reuses proven F1.75 b15 WOT detect-mode arming (LEVEL_HIGH 0x72/0x73 one-shot GPIO 40 IRQ).
    int wotArm() {
        if (!initialized) return kFpErrNoDev;
        if (enrollActive) (void)enrollEnd();
        if (verifyActive) (void)verifyEnd();
        (void)closeWotStandbyIfNeeded();

        int rc = ensureSpiPower(true);
        if (rc != 0) return rc;

        // Prep GPIO 40 input pull-up + POR reset pulse on GPIO 42 before standby 0x0020 + 0x0021(9)
        if (pwr.hw.prepGpio40Input) (void)pwr.hw.prepGpio40Input(pwr.hw.ctx);
        (void)pwr.pulseGpio42Reset();

        size_t plen = 0, rlen = 0;
        int32_t nret = -1;
        lastStage = "wot_20";
        rc = egisBuildVerifyStart20Payload(reqBuf, sizeof(reqBuf), &plen);
        if (rc == 0) {
            rc = sendEgisCmd(kBixCmdVerifyStart, reqBuf, static_cast<uint32_t>(plen), 0ULL, &rlen, &nret);
        }
        if (rc == 0) {
            wotStandbyActive = true;
            lastStage = "wot_21_9";
            rc = egisBuildVerifyExec21Payload(kBixSubcmdDetectArm, reqBuf, sizeof(reqBuf), &plen);
            if (rc == 0) {
                rc = sendEgisCmd(kBixCmdVerifyExec, reqBuf, static_cast<uint32_t>(plen), 512ULL, &rlen, &nret);
            }
        }
        if (rc == 0) {
            lastStage = "wot_spi_off";
            rc = ensureSpiPower(false);
        }
        if (rc == 0) {
            pwr.sleepMs(kWotDetectSettleMs);
            if (pwr.hw.readGpio40Level && pwr.hw.readGpio40Level(pwr.hw.ctx) != 0U) {
                lastStage = "wot_g40_high";
                rc = kFpErrBusy;
            }
        }
        if (rc == 0 && pwr.hw.setGpio40Irq) {
            lastStage = "wot_irq_arm";
            rc = pwr.hw.setGpio40Irq(pwr.hw.ctx, true, false, true);
        }
        if (rc == 0) lastStage = "wot_armed";
        lastRc = rc;
        return rc;
    }

    int disarm(bool clearVfs) {
        if (pwr.hw.setGpio40Irq) {
            (void)pwr.hw.setGpio40Irq(pwr.hw.ctx, false, false, true);
        }
        if (initialized) {
            if (enrollActive) (void)enrollEnd();
            if (verifyActive) (void)verifyEnd();
            if (wotStandbyActive) (void)closeWotStandbyIfNeeded();
            if (spiOpened) (void)ensureSpiPower(false);
            (void)orch.teardown5Step();
            initialized = false;
        }
        // Safe power-down: GPIO 42 LOW -> GPIO 9 LOW -> 50 ms discharge -> bob1 3400 mV + GPIO 40 PULL_DOWN 0x001
        const int pdRc = pwr.powerDown();
        if (pwr.hw.setGpio40Irq) {
            (void)pwr.hw.setGpio40Irq(pwr.hw.ctx, false, true, true);
        }
        f15SecureZero(gkHat, sizeof(gkHat));
        f15SecureZero(reqBuf, sizeof(reqBuf));
        f15SecureZero(rspBuf, sizeof(rspBuf));
        f15SecureZero(gkReqBuf, sizeof(gkReqBuf));
        f15SecureZero(gkRspBuf, sizeof(gkRspBuf));
        hasGkHat = false;
        preEnrollChallenge = 0ULL;
        enrollActive = false;
        verifyActive = false;
        wotStandbyActive = false;
        sessionWotWaiting = false;
        spiOpened = false;
        if (clearVfs) {
            f15SecureZero(gkHandle, sizeof(gkHandle));
            hasGkHandle = false;
            vfs.reset();
            vfs.seedDefaultDirs();
        }
        lastStage = "disarmed";
        lastRc = pdRc;
        return pdRc;
    }
};

} // namespace pdx_fp_f2

#endif // PDX_FP_F2_CORE_H
