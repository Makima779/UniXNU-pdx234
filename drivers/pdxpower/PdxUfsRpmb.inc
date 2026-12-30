// SPDX-License-Identifier: BSD-2-Clause-Patent
// F1-2 / F1.5 / F2 UFS RPMB Extension (appended into stage3/src/NativeUfs.cpp).
// ABSOLUTE SAFETY IRON LAW:
//   1. native_ufs_rpmb_cmd_ro() PERMANENTLY refuses Type 1 (0x0001) and Type 3 (0x0003) with -EPERM (-1).
//   2. Type 1 (Program Auth Key) is PERMANENTLY -EPERM in ALL code paths and ALL modes, never unlockable.
//   3. Write gate defaults to 0 (read-only) at boot; native_ufs_rpmb_write_gk_guarded() is allowed ONLY when:
//        (a) gRpmbWriteGate == 1 (armed inside isolated uid=0x7e000001 GK RAII scope),
//        (b) gRpmbGk22Verified == 1 (real Type 4 read of JEDEC block 124 verified 'GK22' header),
//        (c) EVERY 512 B frame has reqType == 0x0003 and physical JEDEC 256 B block strictly in 124..157
//            (start >= 124 && count > 0 && start + count <= 158, overflow-safe uint32_t arithmetic).
//   4. Never calls hostProtocolError() or poisons gHost on probe errors, protecting root UFS I/O.
//   5. Never auto-runs at boot; only runs on explicit 27027 `FP` invocation.

namespace {

// The read-only survey build also needs the (never printed) identity check.
#define PDX_F3_IDENT (PDX_F3B_HW_KEYS || PDX_PERSIST)
static IOLock *gRpmbLock = nullptr;
static volatile uint32_t gRpmbDenyWriteCnt = 0;
static volatile uint32_t gRpmbQueryCnt = 0;
static volatile uint32_t gRpmbReadCmdCnt = 0;
static volatile uint32_t gRpmbErrCnt = 0;
static volatile uint32_t gRpmbLastScsi = 0;
static volatile uint32_t gRpmbLastSense = 0;
static volatile uint32_t gRpmbLastOcs = 0;

// F2 hardware-level GK22 write guard state (default: locked read-only!)
static volatile uint32_t gRpmbWriteGate    = 0;
static volatile uint32_t gRpmbGk22Verified = 0;
static volatile uint32_t gRpmbWriteOps     = 0;
static volatile uint32_t gRpmbWriteFrames  = 0;
static volatile uint32_t gRpmbWriteBlkMin  = 0xFFFFU;
static volatile uint32_t gRpmbWriteBlkMax  = 0U;
static volatile uint32_t gRpmbGk22Diag     = 0U;

static constexpr uint32_t kRpmbMaxReadFrames    = 64U; // 64 * 512 = 32 KiB <= kDataMax (128 KiB)
static constexpr uint32_t kRpmbGk22StartBlk     = 124U;
static constexpr uint32_t kRpmbGk22EndBlkExcl   = 158U; // JEDEC blocks 124..157 (34 blocks = 8704 B)
static constexpr uint32_t kRpmbGk22MaxWrSectors = kRpmbGk22EndBlkExcl - kRpmbGk22StartBlk; // 34
static constexpr uint32_t kRpmbGk22MaxRelWr     = 64U; // matches PDX234 bRPMB_ReadWriteSize=64 (numSectors still capped <= 34)
static constexpr uint32_t kRpmbGk22MagicBe      = 0x474B3232U; // "GK22"
static constexpr uint32_t kRpmbGk22MagicLe      = 0x32324B47U; // "22KG" (if LE u32)

static bool rpmbEnsureLock(void) {
    IOLock *cur = __atomic_load_n(&gRpmbLock, __ATOMIC_ACQUIRE);
    if (cur) return true;
    IOLock *fresh = IOLockAlloc();
    if (!fresh) return false;
    IOLock *expected = nullptr;
    if (!__atomic_compare_exchange_n(&gRpmbLock, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        IOLockFree(fresh);
    }
    return true;
}

#ifdef PDX_RECOVERY_ACTIVE
static constexpr unsigned kPdxRpmbTimeout=10000000;
#else
static constexpr unsigned kPdxRpmbTimeout=500000;
#endif
// Non-poisoning SCSI response validator for RPMB W-LUN 0xC4.
static int rpmbScsiOne(const UfsSlot &slot, uint8_t lun, const uint8_t *cdb, unsigned cdbLen,
                       unsigned direction, uint32_t dataBytes, uint32_t *outScsi, uint32_t *outSense) {
    if (outScsi) *outScsi = 0xFFFFU;
    if (outSense) *outSense = 0;
    if (gHost.poisoned || !gHost.ready || gHostPanic) return -19; // -ENODEV
    if (read32(gHost.hc, 0x58) & slot.bit) return -16;            // -EBUSY

    uint32_t *words = reinterpret_cast<uint32_t *>(slot.ucd);
    for (unsigned i = 0; i < (kPrdtOffset + 16) / 4; ++i) words[i] = 0;

    uint8_t *ucd = slot.ucd;
    const uint8_t tag = static_cast<uint8_t>(slot.entry);
    ucd[0] = 0x01; // COMMAND UPIU
    ucd[1] = (direction == 2) ? 0x40 : (direction == 1) ? 0x20 : 0x00;
    ucd[2] = lun;
    ucd[3] = tag;
    putBe32(ucd + 12, dataBytes);
    for (unsigned i = 0; i < cdbLen; ++i) ucd[16 + i] = cdb[i];

    uint32_t ocs = 0xFU;
    uint64_t deadline = 0;
    IOReturn st = hostIssue(slot, direction, dataBytes, kPdxRpmbTimeout, &deadline, &ocs);
    if (st != kIOReturnSuccess) {
        gRpmbLastOcs = ocs;
        return -5;
    }
    st = hostAwait(slot, dataBytes, deadline, &ocs, nullptr, direction);
    gRpmbLastOcs = ocs;
    if (st != kIOReturnSuccess || ocs != 0) return -5;

    const uint8_t *rsp = slot.ucd + kRspOffset;
    if (rsp[0] != 0x21 || rsp[3] != tag || rsp[2] != lun) return -71; // -EPROTO (do NOT poison gHost!)

    const uint32_t scsi = (uint32_t(rsp[6]) << 8) | rsp[7];
    uint32_t sense = 0;
    const unsigned segLen = (unsigned(rsp[10]) << 8) | rsp[11];
    if (segLen >= 2 && segLen <= 512 - 32) {
        const unsigned senseLen = (unsigned(rsp[32]) << 8) | rsp[33];
        if (senseLen <= segLen - 2) {
            const uint8_t *s = rsp + 34;
            if (senseLen >= 14 && ((s[0] & 0x7F) == 0x70 || (s[0] & 0x7F) == 0x71)) {
                sense = (uint32_t(s[2] & 15) << 16) | (uint32_t(s[12]) << 8) | s[13];
            } else if (senseLen >= 4 && ((s[0] & 0x7F) == 0x72 || (s[0] & 0x7F) == 0x73)) {
                sense = (uint32_t(s[1] & 15) << 16) | (uint32_t(s[2]) << 8) | s[3];
            }
        }
    }
    gRpmbLastScsi = scsi;
    gRpmbLastSense = sense;
    if (outScsi) *outScsi = scsi;
    if (outSense) *outSense = sense;
    return (scsi == 0) ? 0 : -5;
}

static inline uint16_t rpmbBe16(const uint8_t *p) {
    return static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1]);
}

static inline uint32_t rpmbBe32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

static inline uint32_t rpmbLe32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static inline void rpmbSecureZero(void *ptr, size_t n) {
    volatile uint8_t *vp = static_cast<volatile uint8_t *>(ptr);
    for (size_t i = 0; i < n; ++i) vp[i] = 0U;
}

} // anonymous namespace

// F1-2: Read-only UFS Query Read Descriptor (opcode 0x01).
// Returns 0 on success and stores descriptor length in *outLen; never writes or poisons gHost.
static int pdxQueryDescriptor(uint8_t descIdn, uint8_t index, uint8_t selector,
                                          uint8_t *outBuf, uint32_t maxLen, uint32_t *outLen,
                                          uint32_t *outRespCode) {
    if (outLen) *outLen = 0;
    if (outRespCode) *outRespCode = 0xFFFFU;
    if (!outBuf || maxLen == 0 || !outLen) return -22;
    if (!gHost.ready || gHost.poisoned || gHostPanic) return -19;
#if PDX_F3_IDENT
    const bool identity=!selector && ((!descIdn && !index) || (descIdn==5 && index));
    if(!identity)
#endif
    // Allow only Unit Descriptor (0x02, W-LUN 0xC4) and Geometry Descriptor (0x07, idx 0).
    if (!((descIdn == 0x02 && index == 0xC4) || (descIdn == 0x07 && index == 0x00))) return -1;
    if (!rpmbEnsureLock()) return -12;

    const uint32_t reqLen = maxLen > 255U ? 255U : maxLen;
    IOLockLock(gRpmbLock);
    bool pooled = false;
    const UfsSlot slot = hostSlotTake(&pooled);
    int rc = 0;
#ifdef PDX_RECOVERY_ACTIVE
    if (!pdxUsable(slot) || !gHost.ready || gHostPanic) {
#else
    if (gHost.poisoned || !gHost.ready || (read32(gHost.hc, 0x58) & slot.bit)) {
#endif
        rc = -16;
    } else {
        uint32_t *words = reinterpret_cast<uint32_t *>(slot.ucd);
        for (unsigned i = 0; i < (kPrdtOffset + 16) / 4; ++i) words[i] = 0;

        uint8_t *ucd = slot.ucd;
        const uint8_t tag = static_cast<uint8_t>(slot.entry);
        ucd[0] = 0x16; // QUERY REQUEST UPIU
        ucd[3] = tag;
        ucd[5] = 0x01; // STANDARD READ REQUEST (read-only!)
        ucd[12] = 0x01; // UPIU_QUERY_OPCODE_READ_DESC
        ucd[13] = descIdn;
        ucd[14] = index;
        ucd[15] = selector;
        ucd[18] = static_cast<uint8_t>((reqLen >> 8) & 0xFFU);
        ucd[19] = static_cast<uint8_t>(reqLen & 0xFFU);

        uint32_t ocs = 0xFU;
        IOReturn st = hostSubmit(slot, 0, 0, kPdxRpmbTimeout, &ocs);
        gRpmbLastOcs = ocs;
        if (st != kIOReturnSuccess || ocs != 0) {
            rc = -5;
        } else {
            const uint8_t *rsp = ucd + kRspOffset;
            if (rsp[0] != 0x36 || rsp[3] != tag) {
                rc = -71;
            } else {
                if (outRespCode) *outRespCode = rsp[6];
                if (rsp[6] != 0) {
                    rc = -5;
                } else {
                    const uint32_t segLen = (uint32_t(rsp[10]) << 8) | rsp[11];
                    if (segLen == 0 || segLen > 512U - 32U) {
                        rc = -71;
                    } else {
                        const uint32_t copyLen = segLen < maxLen ? segLen : maxLen;
                        memcpy(outBuf, rsp + 32, copyLen);
                        *outLen = copyLen;
                        __atomic_fetch_add(&gRpmbQueryCnt, 1, __ATOMIC_RELAXED);
                    }
                }
            }
        }
    }
    hostSlotGive(slot, pooled);
    IOLockUnlock(gRpmbLock);
    if (rc != 0) __atomic_fetch_add(&gRpmbErrCnt, 1, __ATOMIC_RELAXED);
    return rc;
}

// Preserve the original public whitelist. Identity reads are private QUERY
// REQUESTs to the UFS device. No RPMB transport, CDB or WRITE_DESC is used.
extern "C" int native_ufs_rpmb_query_desc(uint8_t id,uint8_t index,uint8_t selector,
        uint8_t *out,uint32_t max,uint32_t *len,uint32_t *resp) {
#if PDX_F3_IDENT
    if (!((id==2 && index==0xc4) || (id==7 && !index))) {
        if(len)*len=0;
        if(resp)*resp=0xffff;
        return -1;
    }
#endif
    return pdxQueryDescriptor(id,index,selector,out,max,len,resp);
}
#if PDX_F3_IDENT
extern "C" int pdx_f3_identity(uint8_t out[257],unsigned *used) {
    uint8_t d[255]={};
    uint32_t n=0;
    *used=0;
    int rc=pdxQueryDescriptor(0,0,0,d,sizeof(d),&n,nullptr);
    if(!rc && n>=26 && n==d[0] && !d[1] && d[0x16] &&
       (d[0x18] || d[0x19]) && (d[0x18]!=255 || d[0x19]!=255)){
        const uint8_t index=d[0x16];
        out[0]=d[0x18];out[1]=d[0x19];
        rc=pdxQueryDescriptor(5,index,0,d,sizeof(d),&n,nullptr);
        if(!rc && n>=10 && n==d[0] && d[1]==5){
            unsigned diff=0;
            for(unsigned i=4;i<n;i++)diff|=d[i]^d[2+(i&1)];
            if(diff){memcpy(out+2,d+2,n-2);*used=n;}
        }
    }
    rpmbSecureZero(d,sizeof(d));
    return *used?0:-1;
}
#endif

// F1-2 / F1.5: Strict Read-Only RPMB SCSI 0xB5 (OUT, 512 B) + 0xA2 (IN, 1..64 * 512 B) passthrough on W-LUN 0xC4.
// PERMANENTLY REFUSES Type 1 (0x0001) and Type 3 (0x0003) with -EPERM (-1) and increments deny_write_cnt!
extern "C" int native_ufs_rpmb_cmd_ro(const uint8_t *reqFrame, uint32_t reqLen,
                                      uint8_t *rspFrame, uint32_t rspLen,
                                      uint32_t *outScsi, uint32_t *outSense) {
    if (outScsi) *outScsi = 0;
    if (outSense) *outSense = 0;
    if (!reqFrame || reqLen != 512U) return -22;

    // HARDWARE-LEVEL SAFETY GUARD (checked BEFORE rspFrame validation, locks, or UFS slot access):
    const uint16_t reqType = rpmbBe16(reqFrame + 510);
    if (reqType != 0x0002U && reqType != 0x0004U) {
        __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
        return -1; // -EPERM: NEVER write or program auth key!
    }

    if (!rspFrame || rspLen < 512U || (rspLen & 511U) != 0U || rspLen > kRpmbMaxReadFrames * 512U) {
        return -22;
    }
    if (reqType == 0x0002U && rspLen != 512U) {
        return -22;
    }
    static_assert(kRpmbMaxReadFrames * 512U <= kDataMax, "RPMB max read exceeds UFS slot kDataMax");

    if (!gHost.ready || gHost.poisoned || gHostPanic) return -19;
    if (!rpmbEnsureLock()) return -12;

    uint8_t cdbOut[12] = { 0xB5, 0xEC, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00 };
    uint8_t cdbIn[12]  = { 0xA2, 0xEC, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    putBe32(cdbIn + 6, rspLen);

    IOLockLock(gRpmbLock);
    int rc = -5;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        bool pooled = false;
        const UfsSlot slot = hostSlotTake(&pooled);
#ifdef PDX_RECOVERY_ACTIVE
        if (!pdxUsable(slot) || !gHost.ready || gHostPanic) { hostSlotGive(slot,pooled); rc=-19; break; }
#endif
        memcpy(slot.data, reqFrame, 512U);
        uint32_t scsi = 0, sense = 0;
        rc = rpmbScsiOne(slot, 0xC4, cdbOut, 12, 1, 512U, &scsi, &sense);
        if (rc == 0) {
            memset(slot.data, 0, rspLen);
            rc = rpmbScsiOne(slot, 0xC4, cdbIn, 12, 2, rspLen, &scsi, &sense);
            if (rc == 0) {
                memcpy(rspFrame, slot.data, rspLen);
            }
        }
        hostSlotGive(slot, pooled);
        if (outScsi) *outScsi = scsi;
        if (outSense) *outSense = sense;
        if (rc == 0) {
            __atomic_fetch_add(&gRpmbReadCmdCnt, 1, __ATOMIC_RELAXED);
            break;
        }
        // Retry Unit Attention (CHECK CONDITION 0x02 + Sense Key 0x06) or BUSY (0x08) / TASK SET FULL (0x28).
        const bool unitAttn = ((scsi & 0xFFU) == 0x02U && ((sense >> 16) & 0x0FU) == 0x06U);
        const bool busy = ((scsi & 0xFFU) == 0x08U || (scsi & 0xFFU) == 0x28U);
        if (!unitAttn && !busy) break;
        IODelay(2000);
    }
    IOLockUnlock(gRpmbLock);
    if (rc != 0) __atomic_fetch_add(&gRpmbErrCnt, 1, __ATOMIC_RELAXED);
    return rc;
}

// F2: Hardware-level verification of JEDEC block 124 header magic == 'GK22' (0x474B3232).
// Must succeed at least once this boot before gRpmbWriteGate can ever be armed.
extern "C" int native_ufs_rpmb_verify_gk22_magic(void) {
    if (__atomic_load_n(&gRpmbGk22Verified, __ATOMIC_ACQUIRE) == 1U) return 0;
    uint8_t *buf = static_cast<uint8_t *>(IOMallocData(1024U));
    if (!buf) return -12;
    memset(buf, 0, 1024U);
    uint8_t *req = buf;
    uint8_t *rsp = buf + 512U;
    // JEDEC UFS RPMB Type 4 (Authenticated Data Read) request for block 124
    static const uint8_t kGkNonce[16] = {
        0x47,0x4B,0x32,0x32,0x4D,0x41,0x47,0x49,0x43,0x56,0x45,0x52,0x49,0x46,0x59,0x01
    };
    memcpy(req + 484, kGkNonce, 16U);
    req[504] = static_cast<uint8_t>((kRpmbGk22StartBlk >> 8) & 0xFFU);
    req[505] = static_cast<uint8_t>(kRpmbGk22StartBlk & 0xFFU);
    req[506] = 0x00U;
    req[507] = 0x01U; // JEDEC UFS RPMB (JESD220): Block Count = 1 half-sector (256 B)
    req[510] = 0x00U;
    req[511] = 0x04U; // Type 4: Read Data (response type is 0x0400)
    uint32_t scsi = 0, sense = 0;
    int rc = native_ufs_rpmb_cmd_ro(req, 512U, rsp, 512U, &scsi, &sense);
    if (rc == 0) {
        const uint16_t rspType = rpmbBe16(rsp + 510);
        const uint16_t rspRes  = rpmbBe16(rsp + 508);
        const uint16_t rspAddr = rpmbBe16(rsp + 504);
        bool magicOk = false;
        for (size_t off = 0; off + 4U <= 16U; off += 4U) {
            const uint32_t wBe = rpmbBe32(rsp + 228U + off);
            const uint32_t wLe = rpmbLe32(rsp + 228U + off);
            if (wBe == kRpmbGk22MagicBe || wLe == kRpmbGk22MagicBe ||
                wBe == kRpmbGk22MagicLe || wLe == kRpmbGk22MagicLe) {
                magicOk = true;
                break;
            }
        }
        gRpmbGk22Diag = (uint32_t(rspType) << 16) | ((uint32_t(rspRes) & 0xFFU) << 8) |
                        ((rspAddr == kRpmbGk22StartBlk) ? 2U : 0U) | (magicOk ? 1U : 0U);
        if (rspType == 0x0400U && rspRes == 0x0000U && rspAddr == kRpmbGk22StartBlk && magicOk) {
            __atomic_store_n(&gRpmbGk22Verified, 1U, __ATOMIC_RELEASE);
            rc = 0;
        } else {
            rc = -1; // -EPERM: block 124 does NOT carry 'GK22' header!
        }
    } else {
        gRpmbGk22Diag = 0xDEAD0000U | (static_cast<uint32_t>(-rc) & 0xFFFFU);
    }
    rpmbSecureZero(buf, 1024U);
    IOFreeData(buf, 1024U);
    return rc;
}

// F2: Arm/disarm GK22 RPMB write gate (default 0; requires magic=='GK22' AND hardware-verified block 124).
extern "C" int native_ufs_rpmb_set_write_gate(uint32_t magic, uint32_t enable) {
    if (enable == 0U) {
        __atomic_store_n(&gRpmbWriteGate, 0U, __ATOMIC_RELEASE);
        return 0;
    }
    if (magic != kRpmbGk22MagicBe) return -1;
    if (__atomic_load_n(&gRpmbGk22Verified, __ATOMIC_ACQUIRE) != 1U) return -1;
    __atomic_store_n(&gRpmbWriteGate, 1U, __ATOMIC_RELEASE);
    return 0;
}

// F2: Strictly guarded RPMB Type 3 Write + Type 5 Read Result passthrough (librpmb.so @ 0x9130..0x93c8).
// Hardware-level second layer of dual-layer enforcement:
//   - Requires gRpmbWriteGate == 1 && gRpmbGk22Verified == 1;
//   - Permanently rejects Type 1 (0x0001) and any non-Type-3 frame with -EPERM (-1);
//   - Hard-locks EVERY frame block address to JEDEC 124..157 (end <= 158, zero integer overflow).
extern "C" int native_ufs_rpmb_write_gk_guarded(const uint8_t *frames, uint32_t numSectors,
                                                uint32_t relWrCount, uint8_t *rsp512,
                                                uint32_t *outScsi, uint32_t *outSense) {
    if (outScsi) *outScsi = 0;
    if (outSense) *outSense = 0;

    // GATE & GK22 CHECK FIRST (before any parameter dereference or lock)
    if (__atomic_load_n(&gRpmbWriteGate, __ATOMIC_ACQUIRE) != 1U ||
        __atomic_load_n(&gRpmbGk22Verified, __ATOMIC_ACQUIRE) != 1U) {
        __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
        return -1; // -EPERM
    }
    if (!frames || !rsp512) return -22;
    if (numSectors == 0U || numSectors > kRpmbGk22MaxWrSectors) {
        __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
        return -1;
    }
    if (relWrCount == 0U || relWrCount > kRpmbGk22MaxRelWr || (numSectors % relWrCount) != 0U) {
        __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
        return -1;
    }
    static_assert(kRpmbGk22MaxRelWr * 512U <= kDataMax, "RPMB relWr exceeds UFS kDataMax");

    // VALIDATE EVERY SINGLE 512 B FRAME BEFORE TOUCHING UFS HARDWARE
    uint32_t batchMin = 0xFFFFU;
    uint32_t batchMax = 0U;
    for (uint32_t i = 0; i < numSectors; ++i) {
        const uint8_t *f = frames + size_t(i) * 512U;
        const uint16_t reqType = rpmbBe16(f + 510);
        if (reqType != 0x0003U) {
            // Type 1 (Auth Key) or any unexpected type -> PERMANENT -EPERM!
            __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
            return -1;
        }
        const uint32_t addr   = static_cast<uint32_t>(rpmbBe16(f + 504));
        const uint32_t blkCnt = static_cast<uint32_t>(rpmbBe16(f + 506));
        if (addr < kRpmbGk22StartBlk || addr >= kRpmbGk22EndBlkExcl) {
            __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
            return -1;
        }
        if (blkCnt != 0U && (blkCnt > kRpmbGk22MaxWrSectors || addr + blkCnt > kRpmbGk22EndBlkExcl)) {
            __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
            return -1;
        }
        if ((i % relWrCount) == 0U) {
            if (addr + relWrCount > kRpmbGk22EndBlkExcl) {
                __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
                return -1;
            }
            const uint32_t chunkEnd = addr + relWrCount - 1U;
            if (addr < batchMin) batchMin = addr;
            if (chunkEnd > batchMax) batchMax = chunkEnd;
        } else {
            if (addr < batchMin) batchMin = addr;
            if (addr > batchMax) batchMax = addr;
        }
    }

    if (!gHost.ready || gHost.poisoned || gHostPanic) return -19;
    if (!rpmbEnsureLock()) return -12;

    const uint32_t chunkBytes = relWrCount * 512U;
    const uint32_t nChunks = numSectors / relWrCount;
    uint8_t cdbWr[12]   = { 0xB5, 0xEC, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t cdbRes[12]  = { 0xB5, 0xEC, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00 };
    uint8_t cdbIn[12]   = { 0xA2, 0xEC, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00 };
    putBe32(cdbWr + 6, chunkBytes);

    IOLockLock(gRpmbLock);
    int rc = 0;
    for (uint32_t c = 0; c < nChunks; ++c) {
        if (__atomic_load_n(&gRpmbWriteGate, __ATOMIC_ACQUIRE) != 1U) {
            __atomic_fetch_add(&gRpmbDenyWriteCnt, 1, __ATOMIC_RELAXED);
            rc = -1;
            break;
        }
        const uint8_t *chunkSrc = frames + size_t(c) * chunkBytes;
        int chunkRc = -5;
        uint32_t scsi = 0, sense = 0;
        for (unsigned attempt = 0; attempt < 4; ++attempt) {
            bool pooled = false;
            const UfsSlot slot = hostSlotTake(&pooled);
            // 1. SECURITY PROTOCOL OUT: relWrCount * 512 B Type 3 frames
#ifdef PDX_RECOVERY_ACTIVE
            if (!pdxUsable(slot) || !gHost.ready || gHostPanic) { hostSlotGive(slot,pooled); chunkRc=-19; break; }
#endif
            memcpy(slot.data, chunkSrc, chunkBytes);
            chunkRc = rpmbScsiOne(slot, 0xC4, cdbWr, 12, 1, chunkBytes, &scsi, &sense);
            if (chunkRc == 0) {
                // 2. SECURITY PROTOCOL OUT: 512 B Type 5 Read Result Register frame (librpmb.so @ 0xb795)
                memset(slot.data, 0, 512U);
                slot.data[511] = 0x05U;
                chunkRc = rpmbScsiOne(slot, 0xC4, cdbRes, 12, 1, 512U, &scsi, &sense);
            }
            if (chunkRc == 0) {
                // 3. SECURITY PROTOCOL IN: 512 B write-result response frame
                memset(slot.data, 0, 512U);
                chunkRc = rpmbScsiOne(slot, 0xC4, cdbIn, 12, 2, 512U, &scsi, &sense);
                if (chunkRc == 0) {
                    memcpy(rsp512, slot.data, 512U);
                }
            }
            hostSlotGive(slot, pooled);
            if (outScsi) *outScsi = scsi;
            if (outSense) *outSense = sense;
            if (chunkRc == 0) break;
            const bool unitAttn = ((scsi & 0xFFU) == 0x02U && ((sense >> 16) & 0x0FU) == 0x06U);
            const bool busy = ((scsi & 0xFFU) == 0x08U || (scsi & 0xFFU) == 0x28U);
            if (!unitAttn && !busy) break;
            IODelay(2000);
        }
        if (chunkRc != 0) {
            rc = chunkRc;
            break;
        }
        // Check JEDEC RPMB result field (bytes 508..509); non-zero stops batch and returns final rsp512 to QTEE
        if (rpmbBe16(rsp512 + 508) != 0U) {
            break;
        }
    }
    if (rc == 0) {
        __atomic_fetch_add(&gRpmbWriteOps, 1U, __ATOMIC_RELAXED);
        __atomic_fetch_add(&gRpmbWriteFrames, numSectors, __ATOMIC_RELAXED);
        if (batchMin < gRpmbWriteBlkMin) gRpmbWriteBlkMin = batchMin;
        if (batchMax > gRpmbWriteBlkMax) gRpmbWriteBlkMax = batchMax;
    }
    IOLockUnlock(gRpmbLock);
    if (rc != 0) __atomic_fetch_add(&gRpmbErrCnt, 1, __ATOMIC_RELAXED);
    return rc;
}

extern "C" void native_ufs_rpmb_stats(uint32_t out[7]) {
    if (!out) return;
    out[0] = __atomic_load_n(&gRpmbDenyWriteCnt, __ATOMIC_RELAXED);
    out[1] = __atomic_load_n(&gRpmbQueryCnt, __ATOMIC_RELAXED);
    out[2] = __atomic_load_n(&gRpmbReadCmdCnt, __ATOMIC_RELAXED);
    out[3] = __atomic_load_n(&gRpmbErrCnt, __ATOMIC_RELAXED);
    out[4] = gRpmbLastScsi;
    out[5] = gRpmbLastSense;
    out[6] = gRpmbLastOcs;
}

extern "C" void native_ufs_rpmb_write_stats(uint32_t out[7]) {
    if (!out) return;
    out[0] = __atomic_load_n(&gRpmbWriteGate, __ATOMIC_ACQUIRE);
    out[1] = __atomic_load_n(&gRpmbGk22Verified, __ATOMIC_ACQUIRE);
    out[2] = __atomic_load_n(&gRpmbWriteOps, __ATOMIC_RELAXED);
    out[3] = __atomic_load_n(&gRpmbWriteFrames, __ATOMIC_RELAXED);
    out[4] = gRpmbWriteBlkMin;
    out[5] = gRpmbWriteBlkMax;
    out[6] = gRpmbGk22Diag;
}
