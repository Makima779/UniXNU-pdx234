#pragma once
// SPDX-License-Identifier: BSD-2-Clause
// PDX234 NM-R72 c133 (Pack D-2): Dynamic Apple VINYL (0xe5) <-> SM8550 Slot 2 eUICC UIM LPA.
// Adapted from Trogdor-ipadOS coachz_bb_esim.h (BSD-2-Clause) for SM8550 true dual-active DSDS:
//   - Direct Slot 2 (slot=2) UIM 0x0042 (OpenLogicalChannel ISD-R) -> 0x003B (SendAPDU) -> 0x003F (CloseLogicalChannel)
//   - NEVER calls UIM 0x0046 Switch Slot or 6s slot-switch settle (Slot 1 5G SA + IMS zero interruption)
//   - Strict single ISD-R logical channel mutual exclusion with boot/manual PdxIsdr.inc
//   - Full SGP.22 ES10 bridge (0x03/0x05/0x06 BF36 split/0x0b/0x0c/0x0e/0x0f/0x10/0x11/0x15/0x16 + queries)
//   - SM8550 5G NR Radio Release Caps (0x1005), real hardware Slot 2 EID (0x1004), legacy CSN 0x0204 (0x1000)
//   - BF2D 5C extension-tag SW=6A80 automatic fallback for Sony eUICC + write-through cache invalidation
//   - 0 PII: never logs EID, ICCID, AID, profile metadata, or APDU payload bytes.

#include <stdint.h>
#include <string.h>

struct Lpa133 {
    static constexpr uint32_t kSvcUim = 0x0bu;
    static constexpr uint32_t kSvcVinyl = 0xe5u;
    static constexpr uint32_t kUimGetCardStatus = 0x002fu;
    static constexpr uint32_t kUimSendApdu = 0x003bu;
    static constexpr uint32_t kUimCloseCh = 0x003fu;
    static constexpr uint32_t kUimOpenCh = 0x0042u;

    static constexpr uint32_t kVinylCmd = 0x1000u;
    static constexpr uint32_t kVinylGetCsn = 1u;
    static constexpr uint32_t kVinylGetFwUpd = 0x40u;
    static constexpr uint32_t kVinylTape = 0x1002u;
    static constexpr uint32_t kVinylTapeInfo = 0x1003u;
    static constexpr uint32_t kVinylTapeEid = 0x1004u;
    static constexpr uint32_t kVinylTapeCaps = 0x1005u;

    static constexpr uint32_t kErrNoMemory = 2u;
    static constexpr uint32_t kErrInternal = 3u;
    static constexpr uint32_t kErrDeviceInUse = 23u;
    static constexpr uint32_t kErrNoEffect = 26u;
    static constexpr uint32_t kErrInvalidArg = 48u;
    static constexpr uint32_t kErrVinylNoCapable = 0x0204u;

    static constexpr uint8_t kCmdChallenge = 0x03u;
    static constexpr uint8_t kCmdInfo1 = 0x04u;
    static constexpr uint8_t kCmdPrepareDownload = 0x05u;
    static constexpr uint8_t kCmdLoadBpp = 0x06u;
    static constexpr uint8_t kCmdAuthenticate = 0x0bu;
    static constexpr uint8_t kCmdCancel = 0x0cu;
    static constexpr uint8_t kCmdListProfiles = 0x0du;
    static constexpr uint8_t kCmdEnable = 0x0eu;
    static constexpr uint8_t kCmdDisable = 0x0fu;
    static constexpr uint8_t kCmdDelete = 0x10u;
    static constexpr uint8_t kCmdMemoryReset = 0x11u;
    static constexpr uint8_t kCmdGetSession = 0x15u;
    static constexpr uint8_t kCmdClearSession = 0x16u;
    static constexpr uint8_t kCmdInternalEid = 0xffu;

    static constexpr uint8_t kEuiccSlot = 2u;
    static constexpr uint32_t kJobs = 8u;
    static constexpr uint32_t kSegments = 512u;
    static constexpr uint32_t kChunk = 1500u;
    static constexpr uint32_t kApduData = 255u;
    static constexpr uint32_t kInCap = 262144u;        // nm-r84 b2: storage 256 KB
    static constexpr uint32_t kInCapLegacy = 98304u;   // fix84 bit 0x200 off -> c136b 96 KB limit
    uint32_t inCap84() const { return pdxFix84(0x200u) ? kInCap : kInCapLegacy; }
    static constexpr uint32_t kRespCap = 16384u;
    static constexpr uint32_t kCacheEntries = 6u;
    static constexpr uint32_t kCacheSlotSize = 2048u;
    static constexpr uint32_t kCacheReqMax = 64u;
    static constexpr uint32_t kTimeoutApduMs = 10000u;
    static constexpr uint32_t kTimeoutCloseMs = 2500u;
    static constexpr uint32_t kTimeoutPollMs = 4000u;
    static constexpr uint32_t kSessionInstallMs = 180000u;
    static constexpr uint32_t kSessionBatchIdleMs = 3000u;
    static constexpr uint32_t kSessionBatchLimitMs = 15000u;
    static constexpr uint32_t kMaxGetRespRounds = 64u;
    static constexpr uint32_t kDeferred = 0xffffffffu;

    enum Step : uint8_t {
        StepIdle = 0,
        StepOpen = 1,
        StepApdu = 2,
        StepClose = 3,
        StepPoll2f = 4,
        StepOpenWait = 5
    };
    enum JobState : uint8_t { JobFree = 0, JobRecv = 1, JobReady = 2 };
    enum SessionKind : uint8_t { SessNone = 0, SessInstall = 1, SessBatch = 2 };
    enum FailReason : uint8_t {
        ReasonOk = 0,
        ReasonNoEuicc = 1,
        ReasonQmi = 2,
        ReasonSw = 3,
        ReasonTimeout = 4,
        ReasonRoom = 5,
        ReasonInactive = 6,
        ReasonSegments = 7,
        ReasonNoClient = 8
    };

    struct Seg { uint32_t off, len; };
    struct Job {
        uint8_t state, cmd, slot, channel, cid, finalPart;
        uint16_t qmiTxn;
        uint32_t txid, total, next, off, len, cap, seq, deadline;
    };
    struct CacheSlot {
        uint8_t used, cmd, sw1, sw2;
        uint32_t reqLen, respLen;
        uint8_t req[kCacheReqMax];
    };

    // Real hardware Slot 2 EID (never fabricated, never logged).
    uint8_t eid[16];
    uint8_t eidValid;

    // Internal UIM QRTR client slot (1-based index into Bridge76::b.client[]).
    unsigned uimSlot1;
    uint16_t uimTxn, waitTxn, waitMsg;
    uint8_t step, chId, chOpen, getMore, retry6c, sw1, sw2, bf2dRetried, openRetries;
    uint8_t activeSlot1; // 0 = none, 1..kJobs = job index + 1 (zero-init safe!)
    uint32_t seq, stepDeadline, getRespRounds, lastMutateMs;

    // ISD-R logical channel session lease (180s install / 3s batch).
    uint8_t session, sessCh, sessCid, sessSlot;
    uint32_t sessDeadline, sessLimit;

    // Current APDU segmentation state.
    Seg seg[kSegments];
    uint32_t segCount, segIdx, fragPos, block;
    uint8_t bf2dBuf[256];
    uint32_t bf2dLen;

    // Pending async output (0x1003 IND segments or deferred 0x1004 EID response).
    Job done;
    uint8_t donePending, doneStatus, doneSw1, doneSw2;
    uint32_t doneChunk, doneLen;

    // Slot 2 refresh & sec132 automatic rebind tracking.
    uint8_t rebindPending, rebindCmd, rebindRetries, rebindSawTransition, rebindPollDone;
    uint32_t rebindAtMs, rebindDeadline, rebindLastTryMs;
    uint8_t prevS2Valid, prevS2State, prevS2Sec, prevS2Apps, prevS2Elig;
    uint32_t prevS2AidHash;
    uint8_t prevS1Up, hadActivity, prevStopped;

    // Telemetry counters (strictly 0 PII).
    uint32_t vinylRx, vinylTx, vinylInd, vinylDeny;
    uint32_t vinylUnk84, lastUnkSub84;
    uint32_t openChCnt, apduCnt, closeChCnt, uimErrCnt, openRetryCnt;
    uint32_t cntList, cntEid, cntInfo, cntCaps, cntCsn, cntEnable, cntDisable;
    uint32_t cntDelete, cntReset, cntChal, cntAuth, cntPrep, cntBpp, cntCancel, cntSess, cntOther;
    uint32_t cacheHit, cacheStore, cacheInv, bf2dFixCnt, refreshPatched;
    uint32_t slot2Refresh, secRebind, slot1Drops;
    uint32_t lastCmd, lastSw, lastErr, lastReason, lastDenyMsg;

    // Buffers in BSS (inside static Bridge76 br76).
    Job jobs[kJobs];
    uint8_t inBuf[kInCap];
    uint8_t respBuf[kRespCap];
    uint32_t respLen;
    CacheSlot cacheMeta[kCacheEntries];
    uint8_t cacheData[kCacheEntries][kCacheSlotSize];
    uint32_t cacheNext;

    static inline uint32_t rd32(const uint8_t *p) {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }
    static inline void wr32(uint8_t *p, uint32_t v) {
        p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    }
    static inline uint32_t putTlv(uint8_t *out, uint32_t room, uint8_t type, const void *val, uint32_t len) {
        if (3u + len > room) return 0u;
        out[0] = type;
        cbq_wr16(out + 1u, len);
        if (len && val) memcpy(out + 3u, val, len);
        return 3u + len;
    }
    static inline bool sduOk(const uint8_t *sdu, uint32_t n) {
        return sdu && n >= 7u && 7u + (uint32_t)cbq_rd16(sdu + 5u) == n;
    }
    static inline uint32_t qmiErr(const uint8_t *sdu, uint32_t n) {
        uint32_t l = 0;
        const uint8_t *v = cbq_tlv(sdu + 7u, n - 7u, 2u, &l);
        if (!v || l != 4u) return kErrInternal;
        return cbq_rd16(v) ? (cbq_rd16(v + 2u) ? (uint32_t)cbq_rd16(v + 2u) : kErrInternal) : 0u;
    }
    static inline uint32_t aidHash(const uint8_t *p, uint32_t n) {
        uint32_t h = 2166136261u;
        for (uint32_t i = 0; i < n; ++i) { h ^= p[i]; h *= 16777619u; }
        return n ? (h ? h : 1u) : 0u;
    }
    static inline bool isBcd16(const uint8_t *p) {
        for (uint32_t i = 0; i < 16u; ++i)
            if ((p[i] >> 4) > 9u || (p[i] & 0x0fu) > 9u) return false;
        return true;
    }

    void init() {
        memset(this, 0, sizeof *this);
    }
    int activeJob() const {
        return activeSlot1 ? (int)activeSlot1 - 1 : -1;
    }
    bool isBusy() const {
        return step != StepIdle || chOpen != 0u || activeSlot1 != 0u;
    }
    void seedEid(const uint8_t raw[16]) {
        if (!raw || !isBcd16(raw)) return;
        memcpy(eid, raw, 16u);
        eidValid = 1u;
    }

    // ---------- BER-TLV / SGP.22 helpers ----------
    static inline uint32_t derHeader(const uint8_t *p, uint32_t n, uint32_t *tag, uint32_t *len) {
        uint32_t at = 0;
        if (!p || n < 2u) return 0u;
        *tag = p[at++];
        if ((*tag & 0x1fu) == 0x1fu) {
            if (n < 3u) return 0u;
            *tag = (*tag << 8) | p[at++];
        }
        if (at >= n) return 0u;
        const uint32_t l = p[at++];
        if (l < 0x80u) *len = l;
        else if (l == 0x81u && at + 1u <= n) *len = p[at++];
        else if (l == 0x82u && at + 2u <= n) { *len = ((uint32_t)p[at] << 8) | p[at + 1u]; at += 2u; }
        else if (l == 0x83u && at + 3u <= n) { *len = ((uint32_t)p[at] << 16) | ((uint32_t)p[at + 1u] << 8) | p[at + 2u]; at += 3u; }
        else return 0u;
        return at;
    }
    static inline uint32_t derItem(const uint8_t *p, uint32_t n, uint32_t *tag, uint32_t *len) {
        const uint32_t at = derHeader(p, n, tag, len);
        return (at && *len <= n - at) ? at : 0u;
    }
    static inline uint32_t derWriteLen(uint8_t *dst, uint32_t room, uint32_t len) {
        if (len < 0x80u) { if (room < 1u) return 0u; dst[0] = (uint8_t)len; return 1u; }
        if (len <= 0xffu) { if (room < 2u) return 0u; dst[0] = 0x81u; dst[1] = (uint8_t)len; return 2u; }
        if (len <= 0xffffu) { if (room < 3u) return 0u; dst[0] = 0x82u; dst[1] = (uint8_t)(len >> 8); dst[2] = (uint8_t)len; return 3u; }
        return 0u;
    }

    // SGP.22 §2.5.5 BoundProfilePackage (BF36) segmentation for STORE DATA.
    static inline uint32_t splitSegments(const uint8_t *in, uint32_t n, Seg *outSeg, uint32_t maxSeg) {
        uint32_t tag = 0, len = 0;
        const uint32_t h = derItem(in, n, &tag, &len);
        if (!h || h + len != n) return 0u;
        if (tag != 0xbf36u) {
            if (!maxSeg) return 0u;
            outSeg[0] = { 0u, n };
            return 1u;
        }
        const uint32_t end = h + len;
        uint32_t at = h, cnt = 0;
        while (at < end) {
            uint32_t t = 0, l = 0;
            const uint32_t hh = derItem(in + at, end - at, &t, &l);
            if (!hh || cnt + 1u > maxSeg) return 0u;
            if (t == 0xbf23u && cnt == 0u) {
                outSeg[cnt++] = { 0u, at + hh + l };
            } else if (t == 0xa1u || t == 0xa3u) {
                outSeg[cnt++] = { at, hh };
                for (uint32_t e = at + hh; e < at + hh + l;) {
                    uint32_t et = 0, el = 0;
                    const uint32_t eh = derItem(in + e, at + hh + l - e, &et, &el);
                    if (!eh || cnt + 1u > maxSeg) return 0u;
                    outSeg[cnt++] = { e, eh + el };
                    e += eh + el;
                }
            } else if (cnt > 0u) {
                outSeg[cnt++] = { at, hh + l };
            } else {
                return 0u;
            }
            at += hh + l;
        }
        return cnt;
    }

    // Force refreshFlag BOOLEAN [1] (tag 0x81) to 0xFF in EnableProfile (BF31) / DisableProfile (BF32)
    // so the eUICC triggers UICC REFRESH on SM8550 Slot 2. Returns previous flag (0/1) or 2 if absent.
    static inline uint32_t patchRefreshFlag(uint8_t *p, uint32_t n) {
        uint32_t tag = 0, len = 0;
        const uint32_t h = derItem(p, n, &tag, &len);
        if (!h || (tag != 0xbf31u && tag != 0xbf32u)) return 2u;
        for (uint32_t at = h; at < h + len;) {
            uint32_t t = 0, l = 0;
            const uint32_t hh = derItem(p + at, h + len - at, &t, &l);
            if (!hh) return 2u;
            if (t == 0x81u && l == 1u) {
                const uint32_t old = p[at + hh] ? 1u : 0u;
                p[at + hh] = 0xffu;
                return old;
            }
            at += hh + l;
        }
        return 2u;
    }

    // Parse ES10c result integer [0] inside BF31/BF32/BF33/BF34. Returns UINT32_MAX if malformed.
    static inline uint32_t parseEs10cResult(uint8_t cmd, const uint8_t *data, uint32_t size) {
        uint32_t expected = 0;
        if (cmd == kCmdEnable) expected = 0xbf31u;
        else if (cmd == kCmdDisable) expected = 0xbf32u;
        else if (cmd == kCmdDelete) expected = 0xbf33u;
        else if (cmd == kCmdMemoryReset) expected = 0xbf34u;
        else return 0xffffffffu;
        uint32_t tag = 0, len = 0;
        const uint32_t h = derItem(data, size, &tag, &len);
        if (!h || tag != expected || h + len != size) return 0xffffffffu;
        uint32_t rtag = 0, rlen = 0;
        const uint32_t rh = derItem(data + h, len, &rtag, &rlen);
        if (!rh || rtag != 0x80u || rlen != 1u || rh + rlen != len) return 0xffffffffu;
        return data[h + rh];
    }

    // Strip unsupported Apple/v3 extension tags (e.g. C0, E1, E4, FF25) from BF2D's 5C tagList
    // after SW=6A80 on Sony SGP.22 v2.x eUICC, preserving all standard SGP.22 v2.2 tags and A0 criteria.
    static inline bool isStdProfileInfoTag(uint32_t tag) {
        switch (tag) {
        case 0x5au: case 0x4fu: case 0x9f70u: case 0x90u: case 0x91u: case 0x92u:
        case 0x93u: case 0x94u: case 0x95u: case 0xb6u: case 0xb7u: case 0x99u:
        case 0x9au: case 0x9f76u:
            return true;
        default:
            return false;
        }
    }
    static inline uint32_t sanitizeBf2d(const uint8_t *in, uint32_t inLen, uint8_t *out, uint32_t room) {
        uint32_t tag = 0, len = 0;
        const uint32_t h = derItem(in, inLen, &tag, &len);
        if (!h || tag != 0xbf2du || h + len != inLen) return 0u;
        uint8_t body[240];
        uint32_t bw = 0;
        bool stripped = false;
        for (uint32_t at = h; at < h + len;) {
            uint32_t t = 0, l = 0;
            const uint32_t hh = derItem(in + at, h + len - at, &t, &l);
            if (!hh) return 0u;
            if (t == 0x5cu) {
                uint8_t kept[64];
                uint32_t kw = 0;
                const uint8_t *tp = in + at + hh;
                for (uint32_t k = 0; k < l;) {
                    const uint32_t start = k;
                    uint32_t itemTag = tp[k++];
                    if ((itemTag & 0x1fu) == 0x1fu) {
                        if (k >= l) return 0u;
                        itemTag = (itemTag << 8) | tp[k++];
                        while (k < l && (tp[k - 1u] & 0x80u)) {
                            itemTag = (itemTag << 8) | tp[k++];
                        }
                    }
                    const uint32_t itemLen = k - start;
                    if (itemLen <= 2u && isStdProfileInfoTag(itemTag)) {
                        if (kw + itemLen > sizeof kept) return 0u;
                        if ((size_t)( itemLen) > __builtin_dynamic_object_size(kept + kw, 1)) {return 0u;} memcpy(kept + kw, tp + start, itemLen);
                        kw += itemLen;
                    } else {
                        stripped = true;
                    }
                }
                if (!kw) return 0u;
                if (bw + 1u + 3u + kw > sizeof body) return 0u;
                body[bw++] = 0x5cu;
                const uint32_t ll = derWriteLen(body + bw, (uint32_t)sizeof body - bw, kw);
                if (!ll) return 0u;
                bw += ll;
                if ((size_t)( kw) > __builtin_dynamic_object_size(body + bw, 1)) {return 0u;} memcpy(body + bw, kept, kw);
                bw += kw;
            } else {
                const uint32_t clen = hh + l;
                if (bw + clen > sizeof body) return 0u;
                if ((size_t)( clen) > __builtin_dynamic_object_size(body + bw, 1)) {return 0u;} memcpy(body + bw, in + at, clen);
                bw += clen;
            }
            at += hh + l;
        }
        if (!stripped || !bw || 2u + 3u + bw > room) return 0u;
        out[0] = 0xbfu; out[1] = 0x2du;
        const uint32_t ol = derWriteLen(out + 2u, room - 2u, bw);
        if (!ol || 2u + ol + bw > room) return 0u;
        if ((size_t)( bw) > __builtin_dynamic_object_size(out + 2u + ol, 1)) {return 0u;} memcpy(out + 2u + ol, body, bw);
        return 2u + ol + bw;
    }

    // ---------- Read-only ES10 cache ----------
    static inline bool cacheableDer(const uint8_t *req, uint32_t n) {
        if (!req || n < 2u || n > kCacheReqMax || req[0] != 0xbfu) return false;
        const uint8_t b1 = req[1];
        return b1 == 0x20u || b1 == 0x22u || b1 == 0x28u || b1 == 0x2du || b1 == 0x3cu || b1 == 0x3eu;
    }
    static inline bool isTerminalCmd(uint8_t cmd) {
        return cmd == kCmdCancel || cmd == kCmdClearSession ||
               cmd == kCmdEnable || cmd == kCmdDisable ||
               cmd == kCmdDelete || cmd == kCmdMemoryReset;
    }
    static inline bool isWriteCmd(uint8_t cmd) {
        return cmd == kCmdEnable || cmd == kCmdDisable ||
               cmd == kCmdDelete || cmd == kCmdMemoryReset ||
               cmd == kCmdLoadBpp;
    }
    static inline bool isInstallCmd(uint8_t cmd) {
        return cmd == kCmdChallenge || cmd == kCmdAuthenticate || cmd == kCmdPrepareDownload;
    }
    void invalidateCache() {
        uint32_t had = 0;
        for (uint32_t i = 0; i < kCacheEntries; ++i) {
            if (cacheMeta[i].used) { cacheMeta[i].used = 0u; ++had; }
        }
        if (had) ++cacheInv;
    }
    int findCache(uint8_t cmd, const uint8_t *req, uint32_t n) const {
        for (uint32_t i = 0; i < kCacheEntries; ++i) {
            if (cacheMeta[i].used == 1u && cacheMeta[i].cmd == cmd &&
                cacheMeta[i].reqLen == n && !memcmp(cacheMeta[i].req, req, n))
                return (int)i;
        }
        return -1;
    }
    bool takeCache(const Job &j) {
        if (rebindPending || j.cmd == kCmdInternalEid) return false;
        const uint8_t *req = inBuf + j.off;
        if (!cacheableDer(req, j.len)) return false;
        const int idx = findCache(j.cmd, req, j.len);
        if (idx < 0 || cacheMeta[idx].respLen > kRespCap) return false;
        memcpy(respBuf, cacheData[idx], cacheMeta[idx].respLen);
        respLen = cacheMeta[idx].respLen;
        sw1 = cacheMeta[idx].sw1;
        sw2 = cacheMeta[idx].sw2;
        segCount = 0u;
        ++cacheHit;
        return true;
    }
    void noteCache(const Job &j, uint8_t status) {
        if (j.cmd == kCmdInternalEid || j.cmd == kCmdGetSession || j.cmd == kCmdClearSession) return;
        const uint8_t *req = inBuf + j.off;
        if (!cacheableDer(req, j.len)) {
            invalidateCache();
            return;
        }
        if (j.len>kCacheReqMax || status || sw1 != 0x90u || sw2 != 0u || !respLen || respLen > kCacheSlotSize) return;
        if (findCache(j.cmd, req, j.len) >= 0) return;
        uint32_t slot = kCacheEntries;
        for (uint32_t i = 0; i < kCacheEntries; ++i) if (!cacheMeta[i].used) { slot = i; break; }
        if (slot == kCacheEntries) slot = (cacheNext++) % kCacheEntries;
        if ((size_t)( respLen) > __builtin_dynamic_object_size(cacheData[slot], 1)) {return;} memcpy(cacheData[slot], respBuf, respLen);
        if ((size_t)( j.len) > __builtin_dynamic_object_size(cacheMeta[slot].req, 1)) {return;} memcpy(cacheMeta[slot].req, req, j.len);
        cacheMeta[slot].used = 1u;
        cacheMeta[slot].cmd = j.cmd;
        cacheMeta[slot].sw1 = sw1;
        cacheMeta[slot].sw2 = sw2;
        cacheMeta[slot].reqLen = j.len;
        cacheMeta[slot].respLen = respLen;
        ++cacheStore;
    }

    // ---------- Input pool reservation & command counters ----------
    bool reserveIn(uint32_t room, uint32_t *offOut) const {
        uint32_t at = 0;
        for (uint32_t pass = 0; pass <= kJobs; ++pass) {
            if (at > inCap84() || room > inCap84() - at) return false;
            bool hit = false;
            for (uint32_t i = 0; i < kJobs; ++i) {
                const Job &j = jobs[i];
                if (j.state && at < j.off + j.cap && j.off < at + room) {
                    at = j.off + j.cap;
                    hit = true;
                    break;
                }
            }
            if (!hit) { *offOut = at; return true; }
        }
        return false;
    }
    void countCmd(uint8_t cmd) {
        switch (cmd) {
        case kCmdListProfiles: ++cntList; break;
        case kCmdInternalEid: ++cntEid; break;
        case kCmdInfo1: ++cntInfo; break;
        case kCmdEnable: ++cntEnable; break;
        case kCmdDisable: ++cntDisable; break;
        case kCmdDelete: ++cntDelete; break;
        case kCmdMemoryReset: ++cntReset; break;
        case kCmdChallenge: ++cntChal; break;
        case kCmdAuthenticate: ++cntAuth; break;
        case kCmdPrepareDownload: ++cntPrep; break;
        case kCmdLoadBpp: ++cntBpp; break;
        case kCmdCancel: ++cntCancel; break;
        case kCmdGetSession: case kCmdClearSession: ++cntSess; break;
        default: ++cntOther; break;
        }
    }

    // ---------- Host VINYL (0xe5) request ingress ----------
    // Returns QMUX response length in `out`, `kDeferred` when deferred (0x1004 EID read), or 0 when unsupported.
    uint32_t onHost(uint32_t ch, uint32_t cid, const uint8_t *sdu, uint32_t n,
                    uint8_t *out, uint32_t room, uint32_t now, bool slot2Capable) {
        if (!sduOk(sdu, n) || sdu[0] != CBQ_QMI_REQUEST) return 0u;
        ++vinylRx;
        hadActivity = 1u;
        const uint32_t msg = cbq_rd16(sdu + 3u);
        if (msg == kVinylCmd) {
            uint32_t clen = 0;
            const uint8_t *cmdv = cbq_tlv(sdu + 7u, n - 7u, 0x02u, &clen);
            uint32_t err = CBQ_ERR_MALFORMED_MESSAGE;
            if (cmdv && clen == 6u) {
                if (cmdv[5] < 1u || cmdv[5] > 2u) {
                    err = kErrInvalidArg;
                } else if (cmdv[0] == kVinylGetCsn) {
                    // Exact Apple Tape handshake: no legacy Vinyl CSN -> 0x0204 marks slot ready.
                    err = kErrVinylNoCapable;
                    ++cntCsn;
                } else if (cmdv[0] == kVinylGetFwUpd) {
                    // 24A446 VinylQMICommandDriver::getFirmwareUpdateData (cmd 0x40): SGP.22 Tape eUICC
                    // does not use legacy Vinyl FW update; reply NOT_SUPPORTED cleanly with 0 deny.
                    err = CBQ_ERR_NOT_SUPPORTED;
                    ++cntOther;
                } else if (pdxFix84(0x100u)) {
                    // nm-r84 b2: unknown legacy Vinyl sub-command -> answer NOT_SUPPORTED instead of silence (host timeout).
                    err = CBQ_ERR_NOT_SUPPORTED;
                    ++vinylUnk84;
                    lastUnkSub84 = cmdv[0];
                } else {
                    lastDenyMsg = msg;
                    ++vinylDeny;
                    return 0u;
                }
            }
            const uint32_t rlen = cbq_private_answer(sdu, kSvcVinyl, cid, err, nullptr, 0u, out, room);
            if (rlen) {
                if (err == kErrVinylNoCapable || err == CBQ_ERR_NOT_SUPPORTED) ++vinylTx;
                else { lastDenyMsg = msg; ++vinylDeny; }
            }
            return rlen;
        }
        if (msg != kVinylTape && msg != kVinylTapeEid && msg != kVinylTapeCaps) {
            lastDenyMsg = msg;
            ++vinylDeny;
            return 0u;
        }
        uint32_t hlen = 0, err = 0, w = 0;
        const uint8_t *h = cbq_tlv(sdu + 7u, n - 7u, 0x01u, &hlen);
        uint8_t extra[48];
        if (!h || hlen != (msg == kVinylTape ? 6u : 5u)) {
            err = CBQ_ERR_MALFORMED_MESSAGE;
        } else if (msg != kVinylTapeCaps &&
                   (h[msg == kVinylTape ? 5u : 4u] < 1u || h[msg == kVinylTape ? 5u : 4u] > 2u)) {
            err = kErrInvalidArg;
        } else if (msg == kVinylTapeCaps) {
            // SM8550 SDX70 5G SA/NSA + LTE + UTRAN + GSM (3GPP Rel-16, no CDMA).
            static const uint8_t kRelLegacy[6] = { 12u, 12u, 0u, 0u, 0u, 16u };
            static const uint8_t kRel5g[3] = { 16u, 16u, 16u };
            w = putTlv(extra, sizeof extra, 0x10u, h, 4u);
            w += putTlv(extra + w, (uint32_t)sizeof extra - w, 0x11u, kRelLegacy, sizeof kRelLegacy);
            w += putTlv(extra + w, (uint32_t)sizeof extra - w, 0x12u, kRel5g, sizeof kRel5g);
            ++cntCaps;
        } else if (msg == kVinylTapeEid && eidValid) {
            if (h[4] != kEuiccSlot || !slot2Capable) err = kErrInvalidArg;
            else {
                w = putTlv(extra, sizeof extra, 0x11u, eid, 16u);
                ++cntEid;
            }
        } else {
            const uint8_t cmd = (msg == kVinylTapeEid) ? kCmdInternalEid : h[0];
            const uint32_t txid = rd32(h + (msg == kVinylTape ? 1u : 0u));
            const uint8_t slot = h[msg == kVinylTape ? 5u : 4u];
            uint32_t plen = 0;
            const uint8_t *payload = (msg == kVinylTape) ? cbq_tlv(sdu + 7u, n - 7u, 0x10u, &plen) : nullptr;
            const uint32_t total = (payload && plen >= 5u) ? cbq_rd16(payload + 1u) : 1u;
            const uint32_t index = (payload && plen >= 5u) ? cbq_rd16(payload + 3u) : 0u;
            const uint32_t bytes = (payload && plen >= 5u) ? (plen - 5u) : 0u;
            int found = -1, freeJob = -1;
            for (uint32_t i = 0; i < kJobs; ++i) {
                if (!jobs[i].state) { if (freeJob < 0) freeJob = (int)i; }
                else if (jobs[i].channel == ch && jobs[i].cid == cid && jobs[i].txid == txid) found = (int)i;
            }
            const bool emptySess = (msg == kVinylTape) && (cmd == kCmdGetSession || cmd == kCmdClearSession) && !payload;
            if (slot < 1u || slot > 2u || !total || total > kSegments || index >= total || bytes > kChunk ||
                (msg == kVinylTape && !emptySess &&
                 (cmd == kCmdInternalEid || !payload || plen < 5u || !bytes || payload[0] > 1u ||
                  (!payload[0] && cmd != kCmdLoadBpp)))) {
                err = kErrInvalidArg;
            } else if (found < 0 && index != 0u) {
                err = kErrInvalidArg;
            } else {
                if (found < 0) {
                    uint32_t off = 0, cap = (msg == kVinylTape && !emptySess) ? (total * kChunk) : 0u;
                    if (cmd == kCmdLoadBpp && payload && !payload[0]) {
                        uint32_t tag = 0, declared = 0;
                        const uint32_t hdr = derHeader(payload + 5u, bytes, &tag, &declared);
                        if (!hdr || tag != 0xbf36u || hdr > inCap84() || declared > inCap84() - hdr || bytes > hdr + declared)
                            err = kErrInvalidArg;
                        else cap = hdr + declared;
                    }
                    if (!err && cap > inCap84()) err = kErrInvalidArg;
                    if (!err && (freeJob < 0 || !reserveIn(cap, &off))) err = kErrDeviceInUse;
                    if (!err) {
                        found = freeJob;
                        Job &j = jobs[found];
                        memset(&j, 0, sizeof j);
                        j.state = JobRecv;
                        j.cmd = cmd;
                        j.txid = txid;
                        j.slot = slot;
                        j.channel = (uint8_t)ch;
                        j.cid = (uint8_t)cid;
                        j.qmiTxn = cbq_rd16(sdu + 1u);
                        j.off = off;
                        j.cap = cap;
                        j.total = total;
                        j.seq = ++seq;
                    }
                }
                if (!err) {
                    Job &j = jobs[found];
                    const uint8_t finalPart = payload ? payload[0] : 1u;
                    if (j.state != JobRecv || j.cmd != cmd || j.slot != slot || j.next != index ||
                        (j.next && (j.total != total || j.finalPart != finalPart)) || j.len>j.cap || bytes > j.cap - j.len || j.off>sizeof inBuf || j.len>sizeof inBuf-j.off || bytes>sizeof inBuf-j.off-j.len) {
                        if (j.state == JobRecv) j.state = JobFree;
                        err = kErrInvalidArg;
                    } else {
                        if (!j.next) { j.total = total; j.finalPart = finalPart; }
                        if (bytes) memcpy(inBuf + j.off + j.len, payload + 5u, bytes);
                        j.len += bytes;
                        j.next++;
                        j.deadline = now + 30000u;
                        if (j.next == j.total) {
                            if (j.finalPart) {
                                j.state = JobReady;
                                countCmd(cmd);
                                lastCmd = cmd;
                            } else {
                                j.next = 0u;
                            }
                        }
                        if (msg == kVinylTapeEid) return kDeferred;
                    }
                }
            }
        }
        const uint32_t rlen = cbq_private_answer(sdu, kSvcVinyl, cid, err, extra, err ? 0u : w, out, room);
        if (rlen) {
            if (!err) ++vinylTx;
            else { lastDenyMsg = msg; ++vinylDeny; }
        }
        return rlen;
    }

    // ---------- Build UIM SDU requests for Slot 2 ----------
    uint16_t nextTxn() {
        uimTxn = (uint16_t)((uimTxn + 1u) & 0xffffu);
        if (!uimTxn) uimTxn = 1u;
        return uimTxn;
    }
    uint32_t buildOpenSdu(uint8_t *sdu, uint32_t room, uint32_t now) {
        static const uint8_t kAid[17] = {
            16u, 0xa0u, 0x00u, 0x00u, 0x05u, 0x59u, 0x10u, 0x10u,
            0xffu, 0xffu, 0xffu, 0xffu, 0x89u, 0x00u, 0x00u, 0x01u, 0x00u
        };
        const uint8_t slot = kEuiccSlot;
        uint32_t w = putTlv(sdu + 7u, room - 7u, 0x01u, &slot, 1u);
        w += putTlv(sdu + 7u + w, room - 7u - w, 0x10u, kAid, sizeof kAid);
        const uint16_t tx = nextTxn();
        sdu[0] = 0u; cbq_wr16(sdu + 1u, tx); cbq_wr16(sdu + 3u, kUimOpenCh); cbq_wr16(sdu + 5u, w);
        waitTxn = tx; waitMsg = (uint16_t)kUimOpenCh;
        step = StepOpen; stepDeadline = now + kTimeoutApduMs;
        ++openChCnt;
        return 7u + w;
    }
    uint32_t buildCloseSdu(uint8_t *sdu, uint32_t room, uint32_t now) {
        const uint8_t slot = kEuiccSlot;
        uint32_t w = putTlv(sdu + 7u, room - 7u, 0x01u, &slot, 1u);
        w += putTlv(sdu + 7u + w, room - 7u - w, 0x11u, &chId, 1u);
        const uint16_t tx = nextTxn();
        sdu[0] = 0u; cbq_wr16(sdu + 1u, tx); cbq_wr16(sdu + 3u, kUimCloseCh); cbq_wr16(sdu + 5u, w);
        waitTxn = tx; waitMsg = (uint16_t)kUimCloseCh;
        step = StepClose; stepDeadline = now + kTimeoutCloseMs;
        ++closeChCnt;
        return 7u + w;
    }
    uint32_t buildPoll2fSdu(uint8_t *sdu, uint32_t room, uint32_t now) {
        const uint8_t ext = 1u;
        const uint32_t w = putTlv(sdu + 7u, room - 7u, 0x10u, &ext, 1u);
        const uint16_t tx = nextTxn();
        sdu[0] = 0u; cbq_wr16(sdu + 1u, tx); cbq_wr16(sdu + 3u, kUimGetCardStatus); cbq_wr16(sdu + 5u, w);
        waitTxn = tx; waitMsg = (uint16_t)kUimGetCardStatus;
        step = StepPoll2f; stepDeadline = now + kTimeoutPollMs;
        return 7u + w;
    }
    uint32_t buildApduSdu(uint8_t *sdu, uint32_t room, uint32_t now) {
        static const uint8_t kGetEid[6] = { 0xbfu, 0x3eu, 0x03u, 0x5cu, 0x01u, 0x5au };
        uint8_t apdu[264];
        uint32_t apduLen = 0;
        const uint8_t baseCla = (chId <= 3u) ? chId : (uint8_t)(0x40u | (chId - 4u));
        const int aidx = activeJob();
        const uint8_t cmd = (aidx >= 0) ? jobs[aidx].cmd : 0u;
        if (getMore) {
            apdu[0] = baseCla;
            apdu[1] = 0xc0u;
            apdu[2] = 0x00u;
            apdu[3] = 0x00u;
            apdu[4] = sw2;
            apduLen = 5u;
        } else {
            const Seg &s = seg[segIdx];
            const uint32_t left = s.len - fragPos;
            const uint32_t take = (left < kApduData) ? left : kApduData;
            const uint8_t *src = bf2dRetried ? bf2dBuf :
                                 (cmd == kCmdInternalEid ? kGetEid : (inBuf + jobs[aidx].off));
            apdu[0] = (uint8_t)(baseCla | 0x80u);
            apdu[1] = 0xe2u;
            apdu[2] = (take == left) ? 0x91u : 0x11u;
            apdu[3] = (uint8_t)(block++);
            apdu[4] = (uint8_t)take;
            memcpy(apdu + 5u, src + s.off + fragPos, take);
            fragPos += take;
            apduLen = 5u + take;
        }
        const uint8_t slot = kEuiccSlot;
        const uint8_t proc = (cmd == kCmdEnable || cmd == kCmdDisable || cmd == kCmdDelete || cmd == kCmdMemoryReset) ? 1u : 0u;
        uint32_t w = putTlv(sdu + 7u, room - 7u, 0x01u, &slot, 1u);
        if (7u + w + 5u + apduLen + 8u > room) return 0u;
        sdu[7u + w] = 0x02u;
        cbq_wr16(sdu + 7u + w + 1u, apduLen + 2u);
        cbq_wr16(sdu + 7u + w + 3u, apduLen);
        memcpy(sdu + 7u + w + 5u, apdu, apduLen);
        w += 5u + apduLen;
        w += putTlv(sdu + 7u + w, room - 7u - w, 0x10u, &chId, 1u);
        w += putTlv(sdu + 7u + w, room - 7u - w, 0x11u, &proc, 1u);
        const uint16_t tx = nextTxn();
        sdu[0] = 0u; cbq_wr16(sdu + 1u, tx); cbq_wr16(sdu + 3u, kUimSendApdu); cbq_wr16(sdu + 5u, w);
        waitTxn = tx; waitMsg = (uint16_t)kUimSendApdu;
        step = StepApdu; stepDeadline = now + kTimeoutApduMs;
        ++apduCnt;
        return 7u + w;
    }

    // ---------- Emit 0x1003 IND or deferred 0x1004 response ----------
    uint32_t buildOutput(uint8_t *chOut, uint8_t *out, uint32_t room) {
        if (!donePending || step != StepIdle) return 0u;
        uint8_t tlvs[kChunk + 32u];
        uint32_t w = 0, flen = 0;
        *chOut = done.channel;
        if (done.cmd == kCmdInternalEid) {
            if (!doneStatus && eidValid) w = putTlv(tlvs, sizeof tlvs, 0x11u, eid, 16u);
            flen = cbq_private_message(CBQ_QMI_RESPONSE, done.qmiTxn, kVinylTapeEid, kSvcVinyl,
                                       done.cid, doneStatus ? kErrInternal : 0u, tlvs, w, out, room);
            if (flen) {
                donePending = 0u;
                if (!doneStatus) ++vinylTx; else ++vinylDeny;
            }
            return flen;
        }
        // IndTapeIndResult: 11 bytes {u8 cmd, u16 status, u16 rsv, u32 txid, u8 sw1, u8 sw2}
        uint8_t info[11] = {};
        info[0] = done.cmd;
        cbq_wr16(info + 1u, doneStatus);
        wr32(info + 5u, done.txid);
        info[9] = doneStatus ? doneSw1 : 0u;
        info[10] = doneStatus ? doneSw2 : 0u;
        w = putTlv(tlvs, sizeof tlvs, 0x01u, info, sizeof info);
        if (done.cmd == kCmdGetSession || done.cmd == kCmdClearSession) {
            flen = cbq_private_indication(kVinylTapeInfo, kSvcVinyl, done.cid, tlvs, w, out, room);
            if (flen) { donePending = 0u; ++vinylInd; }
            return flen;
        }
        const uint32_t totalChunks = doneLen ? ((doneLen + kChunk - 1u) / kChunk) : 1u;
        const uint32_t at = doneChunk * kChunk;
        const uint32_t bytes = (doneLen - at < kChunk) ? (doneLen - at) : kChunk;
        tlvs[w] = 0x10u;
        cbq_wr16(tlvs + w + 1u, 4u + bytes);
        cbq_wr16(tlvs + w + 3u, totalChunks);
        cbq_wr16(tlvs + w + 5u, doneChunk);
        if (bytes) memcpy(tlvs + w + 7u, respBuf + at, bytes);
        w += 7u + bytes;
        flen = cbq_private_indication(kVinylTapeInfo, kSvcVinyl, done.cid, tlvs, w, out, room);
        if (flen) {
            ++vinylInd;
            if (++doneChunk >= totalChunks) donePending = 0u;
        }
        return flen;
    }

    // ---------- Session ownership & disconnect cleanup ----------
    bool sessionOwner(const Job &j) const {
        return j.channel == sessCh && j.cid == sessCid && j.slot == sessSlot;
    }
    bool hasOtherReadyJob() const {
        for (uint32_t i = 0; i < kJobs; ++i) {
            if (jobs[i].state == JobReady && !sessionOwner(jobs[i])) return true;
        }
        return false;
    }
    void onClientGone(uint32_t ch, uint32_t cid, bool allOnChannel) {
        for (uint32_t i = 0; i < kJobs; ++i) {
            if (!jobs[i].state) continue;
            if (jobs[i].channel == ch && (allOnChannel || jobs[i].cid == cid)) {
                if ((int)i == activeJob()) {
                    // Active job will discard output on completion and close channel.
                    session = SessNone;
                } else {
                    jobs[i].state = JobFree;
                }
            }
        }
        if (session && sessCh == ch && (allOnChannel || sessCid == cid)) {
            session = SessNone;
        }
    }
};
