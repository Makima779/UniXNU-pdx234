// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-FP-F2 b13: Offline unit tests for Baseband P0/P1 fixes:
//   1. PdxPolicy90.h & PdxLifecycle91.inc::scope91: NAS 0x006c (QMI_NAS_CONFIG_SIG_INFO2 / setThresholds)
//   2. PdxLifecycle91.inc: kMaxRecoveryCycles96 == 4 multi-round Carrier Bundle recovery + 5th cycle deny
//      + sahOpens73 == cycles96 + 1/+2 invariant + stale lastResetReq132 reset in begin96().

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int gPass = 0;
static int gFail = 0;

#define EXPECT_TRUE(cond) do { \
    if (cond) { ++gPass; } \
    else { ++gFail; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

#define EXPECT_EQ(a, b) do { \
    auto _a = (a); auto _b = (b); \
    if (_a == _b) { ++gPass; } \
    else { ++gFail; fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
           __FILE__, __LINE__, #a, (long long)_a, #b, (long long)_b); } \
} while (0)

// Minimal CBQ/QMI primitives required to include the real PdxPolicy90.h & PdxLifecycle91.inc unmodified.
static constexpr unsigned CBQ_MAX_CLIENTS = 64u;
static constexpr unsigned CBQ_CTL_SYNC = 0x27u;
static constexpr unsigned CBQ_CTL_RELEASE_CLIENT_ID = 0x23u;

static inline uint16_t cbq_rd16(const uint8_t *p) {
    return static_cast<uint16_t>(uint16_t(p[0]) | (uint16_t(p[1]) << 8));
}
static inline void cbq_wr16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}
static inline const uint8_t *cbq_tlv(const uint8_t *p, unsigned n, uint8_t id, uint32_t *outLen) {
    unsigned pos = 0;
    while (pos + 3u <= n) {
        const uint8_t t = p[pos];
        const uint16_t l = cbq_rd16(p + pos + 1u);
        if (pos + 3u + l > n) return nullptr;
        if (t == id) {
            if (outLen) *outLen = l;
            return p + pos + 3u;
        }
        pos += 3u + l;
    }
    return nullptr;
}

#include "PdxPolicy90.h"

// Minimal Bridge76 harness embedding the REAL PdxLifecycle91.inc unmodified!
struct cbq_result {
    unsigned local_port = 0;
    unsigned channel = 0;
    unsigned cid = 0;
    unsigned service = 0;
};
struct MockClient {
    bool used = false;
    unsigned channel = 0;
    unsigned cid = 0;
    unsigned service = 0;
};
struct MockBus {
    MockClient client[CBQ_MAX_CLIENTS] = {};
};
static inline bool cbq_range85(unsigned p) { return p >= 1u && p <= CBQ_MAX_CLIENTS; }
static inline unsigned cbq_slot85(unsigned p) { return p - 1u; }
static inline unsigned cbq_port85(const MockBus *, unsigned i) { return i + 1u; }
static inline void wipe89(void *p, size_t n) { memset(p, 0, n); }

static unsigned gMockClockMs = 1000u;
static inline unsigned dMs(unsigned base) { return gMockClockMs - base; }

struct MockJob { cbq_result r = {}; };
struct MockRead { unsigned port = 0; };
struct MockTape { unsigned gwPhysical90 = 0, gwReady90 = 0, aidLen90 = 0; };
struct MockLpa { unsigned hadActivity = 0, prevStopped = 0, slot1Drops = 0; };

struct MockBridgeLifecycle {
    MockBus b = {};
    MockJob jobs[256] = {};
    MockJob waiting89 = {};
    MockRead reads89[4] = {};
    MockTape tape = {};
    MockLpa lpa133 = {};
    unsigned head = 0, count = 0, bad = 0, drop[2] = {};
    unsigned card89 = 0, active89 = 0, held89 = 0, channel89 = 0, cid89 = 0;
    unsigned ack90 = 0, have89 = 0, modeSeen89 = 1, mode89 = 0;
    unsigned transfers89 = 0, segDone90 = 0, firstPush92 = 0, firstConfig92 = 0, resetRequest92 = 0;
    unsigned verify90 = 0, verifySlot90 = 0, dsdsEn132 = 1;
    unsigned closeCount = 0;

    void reset89() { ++closeCount; }
    void onNasControl128(unsigned, unsigned, const cbq_result &) {}
    void onLpaControl133(unsigned, unsigned, const cbq_result &) {}
    void verifyMode90() { verifySlot90 = 1u; }
    static bool success89(const uint8_t *, unsigned) { return true; }
    static unsigned val90(const uint8_t *, unsigned, unsigned, unsigned) { return 0u; }
    static bool reg115(const uint8_t *, unsigned) { return true; }

#include "PdxLifecycle91.inc"
};

static size_t appendTlv(uint8_t *dst, size_t off, uint8_t type, const uint8_t *val, uint16_t len) {
    dst[off] = type;
    cbq_wr16(dst + off + 1u, len);
    if (len && val) memcpy(dst + off + 3u, val, len);
    return off + 3u + len;
}

static __attribute__((noinline)) void testNas006cPolicyAndScope() {
    // 1. Valid multi-TLV QMI_NAS_CONFIG_SIG_INFO2 (0x006c) payload (RSSI/RSRP/NR thresholds)
    uint8_t p[300] = {};
    size_t n = 0;
    const uint8_t rssi[6] = { 5, 0xA0, 0xA6, 0xAC, 0xB2, 0xB8 };
    const uint8_t rsrp[8] = { 7, 0x80, 0x88, 0x90, 0x98, 0xA0, 0xA8, 0xB0 };
    const uint8_t nrRsrp[8] = { 7, 0x82, 0x8A, 0x92, 0x9A, 0xA2, 0xAA, 0xB2 };
    n = appendTlv(p, n, 0x10u, rssi, sizeof(rssi));
    n = appendTlv(p, n, 0x15u, rsrp, sizeof(rsrp));
    n = appendTlv(p, n, 0x20u, nrRsrp, sizeof(nrRsrp));

    EXPECT_TRUE(MockBridgeLifecycle::scope91(3u, 0x6cu, p, static_cast<unsigned>(n)));
    EXPECT_TRUE(policy90(3u, 0x6cu, p, static_cast<unsigned>(n)));
    EXPECT_TRUE(policy90(3u, 0x6cu, p, static_cast<unsigned>(n), true, true, true, true, true));

    // Also verify clean90() preserves valid QMI NAS 0x006c SDU verbatim & rejects malformed/oversize!
    uint8_t sduIn[300] = {}, sduOut[263] = {};
    sduIn[0] = 0x00u; cbq_wr16(sduIn + 1u, 1u); cbq_wr16(sduIn + 3u, 0x006cu); cbq_wr16(sduIn + 5u, static_cast<uint16_t>(n));
    memcpy(sduIn + 7u, p, n);
    EXPECT_EQ(clean90(sduOut, sduIn, static_cast<unsigned>(7u + n), sizeof(sduOut)), static_cast<unsigned>(7u + n));
    EXPECT_EQ(memcmp(sduOut, sduIn, 7u + n), 0);
    // Reject truncated/mismatched SDU length
    EXPECT_EQ(clean90(sduOut, sduIn, static_cast<unsigned>(6u + n), sizeof(sduOut)), 0u);
    EXPECT_EQ(clean90(sduOut, sduIn, static_cast<unsigned>(7u + n), 16u), 0u);

    // Empty TLV list (n=0) is valid under shape90
    EXPECT_TRUE(policy90(3u, 0x6cu, p, 0u));

    // Exact 256-byte boundary with valid TLV structure (each TLV <= 130 B per sig6c84) -> allowed
    uint8_t maxP[260] = {};
    uint8_t fill125[125] = {};
    size_t n256 = appendTlv(maxP, 0u, 0x10u, fill125, 125u);
    n256 = appendTlv(maxP, n256, 0x11u, fill125, 125u);
    EXPECT_EQ(n256, 256u);
    EXPECT_TRUE(policy90(3u, 0x6cu, maxP, 256u));

    // Oversize 257-byte payload -> REJECTED!
    uint8_t overP[260] = {};
    uint8_t fill254[254] = {};
    const size_t n257 = appendTlv(overP, 0u, 0x10u, fill254, 254u);
    EXPECT_EQ(n257, 257u);
    EXPECT_TRUE(!policy90(3u, 0x6cu, overP, 257u));

    // Malformed / truncated / duplicate TLV -> REJECTED by shape90!
    uint8_t badTrunc[4] = { 0x10u, 0x05u, 0x00u, 0x01u };
    EXPECT_TRUE(!policy90(3u, 0x6cu, badTrunc, sizeof(badTrunc)));
    uint8_t badDup[8] = { 0x10u, 0x01u, 0x00u, 0x01u, 0x10u, 0x01u, 0x00u, 0x02u };
    EXPECT_TRUE(!policy90(3u, 0x6cu, badDup, sizeof(badDup)));
    uint8_t badZeroType[4] = { 0x00u, 0x01u, 0x00u, 0x01u };
    EXPECT_TRUE(!policy90(3u, 0x6cu, badZeroType, sizeof(badZeroType)));

    // Forbidden NAS messages MUST remain strictly denied!
    EXPECT_TRUE(!MockBridgeLifecycle::scope91(3u, 0x33u, p, static_cast<unsigned>(n)));
    EXPECT_TRUE(!policy90(3u, 0x33u, p, static_cast<unsigned>(n)));
    EXPECT_TRUE(!MockBridgeLifecycle::scope91(3u, 0x99u, p, static_cast<unsigned>(n)));
    EXPECT_TRUE(!policy90(3u, 0x99u, p, static_cast<unsigned>(n)));
    EXPECT_TRUE(!policy90(3u, 0x5569u, p, static_cast<unsigned>(n)));
    EXPECT_TRUE(!policy90(3u, 0x6du, p, static_cast<unsigned>(n)));
}

static __attribute__((noinline)) void testMultiRoundRecoveryCycles96() {
    MockBridgeLifecycle *brPtr = new MockBridgeLifecycle();
    MockBridgeLifecycle &br = *brPtr;
    EXPECT_EQ(MockBridgeLifecycle::kMaxRecoveryCycles96, 4u);

    unsigned sahOpens73 = 1u; // Initial Sahara boot open
    gMockClockMs = 50000u;

    // Exercise ALL 4 legitimate Carrier Bundle recovery cycles (cycles 1, 2, 3, 4)
    for (unsigned round = 1u; round <= 4u; ++round) {
        gMockClockMs += 5000u;

        // Mirrors PdxBridge76.h:L3794 on s==0xe2 m==0xa000 seg==1:
        if (!br.stopped91 && br.cycles96 >= 1u && br.cycles96 < MockBridgeLifecycle::kMaxRecoveryCycles96 && br.notified94) {
            br.begin96();
            MockBridgeLifecycle::first91(br.firstPush92);
            // Verify begin96() cleared stale lastResetReq132 so cycle N cannot fire before cycle N's DMS reset!
            EXPECT_EQ(br.lastResetReq132, 0u);
            EXPECT_EQ(br.resetRequest92, 0u);
            EXPECT_EQ(br.down95, 0u);
            EXPECT_EQ(br.ended95, 0u);
            EXPECT_EQ(br.notified94, 0u);
        } else {
            MockBridgeLifecycle::first91(br.firstPush92);
        }

        // Complete Carrier Bundle file transfer + config segment (e00d)
        ++br.transfers89;
        ++br.segDone90;

        // Before DMS SET_OPERATING_MODE(4): ending95 MUST refuse (bit 1 = !rr)
        EXPECT_TRUE(!br.ending95(0u, 1u));
        EXPECT_TRUE((br.recDeny132 & 2u) != 0u);

        // DMS SET_OPERATING_MODE(4) arrives
        gMockClockMs += 500u;
        MockBridgeLifecycle::first91(br.resetRequest92);
        br.lastResetReq132 = dMs(0);

        // Both qmux1 & qmux2 abort (mirrors PdxBoot73.inc::abort73 L86: sahOpens73 == cycles96 + 1)
        gMockClockMs += 100u;
        EXPECT_EQ(sahOpens73, br.cycles96 + 1u);
        br.abort91[0] = dMs(0);
        EXPECT_TRUE(!br.ending95(0u, 8u)); // Only channel 0 ended so far (ended95 == 1 != 3)
        br.abort91[1] = dMs(0);
        EXPECT_TRUE(br.ending95(1u, 8u));  // Both channels ended -> down95 set, recDeny132 == 0!
        EXPECT_EQ(br.recDeny132, 0u);
        EXPECT_TRUE(br.down95 != 0u);

        // Next Sahara open (mirrors PdxBoot73.inc::sahOpen73 L102-103: sahOpens73++ -> cycles96 + 2)
        gMockClockMs += 200u;
        ++sahOpens73;
        EXPECT_EQ(sahOpens73, br.cycles96 + 2u);
        EXPECT_TRUE(br.recover94());
        EXPECT_EQ(br.cycles96, round);
        // After recover94() increments cycles96, PdxBoot73.inc L119 invariant sahOpens73 == cycles96 + 1 MUST hold!
        EXPECT_EQ(sahOpens73, br.cycles96 + 1u);
        EXPECT_EQ(br.verifySlot90, 1u);

        // Operating mode check confirms & link-up notification succeeds
        br.verifySlot90 = 0u;
        br.confirmed94 = dMs(0);
        br.notified94 = dMs(0);
    }

    // 5th round (cycles96 == 4 >= kMaxRecoveryCycles96): MUST be strictly rejected!
    gMockClockMs += 5000u;
    const unsigned prevDownBefore = br.prevDown96;
    br.begin96(); // Must no-op since cycles96 == 4 >= kMaxRecoveryCycles96!
    EXPECT_EQ(br.prevDown96, prevDownBefore);
    EXPECT_TRUE(br.notified94 != 0u);

    // Even if another transfer + reset arrives, ending95 & recover94 MUST reject with bit 0 (cycles limit)!
    br.down95 = 0u;
    br.restart94 = 0u;
    ++br.transfers89;
    ++br.segDone90;
    br.resetRequest92 = dMs(0);
    br.lastResetReq132 = dMs(0);
    br.abort91[0] = br.abort91[1] = dMs(0);
    EXPECT_TRUE(!br.ending95(0u, 8u));
    EXPECT_TRUE((br.recDeny132 & 1u) != 0u);

    br.down95 = dMs(0);
    br.recDeny132 = 0u;
    EXPECT_TRUE(!br.recover94());
    EXPECT_TRUE((br.recDeny132 & 0x210u) == 0x210u);
    EXPECT_EQ(br.cycles96, 4u);
    delete brPtr;
}

int main() {
    testNas006cPolicyAndScope();
    testMultiRoundRecoveryCycles96();
    printf("BB-B13 UNIT TESTS: pass=%d fail=%d -> %s\n",
           gPass, gFail, (gFail == 0) ? "ALL_PASS" : "FAILED");
    return (gFail == 0) ? 0 : 1;
}
