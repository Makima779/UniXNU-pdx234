// nm-r84 b2 unit tests: real PdxBridge76.h (+Policy90/Lpa133/Lifecycle91) from kernel-bb84 with the c136b host stubs.
#include "head_stubs.inc"
#include "PdxBridge76.h"
static Bridge76 br76;
#include "PdxRoute76.inc"
#include "bb84_bbcmd_slice.inc"
#include "helpers.inc"

// ---------------- ccHeal (bbAlive68 tail) stubs ----------------
struct BT84 { unsigned ccOpen; };
static BT84 bt[4];
static unsigned bbStage = 3;
static int gGlinkMStarted = 1;
static unsigned gLoss = 0;
static void (*gSleepHook)() = nullptr;
static unsigned lossClock() { return gLoss; }
static void IOSleep(unsigned ms) { gLoss += ms; if (gSleepHook) gSleepHook(); }
static int pdx_cc_pid71 = 0;
struct FakeProc { int pid; };
using proc_t = FakeProc *;
static FakeProc gProc{0};
static int gProcRefs = 0, gSig = 0, gSigCnt = 0;
static const char *gName = "CommCenter";
static proc_t proc_find(int pid) { if (pid != gProc.pid) return nullptr; ++gProcRefs; return &gProc; }
static void proc_rele(proc_t) { --gProcRefs; }
static void proc_name(int, char *b, int n) { snprintf(b, (size_t)n, "%s", gName); }
static void psignal(proc_t, int s) { gSig = s; ++gSigCnt; }
static void event62(const char *, const char *, unsigned, unsigned, unsigned, unsigned, unsigned) {}
static unsigned ccHealB13, ccHealMsB13, ccHeal84[4], ccSys86;
#include "bb84_ccheal_slice.inc"

static uint16_t gMode2 = 0x005cu;
static uint16_t gS1Guard33 = 0;
static std::vector<uint8_t> gS1Body;
static std::vector<uint16_t> g33;
// Answer every pending QMI request OK (0x34 echoes the emulated modem mode_pref, 0x33 updates it).
static void answerAll(unsigned rounds = 12) {
    for (unsigned k = 0; k < rounds; ++k) {
        pumpAll();
        std::vector<TxFrame> snap;
        snap.swap(gTx);
        bool any = false;
        for (const auto &t : snap) {
            if (t.type != QData || t.data.size() < 7u) continue;
            const uint16_t m = cbq_rd16(t.data.data() + 3u);
            any = true;
            std::vector<uint8_t> body = okResult();
            if (m == 0x0033u) {
                uint32_t l = 0;
                const uint8_t *v = cbq_tlv(t.data.data() + 7, (uint32_t)t.data.size() - 7, 0x11u, &l);
                if (v && l == 2u && t.sp == br76.nasPool128[1].port) { gMode2 = cbq_rd16(v); g33.push_back(gMode2); }
            }
            if (m == 0x0033u && t.sp == br76.nasPool128[0].port && br76.s2Stab136b.s1Step == 2u) {
                uint32_t l = 0;
                const uint8_t *v = cbq_tlv(t.data.data() + 7, (uint32_t)t.data.size() - 7, 0x11u, &l);
                gS1Guard33 = (v && l == 2u) ? cbq_rd16(v) : 0xffffu;
            }
            if (m == 0x0034u && t.sp == br76.nasPool128[0].port && br76.s2Stab136b.s1Step == 3u)
                body.insert(body.end(), gS1Body.begin(), gS1Body.end());
            if (m == 0x0034u && t.sp == br76.nasPool128[1].port)
                body.insert(body.end(), {0x11, 2, 0, (uint8_t)gMode2, (uint8_t)(gMode2 >> 8), 0x14, 2, 0, 0xff, 0x00, 0x16, 1, 0, 0x00});
            auto r = mkSdu(2, cbq_rd16(t.data.data() + 1), m, body);
            receive76(t.sp, 0, 103, r.data(), (unsigned)r.size());
        }
        if (!any) break;
    }
}
static unsigned p1Now() { return br76.nasPool128[1].port; }
static void s2Full(uint16_t mcc, uint16_t mnc, uint8_t rat = 0x08) {
    auto f = mkSrv24(1, rat, 2, 3, mcc, mnc);
    receive76(p1Now(), 0, 103, f.data(), (unsigned)f.size());
}
static void s2NoSrv(uint16_t mcc, uint16_t mnc) {
    auto f = mkSrv24(0, 0, 0, 3, mcc, mnc);
    receive76(p1Now(), 0, 103, f.data(), (unsigned)f.size());
}
// Two #11 rejects on mcc/mnc while out of service -> automatic LTE-only (0x1c) fallback.
static void driveLteFallback(uint16_t mcc, uint16_t mnc) {
    s2NoSrv(mcc, mnc);
    auto rej = mkRej68(0x0c, 3, 11, mcc, mnc);
    receive76(p1Now(), 0, 103, rej.data(), (unsigned)rej.size());
    gNow += 500;
    receive76(p1Now(), 0, 103, rej.data(), (unsigned)rej.size());
    gNow += 2100;
    answerAll();
    assert(br76.s2Roam134.lteOnly == 1u && !g33.empty() && g33.back() == 0x001cu);
}
static void ticks(unsigned totalMs, unsigned stepMs = 10000u) {
    for (unsigned t = 0; t < totalMs; t += stepMs) { gNow += stepMs; answerAll(); }
}

static void t1_lteOnlyLpmRecover() {
    for (int legacy = 0; legacy < 2; ++legacy) {
        unsigned p0, p1;
        setupDsdsReady(p0, p1, 0x005cu);
        pdxFix84Set(legacy ? 0u : 0x3ffu);
        gMode2 = 0x005cu; g33.clear();
        driveLteFallback(228, 1);
        assert(br76.s84.autoLte == 1u);   // bookkeeping only; behaviour gated by bit 0x04
        br76.onDmsOpMode127(1u); br76.mode89 = 1u;
        ticks(20000, 5000);
        br76.onDmsOpMode127(0u); br76.mode89 = 0u;
        g33.clear();
        ticks(10000, 1000);
        assert(!g33.empty());
        if (legacy) {
            assert(g33.back() == 0x001cu && br76.s2Roam134.lteOnly == 1u);   // the audited stickiness
        } else {
            assert(g33.back() == 0x005cu && br76.s2Roam134.lteOnly == 0u);
            assert(br76.s84.lteClrLpm == 1u && br76.s84.nrRestoreOk == 1u && br76.s84.lteRetry == 0u);
        }
    }
    pdxFix84Set(0x3ffu);
    std::printf("PASS B1: 5-4 LPM OFF clears auto LTE-only and re-writes NR 0x5c (legacy re-forces 0x1c)\n");
}

static void t2_lteOnlyTimedRetryBackoff() {
    unsigned p0, p1;
    setupDsdsReady(p0, p1, 0x005cu);
    gMode2 = 0x005cu; g33.clear();
    driveLteFallback(228, 1);
    s2Full(228, 1);
    g33.clear();
    ticks(590000);
    assert(g33.empty() && br76.s84.lteClrTimer == 0u && br76.s84.lteFullSince != 0u);
    ticks(30000);
    assert(br76.s84.lteClrTimer == 1u && br76.s84.lteRetry == 1u && !g33.empty() && g33.back() == 0x005cu);
    // NR rejected again -> fallback again, next retry needs 20 min
    driveLteFallback(228, 1);
    s2Full(228, 1);
    g33.clear();
    ticks(700000);
    assert(g33.empty() && br76.s84.lteClrTimer == 1u);
    ticks(560000);
    assert(br76.s84.lteClrTimer == 2u && br76.s84.lteRetry == 2u && g33.back() == 0x005cu);
    char buf[512] = {};
    bbCmd84("fix84", buf, sizeof buf);
    assert(strstr(buf, "fix84 mask=3ff ") && strstr(buf, "retry=2 clr=0/0/2 "));
    std::printf("PASS B2: 5-4 timed NR retry after 10 min stable LTE, x2 backoff (20 min) on re-reject\n");
}

static void t3_lteOnlyPlmnMove() {
    unsigned p0, p1;
    setupDsdsReady(p0, p1, 0x005cu);
    gMode2 = 0x005cu; g33.clear();
    driveLteFallback(228, 1);
    s2Full(228, 1);
    ticks(30000);
    assert(br76.s84.regMcc == 228u && br76.s84.lteClrPlmn == 0u);
    ticks(40000);
    g33.clear();
    s2Full(228, 3);
    ticks(10000);
    assert(br76.s84.lteClrPlmn == 1u && br76.s2Roam134.lteOnly == 0u && g33.back() == 0x005cu);
    std::printf("PASS B3: 5-4 registered-PLMN change (>=60 s after fallback) restores NR\n");
}

static void stuckS2() {
    s2NoSrv(460, 15);
    receive76(p1Now(), 0, 103, mkSdu(4, 0, 0x004e, {0x28, 4, 0, 1, 0, 0, 0}).data(), 14);
}
// advance in 5 s steps until a bounce starts; returns elapsed ms (0 = none within limit)
static unsigned waitBounce(unsigned limitMs) {
    for (unsigned t = 5000; t <= limitMs; t += 5000) {
        gNow += 5000;
        gTx.clear();
        pumpAll();
        if (br76.s2Roam134.bounceBusy) return t;
    }
    return 0;
}
static void t4_healBudgetBackoff() {
    for (int legacy = 0; legacy < 2; ++legacy) {
        unsigned p0, p1;
        setupDsdsReady(p0, p1, 0x005cu);
        pdxFix84Set(legacy ? 0u : 0x3ffu);
        br76.s2Roam134.bounceDone = 1u; br76.s2Roam134.reg22Done = 1u; br76.s2Roam134.lteFbDone = 1u;
        unsigned bounces = 0, prevGap = 0;
        for (int round = 0; round < 12; ++round) {
            stuckS2();
            const unsigned lb = br76.s2Stab136b.lastBounceMs;
            if (!waitBounce(2000000u)) break;
            const unsigned gap = gNow - lb;              // since the previous bounce completed
            ++bounces;
            if (!legacy && bounces >= 2u) {
                const unsigned sh = (bounces - 1u) < 4u ? (bounces - 1u) : 4u;
                assert(gap >= (60000u << sh) && gap < (60000u << sh) + 45000u);   // exponential cooldown honoured
                assert(gap >= prevGap);
            }
            if (legacy && bounces >= 2u) assert(gap < 120000u);                    // c136b: plain 60 s
            prevGap = gap;
            p1 = completeBounceAndRebuild(p0, 0x005cu);
            // flap: 31 s of full service resets the per-window healCount (the audited "60 s rate limit")
            s2Full(460, 15);
            ticks(40000);
            assert(br76.s2Stab136b.healCount == 0u);
        }
        if (legacy) assert(bounces == 12u);           // unbounded in c136b
        else assert(bounces == Bridge76::kHealTotalMax84 && br76.s84.healTotal == Bridge76::kHealTotalMax84);
        if (!legacy) {
            stuckS2();
            assert(waitBounce(3000000u) == 0u);
            s2Full(460, 15);
            ticks(610000);
            assert(br76.s84.healTotal == 0u && br76.s84.healTotalReset == 1u);
        }
    }
    pdxFix84Set(0x3ffu);
    std::printf("PASS B4: 5-5a heal total budget 8 + 60s<<n backoff survives full-service flaps (legacy unbounded)\n");
}

static void t5_bounceAbort() {
    for (int lpa = 0; lpa < 2; ++lpa) {
        unsigned p0, p1;
        setupDsdsReady(p0, p1, 0x005cu);
        br76.s2Roam134.bounceDone = 1u; br76.s2Roam134.reg22Done = 1u; br76.s2Roam134.lteFbDone = 1u;
        stuckS2();
        assert(waitBounce(60000u) != 0u);
        auto txOff = takeNasTx(p0, 0x004b);
        receive76(p0, 0, 103, mkSdu(2, cbq_rd16(txOff.data.data() + 1), 0x004b, okResult()).data(), 14);
        pumpAll();
        assert(br76.s2Roam134.step == Bridge76::S2BounceWait134);
        if (lpa) br76.lpa133.chOpen = 1u; else br76.ddsSwitching132 = 1u;
        gTx.clear();
        pumpAll();
        assert(br76.s84.bounceAbort == 1u && br76.s2Roam134.bounceBusy == 0u && br76.nas4b132.wantMask == 0x03u);
        if (lpa) {
            auto on = takeNasTx(p0, 0x004b);        // restored immediately: LPA needs slot 2 online
            uint32_t l = 0;
            const uint8_t *v14 = cbq_tlv(on.data.data() + 7, (uint32_t)on.data.size() - 7, 0x14u, &l);
            assert(v14 && v14[0] == 0x03u);
            br76.lpa133.chOpen = 0u;
        } else {
            assert(!hasNasTx(p0, 0x004b));          // nothing sent while DDS switches
            br76.ddsSwitching132 = 0u;
            gNow += 1000;
            pumpAll();
            auto on = takeNasTx(p0, 0x004b);
            uint32_t l = 0;
            const uint8_t *v14 = cbq_tlv(on.data.data() + 7, (uint32_t)on.data.size() - 7, 0x14u, &l);
            assert(v14 && v14[0] == 0x03u);
        }
    }
    std::printf("PASS B5: 5-5b bounce aborts mid-step on LPA/DDS activity; 0x4b worker restores 0x03 when safe\n");
}

static void t6_s1GuardReadFirst() {
    unsigned p0, p1;
    setupDsdsReady(p0, p1, 0x005cu);
    auto s1Dn = mkSrv24(0, 0, 0, 0, 460, 1);
    receive76(p0, 0, 103, s1Dn.data(), (unsigned)s1Dn.size());
    gS1Body = {0x11, 2, 0, 0x5c, 0x01, 0x16, 1, 0, 0x01};   // mode 0x015c, MANUAL network selection
    // LPA busy blocks the guard entirely (5-6 mutex)
    br76.isdrExtBusy133 = 1u;
    ticks(60000, 5000);
    assert(br76.s2Stab136b.s1GuardCnt == 0u && br76.s84.s1ReadOk == 0u && br76.s84.s1ReadBad == 0u);
    br76.isdrExtBusy133 = 0u;
    ticks(10000, 5000);
    assert(br76.s84.s1ReadOk == 1u && br76.s84.s1SkipManual == 1u && br76.s2Stab136b.s1GuardUsed == 1u);
    assert(br76.s2Stab136b.s1Reg22Ok == 0u && br76.s2Stab136b.s1GuardCnt == 0u);   // AUTOMATIC 0x22 never sent
    // next attempt after cool-down with automatic selection -> 0x33 uses observed WMS mode, else the read mode (no 0x5c guess)
    gS1Body = {0x11, 2, 0, 0x5c, 0x01, 0x16, 1, 0, 0x00};
    gS1Guard33 = 0;
    ticks(65000, 5000);
    const uint16_t want = br76.wmsOrigMode128 ? br76.wmsOrigMode128 : 0x015cu;
    assert(br76.s84.s1ReadOk == 2u && br76.s2Stab136b.s1Set33Ok == 1u && gS1Guard33 == want);
    // legacy: no read, AUTOMATIC 0x22 first
    resetEnv();
    setupDsdsReady(p0, p1, 0x005cu);
    pdxFix84Set(0u);
    receive76(p0, 0, 103, s1Dn.data(), (unsigned)s1Dn.size());
    ticks(50000, 5000);
    assert(br76.s2Stab136b.s1Reg22Ok == 1u && br76.s84.s1ReadOk == 0u);
    pdxFix84Set(0x3ffu);
    std::printf("PASS B6: 5-6 S1 guard reads 0x34 first, skips manual net-sel, no hard-coded 0x5c, LPA mutex (wms=%04x)\n", br76.wmsOrigMode128);
}

static void t7_vinylUnknown() {
    for (int legacy = 0; legacy < 2; ++legacy) {
        unsigned p0, p1;
        setupDsdsReady(p0, p1, 0x005cu);
        pdxFix84Set(legacy ? 0u : 0x3ffu);
        auto cVyn = mkCtlGetCid(9, 0xe5);
        br76.host(0, cVyn.data(), (unsigned)cVyn.size());
        drainRx(0);
        auto vyn = mkQmuxReq(0xe5, 1, 77, 0x1000, {0x02, 6, 0, 0x25, 1, 2, 3, 4, 2});
        br76.host(0, vyn.data(), (unsigned)vyn.size());
        std::vector<std::vector<uint8_t>> rx;
        for (auto &f : drainRx(0))
            if (f.size() >= 13u && f[4] == 0xe5u && cbq_rd16(f.data() + 9) == 0x1000u) rx.push_back(f);
        if (legacy) {
            // audit 5-7 claim "no answer" is a false positive: the bridge's generic reject path already answers 0x5e
            assert(rx.size() == 1u && br76.lpa133.vinylDeny == 1u);
            uint32_t l = 0;
            const uint8_t *v2 = cbq_tlv(rx[0].data() + 13, (uint32_t)rx[0].size() - 13, 0x02u, &l);
            assert(v2 && l == 4u && cbq_rd16(v2) == 1u && cbq_rd16(v2 + 2) == 0x5eu && CBQ_ERR_NOT_SUPPORTED == 0x5eu);
        } else {
            assert(rx.size() == 1u && br76.lpa133.vinylUnk84 == 1u && br76.lpa133.lastUnkSub84 == 0x25u && br76.lpa133.vinylDeny == 0u);
            const auto &f = rx[0];
            uint32_t l = 0;
            const uint8_t *v2 = cbq_tlv(f.data() + 13, (uint32_t)f.size() - 13, 0x02u, &l);
            assert(v2 && l == 4u && cbq_rd16(v2) == 1u && cbq_rd16(v2 + 2) == CBQ_ERR_NOT_SUPPORTED);
        }
        // LPA in-cap
        uint32_t off = 0;
        assert(br76.lpa133.inCap84() == (legacy ? 98304u : 262144u));
        assert(br76.lpa133.reserveIn(200000u, &off) == !legacy);
    }
    pdxFix84Set(0x3ffu);
    std::printf("PASS B7: 5-7 Vinyl 0x1000 unknown sub: explicit NOT_SUPPORTED (legacy generic path also 0x5e = audit false positive); LPA in-cap 96 KB -> 256 KB\n");
}

static void t8_nas6cAnd68() {
    const uint8_t good[] = {0x1a, 3, 0, 2, 0x9c, 0xff, 0x28, 2, 0, 1, 0x05};
    const uint8_t badT[] = {0x05, 1, 0, 0};
    const uint8_t trunc[] = {0x1a, 9, 0, 1};
    pdxFix84Set(0x3ffu);
    assert(policy90(3, 0x6c, good, sizeof good) && !policy90(3, 0x6c, badT, sizeof badT) && !policy90(3, 0x6c, trunc, sizeof trunc));
    assert(policy90(3, 0x6c, nullptr, 0));
    assert(g6c84[3] == ((4u << 16) | (0x05u << 8) | 1u));   // b3 diag: trunc is stopped earlier by shape90, so last fail = badT (why 4 tag<0x10)
    {   // b3: device-shaped 84 B request with tags >= 0x40 must pass (b2 rejected 19/19 on device)
        uint8_t hi[84] = {};
        unsigned o = 0;
        const uint8_t tags[] = {0x10, 0x1a, 0x40, 0x41, 0x52, 0x60};
        for (uint8_t t : tags) { hi[o] = t; hi[o + 1] = 11; hi[o + 2] = 0; o += 14; }
        assert(o == 84 && policy90(3, 0x6c, hi, sizeof hi));
        assert(!policy90(3, 0x6c, badT, sizeof badT) && g6c84[3] == ((4u << 16) | (0x05u << 8) | 1u));
        const uint8_t big[] = {0x40, 131, 0};
        uint8_t bigFull[134] = {}; std::memcpy(bigFull, big, 3);
        assert(!policy90(3, 0x6c, bigFull, sizeof bigFull) && g6c84[3] == ((5u << 16) | (0x40u << 8) | 131u));
    }
    pdxFix84Set(0x7ffu);
    assert(!policy90(3, 0x6c, good, sizeof good));       // kill switch
    pdxFix84Set(0u);
    assert(policy90(3, 0x6c, badT, sizeof badT));        // legacy: length only
    pdxFix84Set(0x3ffu);
    // 0x68 without TLV 0x10 must not be charged to the stale PLMN of an older reject
    for (int legacy = 0; legacy < 2; ++legacy) {
        unsigned p0, p1;
        setupDsdsReady(p0, p1, 0x005cu);
        pdxFix84Set(legacy ? 0u : 0x3ffu);
        s2NoSrv(0, 0);
        auto r1 = mkRej68(0x08, 3, 12, 460, 15);
        receive76(p1Now(), 0, 103, r1.data(), (unsigned)r1.size());
        auto np = mkSdu(4, 0, 0x0068, {0x01, 1, 0, 0x08, 0x02, 1, 0, 0x03, 0x03, 1, 0, 12});
        receive76(p1Now(), 0, 103, np.data(), (unsigned)np.size());
        if (legacy) assert(br76.s2Stab136b.rejStreak == 2u && br76.s2Stab136b.ltePending == 1u);
        else assert(br76.s84.rej68NoPlmn == 1u && br76.s2Stab136b.rejStreak == 1u && br76.s2Stab136b.ltePending == 0u);
    }
    pdxFix84Set(0x3ffu);
    std::printf("PASS B8: 5-7 NAS 0x6c TLV validation + kill switch; 0x68 w/o PLMN not charged to stale PLMN\n");
}

static void t9_decay96AndCmd() {
    resetEnv();
    auto &x = br76;
    x.cycles96 = 3; x.notified94 = 1000; x.confirmed94 = 1; x.restart94 = 500;
    x.decay96Tick(1000 + 179999);
    assert(x.cycles96 == 3u && x.sahBase96 == 0u);
    pdxFix84Set(0u);
    x.decay96Tick(1000 + 400000);
    assert(x.cycles96 == 3u && x.sahBase96 == 0u);
    pdxFix84Set(0x3ffu);
    x.decay96Tick(1000 + 180000);
    assert(x.cycles96 == 1u && x.sahBase96 == 2u && x.decay96 == 1u && x.sahBase96 + x.cycles96 == 3u);
    x.decay96Tick(1000 + 500000);
    assert(x.cycles96 == 1u && x.decay96 == 1u);               // floor 1, no repeat
    x.cycles96 = 2; x.down95 = 1;
    x.decay96Tick(1000 + 900000);
    assert(x.cycles96 == 2u);                                   // never while a link-down is pending
    char buf[512] = {};
    assert(bbCmd84("fix84 0", buf, sizeof buf) && pdxFix84Mask() == 0u);
    bbCmd84("fix84 0x3ff", buf, sizeof buf);
    assert(pdxFix84Mask() == 0x3ffu && strstr(buf, "mask=3ff "));
    bbCmd84("fix84 zz", buf, sizeof buf);
    assert(strstr(buf, "usage: MODEM bb fix84") && pdxFix84Mask() == 0x3ffu);
    bbCmd84("fix84 fff", buf, sizeof buf);
    assert(strstr(buf, "usage:") && pdxFix84Mask() == 0x3ffu);
    std::printf("PASS B9: 5-1 decay96Tick (180 s stable, floor 1, invariant sum kept) + fix84 cmd parse\n");
}

static void resetCc() {
    resetEnv();
    gLoss = 0; gSleepHook = nullptr; gProc.pid = 321; pdx_cc_pid71 = 321; gProcRefs = gSig = gSigCnt = 0; gName = "CommCenter";
    ccHealB13 = ccHealMsB13 = 0; memset(ccHeal84, 0, sizeof ccHeal84); memset(bt, 0, sizeof bt);
}
static void t10_ccHeal() {
    // late Alive (60 s): deadline = 80 s, SIGTERM once, ref balanced
    resetCc(); gLoss = 60000;
    ccHealSlice();
    assert(ccHeal84[2] == 80000u && ccHeal84[3] == 1u && gSigCnt == 1 && gSig == 15 && gProcRefs == 0 && ccHealB13 == 1u && gLoss >= 80000u);
    // early Alive (10 s): floor 65 s
    resetCc(); gLoss = 10000;
    ccHealSlice();
    assert(ccHeal84[2] == 65000u && gSigCnt == 1);
    // wrong name: skip, one-shot not consumed, no leak
    resetCc(); gLoss = 60000; gName = "launchd";
    ccHealSlice();
    assert(gSigCnt == 0 && ccHeal84[0] == 1u && ccHealB13 == 0u && gProcRefs == 0);
    // CommCenter opened meanwhile: nothing
    resetCc(); gLoss = 60000;
    gSleepHook = [] { if (gLoss > 70000u) bt[2].ccOpen = 1; };
    ccHealSlice();
    assert(gSigCnt == 0 && ccHealB13 == 0u);
    // LPA busy: defer in 5 s steps, then fire
    resetCc(); gLoss = 60000; br76.lpa133.chOpen = 1u;
    gSleepHook = [] { if (gLoss >= 90000u) br76.lpa133.chOpen = 0u; };
    ccHealSlice();
    assert(ccHeal84[1] == 2u && gSigCnt == 1 && gProcRefs == 0);
    // LPA busy forever: give up after 6 defers, flag unconsumed
    resetCc(); gLoss = 60000; br76.lpa133.chOpen = 1u;
    ccHealSlice();
    assert(ccHeal84[1] == 7u && gSigCnt == 0 && ccHealB13 == 0u);
    // legacy (bit 0x2 off): fixed 65 s deadline, wrong name consumes the one-shot (b13 behaviour)
    pdxFix84Set(0x3ffu & ~2u);
    resetCc(); gLoss = 60000; gName = "launchd";
    ccHealSlice();
    assert(ccHeal84[2] == 65000u && ccHeal84[3] == 0u && ccHealB13 == 1u && gSigCnt == 0 && gProcRefs == 0);
    pdxFix84Set(0x3ffu);
    std::printf("PASS B10: 5-3 ccHeal Alive+20 s (floor 65 s), proc_find-first, skipName/busy keep one-shot\n");
}

int main() {
    assert(pdxFix84Mask() == 0x3ffu);
    t1_lteOnlyLpmRecover();
    t2_lteOnlyTimedRetryBackoff();
    t3_lteOnlyPlmnMove();
    t4_healBudgetBackoff();
    t5_bounceAbort();
    t6_s1GuardReadFirst();
    t7_vinylUnknown();
    t8_nas6cAnd68();
    t9_decay96AndCmd();
    t10_ccHeal();
    drainRx(0);
    drainRx(1);
    std::printf("bb84_test_all=PASS\n");
    return 0;
}
