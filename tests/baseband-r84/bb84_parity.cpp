#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

// NM-R72 c136b byte-for-byte parity harness:
// When s2StabEn136b=0, verify Bridge76 + PdxRoute76 + PdxDial123 + ModemDial123 produce
// byte-for-byte identical host RX frames, modem TX frames, and timer behavior vs .before136b (c136).
using ifnet_t = void *;
using IOLock = int;
using IOSimpleLock = int;

#define nload(x) __atomic_load_n(&(x), __ATOMIC_ACQUIRE)
#define nstore(x, v) __atomic_store_n(&(x), v, __ATOMIC_RELEASE)
static inline void IOLockLock(IOLock *) {}
static inline void IOLockUnlock(IOLock *) {}
static inline void IOSimpleLockLock(IOSimpleLock *) {}
static inline void IOSimpleLockUnlock(IOSimpleLock *) {}

static int lk73_val = 1;
static IOLock *lk73 = &lk73_val;
static int gIpcUp = 1;
static int32_t native_modem_ipa[4] = {};
constexpr unsigned IFatalMs = 0;
constexpr unsigned QData = 1, QDelClient = 6;
constexpr unsigned kCtrlPort = 0xfffffffeU, kLocalNode = 1, kBcastNode = 0xffffffffU;
constexpr unsigned kTxMax = 4160;
constexpr int QcomGlinkOk = 0, QcomGlinkArgument = -1;
#define IOMallocData(sz) malloc(sz)
#define IOFreeData(p, sz) free(p)
struct TxSlot { uint32_t len; uint8_t data[kTxMax]; uint32_t lag, expRow; };
static unsigned cellPhysical = 1;
static int gGlinkM = 0;
static void *gIpc = nullptr;
static struct Ev79 {
    unsigned uim = 0, revoked = 0, slot = 0;
    void note(unsigned, unsigned, unsigned, const uint8_t *, unsigned) {}
} ev79;

static uint32_t gNow = 0;
static uint32_t dMs(uint64_t since) { return since ? gNow - (uint32_t)since : gNow; }
static uint32_t wakeCalls = 0;
static void wake(unsigned) { ++wakeCalls; }

struct TxFrame {
    unsigned type, sp, dn, dp;
    std::vector<uint8_t> data;
};
static std::vector<TxFrame> gTx;
static unsigned gTxCount = 0;
[[maybe_unused]] static inline void p32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
[[maybe_unused]] static inline uint32_t g32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
[[maybe_unused]] static inline void sample79() {}
static inline int qcom_glink_send(void *, void *, const uint8_t *d, uint32_t l) {
    TxFrame f{77, 0, 0, 0, {}};
    if (d && l) f.data.assign(d, d + l);
    gTx.push_back(std::move(f));
    return QcomGlinkOk;
}
static inline void qrtrSend(unsigned type, unsigned sp, unsigned dn, unsigned dp, const void *d, unsigned n) {
    ++gTxCount;
    TxFrame f{type, sp, dn, dp, {}};
    const auto *p = static_cast<const uint8_t *>(d);
    if (p && n) f.data.assign(p, p + n);
    gTx.push_back(std::move(f));
}

#include "PdxBridge76.h"
static Bridge76 br76;
#include "PdxRoute76.inc"

static std::vector<uint8_t> mkCtlGetCid(uint8_t txn, uint8_t svc) {
    return {1, 15, 0, 0, 0, 0, 0, txn, 0x22, 0x00, 4, 0, 1, 1, 0, svc};
}
static std::vector<uint8_t> mkQmuxReq(uint8_t svc, uint8_t cid, uint16_t txn, uint16_t msg, const std::vector<uint8_t> &tlvs) {
    const uint16_t tlen = (uint16_t)tlvs.size();
    const uint16_t flen = (uint16_t)(12u + tlen);
    std::vector<uint8_t> f(13u + tlen, 0);
    f[0] = 1; f[1] = (uint8_t)flen; f[2] = (uint8_t)(flen >> 8);
    f[3] = 0; f[4] = svc; f[5] = cid;
    f[6] = 0; f[7] = (uint8_t)txn; f[8] = (uint8_t)(txn >> 8);
    f[9] = (uint8_t)msg; f[10] = (uint8_t)(msg >> 8);
    f[11] = (uint8_t)tlen; f[12] = (uint8_t)(tlen >> 8);
    if (tlen) memcpy(f.data() + 13u, tlvs.data(), tlen);
    return f;
}
static std::vector<uint8_t> mkSdu(uint8_t flag, uint16_t txn, uint16_t msg, const std::vector<uint8_t> &tlvs) {
    std::vector<uint8_t> s(7u + tlvs.size(), 0);
    s[0] = flag; s[1] = (uint8_t)txn; s[2] = (uint8_t)(txn >> 8);
    s[3] = (uint8_t)msg; s[4] = (uint8_t)(msg >> 8);
    s[5] = (uint8_t)tlvs.size(); s[6] = (uint8_t)(tlvs.size() >> 8);
    if (!tlvs.empty()) memcpy(s.data() + 7u, tlvs.data(), tlvs.size());
    return s;
}
static std::vector<uint8_t> okResult(uint16_t res = 0, uint16_t err = 0) {
    return {2, 4, 0, (uint8_t)res, (uint8_t)(res >> 8), (uint8_t)err, (uint8_t)(err >> 8)};
}
static void dumpState(const char *tag) {
    std::printf("=== %s due=%u s1Drop=%u ===\n", tag, (unsigned)br76.dsdsDue132(gNow), br76.lpa133.slot1Drops);
    for (unsigned ch = 0; ch < 2; ++ch) {
        while (auto *pkt = br76.rx[ch].take()) {
            std::printf("RX[%u] len=%u:", ch, pkt->len);
            for (unsigned i = 0; i < pkt->len; ++i) std::printf(" %02x", pkt->d[i]);
            std::printf("\n");
            Queue76::done(pkt);
        }
    }
    for (const auto &t : gTx) {
        std::printf("TX type=%u sp=%x dn=%u dp=%u len=%zu:", t.type, t.sp, t.dn, t.dp, t.data.size());
        for (uint8_t b : t.data) std::printf(" %02x", b);
        std::printf("\n");
    }
    gTx.clear();
    gTxCount = 0;
}
static TxFrame findTx(unsigned sp, uint16_t msg) {
    for (const auto &t : gTx) {
        if (t.type == QData && t.sp == sp && t.data.size() >= 7u && cbq_rd16(t.data.data() + 3u) == msg)
            return t;
    }
    return {};
}

int main() {
    memset((void *)&br76, 0, sizeof br76);
    new (&br76) Bridge76();
#ifdef S2OFF
    br76.setS2Stab136b(false);
#endif
    uint8_t srvBuf[20] = {};
    auto addSrv = [&](uint32_t s, uint32_t p) {
        p32(srvBuf + 4, s); p32(srvBuf + 8, 1); p32(srvBuf + 12, 0); p32(srvBuf + 16, p);
        server76(true, srvBuf);
    };
    addSrv(2, 102); addSrv(3, 103); addSrv(11, 111); addSrv(12, 112);

    gNow = 60000;
    br76.modeSeen89 = 1; br76.mode89 = 0; br76.active89 = 1; br76.card89 = 1;
    br76.tape.ready = 1; br76.tape.seen92 = 1;
    br76.tape.states[0] = 1; br76.tape.states[1] = 1;
    br76.tape.apps[0] = 1; br76.tape.apps[1] = 2;
    br76.tape.latest92.primary = 2; br76.tape.latest92.secondary = 2; br76.tape.latest92.state = 7;
    br76.tape.sec132.state = 7; br76.tape.sec132.apps = 2; br76.tape.sec132.pin = 3; br76.tape.gwSecReady132 = 1;
    br76.lpa133.hadActivity = 1;

    auto c0 = mkCtlGetCid(1, 3);
    auto c1 = mkCtlGetCid(2, 3);
    auto cDms = mkCtlGetCid(3, 2);
    auto cVyn = mkCtlGetCid(4, 0xe5);
    br76.host(0, c0.data(), (unsigned)c0.size());
    br76.host(0, c1.data(), (unsigned)c1.size());
    br76.host(0, cDms.data(), (unsigned)cDms.size());
    br76.host(0, cVyn.data(), (unsigned)cVyn.size());
    br76.host(0, mkQmuxReq(3, 1, 10, 0x0045, {1, 1, 0, 0}).data(), 17);
    br76.host(0, mkQmuxReq(3, 2, 11, 0x0045, {1, 1, 0, 1}).data(), 17);
    br76.host(0, mkQmuxReq(3, 1, 12, 0x0024, {}).data(), 13);
    pump76(); pump76();
    const unsigned p0 = br76.nasPool128[0].port;
    auto b0 = findTx(p0, 0x0045);
    receive76(p0, 0, 103, mkSdu(2, cbq_rd16(b0.data.data() + 1), 0x0045, okResult()).data(), 14);
    dumpState("p0_bound");

    pump76(); pump76();
    auto tx4b = findTx(p0, 0x004b);
    receive76(p0, 0, 103, mkSdu(2, cbq_rd16(tx4b.data.data() + 1), 0x004b, okResult()).data(), 14);
    pump76(); pump76();
    const unsigned p1 = br76.nasPool128[1].port;
    auto b1 = findTx(p1, 0x0045);
    receive76(p1, 0, 103, mkSdu(2, cbq_rd16(b1.data.data() + 1), 0x0045, okResult()).data(), 14);
    dumpState("p1_bound");

    // Complete initial s2Roam134 0x0003->0x0034->0x0033->0x0034
    for (uint16_t m : {0x0003u, 0x0034u, 0x0033u, 0x0034u}) {
        pump76(); pump76();
        auto tx = findTx(p1, m);
        assert(!tx.data.empty());
        auto rsp = mkSdu(2, cbq_rd16(tx.data.data() + 1), m, okResult());
        receive76(p1, 0, 103, rsp.data(), (unsigned)rsp.size());
    }
    dumpState("s2_init_done");

    // Inject Slot 1 reg=1 then reg=0 (LPM) and reg=0 (ONLINE > 50s)
    auto s1Up = mkSdu(4, 0, 0x0024, {1, 6, 0, 1, 1, 1, 2, 1, 0x0c});
    receive76(p0, 0, 103, s1Up.data(), (unsigned)s1Up.size());
    auto s1Dn = mkSdu(4, 0, 0x0024, {1, 6, 0, 0, 2, 2, 0, 1, 0});
    receive76(p0, 0, 103, s1Dn.data(), (unsigned)s1Dn.size());

    // Inject Slot 2 LTE Cause #11 x3 on 460-15 + srv=0/3/0/0 + sa=1 + advance 50s
    auto s2NoSrv = mkSdu(4, 0, 0x0024, {1, 6, 0, 0, 2, 2, 0, 1, 0, 0x22, 5, 0, 0, 3, 0, 0, 0});
    auto s2Sa = mkSdu(4, 0, 0x004e, {0x28, 4, 0, 1, 0, 0, 0});
    auto s2Rej11 = mkSdu(4, 0, 0x0068, {0x01, 1, 0, 0x08, 0x02, 1, 0, 0x03, 0x03, 1, 0, 11, 0x10, 5, 0, 0xcc, 0x01, 0x0f, 0x00, 0x00});
    receive76(p1, 0, 103, s2NoSrv.data(), (unsigned)s2NoSrv.size());
    receive76(p1, 0, 103, s2Sa.data(), (unsigned)s2Sa.size());
    for (int k = 0; k < 3; ++k) {
        gNow += 1000;
        receive76(p1, 0, 103, s2Rej11.data(), (unsigned)s2Rej11.size());
        pump76();
    }
    dumpState("after_3x_c11");

    // Advance +50s -> with s2StabEn136b=0, ONLY c134 actions fire (no c136b heal bounce, no s1Guard)
    gNow += 50000;
    pump76(); pump76();
    dumpState("after_50s");

    // VINYL 0x1000 unknown subcmd 0x22
    auto vyn = mkQmuxReq(0xe5, 1, 50, 0x1000, {0x02, 6, 0, 0x22, 1, 2, 3, 4, 2});
    br76.host(0, vyn.data(), (unsigned)vyn.size());
    dumpState("after_vinyl_1000");

    // ---- nm-r84 b2 extra parity coverage (fix84=0 must equal original) ----
    // 0x68 without TLV 0x10 (two in a row), then 40 s
    auto rejNoPlmn = mkSdu(4, 0, 0x0068, {0x01, 1, 0, 0x08, 0x02, 1, 0, 0x03, 0x03, 1, 0, 12});
    receive76(p1, 0, 103, rejNoPlmn.data(), (unsigned)rejNoPlmn.size());
    gNow += 1000;
    receive76(p1, 0, 103, rejNoPlmn.data(), (unsigned)rejNoPlmn.size());
    for (int k = 0; k < 8; ++k) { gNow += 5000; pump76(); pump76(); }
    dumpState("after_rej68_noplmn");
    // host NAS 0x6c with invalid TLV (type 0x05) and valid TLV (0x1a)
    br76.host(0, mkQmuxReq(3, 1, 60, 0x006c, {0x05, 1, 0, 0}).data(), 17);
    br76.host(0, mkQmuxReq(3, 1, 61, 0x006c, {0x1a, 3, 0, 2, 0x9c, 0xff}).data(), 19);
    pump76(); pump76();
    dumpState("after_6c");
    // LPM on/off cycle on both slots, 30 s each
    br76.onDmsOpMode127(1u); br76.mode89 = 1u;
    for (int k = 0; k < 6; ++k) { gNow += 5000; pump76(); pump76(); }
    br76.onDmsOpMode127(0u); br76.mode89 = 0u;
    for (int k = 0; k < 6; ++k) { gNow += 5000; pump76(); pump76(); }
    dumpState("after_lpm_cycle");
    // long stuck no-service on slot 2 + slot 1 down: 6 minutes in 5 s ticks (heals, guard)
    receive76(p1, 0, 103, s2NoSrv.data(), (unsigned)s2NoSrv.size());
    receive76(p0, 0, 103, s1Dn.data(), (unsigned)s1Dn.size());
    for (int k = 0; k < 72; ++k) {
        gNow += 5000; pump76(); pump76();
        const auto snap = gTx;
        for (const auto &t : snap) {
            if (t.type != QData || t.data.size() < 7u) continue;
            const uint16_t m = cbq_rd16(t.data.data() + 3u);
            auto rsp = mkSdu(2, cbq_rd16(t.data.data() + 1), m, okResult());
            receive76(t.sp, 0, 103, rsp.data(), (unsigned)rsp.size());
        }
        dumpState("tick");
    }
    return 0;
}
