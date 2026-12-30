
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
static std::vector<uint8_t> mkRej68(uint8_t rat, uint8_t dom, uint8_t cause, uint16_t mcc, uint16_t mnc) {
    return mkSdu(4, 0, 0x0068, {
        0x01, 1, 0, rat,
        0x02, 1, 0, dom,
        0x03, 1, 0, cause,
        0x10, 5, 0, (uint8_t)mcc, (uint8_t)(mcc >> 8), (uint8_t)mnc, (uint8_t)(mnc >> 8), 0x00
    });
}
static std::vector<uint8_t> mkSrv24(uint8_t reg, uint8_t rat, uint8_t srvSt, uint8_t srvCap, uint16_t mcc = 460, uint16_t mnc = 1) {
    return mkSdu(4, 0, 0x0024, {
        0x01, 6, 0, reg, (uint8_t)(reg == 1 ? 1 : 2), (uint8_t)(reg == 1 ? 1 : 2), 2, 1, rat,
        0x10, 1, 0, 0,
        0x12, 4, 0, (uint8_t)mcc, (uint8_t)(mcc >> 8), (uint8_t)mnc, (uint8_t)(mnc >> 8),
        0x22, 5, 0, srvSt, srvCap, 0, 0, 0
    });
}
static std::vector<std::vector<uint8_t>> drainRx(unsigned ch = 0) {
    std::vector<std::vector<uint8_t>> out;
    while (auto *pkt = br76.rx[ch].take()) {
        out.emplace_back(pkt->d, pkt->d + pkt->len);
        Queue76::done(pkt);
    }
    return out;
}
static void pumpAll(unsigned n = 6) {
    for (unsigned i = 0; i < n; ++i) {
        gTxCount = 0;
        pump76();
    }
}
static bool hasNasTx(unsigned sp, uint16_t msg) {
    for (const auto &t : gTx) {
        if (t.type == QData && t.sp == sp && t.data.size() >= 7u && cbq_rd16(t.data.data() + 3u) == msg)
            return true;
    }
    return false;
}
static TxFrame takeNasTx(unsigned sp, uint16_t msg) {
    for (size_t i = 0; i < gTx.size(); ++i) {
        if (gTx[i].type == QData && gTx[i].sp == sp && gTx[i].data.size() >= 7u &&
            cbq_rd16(gTx[i].data.data() + 3u) == msg) {
            TxFrame f = gTx[i];
            gTx.erase(gTx.begin() + (ptrdiff_t)i);
            return f;
        }
    }
    assert(false && "expected NAS TX not found");
    return {};
}
static void resetEnv() {
    drainRx(0);
    drainRx(1);
    memset((void *)&br76, 0, sizeof br76);
    new (&br76) Bridge76();
    gTx.clear();
    gTxCount = 0;
    wakeCalls = 0;
    gNow = 60000;
    uint8_t srvBuf[20] = {};
    auto addSrv = [&](uint32_t s, uint32_t p) {
        p32(srvBuf + 4, s); p32(srvBuf + 8, 1); p32(srvBuf + 12, 0); p32(srvBuf + 16, p);
        server76(true, srvBuf);
    };
    addSrv(2, 102); addSrv(3, 103); addSrv(11, 111); addSrv(12, 112);
    br76.modeSeen89 = 1; br76.mode89 = 0; br76.active89 = 1; br76.card89 = 1;
    br76.tape.ready = 1; br76.tape.seen92 = 1;
    br76.tape.states[0] = 1; br76.tape.states[1] = 1;
    br76.tape.apps[0] = 1; br76.tape.apps[1] = 2;
    br76.tape.latest92.primary = 2; br76.tape.latest92.secondary = 2; br76.tape.latest92.state = 7;
    br76.tape.sec132.state = 7; br76.tape.sec132.apps = 2; br76.tape.sec132.pin = 3; br76.tape.gwSecReady132 = 1;
    br76.lpa133.hadActivity = 1;
}

static void setupDsdsReady(unsigned &p0, unsigned &p1, uint16_t initModePref = 0x005cu) {
    resetEnv();
    auto c0 = mkCtlGetCid(1, 3);
    auto c1 = mkCtlGetCid(2, 3);
    br76.host(0, c0.data(), (unsigned)c0.size());
    br76.host(0, c1.data(), (unsigned)c1.size());
    drainRx(0);
    br76.host(0, mkQmuxReq(3, 1, 10, 0x0045, {1, 1, 0, 0}).data(), 17);
    br76.host(0, mkQmuxReq(3, 2, 11, 0x0045, {1, 1, 0, 1}).data(), 17);
    br76.host(0, mkQmuxReq(3, 1, 12, 0x0024, {}).data(), 13);
    pumpAll();
    p0 = br76.nasPool128[0].port;
    auto txB0 = takeNasTx(p0, 0x0045);
    receive76(p0, 0, 103, mkSdu(2, cbq_rd16(txB0.data.data() + 1), 0x0045, okResult()).data(), 14);
    gTx.clear();
    pumpAll();
    auto tx4b = takeNasTx(p0, 0x004b);
    receive76(p0, 0, 103, mkSdu(2, cbq_rd16(tx4b.data.data() + 1), 0x004b, okResult()).data(), 14);
    gTx.clear();
    pumpAll();
    p1 = br76.nasPool128[1].port;
    auto txB1 = takeNasTx(p1, 0x0045);
    receive76(p1, 0, 103, mkSdu(2, cbq_rd16(txB1.data.data() + 1), 0x0045, okResult()).data(), 14);
    // Complete 0x0003 -> 0x0034 -> 0x0033 -> 0x0034
    pumpAll();
    receive76(p1, 0, 103, mkSdu(2, cbq_rd16(takeNasTx(p1, 0x0003).data.data() + 1), 0x0003, okResult()).data(), 14);
    pumpAll();
    receive76(p1, 0, 103, mkSdu(2, cbq_rd16(takeNasTx(p1, 0x0034).data.data() + 1), 0x0034, okResult()).data(), 14);
    pumpAll();
    receive76(p1, 0, 103, mkSdu(2, cbq_rd16(takeNasTx(p1, 0x0033).data.data() + 1), 0x0033, okResult()).data(), 14);
    pumpAll();
    std::vector<uint8_t> t34 = okResult();
    t34.insert(t34.end(), {0x11, 2, 0, (uint8_t)initModePref, (uint8_t)(initModePref >> 8), 0x14, 2, 0, 0xff, 0x00, 0x16, 1, 0, 0x00});
    auto tx34b = takeNasTx(p1, 0x0034);
    auto r34b = mkSdu(2, cbq_rd16(tx34b.data.data() + 1), 0x0034, t34);
    receive76(p1, 0, 103, r34b.data(), (unsigned)r34b.size());
    assert(br76.s2Roam134.step == Bridge76::S2Done134);
    // Slot 1 registered on 5G SA + complete u125 cleanly + Slot 2 SIM_AVAILABLE=1
    auto s1Up = mkSrv24(1, 0x0c, 2, 3, 460, 1);
    receive76(p0, 0, 103, s1Up.data(), (unsigned)s1Up.size());
    if (br76.u125.stage != Bridge76::U125Idle) {
        pumpAll();
        auto u34 = takeNasTx(p0, 0x0034);
        receive76(p0, 0, 103, mkSdu(2, cbq_rd16(u34.data.data() + 1), 0x0034, okResult()).data(), 14);
        pumpAll();
        auto u33 = takeNasTx(p0, 0x0033);
        receive76(p0, 0, 103, mkSdu(2, cbq_rd16(u33.data.data() + 1), 0x0033, okResult()).data(), 14);
        pumpAll();
        auto u34b = takeNasTx(p0, 0x0034);
        receive76(p0, 0, 103, mkSdu(2, cbq_rd16(u34b.data.data() + 1), 0x0034, okResult()).data(), 14);
        assert(br76.u125.stage == Bridge76::U125Idle);
    }
    auto s2Sa = mkSdu(4, 0, 0x004e, {0x28, 4, 0, 1, 0, 0, 0});
    receive76(p1, 0, 103, s2Sa.data(), (unsigned)s2Sa.size());
    assert(br76.s2Roam134.simAvail == 1u && br76.subNet132[0].reg == 1u);
    gTx.clear();
    drainRx(0);
}

static unsigned completeBounceAndRebuild(unsigned p0, uint16_t expectModePref) {
    assert(br76.s2Roam134.bounceBusy == 1u && br76.nasPool128[1].slot1 == 0u);
    auto txOff = takeNasTx(p0, 0x004b);
    uint32_t l = 0;
    const uint8_t *v14 = cbq_tlv(txOff.data.data() + 7, (uint32_t)txOff.data.size() - 7, 0x14u, &l);
    assert(v14 && l == 8u && v14[0] == 0x01u);
    receive76(p0, 0, 103, mkSdu(2, cbq_rd16(txOff.data.data() + 1), 0x004b, okResult()).data(), 14);
    pumpAll();
    assert(br76.s2Roam134.step == Bridge76::S2BounceWait134);
    gNow += 1850;
    pumpAll();
    auto txOn = takeNasTx(p0, 0x004b);
    v14 = cbq_tlv(txOn.data.data() + 7, (uint32_t)txOn.data.size() - 7, 0x14u, &l);
    assert(v14 && l == 8u && v14[0] == 0x03u);
    receive76(p0, 0, 103, mkSdu(2, cbq_rd16(txOn.data.data() + 1), 0x004b, okResult()).data(), 14);
    pumpAll();
    const unsigned p1New = br76.nasPool128[1].port;
    assert(p1New != 0u && p1New != p0);
    auto txB1 = takeNasTx(p1New, 0x0045);
    receive76(p1New, 0, 103, mkSdu(2, cbq_rd16(txB1.data.data() + 1), 0x0045, okResult()).data(), 14);
    pumpAll();
    receive76(p1New, 0, 103, mkSdu(2, cbq_rd16(takeNasTx(p1New, 0x0003).data.data() + 1), 0x0003, okResult()).data(), 14);
    pumpAll();
    receive76(p1New, 0, 103, mkSdu(2, cbq_rd16(takeNasTx(p1New, 0x0034).data.data() + 1), 0x0034, okResult()).data(), 14);
    pumpAll();
    auto tx33 = takeNasTx(p1New, 0x0033);
    const uint8_t *v11 = cbq_tlv(tx33.data.data() + 7, (uint32_t)tx33.data.size() - 7, 0x11u, &l);
    const uint8_t *v17 = cbq_tlv(tx33.data.data() + 7, (uint32_t)tx33.data.size() - 7, 0x17u, &l);
    assert(v11 && cbq_rd16(v11) == expectModePref);
    assert(v17 && v17[0] == 0u); // zero-EFS POWER_CYCLE!
    receive76(p1New, 0, 103, mkSdu(2, cbq_rd16(tx33.data.data() + 1), 0x0033, okResult()).data(), 14);
    pumpAll();
    std::vector<uint8_t> t34 = okResult();
    t34.insert(t34.end(), {0x11, 2, 0, (uint8_t)expectModePref, (uint8_t)(expectModePref >> 8), 0x14, 2, 0, 0xff, 0x00, 0x16, 1, 0, 0x00});
    auto tx34b = takeNasTx(p1New, 0x0034);
    auto r34b = mkSdu(2, cbq_rd16(tx34b.data.data() + 1), 0x0034, t34);
    receive76(p1New, 0, 103, r34b.data(), (unsigned)r34b.size());
    assert(br76.s2Roam134.step == Bridge76::S2Done134 && br76.s2Roam134.bounceBusy == 0u);
    gTx.clear();
    return p1New;
}

