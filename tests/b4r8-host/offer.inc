static void setup_s1_mux2_v6(unsigned &port, uint8_t packet[13 + 22], cbq_result &r) {
    fresh();
    const int i = cbq_client_alloc(&br.b, 0, 1);
    assert(i >= 0);
    port = cbq_port85(&br.b, i);
    const uint8_t a[] = {1, 4, 0, 1, 0, 0, 0};
    const uint8_t b[] = {0x11, 1, 0, 2};
    const uint8_t c[] = {1, 1, 0, 6};
    br.record123(port, 0xaf, a, sizeof a);
    br.record123(port, 0xa2, b, sizeof b);
    br.record123(port, 0x4d, c, sizeof c);
    memset(packet, 0, 13 + 22);
    const uint8_t cfg[] = {1, 2, 0, 0, 1, 0x14, 3, 0, 'i', 'm', 's', 0xdd, 8, 0, 2, 0, 0, 0, 0, 0, 0, 0};
    static_assert(sizeof(cfg) == 22, "cfg len");
    packet[7] = 1; packet[9] = 0xc7; packet[11] = sizeof cfg;
    memcpy(packet + 13, cfg, sizeof cfg);
    r = {CBQ_TO_MODEM, 13 + 22 - 6, 1, 9, port, 0, 1, br.b.client[i].cid};
}

int main() {
    // T1: Off123 with a126EarlyHold84==0 refuses immediately (legacy behavior).
    {
        unsigned port = 0; uint8_t pkt[35]; cbq_result r{};
        setup_s1_mux2_v6(port, pkt, r);
        auto &slot = br.slotMux129(1, 1);
        slot.state = br.Off123;
        br.a126EarlyHold84 = 0;
        gNow = 58335;
        assert(br.c7Valid129(pkt, sizeof pkt, port));
        assert(br.offer124(r, pkt, sizeof pkt) == 0);
        assert(!br.re124.holdNow && !slot.tokPort);
        puts("PASS T1: Off123 with a126EarlyHold84=0 refuses immediately");
    }

    // T2: R28 exact replay (58335 -> 62462 -> 64312 = +5977 ms) with a126EarlyHold84=1
    {
        unsigned port = 0; uint8_t pkt[35]; cbq_result r{};
        setup_s1_mux2_v6(port, pkt, r);
        auto &slot = br.slotMux129(1, 1);
        slot.state = br.Off123;
        br.a126EarlyHold84 = 1;
        gNow = 58335;
        assert(br.c7Valid129(pkt, sizeof pkt, port));
        assert(br.offer124(r, pkt, sizeof pkt) == 2);
        assert(br.re124.holdNow == 1 && br.hold124[0].early124 == 1);
        gNow = 62462; br.holds124();
        assert(br.re124.holdNow == 1 && br.re124.holdRefuse == 0);
        gNow = 64312; slot.state = br.Armed123; br.a126Arming84 = 1;
        br.holds124();
        assert(br.re124.holdNow == 0 && br.re124.holdPass == 1 && slot.tokPort == port);
        Packet76 *m = br.rx[0].take(); assert(m);
        uint32_t rl = 0;
        const uint8_t *rv = cbq_tlv(m->d + 13, m->len - 13, 2, &rl);
        assert(rv && rl == 4 && cbq_rd16(rv) == 0 && cbq_rd16(rv + 2) == 0);
        Queue76::done(m);
        puts("PASS T2: R28 replay held 58335->64312 (+5977ms) on first arrival, granted err=0 at Armed123");
    }

    // T3: Early hold aborts immediately when guard trips (a126Fail/stop/LPA-write/voice/DDS)
    for (int mode = 0; mode < 5; ++mode) {
        unsigned port = 0; uint8_t pkt[35]; cbq_result r{};
        setup_s1_mux2_v6(port, pkt, r);
        br.lpaEn133 = 1;
        br.slotMux129(1, 1).state = br.Off123;
        br.a126EarlyHold84 = 1; gNow = 58335;
        assert(br.offer124(r, pkt, sizeof pkt) == 2);
        if (mode == 0) br.a126EarlyHold84 = 0;
        else if (mode == 1) br.stopped91 = 6;
        else if (mode == 2) br.lpa133.rebindPending = 1;
        else if (mode == 3) { br.voiceActive132 = 1; br.voiceActMs132 = 58335; }
        else if (mode == 4) br.ddsSwitching132 = 1;
        br.slotMux129(1,1).state=br.Armed123;gNow = 58340; br.holds124();
        if (mode == 1) {
            assert(br.re124.holdNow == 0 && br.re124.holdGone == 1 && !br.slotMux129(1, 1).tokPort);
            assert(br.rx[0].count == 0);
        } else {
            assert(br.re124.holdNow == 0 && br.re124.holdRefuse == 1 && !br.slotMux129(1, 1).tokPort);
            Packet76 *m = br.rx[0].take(); assert(m);
            uint32_t rl = 0;
            const uint8_t *rv = cbq_tlv(m->d + 13, m->len - 13, 2, &rl);
            assert(rv && rl == 4 && cbq_rd16(rv) == 1 && cbq_rd16(rv + 2) == CBQ_ERR_NOT_SUPPORTED);
            Queue76::done(m);
        }
    }
    puts("PASS T3: Early Off123 hold aborts on all 5 safety guards (stop->holdGone, others->NOT_SUPPORTED)");

    // T4: Early hold expires strictly at kEarlyHold124=8000ms including uint32 wraparound
    for (unsigned start : {58335u, 0xfffff000u}) {
        unsigned port = 0; uint8_t pkt[35]; cbq_result r{};
        setup_s1_mux2_v6(port, pkt, r);
        br.slotMux129(1, 1).state = br.Off123;
        br.a126EarlyHold84 = 1; gNow = start;
        assert(br.offer124(r, pkt, sizeof pkt) == 2);
        gNow = start + 7999u; br.holds124();
        assert(br.re124.holdNow == 1 && br.re124.holdRefuse == 0);
        br.slotMux129(1,1).state=br.Armed123;gNow = start + 8000u; br.holds124();
        assert(br.re124.holdNow == 0 && br.re124.holdRefuse == 1);
        Queue76::done(br.rx[0].take());
    }
    puts("PASS T4: Early hold expires strictly at 8000ms (normal + uint32 wraparound)");

    // T5: Malformed 0xdd TLV refused immediately even with a126EarlyHold84=1
    {
        unsigned port = 0; uint8_t pkt[35]; cbq_result r{};
        setup_s1_mux2_v6(port, pkt, r);
        uint8_t bad[13 + 11] = {};
        const uint8_t cfgBad[] = {1, 2, 0, 0, 1, 0x14, 3, 0, 'i', 'm', 's'};
        bad[7] = 1; bad[9] = 0xc7; bad[11] = sizeof cfgBad; memcpy(bad + 13, cfgBad, sizeof cfgBad);
        cbq_result rb{CBQ_TO_MODEM, sizeof(bad) - 6, 1, 9, port, 0, 1, r.cid};
        br.slotMux129(1, 1).state = br.Off123;
        br.a126EarlyHold84 = 1; gNow = 58335;
        assert(br.offer124(rb, bad, sizeof bad) == 0 && !br.re124.holdNow);
        puts("PASS T5: Malformed 0xdd TLV refused immediately");
    }

    // T6 & T7: lpaWriteOrActive136b vs lpaBusy136b & a126Arming84 blocking s2BounceSafe136b
    {
        fresh();
        br.lpaEn133 = 1; br.s2StabEn136b = 1; br.modeSeen89 = 1; br.mode89 = 0;
        br.lpa133.chOpen = 1; br.lpa133.session = Lpa133::SessBatch; br.lpa133.step = Lpa133::StepIdle;
        int c=cbq_client_alloc(&br.b,0,Lpa133::kSvcVinyl);assert(c>=0);
        br.lpa133.sessCid=br.b.client[c].cid;br.lpa133.chId=7;br.lpa133.sessDeadline=gNow+3000;
        assert(br.lpaWriteOrActive136b());
        br.batchReadOnly84=1;
        br.sec132.rebind133=1;assert(br.lpaWriteOrActive136b());br.sec132.rebind133=0;
        br.lpa133.waitMsg=1;assert(br.lpaWriteOrActive136b());br.lpa133.waitMsg=0;
        assert(br.lpaBusy136b() && !br.lpaWriteOrActive136b() && br.lpaIdleBatch136b());
        assert(!br.s2BounceSafe136b());
        br.lpa133.session = Lpa133::SessInstall;
        assert(br.lpaWriteOrActive136b() && !br.lpaIdleBatch136b());
        br.lpa133.session = Lpa133::SessBatch; br.lpa133.jobs[0].state = Lpa133::JobReady;
        assert(br.lpaWriteOrActive136b());
        br.lpa133.jobs[0].state = Lpa133::JobFree; br.lpa133.rebindPending = 1;
        assert(br.lpaWriteOrActive136b());
        br.lpa133.rebindPending = 0; br.lpa133.chOpen = 0; br.lpa133.session = Lpa133::SessNone;
        assert(!br.lpaBusy136b() && br.s2BounceSafe136b());
        br.armingAt84=gNow;br.a126Arming84 = 1;
        assert(!br.s2BounceSafe136b());
        br.a126Arming84 = 0;
        assert(br.s2BounceSafe136b());
        puts("PASS T6/T7: lpaWriteOrActive136b allows idle SessBatch only; a126Arming84 defers s2BounceSafe136b");
    }

    // T8: Post-arm Wait124 still expires at legacy kHold124=2000ms
    {
        unsigned port = 0; uint8_t pkt[35]; cbq_result r{};
        setup_s1_mux2_v6(port, pkt, r);
        br.slotMux129(1, 1).state = br.Wait124;
        br.a126EarlyHold84 = 0; gNow = 65000;
        assert(br.offer124(r, pkt, sizeof pkt) == 2);
        gNow = 66999; br.holds124();
        assert(br.re124.holdNow == 1 && br.re124.holdRefuse == 0);
        gNow = 67000; br.holds124();
        assert(br.re124.holdNow == 0 && br.re124.holdRefuse == 1);
        Queue76::done(br.rx[0].take());
        puts("PASS T8: Post-arm Wait124 still expires at 2000ms");
    }
    for(unsigned which=0;which<6;which++){
        unsigned port;uint8_t pkt[35];cbq_result r{};
        setup_s1_mux2_v6(port,pkt,r);
        auto &s=br.slotMux129(1,1);
        s.state=which==0?br.Drain124:which==1?br.Stop123:br.Off123;
        br.a126EarlyHold84=1;gNow=58335;
        assert(!br.offer124(r,pkt,10));
        if(which==5){
            uint8_t dup[46];memcpy(dup,pkt,35);memcpy(dup+35,pkt+24,11);dup[11]+=11;
            assert(!br.offer124(r,dup,sizeof dup));pkt[34]=1;
            assert(!br.offer124(r,pkt,sizeof pkt));continue;
        }
        assert(br.offer124(r,pkt,sizeof pkt)==2);
        if(which<2){gNow+=1999;br.holds124();assert(br.re124.holdNow==1);++gNow;}
        else {
            assert(br.offer124(r,pkt,sizeof pkt)==2&&br.re124.holdNow==1);
            if(which==2){br.a126Arming84=1;br.reset89();assert(!br.a126Arming84&&!br.a126EarlyHold84);}
            if(which==3){s.state=br.Armed123;br.resetRequest92=1;}
            if(which==4){s.state=br.Armed123;br.sec132.rebind133=1;}
        }
        br.holds124();assert(!br.re124.holdNow&&!s.tokPort);
        if(br.rx[0].count)Queue76::done(br.rx[0].take());
    }
    puts("PASS Drain/Stop 2000, duplicate request, reset, rebind, truncated/duplicate/high TLV");
    // T9: Run ims-c3 controls() and held() regressions (mapping() has a pre-existing failure on unmodified B4r7)
    controls();
    held(false);
    held(true);
    puts("PASS T9: ims-c3 controls() and held(false/true) regression passed");
    return 0;
}
