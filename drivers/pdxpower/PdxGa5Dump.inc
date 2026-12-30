// Best-effort cross-thread scalar snapshot. No cellOwner, lk73, MMIO,
// calls into control state machines, or clearing diagnostics on read.
static unsigned ga5Dump(char *out,unsigned cap){
    if(!out||!cap)return 0;
    unsigned n=0;
    out[0]=0;
    const auto &x=br76;
    const unsigned began=lossClock();
    const unsigned seq=Ga5Trace::get(ga5.worker);
#define GD5(a) ((unsigned)__atomic_load_n(&(a),__ATOMIC_RELAXED))
#define GT5(a) Ga5Trace::get(ga5.a)
#define GL5(...) do { \
    const int z=snprintf(out+n,cap-n,__VA_ARGS__); \
    if(z<0||(unsigned)z>=cap-n){out[cap-1]=0;return z<0?n:cap-1;} \
    n+=(unsigned)z; \
} while(0)
    GL5("GA5v1 bootMs=%u ready=%u early=%u boot=%u startReq=%u glink=%u st=%d fatal=%u ipc=%u\n",
        began,GT5(ready),GD5(early76),GT5(boot),GT5(queued),GT5(glink),(int)GD5(native_modem_stats[0]),
        GD5(native_modem_ipa[IFatalMs]),GD5(gIpcUp));
    GL5("probe=%u/%u break=%x isdr=%u done=%u uim=%u slotReq=%u slotValidPhys=%u/%u/%u phase=%u close=%u tape=%u@%u isdrTry=%u isdrErr=%u:%x/%x\n",
        GT5(probe),GT5(probeExit),GT5(probeBlock),GT5(isdr),GT5(done),GD5(ev79.uim),GD5(ev79.slot),
        (unsigned)__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE),(unsigned)__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE),(unsigned)__atomic_load_n(&cellPhysical,__ATOMIC_ACQUIRE),(unsigned)__atomic_load_n(&es.phase,__ATOMIC_ACQUIRE),GD5(ev79.close),GD5(x.tape.ready),GD5(ev79.ready),
        GT5(isdrTries),GT5(isdrLastPhase),GT5(isdrLastRes),GT5(isdrLastErr));
    GL5("cc exec=%u@%u/%u sysIO=%u/%u stage=%u reset=%u@%u alive=%u/%x@%u heal=%u@%u due=%u skipBusy=%u/%u\n",
        GD5(runs61),GT5(exec),GT5(lastExec),GD5(ccSys86),GD5(ccIO86),GD5(bbStage),GD5(sel369),GT5(reset),
        GD5(alive68),GD5(aliveRc68),GD5(aliveMs68),GD5(ccHealB13),GD5(ccHealMsB13),GD5(ccHeal84[2]),GD5(ccHeal84[0]),GD5(ccHeal84[1]));
    GL5("ccOpen/accept/first");
    for(unsigned i=0;i<4;i++)GL5(" %u=%u/%u/%u",i,GD5(bt[i].ccOpen),GD5(bt[i].accepted),GD5(bt[i].first));
    GL5("\nchannels=%u/%u/%u/%u img=%u sah=%u@%u state=%u deliveryErr=%u@%u\n",
        GT5(open[2]),GT5(open[0]),GT5(open[1]),GT5(open[3]),GD5(img73),GD5(sahOpens73),GD5(x.firstSah87),
        GD5(sah73.state),GT5(deliveryErr),GT5(deliveryAt));
    for(unsigned i=0;i<2;i++){
        const auto &c=ch73[1+2*i];const auto &g=x.gate109[i];
        GL5("qmux%u wr=%u@%u/%u rd=%u/%u pend=%u abort=%u gate=%u/%u/%u/%u sync=%u\n",
            i+1,GD5(c.writes),GT5(firstWr[i]),GT5(lastWr[i]),GD5(c.reads),GD5(c.rdone),GD5(c.nr),
            GD5(c.aborts),GD5(g.at),GD5(g.ready),GD5(g.timeout),GD5(g.pending),GD5(x.sync91[i]));
    }
    GL5("bridge stop=%u@%u cyc=%u notified=%u reset=%u pending=%u wire=%u@%u rx=%u bad=%u drop=%u/%u\n",
        GD5(x.stopped91),GD5(x.second91),GD5(x.cycles96),GD5(x.notified94),GD5(x.firstReset91),GD5(x.count),
        GD5(x.wireCount91),GD5(x.lastWire91),GD5(x.lastRx91),GD5(x.bad),GD5(x.drop[0]),GD5(x.drop[1]));
    GL5("card=%u@%u active=%u ef=%u gw=%u mode=%u/%u@%u armBlock=%x@%u\n",
        GD5(x.card89),GD5(x.firstCard91),GD5(x.active89),GD5(x.firstEF91),GD5(x.firstReady91),GD5(x.modeSeen89),
        GD5(x.mode89),GD5(x.firstMode91),GT5(armBlock),GT5(armAt));
    GL5("once en/try=%u/%u arm=%u st/why=%u/%u when=%u steps=%u/%u/%u/%u commit=%u rc=%x/%x s2=%u/%u@%u\n",
        GD5(x.auto93En),GD5(x.auto93Tried),GD5(x.arm93),GD5(x.stage93),GD5(x.reason93),GD5(x.when93),
        GD5(x.at106[2]),GD5(x.at106[3]),GD5(x.at106[4]),GD5(x.at106[5]),GD5(x.commit93),GD5(x.result93),GD5(x.error93),
        GD5(x.sec132.stage),GD5(x.sec132.reason),GD5(x.sec132.when));
    GL5("nas n=%u last=%x@%u rsp24=%u ind24=%u reg101=%u regPlus1=%u@%u signal=%u bind=%u deny=%u u125=%u\n",
        GT5(nasIn),GT5(nasMsg),GT5(nasLast),GT5(nasReply),GT5(nasInd),GD5(x.reg101),GD5(x.reg90),
        GD5(x.firstReg91),GD5(x.firstSignal91),GD5(x.firstBind91),GD5(x.firstDenied91),GD5(x.u125.stage));
    const auto &d=dds123;
    GL5("dds st/why=%u/%u seen=%u reads=%u first=%u/%u@%u sw=%u cur=%u/%u@%u end=%u ok=%x\n",
        GD5(d.st),GD5(d.why),GD5(d.seen),GD5(d.reads),GD5(d.first),GD5(d.firstType),GD5(d.firstMs),GD5(d.swMs),
        GD5(d.cur),GD5(d.curType),GD5(d.curMs),GD5(d.end),GD5(d.ok));
    const auto &a=auto126;
    GL5("a126 en=%u st=%u err=%u/%d pre=%x@%u init/c30/port/data/wda/arm/end=%u/%u/%u/%u/%u/%u/%u ipa=%d fault=%u owner=%u preSub=%x@%u\n",
        GD5(a.en),GD5(a.st),GD5(a.err),(int)GD5(a.detail),GT5(preMask),GT5(preMs),GD5(a.dInitMs),GD5(a.c30Ms),GD5(a.portMs),
        GD5(a.dataMs),GD5(a.wdaMs),GD5(a.armMs),GD5(a.endMs),(int)GD5(c30.stage),GD5(c30.fault),GD5(cellOwner),GT5(preSub),GT5(preSubMs));
    GL5("worker=%u/%u irq=%u poll=%u hlos=%u/%u drop=%u ringReadyMs=%u/%u\n",seq,GT5(workerExit),GT5(irqAt),
        GT5(pollAt),GD5(native_modem_hlos[HRx]),GD5(native_modem_hlos[HTx]),GD5(native_modem_hlos[HTxDrop]),
        GD5(native_modem_r11[KRingLast]),GD5(native_modem_r11[KLastTxMs]));
    GL5("lastRxTx qc=%u/%u bridge=%u/%u other=%u/%u ctl=%u/%u\nfirst30s",GT5(privateRx),GT5(privateTx),
        GT5(bridgeRx),GT5(bridgeTx),GT5(otherRx),GT5(otherTx),GT5(ctlRx),GT5(ctlTx));
    for(unsigned i=0;i<8;i+=2)GL5(" %u/%u",GT5(early[i]),GT5(early[i+1]));
    GL5(" lastKind=%x/%x n=",GT5(earlyKind[0]),GT5(earlyKind[1]));
    for(unsigned i=0;i<8;i+=2)GL5(" %u/%u",GT5(earlyN[i]),GT5(earlyN[i+1]));
    GL5("\ntx pending=%u again=%u noFit=%u last=%u/%u@%u err=%u@%u stall=%u/%u/%u firstNC=%u resume=%u/%u/%u\n",
        GD5(gTxCount),GD5(lossTxAgain),GD5(lossNoCredit),!GT5(blockAt)?0u:GD5(lossNoCredit)!=GT5(blockKind)?1u:2u,
        GT5(blockBytes),GT5(blockAt),GT5(errCount),GT5(errAt),GD5(x.stallStart91),GD5(x.stallMs91),GD5(x.stalled91),
        GD5(x.firstNoCredit91),GD5(x.fc101[2]),GD5(x.fc101[3]),GD5(x.fc101[4]));
#if __has_include("PdxQrtrGa5.h")
    GL5("flow used/peak=%u/%u skips=%u resumed=%u removed=%u full=%u perm=%u held=%u svc=%u@%u\n",
        GD5(qrtrGa5.used),GD5(qrtrGa5.peak),GD5(qrtrGa5.skips),GD5(qrtrGa5.resumes),GD5(qrtrGa5.removed),
        GD5(qrtrGa5.full),GD5(qrtrGa5.permanent),GT5(flowWait),GT5(flowService),GT5(flowAt));
#else
    GL5("flow=legacy\n");
#endif
    const unsigned total=GT5(sent);
    GL5("qc sent=%u rx=%u matched=%u to=%u cur=%d mask=%x noPeerPlus1=%u@%u\n",total,GD5(native_modem_r11[KQRx]),
        GT5(matched),GT5(timeouts),(int)GD5(gQmiCur),GD5(gQmiMask),GT5(miss),GT5(missAt));
    for(unsigned i=0;i<total&&i<24;i++){
        const auto &r=ga5.rows[i];const unsigned reply=Ga5Trace::get(r.reply);
        GL5("%x@%u/%u/%x%s",Ga5Trace::get(r.key),Ga5Trace::get(r.at),reply,reply?Ga5Trace::get(r.rc):0u,
            ((i+1)%4==0||i+1==total)?"\n":" ");
    }
    GL5("END GA5v1 ms=%u moved=%u\n",lossClock(),unsigned(seq!=GT5(worker)||total!=GT5(sent)));
#undef GL5
#undef GT5
#undef GD5
    return n;
}
