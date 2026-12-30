// c123 "MODEM cc [stat|arm|disarm|drop|tx 0|tx 1|dds 0|dds 1]". Included in AdspProbe.cpp after expCommand.
// Bits of everything missing; 0 = the bridge may be armed.
static unsigned ccReady123(){
    const unsigned need=1u<<QDpm|1u<<QWda|1u<<QDsdBind|1u<<QDataOn|1u<<QWdaGet;
    unsigned r=0;
    if(!netMode||!__atomic_load_n(&gD.up,__ATOMIC_ACQUIRE)||gD.txOnly)r|=1;
    if(cStage()!=4||!c30.installed||c30.result||c30.closed||c30.fault)r|=2;
    if((dds123.ok&need)!=need)r|=4;
    if(!netWda)r|=8;
    if(dds123.cur!=1||dds123.curType!=0)r|=16;
    if(gQmiHandle||c30.armed||netSealed||__atomic_load_n(&netStopPending,__ATOMIC_ACQUIRE))r|=32;
    if(dds123.mux)r|=64;
    if(gQmiMask||gQmiCur>=0||ddsBusy())r|=128;
    if(native_modem_ipa[IFatalMs]||__atomic_load_n(&netAbort,__ATOMIC_ACQUIRE))r|=256;
    if(__atomic_load_n(&cellEnabled,__ATOMIC_ACQUIRE))r|=512;
    if(cn.iface)r|=0x400;                          // M6 built en1 in this boot: it owns the rings
    if(netLive()||ccOwner124())r|=0x800;           // the last data worker has not left yet
    if(!__atomic_load_n(&pdpIf124,__ATOMIC_ACQUIRE))r|=0x1000;
    return r;
}
static unsigned ccStat123(char *out,unsigned size){
    if(!size)return 0;
    out[0]=0;
    unsigned n=0;
#define CC(...) do{if(n+1<size){const int w_=snprintf(out+n,size-n,__VA_ARGS__);if(w_>0)n=(unsigned)w_>=size-n?size-1:n+(unsigned)w_;}}while(0)
    const auto q=dds123;
    CC("dds on=%u st=%u why=%u seen=%u reads=%u first=%u/%u@%u cur=%u/%u@%u rc=%x/%x sw=%u:%x/%x ok=%x mux=%u p1=%u/%u p2=%u/%u\n",
       q.on,q.st,q.why,q.seen,q.reads,q.first,q.firstType,q.firstMs,q.cur,q.curType,q.curMs,q.res,q.err,q.swMs,q.swRes,q.swErr,
       q.ok,q.mux,q.pdp[0],q.apn[0],q.pdp[1],q.apn[1]);
    const unsigned ready=ccReady123();
    if(!lk73)return n;
    IOLockLock(lk73);
    const auto &x=br76;const auto &d=x.dial123;const auto &e=x.re124;
    CC("cc ms=%u miss=%x st=%u used=%u arm=%u why=%u end=%u pass=%u reopen=%u port=%x txn=%x zombie=%u want=%u\n",
       (unsigned)dMs(0),ready,d.state,d.used,d.armMs,d.why,d.endMs,d.passes,(unsigned)x.reopened123(),d.port,d.txn,d.zombie,d.wantStop);
    CC("bootAD one=%u push=%u config=%u reset=%u opens=%u cycles=%u mode=%u/%u nas=%u calls=%u dds=%u lpa=%u\n",
       x.single126,x.firstPush92,x.firstConfig92,x.lastResetReq132,x.sahOpens93,x.cycles96,
       x.modeSeen89,x.mode89,x.reg101,(unsigned)x.voiceBusy132(),x.ddsSwitching132,(unsigned)x.lpaBusy136b());
    CC("bind af=%x/%x:%u a2=%x/%x:%u 4d=%x/%x:%u | start n=%u at=%u ans=%u rc=%x/%x handle=%u end=%u v=%u/%u\n",
       d.res[0],d.err[0],d.ms[0],d.res[1],d.err[1],d.ms[1],d.res[2],d.err[2],d.ms[2],d.sent20,d.startAt,d.ansAt,d.sres,d.serr,
       (unsigned)(d.handle!=0),d.end,d.vtype,d.vreason);
    CC("up=%u i22=%u status=%u@%u r2d=%u/%u err=%x | stop why=%u at=%u rc=%x/%x:%u cc21=%u late=%u\n2d tl=",
       d.upAt,d.ind22,d.status,d.statusMs,d.n2d,d.r2d,d.e2d,d.stopWhy,d.stopAt,d.res[3],d.err[3],d.ms[3],d.n21,d.late);
    for(unsigned i=0;i<d.n2dtl;i++)CC("%x:%u,",d.tl2d[i],d.ln2d[i]);
    CC("\nre on=%u fails=%u gap=%u next=%u dials=%u ups=%u ends=%u locked=%u ip=%u@%u noip=%u badip=%u newip=%u drain=%u@%u | hold n=%u now=%u peak=%u pass=%u ref=%u gone=%u full=%u\n",
       e.on,e.fails,e.gap,e.nextAt,e.dials,e.ups,e.ends,e.locked,(unsigned)(d.ip!=0),d.ipAt,e.noIp,e.badIp,e.newIp,d.drainMs,d.drainAt,
       e.held,e.holdNow,e.holdPeak,e.holdPass,e.holdRefuse,e.holdGone,e.holdFull);
    for(unsigned i=e.ends>8?e.ends-8:0;i<e.ends;i++){
        const auto &h=e.hist[i%8];
        CC("h%u at=%u ans=%u ip=%u up=%u drain=%u stop=%u end=%u why=%u rc=%x/%x cer=%u\n",i+1,h.startAt,h.ansMs,h.ipMs,h.upMs,h.drainMs,h.stopMs,
           h.endAt,h.why,h.res,h.err,h.end);
    }
    CC("denyC");
    for(unsigned v:d.denyC)CC(" %u",v);
    CC("\ndenyD");
    for(unsigned v:d.denyD)CC(" %u",v);
    CC("\n3e last=%x:%x or=%x hit20=%u c7=%u/%u n20=%u rate=%u max=%u@%u ccLast=%u %x.%x n=%u dsd4f=%u ind50=%u slot=%u\n",
       d.mask3eHi,d.mask3e,d.seen3e,d.hit20,x.ok114,x.hold123,x.wds113[3],x.rate123,x.rateMax123,x.rateMaxMs123,
       x.ccMs123,x.ccSvc123,x.ccMsg123,x.ccN123,x.first4f123,x.dsd115.ind,x.dsd115.slot);
    for(unsigned i=0;i<CBQ_MAX_CLIENTS;i++){
        const auto &r=x.rec123[i];
        if(r.port&&x.b.client[i].used&&cbq_port85(&x.b,i)==r.port)
            CC("w p=%x ch=%u c=%u sub=%u mux=%u fam=%u\n",r.port,x.b.client[i].channel,x.b.client[i].cid,r.sub,r.mux,r.fam);
    }
    const unsigned a93En=x.auto93En,a93Try=x.auto93Tried,a93Arm=x.arm93,a93St=x.stage93,a93Why=x.reason93,a93Res=x.result93,a93Err=x.error93;
    const unsigned v6En=x.v6En127,st6=x.dial123v6.state,ip6Ok=x.dial123v6.ip6Valid,pfx6=x.dial123v6.ip6Prefix;
    const unsigned mtu127=x.dial123v6.mtu?x.dial123v6.mtu:x.dial123.mtu;
    const unsigned d5561S=x.dad5561Sent127,d5561C=x.dad5561Cached127,d5561R=x.dad5561Replayed127;
    const unsigned s22v4=x.dial123.ind22Syn,s22v6=x.dial123v6.ind22Syn;
    const unsigned wLive=x.wdsLive127,wPeak=x.wdsPeak127,wDel=x.wdsDel127;
    const unsigned blkMask=__atomic_load_n(&x.pdpBlocked127,__ATOMIC_ACQUIRE);
    const unsigned lpmA=x.lpmActive127,lpmC=x.dmsLpmCnt127,onC=x.dmsOnlineCnt127;
    const unsigned dsdOff=x.dsdDataOff127,dsdOn=x.dsdDataOn127;
    const unsigned u125R=x.u125.rounds,u125RS=x.u125.rateSkip;
    const unsigned npEn=x.nasPoolEn128,npReal=x.nasRealLive128(),npRealPk=x.peak105;
    const unsigned npVirt=x.nasVirtLive128(),npVirtPk=x.nasVirtPeak128;
    const unsigned npBind=x.nasBindLocal128,npPBind=x.nasPoolBindOk128,npOr=x.nasIndOrMerged128;
    const unsigned npRemap=x.nasTxnRemap128,npAb=x.nasTxnAbandoned128,npTmo=x.nasTxnTimeout128;
    const unsigned wmEn=x.wmsEn128,wmL=x.wmsLive128,wmP=x.wmsPeak128,wmTx=x.wmsTx128,wmRx=x.wmsRx128;
    const unsigned wmAck=x.wmsAck128,wmInj=x.wmsInj13_128,wmErr=x.wmsErr128;
    const unsigned imEn=x.imssEn128,imSt=x.imss128.stage,imCl=x.imss128.closed;
    const int imRes=x.imss128.setHave?(int)x.imss128.setRes:-1,imErr=x.imss128.setHave?(int)x.imss128.setErr:-1;
    const unsigned ims129En=x.imsEn129;
    const unsigned p1St4=x.slotMux129(1u,0u).state,p1St6=x.slotMux129(1u,1u).state;
    const unsigned p1V4=(unsigned)(x.slotMux129(1u,0u).ip!=0),p1V6=x.slotMux129(1u,1u).ip6Valid;
    const unsigned p1Pcscf=x.slotMux129(1u,0u).pcscfCnt129+x.slotMux129(1u,1u).pcscfCnt129;
    const unsigned p1Dad=x.dadMux129[0].sent;
    const unsigned qL=x.qosLive129,qP=x.qosPeak129,qD=x.qosDel129,q2b=x.qos2bRewrite129;
    const unsigned mvOk=x.mavimsOk129,auOk=x.audioOk129,uacOk=x.nasUac1007_129;
    const unsigned s20Rw=x.start20Rewrite129,s20Fb=x.start20Fallback129;
    const unsigned msOk=x.ms52Ok129,msInd=x.ms52Ind129,uAuth=x.uimAuth129;
    IOLockUnlock(lk73);
    const auto c=cc124;                            // counters of other threads: a torn snapshot is fine
    unsigned qn=0,peak=0,full=0,down=0;NetStats s={};
    if(cn.lock){IOSimpleLockLock(cn.lock);s=cn.snapshot;qn=cn.tail-cn.head;peak=cn.qPeak;full=cn.qFull;down=cn.qDown;IOSimpleLockUnlock(cn.lock);}
    CC("net own=%u live=%u run=%u up=%u ph=%u want=%u gen=%u quiet=%u:%u/%u to=%u ups=%u downs=%u wk=%u/%u/%u fail=%u abort=%u\n",
       c.owner,(unsigned)netLive(),nload(cn.running),c.up,c.phase,c.want,c.gen,nload(cn.quiet),c.quietMs,c.quietMax,c.quietTo,c.ups,c.downs,
       c.starts,c.exits,c.startFail,nload(cn.fail),nload(netAbort));
    CC("tx=%u/%llu open=%u held=%u rx=%u/%llu q=%u/%u full=%u/%u qdown=%u off=%u gdrop=%u src=%u dst=%u v6=%u/%u txbad=%u rxdst=%u rxdrop=%u proto=%u drain=%u\n",
       c.tx,(unsigned long long)c.txBytes,c.txOpen,c.txHeld,c.rx,(unsigned long long)c.rxBytes,qn,peak,full,c.fullDrop,down,c.offline,c.gateDrop,c.txSrc,c.txDst,
       c.txV6,c.rxV6,c.txBad,c.rxDst,c.rxDrop,c.protoFail,s.rxDrain);
    CC("qmap bad=%u %u/%u/%u/%u/%u ip=%u/%u/%u/%u/%u ctrl=%u ring=%llu/%llu %llu/%llu err=%x/%x/%x\nupgate",
       s.bad,s.badShort,s.badSize,s.badFlags,s.badMux,s.badPad,s.badLen,s.badVer,s.badTotal,s.badIhl,s.badSum,s.ctrl,
       (unsigned long long)s.prod[0],(unsigned long long)s.done[0],(unsigned long long)s.prod[1],(unsigned long long)s.done[1],s.err,s.glob,s.gfsr);
    for(unsigned v:c.upGate)CC(" %u",v);
    CC("\ntxgate");
    for(unsigned v:c.gate)CC(" %u",v);
    CC("\n");
    const auto a6=auto126;
    CC("auto126 en=%u st=%u err=%u/%d init=%u c30=%u port=%u data=%u wda=%u arm=%u end=%u | auto93 en=%u try=%u arm=%u st=%u why=%u rc=%x/%x\n",
       a6.en,a6.st,a6.err,a6.detail,a6.dInitMs,a6.c30Ms,a6.portMs,a6.dataMs,a6.wdaMs,a6.armMs,a6.endMs,
       a93En,a93Try,a93Arm,a93St,a93Why,a93Res,a93Err);
    CC("c127 v6=%u st6=%u up4=%u up6=%u ip6=%u pfx=%u mtu=%u dad=%u/%u/%u/%u syn22=%u/%u wds=%u/%u/%u blk=%x txblk=%u lpm=%u/%u/%u dsd=%u/%u u125r=%u/%u\n",
       v6En,st6,nload(c.v4Up),nload(c.v6Up),ip6Ok,pfx6,mtu127,c.dadNs,d5561S,d5561C,d5561R,s22v4,s22v6,
       wLive,wPeak,wDel,blkMask,c.txBlocked,lpmA,lpmC,onC,dsdOff,dsdOn,u125R,u125RS);
    CC("c128 naspool=%u nasRealLive=%u/%u nasVirtLive=%u/%u bind=%u/%u txn=%u/%u/%u or=%u wms=%u:%u/%u/%u/%u/%u/%u/%u imss=%u:%u/%u/%d/%d rs=%u\n",
       npEn,npReal,npRealPk,npVirt,npVirtPk,npBind,npPBind,npRemap,npAb,npTmo,npOr,
       wmEn,wmL,wmP,wmTx,wmRx,wmAck,wmInj,wmErr,imEn,imSt,imCl,imRes,imErr,c.rsPass128);
    if(ims129En){
        const auto m1=muxData129[1];
        CC("c129 ims=%u pdp1=%u:%u/%u ip=%u/%u pcscf=%u dad=%u/%u tx=%u/%llu rx=%u/%llu esp=%u/%u qos=%u/%u/%u rw2b=%u s20=%u/%u aux=%u/%u/%u ms52=%u/%u uimAuth=%u\n",
           ims129En,nload(m1.ifUp),p1St4,p1St6,p1V4,p1V6,p1Pcscf,m1.dadNs,p1Dad,
           m1.tx,(unsigned long long)m1.txBytes,m1.rx,(unsigned long long)m1.rxBytes,
           m1.espTx,m1.espRx,qL,qP,qD,q2b,s20Rw,s20Fb,mvOk,auOk,uacOk,msOk,msInd,uAuth);
    }
#undef CC
    return n;
}
static unsigned ccCommand(const char *a,char *out,unsigned size){
    while(*a==' ')++a;
    if(!*a||!strcmp(a,"stat"))return ccStat123(out,size);
    if(!strcmp(a,"dds 0")||!strcmp(a,"dds 1")){
        if(dds123.st!=DdsWait)return (unsigned)snprintf(out,size,"cc dds locked st=%u\n",dds123.st);
        dds123.on=(unsigned)(a[4]-'0');
        return (unsigned)snprintf(out,size,"cc dds=%u\n",dds123.on);
    }
    if(!lk73)return (unsigned)snprintf(out,size,"cc no bridge\n");
    if(!strcmp(a,"arm")){
        const unsigned miss=ccReady123();
        unsigned rc=1;
        if(!miss){IOLockLock(lk73);rc=br76.arm123();IOLockUnlock(lk73);}
        return (unsigned)snprintf(out,size,"cc arm rc=%u miss=%x\n",rc,miss);
    }
    if(!strcmp(a,"disarm")){
        IOLockLock(lk73);br76.disarm123();const unsigned st=br76.dial123.state;IOLockUnlock(lk73);
        wake(kEvMGlink);
        return (unsigned)snprintf(out,size,"cc disarm st=%u\n",st);
    }
    if(!strcmp(a,"tx 0")||!strcmp(a,"tx 1")){       // uplink gate, closed at boot
        nstore(cc124.txOpen,(unsigned)(a[3]=='1'));
        return (unsigned)snprintf(out,size,"cc tx open=%u\n",nload(cc124.txOpen));
    }
    if(!strcmp(a,"v6")||!strncmp(a,"v6 ",3)){       // c127: runtime IPv6 dual-stack toggle (default 1)
        const char *q=a+2;while(*q==' ')++q;
        int set=-1;
        if(*q){
            if((*q!='0'&&*q!='1')||(q[1]&&q[1]!=' '))return (unsigned)snprintf(out,size,"usage: MODEM cc v6 [0|1]\n");
            const char *r=q+1;while(*r==' ')++r;
            if(*r)return (unsigned)snprintf(out,size,"usage: MODEM cc v6 [0|1]\n");
            set=*q-'0';
        }
        IOLockLock(lk73);
        if(set>=0){br76.setV6En127(set!=0);__atomic_store_n(&ccV6En127,(unsigned)set,__ATOMIC_RELEASE);}
        const unsigned en=br76.v6En127,st6=br76.dial123v6.state,ip6=br76.dial123v6.ip6Valid,pfx=br76.dial123v6.ip6Prefix;
        const unsigned mtu=br76.dial123v6.mtu?br76.dial123v6.mtu:br76.dial123.mtu;
        const unsigned dS=br76.dad5561Sent127,dC=br76.dad5561Cached127,dR=br76.dad5561Replayed127;
        const unsigned wL=br76.wdsLive127,wP=br76.wdsPeak127,blk=__atomic_load_n(&br76.pdpBlocked127,__ATOMIC_ACQUIRE);
        const unsigned lpm=br76.lpmActive127,dOff=br76.dsdDataOff127,dOn=br76.dsdDataOn127;
        IOLockUnlock(lk73);
        if(set>=0)wake(kEvMGlink);
        return (unsigned)snprintf(out,size,"cc v6 en=%u st6=%u ip6=%u pfx=%u mtu=%u dad=%u/%u/%u wds=%u/%u blk=%x txblk=%u lpm=%u dsd=%u/%u\n",
            en,st6,ip6,pfx,mtu,dS,dC,dR,wL,wP,blk,cc124.txBlocked,lpm,dOff,dOn);
    }
    if(!strcmp(a,"auto")||!strncmp(a,"auto ",5)){
        const char *q=a+4;while(*q==' ')++q;
        int set=-1;
        if(*q){
            if((*q!='0'&&*q!='1')||(q[1]&&q[1]!=' '))return (unsigned)snprintf(out,size,"usage: MODEM cc auto [0|1]\n");
            const char *r=q+1;while(*r==' ')++r;
            if(*r)return (unsigned)snprintf(out,size,"usage: MODEM cc auto [0|1]\n");
            set=*q-'0';
        }
        if(set==0){
            IOLockLock(lk73);
            __atomic_store_n(&auto126.en,0u,__ATOMIC_RELEASE);
            br76.clearAuto84();
            const unsigned cur=__atomic_load_n(&auto126.st,__ATOMIC_ACQUIRE);
            if(cur==A126Wait||cur==A126Reopen){
                auto126.err=A126ErrHostOff;auto126.endMs=dMs(0);
                __atomic_store_n(&auto126.st,A126Off,__ATOMIC_RELEASE);
            }
            IOLockUnlock(lk73);
            wake(kEvMGlink);
        }else if(set==1){
            const unsigned cur=__atomic_load_n(&auto126.st,__ATOMIC_ACQUIRE);
            if(cur==A126Off||cur==A126Wait){
                auto126.err=A126Ok;auto126.detail=0;
                __atomic_store_n(&auto126.st,A126Wait,__ATOMIC_RELEASE);
            }
            __atomic_store_n(&auto126.en,1u,__ATOMIC_RELEASE);
            wake(kEvMGlink);
        }
        const auto a6=auto126;
        return (unsigned)snprintf(out,size,"cc auto en=%u st=%u err=%u detail=%d init=%u c30=%u port=%u data=%u wda=%u arm=%u end=%u\n",
            a6.en,a6.st,a6.err,a6.detail,a6.dInitMs,a6.c30Ms,a6.portMs,a6.dataMs,a6.wdaMs,a6.armMs,a6.endMs);
    }
    if(!strcmp(a,"drop")){                         // end this bearer, keep redialling
        IOLockLock(lk73);const unsigned rc=br76.drop124(),st=br76.dial123.state;IOLockUnlock(lk73);
        wake(kEvMGlink);
        return (unsigned)snprintf(out,size,"cc drop rc=%u st=%u\n",rc,st);
    }
    return (unsigned)snprintf(out,size,"usage: MODEM cc [stat|auto 0|auto 1|v6 0|v6 1|arm|disarm|drop|tx 0|tx 1|dds 0|dds 1]\n");
}
