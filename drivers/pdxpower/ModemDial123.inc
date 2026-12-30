// c123/c124/c127/c129 worker glue. Included after PdxRoute76.inc; the data plane is in ModemCc124.inc, the command in ModemDialCmd123.inc.
static bool ccArmed123;  // c30.armed belongs to the CC bearer
// c127: runtime IPv6 dual-stack toggle (default 1; "MODEM cc v6 0" reverts to pure IPv4 path) & active IPv6 state (memory only, never printed).
static unsigned ccV6En127 = 1;
static unsigned imsEn129Atom = 1;
static unsigned voiceEnabled130=1,udp130[2],rtp130[2]; // RX, TX. Count only, never retain flow data.
// c135: Slot 2 data-plane accounting & kernel hard-cap (default 5 MiB -> instant cc tx 0, auto-restore on dds=1).
static unsigned s2SvcEnAtom135 = 1u;
static unsigned gActiveDds135 = 1u;
static uint64_t s2TxBytes135 = 0u;
static uint64_t s2RxBytes135 = 0u;
static uint32_t s2CapBytes135 = 5u * 1024u * 1024u;
static uint32_t s2CapHit135 = 0u;
static uint32_t s2CapTrippedTx135 = 0u;
static unsigned s2Rtp135[2] = {};
static uint8_t gDataIp6[16];
static uint8_t gDataIp6Prefix;
static unsigned gDataIp6Valid;
static unsigned gMuxV4Mask129;
static unsigned gMuxV6Mask129;
static inline bool ccV6Enabled127(){return __atomic_load_n(&ccV6En127,__ATOMIC_ACQUIRE)!=0;}
static inline bool imsEnabled129(){return __atomic_load_n(&imsEn129Atom,__ATOMIC_ACQUIRE)!=0;}
// MPSC with per-slot publication ring: data worker pushes intercepted IPv6 DAD NS targets (tagged with mux 1..4) without ever touching lk73;
// GLINK worker drains under lk73 to synthesize WDS IND 0x5561 on the matching mux's IPv6 WDS client (zero lock nesting).
struct DadQItem127 { uint8_t addr[16]; uint8_t prefix; uint8_t mux; };
struct DadQueue127 {
    DadQItem127 q[16];
    unsigned head, tail, ready[16], full;
    void push(const uint8_t addr[16], uint8_t pfx, uint8_t mux = 1u){
        unsigned t=__atomic_load_n(&tail,__ATOMIC_RELAXED);
        do {
            const unsigned h=__atomic_load_n(&head,__ATOMIC_ACQUIRE);
            if(t-h>=16u){
                if(t!=__atomic_load_n(&tail,__ATOMIC_RELAXED)){
                    t=__atomic_load_n(&tail,__ATOMIC_RELAXED);continue;
                }
                __atomic_fetch_add(&full,1u,__ATOMIC_RELAXED);return;
            }
            if(__atomic_compare_exchange_n(&tail,&t,t+1u,false,__ATOMIC_RELAXED,__ATOMIC_RELAXED))break;
        } while(true);
        memcpy(q[t&15u].addr,addr,16u);
        q[t&15u].prefix=pfx;
        q[t&15u].mux=mux?mux:1u;
        __atomic_store_n(&ready[t&15u],1u,__ATOMIC_RELEASE);
    }
    bool pop(DadQItem127 &out){
        const unsigned h=__atomic_load_n(&head,__ATOMIC_RELAXED);
        const unsigned t=__atomic_load_n(&tail,__ATOMIC_ACQUIRE);
        if(h==t||!__atomic_load_n(&ready[h&15u],__ATOMIC_ACQUIRE))return false;
        out=q[h&15u];
        __atomic_store_n(&ready[h&15u],0u,__ATOMIC_RELAXED);
        __atomic_store_n(&head,h+1u,__ATOMIC_RELEASE);
        return true;
    }
} dadQ127;
// c129: Per-mux runtime data plane state for pdp_ip0..3 (mux=1..4). No IP address in here is ever printed.
struct PdpMux129 {
    unsigned ifUp,v4Up,v6Up,ip4,ip6Valid,sub;
    unsigned tx,rx,txV6,rxV6,espTx,espRx,dadNs,txBlocked,txBad,txSrc,txDst,rxDst,rxDrop,offline,fullDrop;
    uint64_t txBytes,rxBytes;
    uint8_t ip6[16],ip6Prefix;
} muxData129[4];
// c124/c127: CC bearer <-> pdp_ip0 (plus aggregate worker lifecycle). Written by the GLINK worker unless noted. No address in here is ever printed.
struct Cc124 {
    unsigned owner,up,phase,gen,clean,want,stopping;  // owner: "pdx_cell" serves CC, en1 does not exist
    unsigned downAt,tryAt,quietMs,quietMax,quietTo,ups,downs,starts,exits,startFail,upGate[10],upFail;
    // 0 (boot default): valid uplink packets on pdp_ip0 (mux=1) are counted in txHeld and dropped, so bringing pdp_ip0 up
    // sends nothing to the outside. "cc tx 1" opens pdp_ip0. Never blocks pdp_ip1 (mux=2, IMS) SIP/ESP!
    unsigned txOpen,txHeld;
    unsigned tx,rx,txV6,txBad,txSrc,txDst,rxV6,rxDst,rxDrop,gate[10],gateDrop;  // pdx_cell only
    uint64_t txBytes,rxBytes;
    unsigned offline,fullDrop,protoFail;     // any thread
    unsigned v4Up,v6Up,txBlocked,dadNs;      // c127: dual-stack family gates, AppleIPAppender block & DAD NS count
    unsigned rsPass128;                      // c128: 48 B IPv6 RS passed while txOpen=0
} cc124;
enum {CcIdle124,CcUp124,CcClosing124};
enum Auto126St : unsigned {A126Off=0,A126Wait,A126C30,A126Port,A126Data,A126Wda,A126Reopen,A126Done,A126Fail};
enum Auto126Err : unsigned {
    A126Ok=0,A126ErrGuard,A126ErrOnce93,A126ErrDds,A126ErrManual,A126ErrBusy,A126ErrPreTO,
    A126ErrInit,A126ErrC30,A126ErrC30TO,A126ErrPort,A126ErrPortTO,A126ErrData,A126ErrDataTO,
    A126ErrWda,A126ErrWdaTO,A126ErrReopenTO,A126ErrStop,A126ErrArm,A126ErrHostOff
};
static struct Auto126 {
    unsigned en=1,st=A126Wait,err=A126Ok,qmiMask=0,toBase=0,startMs=0,stageAt=0,endMs=0;
    int detail=0;
    unsigned dInitMs=0,c30Ms=0,portMs=0,dataMs=0,wdaMs=0,armMs=0;
} auto126;
static bool ccAutoActive126(){
    const unsigned en=__atomic_load_n(&auto126.en,__ATOMIC_ACQUIRE);
    const unsigned st=__atomic_load_n(&auto126.st,__ATOMIC_ACQUIRE);
    return en&&st>=A126C30&&st<=A126Wda;
}
static ifnet_t pdpIf124;                     // pdp_ip0, with a reference of its own. Set and cleared by Pdp110.
static ifnet_t pdpIfs129[4];                 // pdp_ip0..3 worker references.
static inline ifnet_t pdpIfForUnit129(unsigned u){
    if(u==0u){
        ifnet_t f=__atomic_load_n(&pdpIf124,__ATOMIC_ACQUIRE);
        return f?f:__atomic_load_n(&pdpIfs129[0],__ATOMIC_ACQUIRE);
    }
    return u<4u?__atomic_load_n(&pdpIfs129[u],__ATOMIC_ACQUIRE):(ifnet_t)nullptr;
}
static bool ccUp124(){return __atomic_load_n(&cc124.up,__ATOMIC_ACQUIRE)!=0;}
static bool ccOwner124(){return __atomic_load_n(&cc124.owner,__ATOMIC_ACQUIRE)!=0;}
static uint32_t shownIp124(uint32_t ip){return ccOwner124()||ccUp124()?0:ip;}
static bool ccOwn124();
static void ccData124();
// CC bearer, its redial wait, or its data worker.
static bool ccBusy123(){
    if(ccOwner124())return true;
    if(!lk73)return false;
    IOLockLock(lk73);const bool r=br76.busy123();IOLockUnlock(lk73);return r;
}
// Longest sleep of the worker in ms; 0: no deadline. The worker otherwise sleeps without one.
#ifndef PDX_DDS_SW132
static inline bool ddsSwBusy132(){return false;}
static inline unsigned ddsSwPump132(bool,bool){return 0u;}
#endif
static unsigned ccTimer123(){
    unsigned r=ddsSwBusy132()?50u:(ddsBusy()?250u:0u);
    if(cc124.phase==CcClosing124||(ccOwner124()&&__atomic_load_n(&cc124.stopping,__ATOMIC_ACQUIRE)))return 10;
    if(!lk73)return r;
    IOLockLock(lk73);
    unsigned d=br76.due124();
    const unsigned nowT=dMs(0);
    const unsigned d93=(br76.auto93Due(nowT)||br76.imssDue128(nowT)||br76.dsdsDue132(nowT))?100u:0u;
    const unsigned dLpa=br76.lpaDue133(nowT)?50u:0u;
    const unsigned dUi=(br76.s2SvcEn135&&br76.uiDds135.valid)?50u:0u;
#ifdef PDX_S2STAB_136B
    const unsigned dStab=(br76.s2StabEn136b&&br76.s2StabSlowDue136b(nowT))?1000u:0u;
#else
    const unsigned dStab=0u;
#endif
    IOLockUnlock(lk73);
    if(d93&&(!d||d93<d))d=d93;
    if(dLpa&&(!d||dLpa<d))d=dLpa;
    if(dUi&&(!d||dUi<d))d=dUi;
    if(dStab&&(!d||dStab<d))d=dStab;
    if(d&&(!r||d<r))r=d;
    if(cc124.want&&cc124.phase==CcIdle124&&(!r||r>50))r=50;
    return r;
}
static void ccPump123(){
    if(!lk73)return;
    const bool fatal=native_modem_ipa[IFatalMs]!=0;
    const bool ddsTypeOk135=br76.s2SvcEn135?(dds123.curType<=1u):(dds123.curType==0u);
    const bool ddsOk132=(dds123.cur==1u||(br76.dsdsEn132&&dds123.cur==2u))&&ddsTypeOk135&&!ddsBusy()&&!ddsSwBusy132();
    const bool ready=!fatal&&!__atomic_load_n(&netAbort,__ATOMIC_ACQUIRE)&&!c30.fault&&(!c30.armed||ccArmed123)&&!gQmiHandle&&cStage()==4&&
        ddsOk132&&(cc124.phase==CcIdle124||ccArmed123);
    IOLockLock(lk73);
    __atomic_store_n(&ccV6En127,(unsigned)br76.v6En127,__ATOMIC_RELEASE);
    __atomic_store_n(&imsEn129Atom,(unsigned)br76.imsEn129,__ATOMIC_RELEASE);
    __atomic_store_n(&s2SvcEnAtom135,(unsigned)br76.s2SvcEn135,__ATOMIC_RELEASE);
    __atomic_store_n(&gActiveDds135,br76.activeDds132,__ATOMIC_RELEASE);
#ifdef PDX_DDS_SW132
    if(!fatal&&br76.s2SvcEn135&&br76.uiDds135.valid&&!br76.uiDds135.started){
        const unsigned tgt=br76.uiDds135.target;
        if(dds123.cur==tgt&&!ddsBusy()&&!ddsSwBusy132()){
            br76.completeUiDds135(true,tgt);
            __atomic_store_n(&gActiveDds135,br76.activeDds132,__ATOMIC_RELEASE);
            if(tgt==1u&&__atomic_exchange_n(&s2CapTrippedTx135,0u,__ATOMIC_ACQ_REL)!=0u)__atomic_store_n(&cc124.txOpen,1u,__ATOMIC_RELEASE);
        }else{
            const unsigned rc=ddsSwStart132(tgt,0u);
            if(rc==0u){br76.uiDds135.started=1u;br76.beginDdsSwitch132();}
            else if(rc!=2u||dds123.st!=DdsEnd){
                if(dds123.st==DdsEnd)br76.completeUiDds135(false,dds123.cur);
            }
        }
    }
#endif
    bool dadSent=false;
    DadQItem127 dq;
    while(dadQ127.pop(dq)){if(br76.notifyDadMux129(dq.mux?dq.mux:1u,dq.addr,dq.prefix))dadSent=true;}
    const bool dsd=cbq_server_find(&br76.b,42)!=nullptr,wds=cbq_server_find(&br76.b,1)!=nullptr;
    const unsigned held=br76.re124.holdNow;
    const bool gate=!fatal&&br76.tick123(ready);
    if(fatal){
        bool anyStarted=false;
        const unsigned mc=br76.activeMuxCnt129();
        for(unsigned mi=0;mi<mc;++mi){
            if(br76.slotMux129(mi,0u).state>=Bridge76::Start123||br76.slotMux129(mi,1u).state>=Bridge76::Start123)anyStarted=true;
        }
        br76.finish123(anyStarted?Bridge76::EHalted:Bridge76::EHalt);
        br76.holds124();
    }
    const bool active=br76.live123()||held!=br76.re124.holdNow||dadSent;
    IOLockUnlock(lk73);
    if(!fatal)ddsPump(dsd,wds);
    ccData124();
    if(!fatal&&ddsSwBusy132()){
        IOLockLock(lk73);
        const bool bearersIdle=!br76.live123()&&(cc124.phase==CcIdle124);
        IOLockUnlock(lk73);
        const unsigned swRes=ddsSwPump132(dsd,bearersIdle);
        if(swRes){
            IOLockLock(lk73);
            br76.finishDdsSwitch132(dds123.cur);
            __atomic_store_n(&gActiveDds135,br76.activeDds132,__ATOMIC_RELEASE);
            if(br76.s2SvcEn135&&br76.uiDds135.valid)br76.completeUiDds135(swRes==1u,dds123.cur);
            IOLockUnlock(lk73);
            if(dds123.cur==1u&&__atomic_exchange_n(&s2CapTrippedTx135,0u,__ATOMIC_ACQ_REL)!=0u)
                __atomic_store_n(&cc124.txOpen,1u,__ATOMIC_RELEASE);
            drainMask76=3;
        }
    }
    if(gate){
        const bool already=ccArmed123&&c30.armed&&ccOwner124()&&!c30.fault;
        const bool ok=already?true:(cArm()&&ccOwn124());  // touches GSI/IPA registers, never under lk73
        if(ok&&!already)c30.armed=ccArmed123=true;
        IOLockLock(lk73);br76.start123(ok);IOLockUnlock(lk73);
    }
    if(active||gate)drainMask76=3;         // a refusal or 0x5561 written here must reach CC
    if(ccArmed123){
        IOLockLock(lk73);const bool done=!br76.live123();IOLockUnlock(lk73);
        if(done&&cc124.phase==CcIdle124){
            ccArmed123=false;c30.armed=false;gDataIp=0;
            __atomic_store_n(&gDataIp6Valid,0u,__ATOMIC_RELEASE);
            __atomic_store_n(&gMuxV4Mask129,0u,__ATOMIC_RELEASE);
            __atomic_store_n(&gMuxV6Mask129,0u,__ATOMIC_RELEASE);
            memset(gDataIp6,0,sizeof gDataIp6);gDataIp6Prefix=0;
            for(unsigned u=0;u<4u;++u){
                __atomic_store_n(&muxData129[u].ifUp,0u,__ATOMIC_RELEASE);
                __atomic_store_n(&muxData129[u].v4Up,0u,__ATOMIC_RELEASE);
                __atomic_store_n(&muxData129[u].v6Up,0u,__ATOMIC_RELEASE);
                muxData129[u].ip4=0;
                __atomic_store_n(&muxData129[u].ip6Valid,0u,__ATOMIC_RELEASE);
                memset(muxData129[u].ip6,0,16u);muxData129[u].ip6Prefix=0;
            }
        }
    }
}
