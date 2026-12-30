    // c123/c124/c127/c129: CC-originated IPv4 + IPv6 dual-stack bearers across mux=1..4 (pdp_ip0..3). Everything here runs under lk73.
    // c127 Package A-1: user/LPM teardown (ECc / ELpm) skips Wait124 backoff (re.fails=0 -> Armed123 directly);
    // WDS 0x21 accepted during Start123/Sub123..Gate123 (pendingStop prevents orphan bearers); 0xC7 sliding window
    // throttle replaces hard kPasses123=4 teardown; DMS 0x2E (LPM/ONLINE) hook cleanly resets backoff & pdpBlocked127.
    // c127 Package A-2: independent v4 (slot 0) + v6 (slot 1) WDS sessions, gated by v6En127 (default 1,
    // runtime toggle "MODEM cc v6 [0|1]"). Synthesizes IND 0x0022 on 0x20 failure with TLV 0x11 (type 6/1) and
    // Apple WDS IND 0x5561 (Proxy-DAD) with early-arrival cache replay.
    // c129 Package C-1: multi-PDN mux=1..4 (pdp_ip0..3) isolation gated by imsEn129 (default 1, "MODEM bb ims129 [0|1]"):
    // mux=2 (pdp_ip1, APN="ims") zero-EFS WDS 0x0020 APN rewrite (TLV 0x14="ims" + TLV 0x3C=1, 1-shot no-0x3C fallback),
    // WDS 0x002D P-CSCF TLV 0x2E/0x23 passthrough + numeric count, and per-mux isolated 0x5561 Proxy-DAD.
    enum State123:unsigned {Off123,Armed123,Sub123,Mux123,Fam123,Gate123,Start123,Live123,Stop123,Done123,Drain124,Wait124};
    // End reasons. 1-9 nothing was started.
    enum End123:unsigned {EBind=1,EBindTO,EArm,ERelease,EDisarm,EPass,ESend,EHalt,
        EReject=10,ENoAnswer,ELimit60,EHost,EGone,ENetwork,ECc,EHalted,EDrop,EFault,ELpm,EDds132};
    // Refusal reasons of 0xC7 (c) and 0x20 (d).
    enum Deny123:unsigned {DOff,DReopen,DMask,DSub,DFamily,DPass,DToken,DPort,DShape,DProfile,DCall,DType,DBusy,DQueue,DCount};
    static constexpr unsigned kTxn123=0xF600u,kTxn123V6=0xF640u,kPasses123=4;
    static constexpr unsigned kC7WinMs127=10000u,kC7WinMax127=8u;
    static constexpr unsigned kDadCacheMax127=4u;
    static constexpr unsigned kMaxMux129=4u;
    struct Rec123 {unsigned port,sub,mux,fam;};
    struct Dial123 {
        unsigned state,used,armMs,endMs,why,port,tokPort,tokAt,passes,at,startAt,ansAt,upAt,stopAt,stopWhy,handle,txn,zombie,wantStop;
        unsigned res[4],err[4],ms[4];          // af, a2, 4d, 21: answers (0xffff: none)
        unsigned sres,serr,end,vtype,vreason;  // 0x20 answer: result, call end reason, verbose
        unsigned ind22,status,statusMs,n2d,r2d,e2d,n2dtl,n21,late,denyC[DCount],denyD[DCount];
        uint8_t tl2d[24];uint16_t ln2d[24];
        unsigned mask3e,mask3eHi,seen3e,sent20,hit20;
        unsigned ip,ipAt,drainAt,drainMs,netGone;  // ip (TLV 0x1e of 0x2d, host order): memory only, never printed
        Job job;
        // c127 extensions (memory only for ip6, never printed)
        uint8_t ip6[16],ip6Prefix,ip6Valid;
        unsigned mtu,fam,pendingStop,cc21Fwd,c7WinAt,c7WinCnt,ind22Syn,pairTokAt;
        // c129 extensions (numeric telemetry + zero-EFS 0x20 APN rewrite state; never printed as string/IP)
        unsigned pcscfCnt129;
        uint8_t muxId129,triedNo3c129,apnLen129,sub132;
        char apn129[65];
        Job origJob129;
    } dial123,dial123v6,dialMux129[3][2];
    uint8_t v6En127=1;
    Rec123 rec123[CBQ_MAX_CLIENTS];
    // 0xC7 / 0x20 rate (1 s windows) and the last thing CC sent.
    unsigned rateAt123,rate123,rateMax123,rateMaxMs123,ccMs123,ccSvc123,ccMsg123,ccN123;
    // c124. on: dial again after a clean end. dials also numbers the private txns, so a late answer never matches the next dial.
    struct Hist124 {unsigned startAt,ansMs,ipMs,upMs,drainMs,stopMs,endAt,why,res,err,end;};
    struct Hold124 {
        cbq_result r;uint8_t sdu[7],mask,early124,earlyFam;unsigned at,due;
        uint8_t mIdx129,pdp129,apnLen129;uint16_t ddLo129;char apn129[65];
    };
    struct Re124 {
        unsigned recoveries;
        unsigned on,fails,gap,nextAt,dials,ups,ends,locked,noIp,badIp,newIp;
        unsigned held,holdNow,holdPeak,holdPass,holdRefuse,holdGone,holdFull;
        Hist124 hist[8];
    } re124,re124v6,reMux129[3][2],reSub2_132[kMaxMux129][2];
    struct Sub2DialErr132 {
        unsigned c7Rej,s20Rej,bindErr,s20Err,lastEnd,lastVtype,lastVreason;
    } sub2DialErr132;
    struct DadEntry127 {uint8_t addr[16];uint8_t prefix;};
    DadEntry127 dadCache127[kDadCacheMax127];
    unsigned dadCacheCnt127,dadCacheNext127,dad5561Sent127,dad5561Cached127,dad5561Replayed127,dadReplayPend127;
    struct DadMuxState129 {
        DadEntry127 cache[kDadCacheMax127];
        DadEntry127 postCache[kDadCacheMax127];
        unsigned cnt,next,sent,cached,replayed,pend,postCnt,timerLeft,timerAt,timerReplayed;
    } dadMux129[3];
    struct Syn22_127 {uint8_t valid,ch,cid,fam,hasCer;uint8_t cer[2],vcer[4];} syn22Pend127,syn22Mux129[3];
    char muxApn129[kMaxMux129][65];
    uint8_t muxApnLen129[kMaxMux129];
    uint16_t muxDd129[kMaxMux129];
    // c135: Memory-only optional WDS 0xC7 auth metadata for Slot 2 (never printed, wiped on switch/finish).
    struct MuxAuth135 {
        uint8_t valid,authPref,hasAuthPref,userLen,passLen;
        uint8_t user[64],pass[64];
    } muxAuth135[kMaxMux129];
    unsigned start20Rewrite129,start20Fallback129;
    static constexpr unsigned kHold124=2000;   // post-arm Wait124/Drain124 hold window
    // Host timeout units are unknown. This deadline applies only to pre-arm requests.
    // Bound early Off123 hold strictly to 8000 ms while auto126 actively converges.
    static constexpr unsigned kEarlyHold124=8000;
    Hold124 hold124[32];unsigned refAt124[CBQ_MAX_CLIENTS];
    static unsigned gap124(unsigned fails){
        static const uint8_t s[]={2,5,15,30,60};
        return s[!fails?0:fails>5?4:fails-1]*1000u;
    }
    unsigned activeMuxCnt129()const{return imsEn129?kMaxMux129:1u;}
    Dial123 &slotMux129(unsigned mIdx,unsigned fIdx){
        return mIdx==0u?(fIdx?dial123v6:dial123):dialMux129[(mIdx-1u)%3u][fIdx?1u:0u];
    }
    const Dial123 &slotMux129(unsigned mIdx,unsigned fIdx)const{
        return mIdx==0u?(fIdx?dial123v6:dial123):dialMux129[(mIdx-1u)%3u][fIdx?1u:0u];
    }
    unsigned wantSub132()const{return (dsdsEn132&&activeDds132==2u)?2u:1u;}
    Re124 &reMuxSub132(unsigned sub,unsigned mIdx,unsigned fIdx){
        if(dsdsEn132&&sub==2u)return reSub2_132[mIdx%kMaxMux129][fIdx?1u:0u];
        return mIdx==0u?(fIdx?re124v6:re124):reMux129[(mIdx-1u)%3u][fIdx?1u:0u];
    }
    const Re124 &reMuxSub132(unsigned sub,unsigned mIdx,unsigned fIdx)const{
        if(dsdsEn132&&sub==2u)return reSub2_132[mIdx%kMaxMux129][fIdx?1u:0u];
        return mIdx==0u?(fIdx?re124v6:re124):reMux129[(mIdx-1u)%3u][fIdx?1u:0u];
    }
    Re124 &reMuxSlot129(unsigned mIdx,unsigned fIdx){
        return reMuxSub132(slotMux129(mIdx,fIdx).sub132==2u?2u:1u,mIdx,fIdx);
    }
    const Re124 &reMuxSlot129(unsigned mIdx,unsigned fIdx)const{
        return reMuxSub132(slotMux129(mIdx,fIdx).sub132==2u?2u:1u,mIdx,fIdx);
    }
    Dial123 &slot127(unsigned idx){return slotMux129(0u,idx);}
    const Dial123 &slot127(unsigned idx)const{return slotMux129(0u,idx);}
    Re124 &reSlot127(unsigned idx){return reMuxSlot129(0u,idx);}
    const Re124 &reSlot127(unsigned idx)const{return reMuxSlot129(0u,idx);}
    static bool isGlobalUnicast6_127(const uint8_t a[16]){
        if(!a)return false;
        if(a[0]==0xffu||(a[0]==0xfeu&&(a[1]&0xc0u)==0x80u))return false;
        uint8_t hi15=0;for(unsigned i=0;i<15;i++)hi15|=a[i];
        return !(hi15==0&&a[15]<=1u);
    }
    static unsigned baseTxnMux129(unsigned mIdx,unsigned fIdx){
        return kTxn123+((mIdx*2u+(fIdx?1u:0u))*0x40u);
    }
    unsigned txn124MuxSlot(unsigned mIdx,unsigned fIdx)const{
        return baseTxnMux129(mIdx,fIdx)+4u*((reMuxSlot129(mIdx,fIdx).dials-1u)&15u);
    }
    unsigned txn124Slot(unsigned idx)const{return txn124MuxSlot(0u,idx);}
    unsigned txn124()const{return txn124MuxSlot(0u,0u);}
    bool slotLiveMux129(unsigned mIdx,unsigned fIdx)const{
        const auto &d=slotMux129(mIdx,fIdx);
        return (d.state>=Sub123&&d.state<=Stop123)||d.state==Drain124;
    }
    bool slotBusyMux129(unsigned mIdx,unsigned fIdx)const{
        const auto &d=slotMux129(mIdx,fIdx);
        return slotLiveMux129(mIdx,fIdx)||d.state==Armed123||d.state==Wait124;
    }
    bool slotLive123(unsigned idx)const{return slotLiveMux129(0u,idx);}
    bool slotBusy123(unsigned idx)const{return slotBusyMux129(0u,idx);}
    bool live123()const{
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m)if(slotLiveMux129(m,0u)||slotLiveMux129(m,1u))return true;
        return false;
    }
    bool busy123()const{
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m)if(slotBusyMux129(m,0u)||slotBusyMux129(m,1u))return true;
        return false;
    }
    // persist c2e: on a retained data volume CommCenter keeps its carrier settings and never asks for the
    // one-time modem reset, so there is no second session. single126 marks that boot; any real reset wins.
    unsigned single126;
    bool reopened123()const{return cycles96?(!restart94||notified94):single126!=0;}
    void initMuxSlot129(unsigned mIdx,unsigned fIdx,unsigned fam){
        auto &d=slotMux129(mIdx,fIdx);auto &e=reMuxSub132(1u,mIdx,fIdx);
        d={};
        for(auto &v:d.res)v=0xffff;
        for(auto &v:d.err)v=0xffff;
        d.sres=d.serr=0xffff;
        d.fam=fam;
        d.muxId129=(uint8_t)(mIdx+1u);d.sub132=(uint8_t)wantSub132();
        e.on=1;e.fails=e.gap=e.nextAt=0;
        if(dsdsEn132){
            auto &e2=reMuxSub132(2u,mIdx,fIdx);
            e2.on=1;e2.fails=e2.gap=e2.nextAt=0;
        }
        d.state=Armed123;d.armMs=dMs(0);
    }
    void initSlot127(unsigned idx,unsigned fam){initMuxSlot129(0u,idx,fam);}
    unsigned arm123(){
        if(stopped91)return 3;
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            const auto &d4=slotMux129(m,0u),&d6=slotMux129(m,1u);
            if((d4.state!=Off123&&d4.state!=Done123)||(d6.state!=Off123&&d6.state!=Done123))return 5;
        }
        for(unsigned m=0;m<kMaxMux129;++m){
            if(m<mc){
                initMuxSlot129(m,0u,4u);
                if(v6En127)initMuxSlot129(m,1u,6u);
                else{slotMux129(m,1u)={};reMuxSlot129(m,1u).on=0;}
            }else{
                slotMux129(m,0u)={};reMuxSlot129(m,0u).on=0;
                slotMux129(m,1u)={};reMuxSlot129(m,1u).on=0;
            }
        }
        wipe89(dadCache127,sizeof dadCache127);
        dadCacheCnt127=dadCacheNext127=dadReplayPend127=0;
        wipe89(dadMux129,sizeof dadMux129);
        syn22Pend127={};
        wipe89(syn22Mux129,sizeof syn22Mux129);
        wipe89(muxApn129,sizeof muxApn129);
        wipe89(muxApnLen129,sizeof muxApnLen129);
        wipe89(muxDd129,sizeof muxDd129);
        wipe89(muxAuth135,sizeof muxAuth135);
        autoArm86=1;
        return 0;
    }
    void setV6En127(bool on){
        v6En127=on?1u:0u;
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            auto &d4=slotMux129(m,0u),&d6=slotMux129(m,1u);
            if(!on){
                reMuxSlot129(m,1u).on=0;
                if(d6.state!=Off123&&d6.state!=Done123)disarm123MuxSlot(m,1u);
            }else if(reMuxSlot129(m,0u).on&&d4.state!=Off123&&d4.state!=Done123&&(d6.state==Off123||d6.state==Done123)){
                initMuxSlot129(m,1u,6u);
            }
        }
    }
    void setIms129(bool on){
        const uint8_t next=on?1u:0u;
        if(imsEn129==next)return;
        if(!on){
            for(unsigned m=1u;m<kMaxMux129;++m){
                for(unsigned f=0;f<2u;++f){
                    reMuxSlot129(m,f).on=0;
                    if(slotMux129(m,f).state!=Off123&&slotMux129(m,f).state!=Done123)disarm123MuxSlot(m,f);
                }
            }
            wipe89(dadMux129,sizeof dadMux129);
            wipe89(syn22Mux129,sizeof syn22Mux129);
            for(unsigned m=1u;m<kMaxMux129;++m){wipe89(muxApn129[m],sizeof muxApn129[m]);muxApnLen129[m]=0;muxDd129[m]=0;}
            imsEn129=0u;
            b.allow_ms52=0u;
        }else{
            imsEn129=1u;
            b.allow_ms52=1u;
            const bool baseArmed=(re124.on&&dial123.state!=Off123&&dial123.state!=Done123)||
                                 (re124v6.on&&dial123v6.state!=Off123&&dial123v6.state!=Done123);
            if(baseArmed){
                for(unsigned m=1u;m<kMaxMux129;++m){
                    if(slotMux129(m,0u).state==Off123||slotMux129(m,0u).state==Done123)initMuxSlot129(m,0u,4u);
                    if(v6En127&&(slotMux129(m,1u).state==Off123||slotMux129(m,1u).state==Done123))initMuxSlot129(m,1u,6u);
                }
            }
        }
    }
    // A new 0x20 was taken: forget the previous dial, keep the counters of this arming.
    void begin124MuxSlot(unsigned mIdx,unsigned fIdx,unsigned sub=0u){
        auto &d=slotMux129(mIdx,fIdx);
        d.used=d.why=d.endMs=d.at=d.startAt=d.ansAt=d.upAt=d.stopAt=d.stopWhy=d.handle=d.zombie=d.wantStop=0;
        for(auto &v:d.res)v=0xffff;
        for(auto &v:d.err)v=0xffff;
        for(auto &v:d.ms)v=0;
        d.sres=d.serr=0xffff;
        d.end=d.vtype=d.vreason=d.status=d.statusMs=d.n2d=d.r2d=d.e2d=d.n2dtl=d.n21=d.sent20=0;
        d.ip=d.ipAt=d.drainAt=d.drainMs=d.netGone=0;
        wipe89(d.ip6,sizeof d.ip6);d.ip6Prefix=0;d.ip6Valid=0;d.mtu=0;d.pendingStop=0;d.cc21Fwd=0;
        d.pcscfCnt129=0;d.muxId129=(uint8_t)(mIdx+1u);d.triedNo3c129=0;d.apnLen129=0;
        d.sub132=(uint8_t)((sub==1u||sub==2u)?sub:wantSub132());
        wipe89(d.apn129,sizeof d.apn129);wipe89(&d.origJob129,sizeof d.origJob129);
        ++reMuxSlot129(mIdx,fIdx).dials;
    }
    void begin124Slot(unsigned idx){begin124MuxSlot(0u,idx);}
    void begin124(){begin124MuxSlot(0u,0u);}
    void note123(unsigned s,unsigned m){
        const unsigned now=dMs(0);
        ccMs123=now;ccSvc123=s;ccMsg123=m;++ccN123;
        if(s!=1||(m!=0xc7&&m!=0x20))return;
        if(!rateAt123||now-rateAt123>=1000){rateAt123=now;rate123=0;}
        if(++rate123>rateMax123){rateMax123=rate123;rateMaxMs123=now;}
    }
    Rec123 *find123(unsigned port){
        if(!cbq_range85(port))return nullptr;
        auto &r=rec123[cbq_slot85(port)];
        return r.port==port?&r:nullptr;
    }
    const Rec123 *find123(unsigned port)const{
        if(!cbq_range85(port))return nullptr;
        const auto &r=rec123[cbq_slot85(port)];
        return r.port==port?&r:nullptr;
    }
    void record123(unsigned port,unsigned m,const uint8_t *p,unsigned n){
        if(!cbq_range85(port))return;
        auto &r=rec123[cbq_slot85(port)];
        if(r.port!=port)r={port,0,0,0};
        if(m==0xaf&&field90(p,n,1,4))r.sub=p[4]||p[5]||p[6]?0xffu:p[3];
        uint32_t l=0;
        if(m==0xa2&&shape90(p,n))if(auto *v=cbq_tlv(p,n,0x11,&l))if(l==1)r.mux=v[0];
        if(m==0x4d&&field90(p,n,1,1))r.fam=p[3];
    }
    // c127: sliding-window 0xC7 throttle (max 8/10s); exceeding returns 94 without tearing down active bearers.
    static bool c7WindowAllow127(Dial123 &d,unsigned now){
        if(!d.c7WinAt||now-d.c7WinAt>=kC7WinMs127){d.c7WinAt=now?now:1u;d.c7WinCnt=0;}
        return d.c7WinCnt<kC7WinMax127;
    }
    static bool apnEqIms129(const uint8_t *v,unsigned l){
        if(!v||l!=3u)return false;
        const uint8_t c0=(v[0]>='A'&&v[0]<='Z')?(uint8_t)(v[0]+32u):v[0];
        const uint8_t c1=(v[1]>='A'&&v[1]<='Z')?(uint8_t)(v[1]+32u):v[1];
        const uint8_t c2=(v[2]>='A'&&v[2]<='Z')?(uint8_t)(v[2]+32u):v[2];
        return c0=='i'&&c1=='m'&&c2=='s';
    }
    static bool parseC7Tlv129(const uint8_t *t,unsigned z,char outApn[65],uint8_t &outApnLen,uint8_t &outPdp,uint16_t &outDdLo,bool allowEmptyApn=false){
        outApnLen=0;outApn[0]=0;outPdp=3u;outDdLo=0;
        if(!t||!shape90(t,z))return false;
        uint32_t l=0;const uint8_t *v=nullptr;
        if(!(v=cbq_tlv(t,z,1u,&l))||l!=2u||v[0]!=0u||v[1]<1u)return false;
        const uint8_t *va=cbq_tlv(t,z,0x14u,&l);
        if(!va||!l){
            if(!allowEmptyApn)return false;
        }else{
            if(l>64u)return false;
            for(unsigned i=0;i<l;++i){
                uint8_t ch=va[i];
                if(ch<=32u||ch>=127u)return false;
                if(ch>='A'&&ch<='Z')ch=(uint8_t)(ch+32u);
                outApn[i]=(char)ch;
            }
            outApn[l]=0;outApnLen=(uint8_t)l;
        }
        if((v=cbq_tlv(t,z,0x11u,&l))){
            if(l!=1u||(*v!=0u&&*v!=2u&&*v!=3u))return false;
            outPdp=*v;
        }
        if(!(v=cbq_tlv(t,z,0xddu,&l))||l!=8u)return false;
        for(unsigned i=2u;i<8u;++i)if(v[i])return false;
        outDdLo=cbq_rd16(v);
        return outDdLo!=0u;
    }
    static void extractC7Auth135(const uint8_t *t,unsigned z,MuxAuth135 &dst){
        wipe89(&dst,sizeof dst);
        if(!t||!shape90(t,z))return;
        uint32_t lu=0,lp=0,la=0;
        const uint8_t *vu=cbq_tlv(t,z,0x1bu,&lu);
        const uint8_t *vp=cbq_tlv(t,z,0x1cu,&lp);
        const uint8_t *va=cbq_tlv(t,z,0x1du,&la);
        if(va&&la==1u&&va[0]<=3u){dst.authPref=va[0];dst.hasAuthPref=1u;}
        if(vu&&lu>=1u&&lu<=sizeof dst.user){memcpy(dst.user,vu,lu);dst.userLen=(uint8_t)lu;}
        if(vp&&lp>=1u&&lp<=sizeof dst.pass){memcpy(dst.pass,vp,lp);dst.passLen=(uint8_t)lp;}
        if(dst.userLen||dst.passLen||(dst.hasAuthPref&&dst.authPref!=0u))dst.valid=1u;
    }
    bool s2SvcOn135()const{
#ifdef PDX_S2SVC_135
        return s2SvcEn135!=0u;
#else
        return false;
#endif
    }
    bool c7Valid129(const uint8_t *p,unsigned n,unsigned port=0u)const{
        if(!imsEn129)return net114(p,n);
        if(n<=13u)return false;
        const auto *rec=port?find123(port):nullptr;
        const bool allowEmpty=s2SvcOn135()&&dsdsEn132&&rec&&rec->sub==2u;
        char apn[65];uint8_t apnLen=0,pdp=3u;uint16_t ddLo=0;
        if(!parseC7Tlv129(p+13u,n-13u,apn,apnLen,pdp,ddLo,allowEmpty))return false;
        if(ddLo==0x0001u||ddLo==0x0400u){
            return !apnLen||!apnBlocked127((const uint8_t *)apn,apnLen);
        }
        if(ddLo==0x0002u||apnEqIms129((const uint8_t *)apn,apnLen))return true;
        return ddLo==0x0004u||ddLo==0x0040u||ddLo==0x0080u;
    }
    // The C7 grant, held grant and Start Network must use the same unit.
    // An explicit WDS binding already selects pdp_ip[mux-1] and the QoS
    // port. Only choose an IMS unit by subscription when no mux was bound.
    unsigned imsUnit135(const Rec123 *r,unsigned fallback)const{
        if(!dsdsEn132||!s2SvcOn135()||!r||r->mux||(r->sub!=1u&&r->sub!=2u))return fallback;
        return r->sub;
    }
    bool foreignMux135(unsigned unit,unsigned sub)const{
        if(!unit||!dsdsEn132||!s2SvcOn135())return false;
        if(unit>=kMaxMux129)return true;
        for(unsigned f=0;f<2u;++f)
            if(slotLiveMux129(unit,f)&&slotMux129(unit,f).sub132!=sub)return true;
        return false;
    }
    unsigned resolveC7Mux129(const Rec123 *r,const char *apn,uint8_t apnLen,uint16_t ddLo)const{
        if(!imsEn129)return 0u;
        const unsigned hint=r&&r->mux>=2u&&r->mux<=kMaxMux129?r->mux-1u:0u;
        if(ddLo==0x0002u||apnEqIms129((const uint8_t *)apn,apnLen))
            return imsUnit135(r,hint?hint:1u);
        return hint;
    }
    static bool apnIsPlaceholder135(const char *apn,uint8_t len){
        if(!apn||!len)return true;
        if(len==4u&&!memcmp(apn,"fake",4u))return true;
        if(len==5u&&!memcmp(apn,"3gnet",5u))return true;
        return false;
    }
    static bool rewriteStart20Sub2_135(Job &dst,const Job &src,const char *apn,uint8_t apnLen,const MuxAuth135 *auth,bool use3c){
        if(apnLen>64u||src.r.len<7u||src.r.len>sizeof src.sdu)return false;
        const uint8_t *in=src.sdu;
        const unsigned inLen=src.r.len;
        if(cbq_rd16(in+5u)!=inLen-7u||!shape90(in+7u,inLen-7u))return false;
        Job tmp={};
        tmp.r=src.r;
        memcpy(tmp.sdu,in,7u);
        unsigned w=7u;
        for(unsigned pos=7u;pos+3u<=inLen;){
            const uint8_t t=in[pos];
            const unsigned l=cbq_rd16(in+pos+1u);
            if(pos+3u+l>inLen)return false;
            // Never leak Slot 1 Profile 1 (0x31 -> 3GNET) onto Slot 2!
            if(t!=0x31u&&t!=0x14u&&t!=0x3cu&&t!=0x16u&&t!=0x17u&&t!=0x18u){
                if(w+3u+l>sizeof tmp.sdu)return false;
                if(w>sizeof tmp.sdu || 3u+l>sizeof tmp.sdu-w)return false;
                memcpy(tmp.sdu+w,in+pos,3u+l);
                w+=3u+l;
            }
            pos+=3u+l;
        }
        if(apn&&apnLen){
            if(w+3u+apnLen>sizeof tmp.sdu)return false;
            tmp.sdu[w++]=0x14u;tmp.sdu[w++]=apnLen;tmp.sdu[w++]=0u;
            if(w>sizeof tmp.sdu || apnLen>sizeof tmp.sdu-w)return false;
                memcpy(tmp.sdu+w,apn,apnLen);w+=apnLen;
            if(use3c){
                if(w+4u>sizeof tmp.sdu)return false;
                tmp.sdu[w++]=0x3cu;tmp.sdu[w++]=1u;tmp.sdu[w++]=0u;tmp.sdu[w++]=1u;
            }
        }
        if(auth&&auth->valid){
            if(auth->hasAuthPref&&auth->authPref){
                if(w+4u>sizeof tmp.sdu)return false;
                tmp.sdu[w++]=0x16u;tmp.sdu[w++]=1u;tmp.sdu[w++]=0u;tmp.sdu[w++]=auth->authPref;
            }
            if(auth->userLen){
                if(w+3u+auth->userLen>sizeof tmp.sdu)return false;
                tmp.sdu[w++]=0x17u;tmp.sdu[w++]=auth->userLen;tmp.sdu[w++]=0u;
                if(w>sizeof tmp.sdu || auth->userLen>sizeof tmp.sdu-w)return false;
                memcpy(tmp.sdu+w,auth->user,auth->userLen);w+=auth->userLen;
            }
            if(auth->passLen){
                if(w+3u+auth->passLen>sizeof tmp.sdu)return false;
                tmp.sdu[w++]=0x18u;tmp.sdu[w++]=auth->passLen;tmp.sdu[w++]=0u;
                if(w>sizeof tmp.sdu || auth->passLen>sizeof tmp.sdu-w)return false;
                memcpy(tmp.sdu+w,auth->pass,auth->passLen);w+=auth->passLen;
            }
        }
        if(w<7u||(w-7u)>0xffffu)return false;
        cbq_wr16(tmp.sdu+5u,w-7u);
        tmp.r.len=w;
        dst=tmp;
        return true;
    }
    // A failed secondary IMS start on mux 2 can silence primary RX on mux 3.
    bool s2ImsAllowedOnMux135(unsigned mIdx,unsigned sub)const{
        return !(sub==2u&&mIdx==1u&&wantSub132()==1u);
    }
    bool allowSubForMux135(unsigned mIdx,unsigned sub,uint16_t ddLo,const char *apn,uint8_t apnLen)const{
        const unsigned ws=wantSub132();
        if(!s2ImsAllowedOnMux135(mIdx,sub)||foreignMux135(mIdx,sub))return false;
        if(sub==ws)return true;
        if(!s2SvcOn135()||!dsdsEn132||!imsEn129||mIdx<1u||(sub!=1u&&sub!=2u))return false;
        return ddLo==0x0002u||apnEqIms129((const uint8_t *)apn,apnLen);
    }
    static bool rewriteStart20Apn129(Job &dst,const Job &src,const char *apn,uint8_t apnLen,bool use3c){
        if(!apn||!apnLen||apnLen>64u||src.r.len<7u||src.r.len>sizeof src.sdu)return false;
        const uint8_t *in=src.sdu;
        const unsigned inLen=src.r.len;
        if(cbq_rd16(in+5u)!=inLen-7u||!shape90(in+7u,inLen-7u))return false;
        Job tmp={};
        tmp.r=src.r;
        memcpy(tmp.sdu,in,7u);
        unsigned w=7u;
        for(unsigned pos=7u;pos+3u<=inLen;){
            const uint8_t t=in[pos];
            const unsigned l=cbq_rd16(in+pos+1u);
            if(pos+3u+l>inLen)return false;
            if(t!=0x31u&&t!=0x14u&&t!=0x3cu){
                if(w+3u+l>sizeof tmp.sdu)return false;
                if(w>sizeof tmp.sdu || 3u+l>sizeof tmp.sdu-w)return false;
                memcpy(tmp.sdu+w,in+pos,3u+l);
                w+=3u+l;
            }
            pos+=3u+l;
        }
        const unsigned need=(3u+apnLen)+(use3c?4u:0u);
        if(w+need>sizeof tmp.sdu||(w+need-7u)>0xffffu)return false;
        tmp.sdu[w++]=0x14u;tmp.sdu[w++]=apnLen;tmp.sdu[w++]=0u;
        if(w>sizeof tmp.sdu || apnLen>sizeof tmp.sdu-w)return false;
                memcpy(tmp.sdu+w,apn,apnLen);w+=apnLen;
        if(use3c){
            tmp.sdu[w++]=0x3cu;tmp.sdu[w++]=1u;tmp.sdu[w++]=0u;tmp.sdu[w++]=1u;
        }
        cbq_wr16(tmp.sdu+5u,w-7u);
        tmp.r.len=w;
        dst=tmp;
        return true;
    }
    // 0xC7 already matched net114() / c7Valid129(). True: answer success. Another 0xC7 of the same client cancels an unused token.
    bool pass123(unsigned port,const uint8_t *p,unsigned n){
        if(!imsEn129){
            const auto *r=find123(port);
            const unsigned idx=(v6En127&&r&&r->fam==6u)?1u:0u;
            auto &d=slot127(idx);
            const auto no=[&](unsigned why){++d.denyC[why];return false;};
            d.tokPort=0;
            if(d.state!=Armed123)return no(d.state==Off123||d.state==Done123?DOff:DBusy);
            if(!reopened123())return no(DReopen);
            uint32_t l=0;auto *v=cbq_tlv(p,n,0xdd,&l);
            if(!v||l!=8||v[0]!=1)return no(DMask);  // UT (0x400) does not spend the bearer
            const unsigned ws=wantSub132();
            if(dsdsEn132&&ddsSwitching132)return no(DBusy);
            if(!r||r->sub!=ws){if(dsdsEn132&&r&&r->sub==2u)++sub2DialErr132.c7Rej;return no(DSub);}
            const unsigned expectFam=idx?6u:4u;
            if(r->fam!=expectFam)return no(DFamily);
            const unsigned now=dMs(0);
            if(!c7WindowAllow127(d,now))return no(DPass);
            ++d.c7WinCnt;++d.passes;d.tokPort=port;d.tokAt=now;
            if(idx==0&&v6En127){
                uint32_t l11=0;const uint8_t *v11=cbq_tlv(p,n,0x11,&l11);
                if(!v11||(l11==1&&*v11==3))dial123v6.pairTokAt=now?now:1u;
            }
            return true;
        }
        const auto *r=find123(port);
        const bool allowEmpty=s2SvcOn135()&&dsdsEn132&&r&&r->sub==2u;
        char apn[65]={};uint8_t apnLen=0,pdp=3u;uint16_t ddLo=0;
        const bool parsed=parseC7Tlv129(p,n,apn,apnLen,pdp,ddLo,allowEmpty);
        const unsigned mIdx=resolveC7Mux129(r,apn,apnLen,ddLo);
        if(mIdx>=kMaxMux129)return false;
        if(mIdx==0u){
            const unsigned idx=(v6En127&&r&&r->fam==6u)?1u:0u;
            auto &d=slotMux129(0u,idx);
            const auto no=[&](unsigned why){++d.denyC[why];return false;};
            d.tokPort=0;
            if(d.state!=Armed123)return no(d.state==Off123||d.state==Done123?DOff:DBusy);
            if(!reopened123())return no(DReopen);
            uint32_t l=0;auto *v=cbq_tlv(p,n,0xdd,&l);
            if(!parsed||!v||l!=8||v[0]!=1||v[1]!=0)return no(DMask);
            const unsigned ws=wantSub132();
            if(dsdsEn132&&ddsSwitching132)return no(DBusy);
            if(!r||r->sub!=ws){if(dsdsEn132&&r&&r->sub==2u)++sub2DialErr132.c7Rej;return no(DSub);}
            const unsigned expectFam=idx?6u:4u;
            if(r->fam!=expectFam)return no(DFamily);
            const unsigned now=dMs(0);
            if(!c7WindowAllow127(d,now))return no(DPass);
            if(apnLen>=sizeof muxApn129[0])return no(DMask);
            memcpy(muxApn129[0],apn,apnLen+1u);muxApnLen129[0]=apnLen;muxDd129[0]=ddLo;
            if(s2SvcOn135()&&r->sub==2u)extractC7Auth135(p,n,muxAuth135[0]);
            else wipe89(&muxAuth135[0],sizeof muxAuth135[0]);
            ++d.c7WinCnt;++d.passes;d.tokPort=port;d.tokAt=now;
            if(idx==0&&v6En127&&(pdp==2u||pdp==3u))dial123v6.pairTokAt=now?now:1u;
            return true;
        }
        unsigned fIdx=0u;
        if(r&&r->fam==6u)fIdx=v6En127?1u:0u;
        else if(r&&r->fam==4u)fIdx=0u;
        else if(pdp==2u)fIdx=v6En127?1u:0u;
        auto &d=slotMux129(mIdx,fIdx);
        const auto no=[&](unsigned why){++d.denyC[why];return false;};
        d.tokPort=0;
        if(d.state!=Armed123)return no(d.state==Off123||d.state==Done123?DOff:DBusy);
        if(!reopened123())return no(DReopen);
        if(!parsed||!ddLo||(ddLo==0x0400u&&(!r||r->mux<2u)))return no(DMask);
        if(dsdsEn132&&ddsSwitching132)return no(DBusy);
        if(!r||!allowSubForMux135(mIdx,r->sub,ddLo,apn,apnLen)){if(dsdsEn132&&r&&r->sub==2u)++sub2DialErr132.c7Rej;return no(DSub);}
        if((r->fam==6u&&!v6En127)||(r->fam==0u&&pdp==2u&&!v6En127))return no(DFamily);
        if(r->fam!=0u&&r->fam!=4u&&r->fam!=6u)return no(DFamily);
        const unsigned now=dMs(0);
        if(!c7WindowAllow127(d,now))return no(DPass);
        memcpy(muxApn129[mIdx],apn,apnLen+1u);muxApnLen129[mIdx]=apnLen;muxDd129[mIdx]=ddLo;
        ++d.c7WinCnt;++d.passes;
        if(r->fam==4u||r->fam==6u){d.tokPort=port;d.tokAt=now;}
        else{d.pairTokAt=now?now:1u;}
        if(fIdx==0u&&v6En127&&(pdp==2u||pdp==3u))slotMux129(mIdx,1u).pairTokAt=now?now:1u;
        return true;
    }
    // 1: answer success, 0: refuse now, 2: held, holds124() answers later.
    int offer124(const cbq_result &r,const uint8_t *p,unsigned n){
        if(!p||n<13||!r.len||!cbq_range85(r.local_port))return 0;
        const auto *rec=find123(r.local_port);
        if(dsdsEn132&&ddsSwitching132)return 0;
        const bool allowEmpty=s2SvcOn135()&&dsdsEn132&&rec&&rec->sub==2u;
        char apn[65]={};uint8_t apnLen=0,pdp=3u;uint16_t ddLo=0;
        const bool parsed=imsEn129?parseC7Tlv129(p+13,n-13,apn,apnLen,pdp,ddLo,allowEmpty):false;
        const unsigned mIdx=imsEn129?resolveC7Mux129(rec,apn,apnLen,ddLo):0u;
        if(dsdsEn132&&rec&&rec->sub!=wantSub132()&&!allowSubForMux135(mIdx,rec->sub,ddLo,apn,apnLen)){
            if(rec->sub==2u)++sub2DialErr132.c7Rej;
            return 0;
        }
        unsigned idx=(v6En127&&rec&&rec->fam==6u)?1u:0u;
        if(imsEn129&&mIdx>=1u&&(!rec||rec->fam==0u)&&pdp==2u&&v6En127)idx=1u;
        auto &d=slotMux129(mIdx,idx);auto &e=re124;
        const bool earlyHold=d.state==Off123&&a126EarlyHold84&&dsdsEn132&&imsEn129&&
            rec&&rec->sub==1u&&wantSub132()==1u&&rec->mux==mIdx+1u&&mIdx<=1u&&
            (rec->fam==4u||(rec->fam==6u&&v6En127))&&live91(r)&&!protectedAuto84();
        if(d.state==Off123&&!earlyHold)return pass123(r.local_port,p+13,n-13);
        const unsigned i=cbq_slot85(r.local_port),now=dMs(0);
        const bool later=earlyHold||d.state==Wait124||d.state==Drain124||d.state==Stop123;
        if(!later&&pass123(r.local_port,p+13,n-13))return 1;
        uint32_t l=0;auto *v=cbq_tlv(p+13,n-13,0xdd,&l);
        const bool maskOk=(!imsEn129||mIdx==0u)?
            (v&&l==8&&v[0]==1&&(!imsEn129||v[1]==0)):
            (parsed&&ddLo!=0u&&!(ddLo==0x0400u&&(!rec||rec->mux<2u)));
        if(earlyHold){
            if(!parsed||!maskOk||apnLen>=sizeof hold124[0].apn129||
               !allowSubForMux135(mIdx,rec->sub,ddLo,apn,apnLen))return 0;
            // parseC7Tlv129 validated the full TLV shape and the first mask.
            unsigned masks=0;
            for(unsigned j=13;j<n;j+=3u+cbq_rd16(p+j+1))if(p[j]==0xdd)++masks;
            if(masks!=1u)return 0;
            for(const auto &q:hold124)if(q.r.len&&q.early124&&q.r.local_port==r.local_port)
                return !memcmp(q.sdu,p+6,sizeof q.sdu)?2:0;
        }
        unsigned due=now+(earlyHold?kEarlyHold124:kHold124);
        if(!later){
            if(!refAt124[i]||now-refAt124[i]>=kHold124){refAt124[i]=now;return 0;}
            due=refAt124[i]+kHold124;
        }
        Hold124 *free=nullptr;
        for(auto &q:hold124)if(!q.r.len){free=&q;break;}
        if(!free){++e.holdFull;return 0;}
        if(apnLen>=sizeof free->apn129)return 0;
        auto &h=*free;
        h={};
        h.r=r;memcpy(h.sdu,p+6,sizeof h.sdu);
        h.mask=maskOk;
        h.early124=earlyHold?1u:0u;
        if(earlyHold)h.earlyFam=rec->fam;
        if(earlyHold||(imsEn129&&mIdx!=0u)){
            h.mIdx129=(uint8_t)mIdx;h.pdp129=pdp;h.ddLo129=ddLo;h.apnLen129=apnLen;
            if(apnLen)memcpy(h.apn129,apn,apnLen+1u);
        }
        h.at=now;h.due=due;
        ++e.held;if(++e.holdNow>e.holdPeak)e.holdPeak=e.holdNow;
        return 2;
    }
    void holds124(){
        auto &e=re124;
        if(!e.holdNow)return;
        const unsigned now=dMs(0);
        const unsigned mc=activeMuxCnt129();
        Hold124 *best[kMaxMux129][2]={};
        for(auto &h:hold124){
            if(!h.r.len)continue;
            if(stopped91||!live91(h.r)){wipe89(&h,sizeof h);--e.holdNow;++e.holdGone;continue;}
            if(h.early124){
                const auto *r=find123(h.r.local_port);
                if(now-h.at>=kEarlyHold124||!a126EarlyHold84||protectedAuto84()||
                   !dsdsEn132||!imsEn129||wantSub132()!=1u||!r||r->sub!=1u||
                   r->mux!=h.mIdx129+1u||r->fam!=h.earlyFam||
                   (r->fam==6u&&!v6En127)){
                    ++e.holdRefuse;++hold123;
                    emit(h.r.channel,cbq_private_answer(h.sdu,1,h.r.cid,CBQ_ERR_NOT_SUPPORTED,nullptr,0,out,sizeof out));
                    wipe89(&h,sizeof h);--e.holdNow;continue;
                }
            }
            if(!h.mask)continue;
            const auto *q=find123(h.r.local_port);
            const unsigned mIdx=imsEn129?h.mIdx129:0u;
            if(!q||!allowSubForMux135(mIdx,q->sub,h.ddLo129,h.apn129,h.apnLen129))continue;
            if(mIdx>=mc)continue;
            if(mIdx&&resolveC7Mux129(q,h.apn129,h.apnLen129,h.ddLo129)!=mIdx)continue;
            int idx=-1;
            if(q->fam==4u)idx=0;
            else if(v6En127&&q->fam==6u)idx=1;
            else if(imsEn129&&mIdx>=1u&&q->fam==0u)idx=(h.pdp129==2u)?(v6En127?1:-1):0;
            if(idx<0)continue;
            if(best[mIdx][idx]&&best[mIdx][idx]->at-h.at>=0x80000000u)continue;
            if(!best[mIdx][idx]||h.at!=best[mIdx][idx]->at)best[mIdx][idx]=&h;
        }
        for(unsigned mIdx=0;mIdx<mc;++mIdx){
            for(unsigned idx=0;idx<(v6En127?2u:1u);++idx){
                auto &d=slotMux129(mIdx,idx);
                Hold124 *bh=best[mIdx][idx];
                if(bh&&d.state==Armed123&&reopened123()&&c7WindowAllow127(d,now)&&(!d.tokPort||now-d.tokAt>500)){
                    const auto *q=find123(bh->r.local_port);
                    if(imsEn129&&bh->apnLen129){
                        memcpy(muxApn129[mIdx],bh->apn129,bh->apnLen129+1u);
                        muxApnLen129[mIdx]=bh->apnLen129;muxDd129[mIdx]=bh->ddLo129;
                    }
                    ++d.c7WinCnt;++d.passes;++e.holdPass;
                    if(imsEn129&&mIdx>=1u&&q&&q->fam==0u){
                        d.pairTokAt=now?now:1u;
                    }else{
                        d.tokPort=bh->r.local_port;d.tokAt=now;
                    }
                    if(idx==0&&v6En127&&(!imsEn129||bh->pdp129==2u||bh->pdp129==3u))
                        slotMux129(mIdx,1u).pairTokAt=now?now:1u;
                    ++ok114;ok114t[1]=now;if(!ok114t[0])ok114t[0]=now;
                    emit(bh->r.channel,cbq_private_answer(bh->sdu,1,bh->r.cid,0,nullptr,0,out,sizeof out));
                    wipe89(bh,sizeof *bh);--e.holdNow;
                }
            }
        }
        for(auto &h:hold124){
            if(!h.r.len)continue;
            if(now-h.due>=0x80000000u)continue;
            ++e.holdRefuse;++hold123;refAt124[cbq_slot85(h.r.local_port)]=now;
            emit(h.r.channel,cbq_private_answer(h.sdu,1,h.r.cid,CBQ_ERR_NOT_SUPPORTED,nullptr,0,out,sizeof out));
            wipe89(&h,sizeof h);--e.holdNow;
        }
    }
    // Longest the worker may sleep, ms. 0: no deadline of ours.
    unsigned due124()const{
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m)
            if(slotMux129(m,0u).state==Drain124||slotMux129(m,1u).state==Drain124)return 5;
        if(re124.holdNow)return 50;
        if(live123()){
            const unsigned nowD=dMs(0);
            unsigned bestLive=250u;
            for(unsigned m=1u;m<mc;++m){
                const auto &dm=dadMux129[m-1u];
                if(dm.timerLeft&&slotMux129(m,1u).state==Live123){
                    const unsigned rem=dm.timerAt-nowD;
                    const unsigned c=(rem>=0x80000000u)?5u:(rem<bestLive?(rem?rem:5u):bestLive);
                    if(c<bestLive)bestLive=c;
                }
            }
            return bestLive;
        }
        unsigned best=0;
        for(unsigned m=0;m<mc;++m){
            for(unsigned idx=0;idx<2;++idx){
                const auto &d=slotMux129(m,idx);const auto &e=reMuxSlot129(m,idx);
                if(d.state!=Wait124)continue;
                const unsigned w=e.nextAt-dMs(0);
                const unsigned c=!w||w>250?250:w;
                if(!best||c<best)best=c;
            }
        }
        return best;
    }
    void unpass123(unsigned port){
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            if(slotMux129(m,0u).tokPort==port)slotMux129(m,0u).tokPort=0;
            if(slotMux129(m,1u).tokPort==port)slotMux129(m,1u).tokPort=0;
        }
    }
    bool post123MuxSlot(unsigned mIdx,unsigned fIdx,unsigned m,unsigned txn,const uint8_t *t,unsigned n){
        if(stopped91)return false;
        auto &d=slotMux129(mIdx,fIdx);
        if(!cbq_range85(d.port))return false;
        const unsigned i=cbq_slot85(d.port);const auto &c=b.client[i];
        auto *srv=cbq_server_find(&b,1);
        if(!srv||count>=256||!c.used||c.service!=1||cbq_port85(&b,i)!=d.port)return false;
        auto &j=jobs[(head+count)%256];auto *q=j.sdu;
        if(n+7>sizeof j.sdu)return false;
        j.r={CBQ_TO_MODEM,n+7,srv->node,srv->port,d.port,c.channel,(uint8_t)1,c.cid};
        q[0]=0;cbq_wr16(q+1,txn);cbq_wr16(q+3,m);cbq_wr16(q+5,n);memcpy(q+7,t,n);
        ++count;d.at=dMs(0);return true;
    }
    bool post123Slot(unsigned idx,unsigned m,unsigned txn,const uint8_t *t,unsigned n){
        return post123MuxSlot(0u,idx,m,txn,t,n);
    }
    bool bind123MuxSlot(unsigned mIdx,unsigned fIdx,unsigned state){
        const uint8_t bindSub=(dsdsEn132&&slotMux129(mIdx,fIdx).sub132==2u)?2u:1u;
        const uint8_t af[]={1,4,0,bindSub,0,0,0};
        const uint8_t mux[]={0x10,8,0,4,0,0,0,1,0,0,0,0x11,1,0,(uint8_t)(mIdx+1u)};
        const uint8_t fam[]={1,1,0,(uint8_t)(fIdx?6u:4u)};
        slotMux129(mIdx,fIdx).state=state;
        const unsigned base=txn124MuxSlot(mIdx,fIdx);
        const bool ok=state==Sub123?post123MuxSlot(mIdx,fIdx,0xaf,base,af,sizeof af):
                      state==Mux123?post123MuxSlot(mIdx,fIdx,0xa2,base+1,mux,sizeof mux):
                                    post123MuxSlot(mIdx,fIdx,0x4d,base+2,fam,sizeof fam);
#ifdef PDX_S2SVC_135
        if(ok&&s2SvcEn135&&bindSub==2u&&state==Sub123)++s2Svc135.s2WdsBind;
#endif
        return ok;
    }
    bool bind123Slot(unsigned idx,unsigned state){return bind123MuxSlot(0u,idx,state);}
    // dirty: the modem may still hold the bearer. Defer retry, while host/halt still require explicit rearm.
    void finish123MuxSlot(unsigned mIdx,unsigned fIdx,unsigned why,bool dirty=false){
        auto &d=slotMux129(mIdx,fIdx);auto &e=reMuxSlot129(mIdx,fIdx);
        if(d.state==Off123||d.state==Done123)return;
        const bool dialled=slotLiveMux129(mIdx,fIdx);
        const unsigned now=dMs(0);
        if(dialled){
            const auto since=[&](unsigned a,unsigned b){return a&&b?b-a+1:0u;};
            e.hist[e.ends++%8]={d.startAt,since(d.startAt,d.ansAt),since(d.upAt,d.ipAt),d.upAt?now-d.upAt+1:0u,d.drainMs,d.ms[3],now,why,d.sres,d.serr,d.end};
        }
        d.state=Done123;d.why=why;d.endMs=now;d.tokPort=0;d.ip=0;d.mtu=0;d.pendingStop=0;d.cc21Fwd=0;
        d.pcscfCnt129=0;d.triedNo3c129=0;d.apnLen129=0;wipe89(d.apn129,sizeof d.apn129);
        wipe89(d.ip6,sizeof d.ip6);d.ip6Prefix=0;d.ip6Valid=0;
        if(fIdx==1u){
            if(mIdx==0u){
                wipe89(dadCache127,sizeof dadCache127);
                dadCacheCnt127=dadCacheNext127=dadReplayPend127=0;
            }else if(mIdx<kMaxMux129){
                auto &dm=dadMux129[mIdx-1u];
                wipe89(dm.cache,sizeof dm.cache);
                wipe89(dm.postCache,sizeof dm.postCache);
                dm.cnt=dm.next=dm.pend=dm.postCnt=dm.timerLeft=dm.timerAt=0;
            }
        }
        wipe89(&d.job,sizeof d.job);
        wipe89(&d.origJob129,sizeof d.origJob129);
        if(d.zombie){
            d.zombie=0;
            const unsigned i=cbq_slot85(d.port);
            if(b.client[i].used&&b.client[i].channel==CBQ_INTERNAL&&cbq_port85(&b,i)==d.port)cbq_client_free(&b,i);
        }
        if(!e.on)return;
        dirty|=why==ENoAnswer||why==EFault;
        if(dirty)++e.locked;
        if(stopped91||why==EDisarm||why==EHost||why==EHalt||why==EHalted){e.on=0;return;}
        if(dirty){
            if(e.recoveries>=3u){e.on=0;return;}
            e.gap=60000u<<e.recoveries++;
            e.nextAt=now+e.gap;d.state=Wait124;return;
        }
        e.recoveries=0;
        // c127/c132: intentional CC stop, Airplane Mode LPM, or safe runtime DDS switch never increments fails or enters Wait124.
        if(why==ECc||why==ELpm||why==EDds132){
            if(why==EDds132&&dialled&&!d.netGone&&cbq_range85(d.port)){
                const unsigned ci=cbq_slot85(d.port);const auto &c=b.client[ci];
                if(c.used&&c.service==1&&c.channel<2&&cbq_port85(&b,ci)==d.port){
                    const uint8_t tlvs22[11]={0x01u,2u,0u,1u,0u,0x10u,2u,0u,2u,0u,0u};
                    const unsigned flen=cbq_private_indication(0x0022u,1u,c.cid,tlvs22,10u,out,sizeof out);
                    if(flen){emit(c.channel,flen);wipe89(out,flen);}
                }
            }
            e.fails=0;e.gap=0;e.nextAt=0;d.passes=0;d.tokPort=0;
            d.state=(why==EDds132&&ddsSwitching132)?Done123:Armed123;
            return;
        }
        if(dsdsEn132&&d.sub132==2u){
            if(why==EBind||why==EBindTO)++sub2DialErr132.bindErr;
            else if(why==EReject||why==ENoAnswer){
                ++sub2DialErr132.s20Err;
                sub2DialErr132.lastEnd=d.end;sub2DialErr132.lastVtype=d.vtype;sub2DialErr132.lastVreason=d.vreason;
            }
        }
        if(d.upAt&&(d.drainAt?d.drainAt:now)-d.upAt>=60000)e.fails=0;else if(e.fails<99)++e.fails;
        e.gap=gap124(e.fails);e.nextAt=now+e.gap;d.state=Wait124;
    }
    void finish123Slot(unsigned idx,unsigned why,bool dirty=false){finish123MuxSlot(0u,idx,why,dirty);}
    void finish123(unsigned why,bool dirty=false){
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            finish123MuxSlot(m,0u,why,dirty);
            finish123MuxSlot(m,1u,why,dirty);
        }
    }
    // The held 0x20 never left: answer it as the bridge always did.
    void refuse123MuxSlot(unsigned mIdx,unsigned fIdx,unsigned why){
        auto &d=slotMux129(mIdx,fIdx);
        const Job &src=d.origJob129.r.len?d.origJob129:d.job;
        if(src.r.len&&live91(src.r)){
            emit(src.r.channel,cbq_private_answer(src.sdu,1,src.r.cid,CBQ_ERR_NOT_SUPPORTED,nullptr,0,out,sizeof out));
            if(auto *e=find100(d.port,d.txn))e->state=0;
        }
        finish123MuxSlot(mIdx,fIdx,why);
    }
    void refuse123Slot(unsigned idx,unsigned why){refuse123MuxSlot(0u,idx,why);}
    // Live -> Drain124. The worker stops pdp_ip{mIdx} (or pauses this family), waits for channel 11, then calls drained124MuxSlot().
    void stop123MuxSlot(unsigned mIdx,unsigned fIdx,unsigned why){
        auto &d=slotMux129(mIdx,fIdx);
        if(d.state!=Live123)return;
        d.state=Drain124;d.stopWhy=why;d.drainAt=dMs(0);
    }
    void stop123Slot(unsigned idx,unsigned why){stop123MuxSlot(0u,idx,why);}
    void drained124MuxSlot(unsigned mIdx,unsigned fIdx,bool clean){
        auto &d=slotMux129(mIdx,fIdx);auto &e=reMuxSlot129(mIdx,fIdx);
        if(d.state!=Drain124)return;
        if(stopped91){finish123MuxSlot(mIdx,fIdx,EHalt,true);return;}
        const unsigned now=dMs(0);
        d.drainMs=now-d.drainAt+1;
        if(!clean&&e.on){++e.locked;} // Still send STOP. Its acknowledgement determines whether to retry.
        if(d.stopWhy==ENetwork||(d.netGone&&d.stopWhy!=ECc)){finish123MuxSlot(mIdx,fIdx,d.stopWhy);return;}
        d.state=Stop123;d.stopAt=now;
        if(d.stopWhy==ECc&&d.cc21Fwd){
            if(live91(d.job.r)&&count<256){
                jobs[(head+count++)%256]=d.job;d.at=now;wipe89(&d.job,sizeof d.job);return;
            }
            d.stopWhy=EGone;d.cc21Fwd=0;wipe89(&d.job,sizeof d.job);
        }
        wipe89(&d.job,sizeof d.job);
        uint8_t t[]={1,4,0,(uint8_t)d.handle,(uint8_t)(d.handle>>8),(uint8_t)(d.handle>>16),(uint8_t)(d.handle>>24)};
        if(!post123MuxSlot(mIdx,fIdx,0x21,txn124MuxSlot(mIdx,fIdx)+3,t,sizeof t))finish123MuxSlot(mIdx,fIdx,ESend,true);
    }
    void drained124Slot(unsigned idx,bool clean){drained124MuxSlot(0u,idx,clean);}
    void drained124(bool clean){
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            if(slotMux129(m,0u).state==Drain124)drained124MuxSlot(m,0u,clean);
            if(slotMux129(m,1u).state==Drain124)drained124MuxSlot(m,1u,clean);
        }
    }
    // "MODEM cc drop": end active bearers the way the network would; CC may dial again.
    unsigned drop124(){
        unsigned acted=0;
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            for(unsigned idx=0;idx<2;++idx){
                if(slotMux129(m,idx).state==Live123){stop123MuxSlot(m,idx,EDrop);acted=1;}
            }
        }
        return acted?0u:1u;
    }
    // The data plane is dead (netAbort): nothing can be carried until a reboot.
    void fault124(){
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            for(unsigned idx=0;idx<2;++idx){
                auto &d=slotMux129(m,idx);auto &e=reMuxSlot129(m,idx);
                if(d.state==Armed123||d.state==Wait124)finish123MuxSlot(m,idx,EFault);
                else if(d.state>=Sub123&&d.state<=Gate123)refuse123MuxSlot(m,idx,EFault);
                else if(d.state==Start123)d.wantStop=EFault;
                else if(d.state==Live123)stop123MuxSlot(m,idx,EFault);
                if(e.on&&slotLiveMux129(m,idx)){e.on=0;++e.locked;}
            }
        }
    }
    void disarm123MuxSlot(unsigned mIdx,unsigned fIdx){
        auto &d=slotMux129(mIdx,fIdx);
        reMuxSlot129(mIdx,fIdx).on=0;
        if(d.state==Armed123||d.state==Wait124)finish123MuxSlot(mIdx,fIdx,EDisarm);
        else if(d.state>=Sub123&&d.state<=Gate123)refuse123MuxSlot(mIdx,fIdx,EDisarm);
        else if(d.state==Start123)d.wantStop=EHost;
        else if(d.state==Live123)stop123MuxSlot(mIdx,fIdx,EHost);
    }
    void disarm123Slot(unsigned idx){disarm123MuxSlot(0u,idx);}
    void disarm123(){
        autoArm86=rearm86=0;
        for(unsigned m=0;m<kMaxMux129;++m){
            disarm123MuxSlot(m,0u);
            disarm123MuxSlot(m,1u);
        }
    }
    // c127 Package A-1 (G4): DMS 0x002E Operating Mode hook (1=LPM, 0=ONLINE).
    void onDmsOpMode127(unsigned mode){
        const unsigned mc=activeMuxCnt129();
        if(mode==1u){
            lpmActive127=1;
            ++dmsLpmCnt127;
            u125.lpmSeen=1;
#ifdef PDX_S2STAB_136B
            if(s2StabEn136b){
                if(s2RoamEn134)s2Roam134.sawOffMode=1u;
                auto &st=s2Stab136b;
                st.noSrvSinceMs=0u;st.fullSinceMs=0u;st.ltePending=0u;st.rejBouncePending=0u;
                st.s1SawOffMode=1u;st.s1NoSrvSinceMs=0u;st.s1FullSinceMs=0u;st.s1Step=0u;
            }
#endif
            u125.regActive=0;
            if(u125.stage!=U125Idle)u125.stage=U125Idle;
            for(unsigned m=0;m<mc;++m){
                for(unsigned idx=0;idx<2;++idx){
                    auto &d=slotMux129(m,idx);auto &e=reMuxSlot129(m,idx);
                    e.fails=0;e.gap=0;e.nextAt=0;
                    if(d.state==Wait124){d.passes=0;d.tokPort=0;d.state=Armed123;}
                    else if(d.state>=Sub123&&d.state<=Gate123)refuse123MuxSlot(m,idx,ELpm);
                    else if(d.state==Start123){d.wantStop=ELpm;d.pendingStop=1;}
                    else if(d.state==Live123)stop123MuxSlot(m,idx,ELpm);
                }
            }
        }else if(mode==0u){
            lpmActive127=0;
            ++dmsOnlineCnt127;
            __atomic_store_n(&pdpBlocked127,0u,__ATOMIC_RELEASE);
#ifdef PDX_S2STAB_136B
            if(s2StabEn136b){
                auto &st=s2Stab136b;
                st.healCount=0u;st.rejStreak=0u;st.rejPostLteStreak=0u;st.lastBounceMs=0u;
                st.s1GuardUsed=0u;st.s1LastGuardMs=0u;st.s1NoSrvSinceMs=0u;
                if(s2RoamEn134&&s2Roam134.lteOnly!=0u)s2Roam134.needInit=1u;
            }
#endif
            for(unsigned m=0;m<mc;++m){
                for(unsigned idx=0;idx<2;++idx){
                    auto &d=slotMux129(m,idx);auto &e=reMuxSlot129(m,idx);
                    e.fails=0;e.gap=0;e.nextAt=0;
                    if(d.state==Wait124){d.passes=0;d.tokPort=0;d.state=Armed123;}
                }
            }
        }
    }
    // c132 D1-3: Safe runtime DDS switch (1 <-> 2) bearer quiesce + zero-backoff re-arm.
    void beginDdsSwitch132(){
        ddsSwitching132=1u;
        if(s2SvcOn135()){
            wipe89(muxApn129,sizeof muxApn129);
            wipe89(muxApnLen129,sizeof muxApnLen129);
            wipe89(muxDd129,sizeof muxDd129);
            wipe89(muxAuth135,sizeof muxAuth135);
            for(auto &h:hold124){
                if(!h.r.len)continue;
                emit(h.r.channel,cbq_private_answer(h.sdu,1,h.r.cid,CBQ_ERR_NOT_SUPPORTED,nullptr,0,out,sizeof out));
                wipe89(&h,sizeof h);
                if(re124.holdNow)--re124.holdNow;
            }
        }
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            for(unsigned idx=0;idx<2;++idx){
                auto &d=slotMux129(m,idx);auto &e=reMuxSlot129(m,idx);
                e.fails=0;e.gap=0;e.nextAt=0;
                if(d.state==Wait124||d.state==Armed123){d.passes=0;d.tokPort=0;d.pairTokAt=0;d.state=Done123;}
                else if(d.state>=Sub123&&d.state<=Gate123)refuse123MuxSlot(m,idx,EDds132);
                else if(d.state==Start123){d.wantStop=EDds132;d.pendingStop=1;}
                else if(d.state==Live123)stop123MuxSlot(m,idx,EDds132);
            }
        }
    }
    void finishDdsSwitch132(unsigned curDds){
        if(curDds==1u||curDds==2u)activeDds132=curDds;
        ddsSwitching132=0u;
        if(s2SvcOn135()){
            wipe89(muxApn129,sizeof muxApn129);
            wipe89(muxApnLen129,sizeof muxApnLen129);
            wipe89(muxDd129,sizeof muxDd129);
            wipe89(muxAuth135,sizeof muxAuth135);
        }
        const unsigned mc=activeMuxCnt129();
        const unsigned ws=wantSub132();
        for(unsigned m=0;m<mc;++m){
            for(unsigned idx=0;idx<(v6En127?2u:1u);++idx){
                auto &d=slotMux129(m,idx);
                auto &e=reMuxSub132(ws,m,idx);
                d.sub132=(uint8_t)ws;
                e.on=1u;e.fails=0;e.gap=0;e.nextAt=0;
                if(d.state==Done123||d.state==Wait124||d.state==Off123){
                    d.passes=0;d.tokPort=0;d.pairTokAt=0;d.state=Armed123;
                }
            }
        }
    }
    // After a CTL Sync / ReleaseClientId freed CC's client: keep the port for the bridge until the bearer is stopped.
    void gone123(){
        const unsigned mc=activeMuxCnt129();
        for(unsigned m=0;m<mc;++m){
            for(unsigned idx=0;idx<2;++idx){
                auto &d=slotMux129(m,idx);
                if(!slotLiveMux129(m,idx)||!cbq_range85(d.port))continue;
                const unsigned i=cbq_slot85(d.port);auto &c=b.client[i];
                if(cbq_port85(&b,i)!=d.port||c.used)continue;
                if(d.state<Start123){finish123MuxSlot(m,idx,ERelease);continue;}
                c.used=1;c.release_pending=0;c.channel=CBQ_INTERNAL;d.zombie=1;
                if(d.state==Start123)d.wantStop=EGone;
                else if(d.state==Drain124){if(d.stopWhy==ECc){d.stopWhy=EGone;d.cc21Fwd=0;wipe89(&d.job,sizeof d.job);}}
                else stop123MuxSlot(m,idx,EGone);
            }
        }
    }
    // c127/c129: Per-mux isolated Proxy-DAD IND 0x5561 synthesis & early-arrival cache replay (called strictly under lk73).
    void dadCacheRecordMux129(unsigned mIdx,const uint8_t addr[16],uint8_t pfx){
        if(mIdx==0u){
            for(unsigned i=0;i<dadCacheCnt127&&i<kDadCacheMax127;++i){
                if(!memcmp(dadCache127[i].addr,addr,16u)){dadCache127[i].prefix=pfx;return;}
            }
            const unsigned slot=dadCacheCnt127<kDadCacheMax127?dadCacheCnt127++:(dadCacheNext127%kDadCacheMax127);
            memcpy(dadCache127[slot].addr,addr,16u);
            dadCache127[slot].prefix=pfx;
            dadCacheNext127=(slot+1u)%kDadCacheMax127;
            return;
        }
        if(mIdx>=kMaxMux129)return;
        auto &dm=dadMux129[mIdx-1u];
        for(unsigned i=0;i<dm.cnt&&i<kDadCacheMax127;++i){
            if(!memcmp(dm.cache[i].addr,addr,16u)){dm.cache[i].prefix=pfx;return;}
        }
        const unsigned slot=dm.cnt<kDadCacheMax127?dm.cnt++:(dm.next%kDadCacheMax127);
        memcpy(dm.cache[slot].addr,addr,16u);
        dm.cache[slot].prefix=pfx;
        dm.next=(slot+1u)%kDadCacheMax127;
    }
    void dadCacheRecord127(const uint8_t addr[16],uint8_t pfx){dadCacheRecordMux129(0u,addr,pfx);}
    void dadPostRecordMux129(unsigned mIdx,const uint8_t addr[16],uint8_t pfx){
        if(mIdx<1u||mIdx>=kMaxMux129)return;
        auto &dm=dadMux129[mIdx-1u];
        for(unsigned i=0;i<dm.postCnt&&i<kDadCacheMax127;++i){
            if(!memcmp(dm.postCache[i].addr,addr,16u)){dm.postCache[i].prefix=pfx;return;}
        }
        const unsigned slot=dm.postCnt<kDadCacheMax127?dm.postCnt++:(dm.postCnt%kDadCacheMax127);
        memcpy(dm.postCache[slot].addr,addr,16u);
        dm.postCache[slot].prefix=pfx;
    }
    bool emitDad5561Mux129(unsigned mIdx,const uint8_t addr[16],uint8_t pfx,bool timerSafety=false){
        if(mIdx>=activeMuxCnt129())return false;
        auto &d=slotMux129(mIdx,1u);
        if(!v6En127||stopped91||d.state!=Live123||d.zombie||!cbq_range85(d.port))return false;
        const unsigned i=cbq_slot85(d.port);const auto &c=b.client[i];
        if(!c.used||c.service!=1||c.channel>=2||cbq_port85(&b,i)!=d.port)return false;
        uint8_t tlv[20];
        tlv[0]=0x01u;tlv[1]=17u;tlv[2]=0u;
        memcpy(tlv+3,addr,16u);
        tlv[19]=pfx?pfx:64u;
        const unsigned flen=cbq_private_indication(0x5561u,1u,c.cid,tlv,sizeof tlv,out,sizeof out);
        if(!flen)return false;
        emit(c.channel,flen);
        wipe89(out,flen);
        if(mIdx==0u)++dad5561Sent127;
        else if(timerSafety)++dadMux129[mIdx-1u].timerReplayed;
        else{
            ++dadMux129[mIdx-1u].sent;
            dadPostRecordMux129(mIdx,addr,tlv[19]);
            dadMux129[mIdx-1u].timerLeft=2u;
            dadMux129[mIdx-1u].timerAt=dMs(0)+250u;
        }
        return true;
    }
    bool emitDad5561_127(const uint8_t addr[16],uint8_t pfx){return emitDad5561Mux129(0u,addr,pfx);}
    bool notifyDadMux129(uint8_t muxId,const uint8_t addr[16],uint8_t pfx){
        if(muxId<1u||muxId>activeMuxCnt129())return false;
        const unsigned mIdx=(unsigned)(muxId-1u);
        if(!v6En127||stopped91||!isGlobalUnicast6_127(addr))return false;
        const auto &d6=slotMux129(mIdx,1u);
        const uint8_t rawP=(pfx>=1u&&pfx<=128u)?pfx:(d6.ip6Prefix?d6.ip6Prefix:64u);
        const uint8_t usePfx=(mIdx>=1u&&rawP>64u)?64u:rawP;
        if(emitDad5561Mux129(mIdx,addr,usePfx))return true;
        dadCacheRecordMux129(mIdx,addr,usePfx);
        if(mIdx==0u)++dad5561Cached127;
        else ++dadMux129[mIdx-1u].cached;
        return false;
    }
    bool notifyDad127(const uint8_t addr[16],uint8_t pfx){return notifyDadMux129(1u,addr,pfx);}
    void flushDadReplay127(){
        if(dadReplayPend127){
            dadReplayPend127=0;
            if(dadCacheCnt127&&dial123v6.state==Live123&&!dial123v6.zombie){
                for(unsigned i=0;i<dadCacheCnt127&&i<kDadCacheMax127;++i){
                    if(emitDad5561Mux129(0u,dadCache127[i].addr,dadCache127[i].prefix))++dad5561Replayed127;
                }
                wipe89(dadCache127,sizeof dadCache127);
                dadCacheCnt127=dadCacheNext127=0;
            }
        }
        const unsigned mc=activeMuxCnt129();
        for(unsigned mIdx=1u;mIdx<mc;++mIdx){
            auto &dm=dadMux129[mIdx-1u];
            if(!dm.pend)continue;
            dm.pend=0;
            const auto &d6=slotMux129(mIdx,1u);
            if(!dm.cnt||d6.state!=Live123||d6.zombie)continue;
            for(unsigned i=0;i<dm.cnt&&i<kDadCacheMax127;++i){
                if(emitDad5561Mux129(mIdx,dm.cache[i].addr,dm.cache[i].prefix))++dm.replayed;
            }
            wipe89(dm.cache,sizeof dm.cache);
            dm.cnt=dm.next=0;
        }
    }
    void emitOneSyn22_129(Syn22_127 &slot){
        if(!slot.valid)return;
        const Syn22_127 s=slot;
        slot={};
        uint8_t tlvs[32];unsigned tlen=0;
        tlvs[tlen++]=0x01;tlvs[tlen++]=2;tlvs[tlen++]=0;tlvs[tlen++]=1;tlvs[tlen++]=0;
        if(s.hasCer){tlvs[tlen++]=0x10;tlvs[tlen++]=2;tlvs[tlen++]=0;tlvs[tlen++]=s.cer[0];tlvs[tlen++]=s.cer[1];}
        tlvs[tlen++]=0x11;tlvs[tlen++]=4;tlvs[tlen++]=0;memcpy(tlvs+tlen,s.vcer,4);tlen+=4;
        if(s.fam==4u||s.fam==6u){tlvs[tlen++]=0x12;tlvs[tlen++]=1;tlvs[tlen++]=0;tlvs[tlen++]=s.fam;}
        const unsigned flen=cbq_private_indication(0x0022u,1u,s.cid,tlvs,tlen,out,sizeof out);
        if(flen){emit(s.ch,flen);wipe89(out,flen);}
    }
    void flushSyn22_127(){
        emitOneSyn22_129(syn22Pend127);
        const unsigned mc=activeMuxCnt129();
        for(unsigned mIdx=1u;mIdx<mc;++mIdx)emitOneSyn22_129(syn22Mux129[mIdx-1u]);
    }
    // CC -> modem, WDS only. True: taken. False: the normal refusal follows.
    bool host123(unsigned ch,const uint8_t *p,unsigned n,unsigned m,const cbq_result &r){
        if(stopped91)return true;
        const uint8_t *t=p+13;const unsigned z=n-13;
        if(m==0xaf||m==0xa2||m==0x4d){record123(r.local_port,m,t,z);return false;}
        const unsigned mc=activeMuxCnt129();
        if(m==0x2d){
            for(unsigned mIdx=0;mIdx<mc;++mIdx){
                for(unsigned idx=0;idx<2;++idx){
                    auto &d=slotMux129(mIdx,idx);
                    if(d.state==Live123&&r.local_port==d.port&&!d.zombie&&count<256&&shape90(t,z)&&r.len<=sizeof jobs[0].sdu){
                        auto &j=jobs[(head+count)%256];j.r=r;memcpy(j.sdu,p+6,r.len);++count;++d.n2d;log100(ch,p,r,1);return true;
                    }
                }
            }
            return false;
        }
        if(m==0x21){
            uint32_t l=0;auto *v=shape90(t,z)?cbq_tlv(t,z,1,&l):nullptr;
            const unsigned h=v&&l==4?cbq_rd16(v)|(unsigned)cbq_rd16(v+2)<<16:0u;
            for(unsigned mIdx=0;mIdx<mc;++mIdx){
                for(unsigned idx=0;idx<2;++idx){
                    auto &d=slotMux129(mIdx,idx);
                    if(r.local_port!=d.port||d.zombie)continue;
                    if(d.state==Live123){
                        if(!h||h!=d.handle||count>=256||r.len>sizeof d.job.sdu)return false;
                        d.job.r=r;memcpy(d.job.sdu,p+6,r.len);++d.n21;d.cc21Fwd=1;
                        stop123MuxSlot(mIdx,idx,ECc);d.txn=cbq_rd16(p+7);log100(ch,p,r,1);return true;
                    }
                    // c127 Package A-1 (G3): accept WDS 0x21 in-flight during Start123 or Sub123..Gate123 to prevent orphan bearers.
                    if(d.state==Start123){
                        d.pendingStop=1;d.wantStop=ECc;++d.n21;d.cc21Fwd=0;
                        emit(ch,cbq_private_answer(p+6,1,r.cid,0,nullptr,0,out,sizeof out));
                        log100(ch,p,r,2);return true;
                    }
                    if(d.state>=Sub123&&d.state<=Gate123){
                        ++d.n21;d.cc21Fwd=0;
                        emit(ch,cbq_private_answer(p+6,1,r.cid,0,nullptr,0,out,sizeof out));
                        refuse123MuxSlot(mIdx,idx,ECc);
                        log100(ch,p,r,2);return true;
                    }
                }
            }
            return false;
        }
        if(m!=0x20)return false;
        const auto *q=find123(r.local_port);
        if(dsdsEn132&&ddsSwitching132)return false;
        uint32_t l19=0;const uint8_t *v19=shape90(t,z)?cbq_tlv(t,z,0x19,&l19):nullptr;
        const unsigned famHint=(q&&q->fam)?q->fam:(v6En127&&v19&&l19==1&&(v19[0]==4u||v19[0]==6u)?(unsigned)v19[0]:0u);
        const unsigned idx=(v6En127&&famHint==6u)?1u:0u;
        uint32_t l=0;const uint8_t *v=shape90(t,z)?cbq_tlv(t,z,0x3e,&l):nullptr;
        unsigned lo=0,hi=0;
        if(v&&l==8){
            lo=cbq_rd16(v)|(unsigned)cbq_rd16(v+2)<<16;hi=cbq_rd16(v+4)|(unsigned)cbq_rd16(v+6)<<16;
        }
        unsigned mIdx=0u;
        if(imsEn129){
            if(q&&q->mux>=2u&&q->mux<=kMaxMux129)mIdx=q->mux-1u;
            if((lo&2u)&&(!q||!q->mux||mIdx))mIdx=imsUnit135(q,mIdx?mIdx:1u);
            if(q&&foreignMux135(mIdx,q->sub))return false;
        }
        const bool s2ImsReqC4=s2SvcOn135()&&dsdsEn132&&q&&q->sub==2u&&(lo&2u);
        if(s2ImsReqC4)++imsReqC4;
        if(dsdsEn132&&q&&q->sub!=wantSub132()&&!(s2ImsAllowedOnMux135(mIdx,q->sub)&&s2SvcOn135()&&imsEn129&&mIdx>=1u&&(q->sub==1u||q->sub==2u)&&(lo&2u)!=0u)){
            if(s2ImsReqC4){++imsDenyC4;imsWhyC4=DSub;}
            if(q->sub==2u)++sub2DialErr132.s20Rej;
            return false;
        }
        auto &d=slotMux129(mIdx,idx);
        ++d.hit20;
        if(v&&l==8){d.mask3e=lo;d.mask3eHi=hi;d.seen3e|=lo;}
        const auto no=[&](unsigned why){if(s2ImsReqC4){++imsDenyC4;imsWhyC4=why;}++d.denyD[why];return false;};
        if(d.state!=Armed123)return no(d.state==Off123||d.state==Done123?DOff:DBusy);
        const unsigned now=dMs(0);
        const bool ownTok=d.tokPort&&now-d.tokAt<=500u;
        const auto &d4Peer=slotMux129(mIdx,0u);
        const bool pairTok=((idx==1||(imsEn129&&mIdx>=1u))&&(d.pairTokAt&&now-d.pairTokAt<=5000u))||
                           (idx==1&&v6En127&&(d4Peer.state>=Sub123&&d4Peer.state<=Live123));
        if(!ownTok&&!pairTok)return no(DToken);
        if(ownTok&&r.local_port!=d.tokPort&&!pairTok)return no(DPort);
        if(ownTok&&r.local_port==d.tokPort)d.tokPort=0;   // one 0x20 per token, accepted or not
        else d.pairTokAt=0;
        if(!v6En127&&mIdx==0u){
            if(!v||l!=8||z!=19)return no(DShape);
        }else{
            uint32_t l39=0;
            if(!shape90(t,z)||!v||l!=8||z<15||cbq_tlv(t,z,0x39,&l39))return no(DShape);
            if(mIdx==0u&&z<19)return no(DShape);
            if(v19&&(l19!=1||(v19[0]!=4u&&v19[0]!=6u)||(q&&q->fam&&q->fam!=v19[0])))return no(DShape);
        }
        const auto one=[&](unsigned id){uint32_t k=0;auto *w=cbq_tlv(t,z,id,&k);return w&&k==1?(unsigned)*w:256u;};
        if(mIdx==0u){
            if(!(s2SvcOn135()&&dsdsEn132&&q&&q->sub==2u)){
                if(one(0x31)!=1)return no(DProfile);
                if(one(0x35)!=1)return no(DCall);
                if(hi||!(lo&1)||(lo&~0x401u))return no(DType);
                if(!q||q->sub!=wantSub132()){if(dsdsEn132&&q&&q->sub==2u)++sub2DialErr132.s20Rej;return no(DSub);}
                const unsigned expectFam=idx?6u:4u;
                if(famHint!=expectFam)return no(DFamily);
                if(stopped91||count>=255||r.len>sizeof d.job.sdu)return no(DQueue);
                begin124MuxSlot(0u,idx,1u);
                d.job.r=r;if ((size_t)(r.len) > __builtin_dynamic_object_size(d.job.sdu, 1)) {return no(DShape);} memcpy(d.job.sdu,p+6,r.len);d.port=r.local_port;d.txn=cbq_rd16(p+7);
                if(!bind123MuxSlot(0u,idx,Sub123)){d.state=Armed123;wipe89(&d.job,sizeof d.job);return no(DQueue);}
                log100(ch,p,r,1);return true;
            }
#ifdef PDX_S2SVC_135
            // c135: Slot 2 (sub=2) internet bearer.
            // Qualcomm SM8550 MPSS keeps 3GPP profiles per-subscription: sub=2 Profile 1 is Slot 2's own MBN attach profile (NOT Slot 1 3GNET).
            // Never forward CC placeholder "fake" or leaked Slot 1 "3gnet"; use sub=2 Profile 1 directly unless a real non-placeholder APN/override is supplied,
            // with 1-shot transparent fallback to sub=2 Profile 1 if MPSS rejects custom APN with err=0x0e (e.g. INTERNAL_INVALID_APN 263).
            uint32_t l14=0;const uint8_t *v14=cbq_tlv(t,z,0x14,&l14);
            const unsigned p31=one(0x31);
            if(!v14&&p31!=256u&&p31>16u)return no(DProfile);
            if(one(0x35)!=1)return no(DCall);
            if(hi||!(lo&1)||(lo&~0x401u))return no(DType);
            if(q->sub!=wantSub132()){++sub2DialErr132.s20Rej;return no(DSub);}
            const unsigned expectFam=idx?6u:4u;
            if(famHint!=expectFam)return no(DFamily);
            char useApn[65]={};uint8_t useApnLen=0;
            bool explicitCustomApn=false;
            if(v14&&l14>=1u&&l14<=64u){
                for(unsigned i=0;i<l14;++i){
                    uint8_t chA=v14[i];
                    if(chA<=32u||chA>=127u)return no(DProfile);
                    if(chA>='A'&&chA<='Z')chA=(uint8_t)(chA+32u);
                    useApn[i]=(char)chA;
                }
                useApn[l14]=0;useApnLen=(uint8_t)l14;
                if(!apnIsPlaceholder135(useApn,useApnLen))explicitCustomApn=true;
                else{useApn[0]=0;useApnLen=0;}
            }
            if(!explicitCustomApn&&s2ApnOverrideLen135){
                if ((size_t)(s2ApnOverrideLen135+1u) > __builtin_dynamic_object_size(useApn, 1)) {return no(DShape);} memcpy(useApn,s2ApnOverride135,s2ApnOverrideLen135+1u);
                useApnLen=s2ApnOverrideLen135;
                explicitCustomApn=true;
            }else if(!explicitCustomApn&&muxApnLen129[0]&&!apnIsPlaceholder135(muxApn129[0],muxApnLen129[0])){
                if ((size_t)(muxApnLen129[0]+1u) > __builtin_dynamic_object_size(useApn, 1)) {return no(DShape);} memcpy(useApn,muxApn129[0],muxApnLen129[0]+1u);
                useApnLen=muxApnLen129[0];
                explicitCustomApn=true;
            }
            if(stopped91||count>=255||r.len>sizeof d.job.sdu)return no(DQueue);
            begin124MuxSlot(0u,idx,2u);
            d.origJob129.r=r;if ((size_t)(r.len) > __builtin_dynamic_object_size(d.origJob129.sdu, 1)) {return no(DShape);} memcpy(d.origJob129.sdu,p+6,r.len);
            if(explicitCustomApn){
                if ((size_t)(useApnLen+1u) > __builtin_dynamic_object_size(d.apn129, 1)) {return no(DShape);} memcpy(d.apn129,useApn,useApnLen+1u);d.apnLen129=useApnLen;
                d.triedNo3c129=0u;
                if(!rewriteStart20Sub2_135(d.job,d.origJob129,d.apn129,d.apnLen129,&muxAuth135[0],true)){
                    d.state=Armed123;wipe89(&d.origJob129,sizeof d.origJob129);return no(DShape);
                }
                ++start20Rewrite129;
            }else if(p31>=1u&&p31<=16u){
                // Use sub=2's own MPSS per-subscription default profile (e.g. Profile 1 = MBN LTE Attach bearer) directly!
                d.job=d.origJob129;
                d.apnLen129=0u;d.triedNo3c129=2u;
            }else{
                d.apnLen129=0u;d.triedNo3c129=0u;
                if(!rewriteStart20Sub2_135(d.job,d.origJob129,nullptr,0u,&muxAuth135[0],false)){
                    d.state=Armed123;wipe89(&d.origJob129,sizeof d.origJob129);return no(DShape);
                }
                ++start20Rewrite129;
            }
            s2Svc135.s2WdsApnLen=d.apnLen129;
            d.port=r.local_port;d.txn=cbq_rd16(p+7);
            if(!bind123MuxSlot(0u,idx,Sub123)){
                d.state=Armed123;wipe89(&d.job,sizeof d.job);wipe89(&d.origJob129,sizeof d.origJob129);return no(DQueue);
            }
            log100(ch,p,r,1);return true;
#else
            return no(DSub);
#endif
        }
        uint32_t l14=0;const uint8_t *v14=cbq_tlv(t,z,0x14,&l14);
        if(!v14&&one(0x31)!=1)return no(DProfile);
        if(one(0x35)!=1)return no(DCall);
        if(hi||!lo)return no(DType);
        const bool subOk=q&&s2ImsAllowedOnMux135(mIdx,q->sub)&&(q->sub==wantSub132()||(s2SvcOn135()&&dsdsEn132&&imsEn129&&(q->sub==1u||q->sub==2u)&&(lo&2u)!=0u));
        if(!subOk){if(dsdsEn132&&q&&q->sub==2u)++sub2DialErr132.s20Rej;return no(DSub);}
        const unsigned expectFam=idx?6u:4u;
        if(famHint!=expectFam)return no(DFamily);
        char useApn[65]={};uint8_t useApnLen=0;
        if(v14&&l14>=1u&&l14<=64u){
            for(unsigned i=0;i<l14;++i){
                uint8_t chA=v14[i];
                if(chA<=32u||chA>=127u)return no(DProfile);
                if(chA>='A'&&chA<='Z')chA=(uint8_t)(chA+32u);
                useApn[i]=(char)chA;
            }
            useApn[l14]=0;useApnLen=(uint8_t)l14;
        }else if(muxApnLen129[mIdx]){
            if ((size_t)(muxApnLen129[mIdx]+1u) > __builtin_dynamic_object_size(useApn, 1)) {return no(DShape);} memcpy(useApn,muxApn129[mIdx],muxApnLen129[mIdx]+1u);
            useApnLen=muxApnLen129[mIdx];
        }else if(mIdx>=1u&&(lo&2u)!=0u){
            memcpy(useApn,"ims",4u);useApnLen=3u;
        }else{
            return no(DProfile);
        }
        if(stopped91||count>=255||r.len>sizeof d.job.sdu)return no(DQueue);
        begin124MuxSlot(mIdx,idx,q->sub);
        d.origJob129.r=r;if ((size_t)(r.len) > __builtin_dynamic_object_size(d.origJob129.sdu, 1)) {return no(DShape);} memcpy(d.origJob129.sdu,p+6,r.len);
        if ((size_t)(useApnLen+1u) > __builtin_dynamic_object_size(d.apn129, 1)) {return no(DShape);} memcpy(d.apn129,useApn,useApnLen+1u);d.apnLen129=useApnLen;d.triedNo3c129=0u;
        if(!rewriteStart20Apn129(d.job,d.origJob129,d.apn129,d.apnLen129,true)){
            d.state=Armed123;wipe89(&d.origJob129,sizeof d.origJob129);return no(DShape);
        }
        ++start20Rewrite129;
        d.port=r.local_port;d.txn=cbq_rd16(p+7);
        if(!bind123MuxSlot(mIdx,idx,Sub123)){
            d.state=Armed123;wipe89(&d.job,sizeof d.job);wipe89(&d.origJob129,sizeof d.origJob129);return no(DQueue);
        }
        log100(ch,p,r,1);return true;
    }
    // 0x21: done, or OutOfCall / NoEffect, or the modem already reported the disconnect.
    bool ended124MuxSlot(unsigned mIdx,unsigned fIdx,unsigned res,unsigned err)const{
        return (!res&&!err)||(res==1&&(err==15||err==26))||slotMux129(mIdx,fIdx).netGone;
    }
    bool ended124Slot(unsigned idx,unsigned res,unsigned err)const{return ended124MuxSlot(0u,idx,res,err);}
    // Modem -> CC client. True: a private answer, swallowed.
    bool remote123(unsigned dp,const uint8_t *p,unsigned n){
        const unsigned txn=cbq_rd16(p+1),m=cbq_rd16(p+3),now=dMs(0);
        const unsigned mc=activeMuxCnt129();
        int hitMux=-1,hitFam=-1;
        bool own=false;
        for(unsigned mIdx=0;mIdx<mc&&hitMux<0;++mIdx){
            for(unsigned fIdx=0;fIdx<2u;++fIdx){
                const auto &cand=slotMux129(mIdx,fIdx);
                const unsigned bTxn=baseTxnMux129(mIdx,fIdx);
                if(p[0]==2&&txn-bTxn<64u&&(m==0xaf||m==0xa2||m==0x4d||(m==0x21&&!(dp==cand.port&&cand.stopWhy==ECc&&cand.cc21Fwd&&txn==cand.txn)))){
                    hitMux=(int)mIdx;hitFam=(int)fIdx;own=true;break;
                }
            }
        }
        if(hitMux<0){
            for(unsigned mIdx=0;mIdx<mc&&hitMux<0;++mIdx){
                for(unsigned fIdx=0;fIdx<2u;++fIdx){
                    const auto &cand=slotMux129(mIdx,fIdx);
                    if(cand.port==dp&&cand.state>=Sub123){hitMux=(int)mIdx;hitFam=(int)fIdx;break;}
                }
            }
        }
        if(hitMux<0){
            for(unsigned mIdx=0;mIdx<mc&&hitMux<0;++mIdx){
                for(unsigned fIdx=0;fIdx<2u;++fIdx){
                    const auto &cand=slotMux129(mIdx,fIdx);
                    if(cand.port==dp&&cand.why==ENoAnswer&&p[0]==2&&m==0x20&&txn==cand.txn&&cand.sent20&&!cand.ansAt){
                        hitMux=(int)mIdx;hitFam=(int)fIdx;break;
                    }
                }
            }
        }
        if(hitMux<0||hitFam<0)return false;
        const unsigned mIdx=(unsigned)hitMux,idx=(unsigned)hitFam;
        auto &d=slotMux129(mIdx,idx);
        if(!d.port)return false;
        uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,2,&l);
        const unsigned res=v&&l==4?cbq_rd16(v):0xffffu,err=v&&l==4?cbq_rd16(v+2):0xffffu;
        if(own){
            static const uint8_t want[]={0xaf,0xa2,0x4d,0x21};
            const unsigned k=txn-txn124MuxSlot(mIdx,idx);
            const unsigned expect=k==3?(unsigned)Stop123:(unsigned)Sub123+k;
            if(dp!=d.port||k>3||m!=want[k]||d.state!=expect||(k==3&&d.stopWhy==ECc&&d.cc21Fwd)){++d.late;return true;}
            d.res[k]=res;d.err[k]=err;d.ms[k]=now-d.at+1;
            if(k==3)finish123MuxSlot(mIdx,idx,d.stopWhy,!ended124MuxSlot(mIdx,idx,res,err));
            else if(res||err)refuse123MuxSlot(mIdx,idx,EBind);
            else if(k==2)d.state=Gate123;
            else if(!bind123MuxSlot(mIdx,idx,d.state+1))refuse123MuxSlot(mIdx,idx,ESend);
            return true;
        }
        if(p[0]==2&&m==0x20&&txn==d.txn&&d.sent20&&!d.ansAt){
            if(mIdx&&d.sub132==2u){++imsRxC4;if(res||err)imsErrC4=err;}
            // c129/c135: 1-shot transparent fallback without TLV 0x3C (or to sub=2 own MPSS Profile 1 on err=0x0e / INTERNAL_INVALID_APN).
            const bool isS2M0=s2SvcOn135()&&mIdx==0u&&d.sub132==2u&&d.apnLen129!=0u;
            const bool allowNo3c135=(imsEn129&&mIdx>=1u)||isS2M0;
            if(allowNo3c135&&res&&d.triedNo3c129==0u&&d.state==Start123&&!d.pendingStop&&!d.wantStop&&
               (err==0x01u||err==0x10u||err==0x11u||err==0x30u||err==0x46u||(isS2M0&&err==0x0eu))&&
               d.origJob129.r.len&&live91(d.origJob129.r)&&count<256){
                if(isS2M0&&err==0x0eu){
                    // MPSS rejected custom APN with CALL_FAILED (e.g. INTERNAL_INVALID_APN 263): 1-shot fallback to sub=2 own MPSS Profile 1!
                    d.triedNo3c129=2u;
                    d.job=d.origJob129;
                    d.apnLen129=0u;
#ifdef PDX_S2SVC_135
                    s2Svc135.s2WdsApnLen=0u;
#endif
                    jobs[(head+count++)%256]=d.job;
                    ++d.sent20;++start20Fallback129;d.startAt=now;
                    return true;
                }
                d.triedNo3c129=1u;
                const bool rwOk=(mIdx==0u&&d.sub132==2u)
                    ? rewriteStart20Sub2_135(d.job,d.origJob129,d.apn129,d.apnLen129,&muxAuth135[0],false)
                    : rewriteStart20Apn129(d.job,d.origJob129,d.apn129,d.apnLen129,false);
                if(rwOk){
                    jobs[(head+count++)%256]=d.job;
                    ++d.sent20;++start20Fallback129;d.startAt=now;
                    return true;
                }
            }
            d.ansAt=now;d.sres=res;d.serr=err;
            const uint8_t *v10=cbq_tlv(p+7,n-7,0x10,&l);const bool hasCer=v10&&l==2;
            if(v10&&l>=2)d.end=cbq_rd16(v10);
            uint32_t l11=0;const uint8_t *v11=cbq_tlv(p+7,n-7,0x11,&l11);
            if(v11&&l11>=4){d.vtype=cbq_rd16(v11);d.vreason=cbq_rd16(v11+2);}
            v=cbq_tlv(p+7,n-7,1,&l);
            const unsigned h=v&&l==4?cbq_rd16(v)|(unsigned)cbq_rd16(v+2)<<16:0u;
            if(res||err||!h){
                // c127 Package A-2: synthesize WDS IND 0x0022 after 0x20 RSP when TLV 0x11 has type 6 (3GPP) or 1 (MIP).
                if(v6En127&&res&&err!=0x1au&&v11&&l11==4&&(d.vtype==6u||d.vtype==1u)&&cbq_range85(dp)){
                    const unsigned ci=cbq_slot85(dp);const auto &c=b.client[ci];
                    if(c.used&&c.service==1&&c.channel<2){
                        Syn22_127 &synSlot=mIdx==0u?syn22Pend127:syn22Mux129[mIdx-1u];
                        synSlot={1,c.channel,c.cid,(uint8_t)(idx?6u:4u),(uint8_t)(hasCer?1u:0u),{},{}};
                        if(hasCer){synSlot.cer[0]=v10[0];synSlot.cer[1]=v10[1];}
                        memcpy(synSlot.vcer,v11,4);
                        ++d.ind22Syn;
                    }
                }
                if(d.state==Start123)finish123MuxSlot(mIdx,idx,d.pendingStop?d.wantStop:(unsigned)EReject);
                return false;
            }
            d.handle=h;d.upAt=now;d.state=Live123;++reMuxSlot129(mIdx,idx).ups;
#ifdef PDX_S2SVC_135
            if(s2SvcEn135&&d.sub132==2u){++s2Svc135.s2WdsUp;if(mIdx)++imsUpC4;}
#endif
            if(d.why==ENoAnswer)d.wantStop=ENoAnswer;
            if(d.pendingStop||d.wantStop){
                wipe89(&d.job,sizeof d.job);wipe89(&d.origJob129,sizeof d.origJob129);d.cc21Fwd=0;
                stop123MuxSlot(mIdx,idx,d.wantStop?d.wantStop:(unsigned)ECc);
            }else if(idx==1){
                if(mIdx==0u&&dadCacheCnt127)dadReplayPend127=1;
                else if(mIdx>=1u&&dadMux129[mIdx-1u].cnt)dadMux129[mIdx-1u].pend=1;
            }
            return false;
        }
        if(p[0]==2&&m==0x2d&&d.n2d){
            ++d.r2d;d.e2d=err;d.n2dtl=0;
            for(unsigned i=7;n-i>=3;){
                const unsigned z=cbq_rd16(p+i+1);if(z>n-i-3)break;
                if(d.n2dtl<24){d.tl2d[d.n2dtl]=p[i];d.ln2d[d.n2dtl++]=(uint16_t)z;}
                i+=3+z;
            }
            if(d.state==Live123&&!res&&!err){
                uint32_t l29=0;const uint8_t *v29=cbq_tlv(p+7,n-7,0x29,&l29);
                if(v29&&l29==4){
                    const unsigned mu=cbq_rd16(v29)|(unsigned)cbq_rd16(v29+2)<<16;
                    if(mu>=1280u&&mu<=1500u)d.mtu=mu;
                }
                auto &e=reMuxSlot129(mIdx,idx);
                if(idx==0){
                    v=cbq_tlv(p+7,n-7,0x1e,&l);
                    const unsigned a=v&&l==4?cbq_rd16(v)|(unsigned)cbq_rd16(v+2)<<16:0u;
                    if(!v)++e.noIp;
                    else if(!(a>>24)||(a>>24)==127||(a>>24)>=224)++e.badIp;
                    else{if(d.ip&&d.ip!=a)++e.newIp;d.ip=a;if(!d.ipAt)d.ipAt=now;}
                    if(imsEn129){
                        uint32_t l23=0;const uint8_t *v23=cbq_tlv(p+7,n-7,0x23,&l23);
                        if(v23&&l23>=1u&&v23[0]<=20u&&l23==1u+4u*(unsigned)v23[0]){
                            unsigned cnt=0;
                            for(unsigned k=0;k<v23[0];++k){
                                const uint8_t *pa=v23+1u+4u*k;
                                if(pa[0]|pa[1]|pa[2]|pa[3])++cnt;
                            }
                            d.pcscfCnt129=cnt;
                        }
                    }
                }else{
                    v=cbq_tlv(p+7,n-7,0x25,&l);
                    if(!v)++e.noIp;
                    else if(l!=17u||!isGlobalUnicast6_127(v)||v[16]<1u||v[16]>128u)++e.badIp;
                    else{
                        if(d.ip6Valid&&memcmp(d.ip6,v,16u))++e.newIp;
                        memcpy(d.ip6,v,16u);d.ip6Prefix=v[16];d.ip6Valid=1;
                        if(!d.ipAt)d.ipAt=now;
                        if(mIdx==0u&&dadCacheCnt127)dadReplayPend127=1;
                        else if(mIdx>=1u){
                            auto &dm=dadMux129[mIdx-1u];
                            if(dm.cnt)dm.pend=1;
                            if(dm.postCnt){dm.timerLeft=2u;dm.timerAt=now+250u;}
                        }
                    }
                    if(imsEn129){
                        uint32_t l2e=0;const uint8_t *v2e=cbq_tlv(p+7,n-7,0x2e,&l2e);
                        if(v2e&&l2e>=1u&&v2e[0]<=20u&&l2e==1u+16u*(unsigned)v2e[0]){
                            unsigned cnt=0;
                            for(unsigned k=0;k<v2e[0];++k){
                                const uint8_t *pa=v2e+1u+16u*k;
                                uint8_t nz=0;for(unsigned bi=0;bi<16u;++bi)nz|=pa[bi];
                                if(nz)++cnt;
                            }
                            d.pcscfCnt129=cnt;
                        }
                    }
                }
            }
            return false;
        }
        if(p[0]==2&&m==0x21&&d.state==Stop123&&d.stopWhy==ECc&&d.cc21Fwd&&txn==d.txn){
            d.res[3]=res;d.err[3]=err;d.ms[3]=now-d.at+1;
            if(ended124MuxSlot(mIdx,idx,res,err))finish123MuxSlot(mIdx,idx,ECc);
            else{d.state=Live123;d.cc21Fwd=0;stop123MuxSlot(mIdx,idx,ECc+100);}
            return false;
        }
        if(p[0]==4&&m==0x22){
            ++d.ind22;v=cbq_tlv(p+7,n-7,1,&l);
            if(v&&l){d.status=v[0];d.statusMs=now;
                if(v[0]==1&&(d.state==Live123||d.state==Drain124||d.state==Stop123)){d.netGone=1;stop123MuxSlot(mIdx,idx,ENetwork);}
            }
        }
        return false;
    }
    // Worker, each pass. True: run cArm() outside lk73, then start123().
    // ready: the data plane may take another bearer now.
    void tickDadTimers129(){
        const unsigned mc=activeMuxCnt129();
        if(mc<=1u||!v6En127||stopped91)return;
        const unsigned now=dMs(0);
        for(unsigned mIdx=1u;mIdx<mc;++mIdx){
            auto &dm=dadMux129[mIdx-1u];
            if(!dm.timerLeft||now-dm.timerAt>=0x80000000u)continue;
            const auto &d6=slotMux129(mIdx,1u);
            if(d6.state!=Live123||d6.zombie||!dm.postCnt){dm.timerLeft=0;continue;}
            for(unsigned i=0;i<dm.postCnt&&i<kDadCacheMax127;++i){
                emitDad5561Mux129(mIdx,dm.postCache[i].addr,dm.postCache[i].prefix,true);
            }
            if(--dm.timerLeft)dm.timerAt=now+550u;
        }
    }
    bool tick123(bool ready=true){
        const unsigned mc=activeMuxCnt129();
        bool anyGate=false;
        for(unsigned mIdx=0;mIdx<mc;++mIdx){
            if(state124MuxSlot(mIdx,0u,ready))anyGate=true;
            if(v6En127&&state124MuxSlot(mIdx,1u,ready))anyGate=true;
        }
        tickDadTimers129();
#ifdef PDX_S2SVC_135
        if(s2SvcEn135)tickUiDds135();
#endif
        holds124();
        return anyGate;
    }
    bool state124MuxSlot(unsigned mIdx,unsigned fIdx,bool ready){
        auto &d=slotMux129(mIdx,fIdx);auto &e=reMuxSlot129(mIdx,fIdx);
        if(!slotBusyMux129(mIdx,fIdx))return false;
        if(stopped91){
            if(d.state>=Sub123&&d.state<=Gate123)refuse123MuxSlot(mIdx,fIdx,EHalt);
            else finish123MuxSlot(mIdx,fIdx,d.state>=Start123?EHalted:EHalt);
            return false;
        }
        const unsigned now=dMs(0);
        if(d.state>=Sub123&&d.state<=Fam123&&now-d.at>=3000)refuse123MuxSlot(mIdx,fIdx,EBindTO);
        else if(d.state==Start123&&now-d.startAt>=65000)finish123MuxSlot(mIdx,fIdx,ENoAnswer);
        else if(d.state==Stop123&&now-d.stopAt>=3000)finish123MuxSlot(mIdx,fIdx,d.stopWhy,!d.netGone);  // res[3] stays 0xffff: no answer
        else if(d.state==Wait124&&ready&&now-e.nextAt<0x80000000u){d.passes=d.tokPort=0;d.state=Armed123;}
        return d.state==Gate123;
    }
    bool state124Slot(unsigned idx,bool ready){return state124MuxSlot(0u,idx,ready);}
    void start123(bool gate){
        const unsigned mc=activeMuxCnt129();
        for(unsigned mIdx=0;mIdx<mc;++mIdx){
            for(unsigned idx=0;idx<2;++idx){
                auto &d=slotMux129(mIdx,idx);
                if(d.state!=Gate123)continue;
                if(!gate){refuse123MuxSlot(mIdx,idx,EArm);continue;}
                const Job &liveChk=d.origJob129.r.len?d.origJob129:d.job;
                if(!live91(liveChk.r)||count>=256){refuse123MuxSlot(mIdx,idx,ESend);continue;}
                jobs[(head+count++)%256]=d.job;
                d.used=1;++d.sent20;d.state=Start123;d.startAt=dMs(0);
#ifdef PDX_S2SVC_135
                if(s2SvcEn135&&d.sub132==2u){++s2Svc135.s2WdsStart;if(mIdx)++imsTxC4;}
#endif
            }
        }
    }
