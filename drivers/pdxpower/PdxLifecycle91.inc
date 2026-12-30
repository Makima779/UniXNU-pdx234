    // Serialized by lk73. Keep first occurrence times even after the next CTL SYNC.
    unsigned sync91[2],abort91[2],second91,stopped91,canceled91,heldCancel91;
    unsigned firstMode91,firstBind91,firstReady91,firstDenied91,firstBacklog91,high91;
    unsigned ackBefore91,modeBefore91,gwBefore91,haveBefore91,pendingBefore91,firstEF91;
    unsigned firstReg91,firstID91,firstStage91,firstSignal91;
    unsigned firstNoCredit91,lastWire91,lastRx91,wireCount91,wireStale91,stallMs91,stallStart91,stalled91;
    unsigned firstReset91,whyReset91,resetCount91,firstCard91;
    static void first91(unsigned &dst){if(!dst)dst=dMs(0);}
    bool live91(const cbq_result &r)const{
        if(!cbq_range85(r.local_port))return false;
        unsigned i=cbq_slot85(r.local_port);
        const auto &c=b.client[i];
        return c.used&&r.local_port==cbq_port85(&b,i)&&c.channel==r.channel&&c.cid==r.cid&&c.service==r.service;
    }
    // Under lk73. Never recycle a port seen on QRTR without DEL_CLIENT.
    void reclaimLocal135(){
        for(unsigned i=0;i<CBQ_MAX_CLIENTS;++i){
            auto &c=b.client[i];
            if(c.release_pending&&!c.used&&sent94[i]!=cbq_port85(&b,i)){
                c.release_pending=0;
                ++localOnly94;
            }
        }
    }
    void prune91(){
        unsigned keep=0;
        for(unsigned k=0;k<count;k++){
            auto &j=jobs[(head+k)%256];
            if(live91(j.r)&&!stopped91){
                if(keep!=k){jobs[(head+keep)%256]=j;wipe89(&j,sizeof j);}
                ++keep;
            }else{wipe89(&j,sizeof j);++canceled91;}
        }
        count=keep;
        if(held89&&(!live91(waiting89.r)||stopped91)){
            wipe89(&waiting89,sizeof waiting89);held89=0;++heldCancel91;
        }
        for(auto &r:reads89)if(r.port){
            unsigned i=cbq_slot85(r.port);
            if(!b.client[i].used||r.port!=cbq_port85(&b,i)||stopped91)r={};
        }
    }
    void close91(unsigned why){
        if(!firstReset91&&(card89||active89||held89)){
            first91(firstReset91);whyReset91=why;
        }
        ++resetCount91;reset89();
    }
    void stop91(unsigned why){
        if(stopped91)return;
        stopped91=why;first91(second91);
        // Sample busy state before close91 clears the UIM session.
        stopAbortC4[0]=stopAbortC4[1]=0;
        scheduleC3();
        if(lpa133.hadActivity&&!lpa133.prevStopped){++lpa133.slot1Drops;lpa133.prevStopped=1u;}
        ackBefore91=ack90;modeBefore91=modeSeen89?mode89:255;
        gwBefore91=tape.gwPhysical90+2*tape.gwReady90+4*(tape.aidLen90!=0);
        haveBefore91=have89;pendingBefore91=count;
        close91(why);
    }
    void control91(unsigned ch,unsigned msg,const cbq_result &r){
        onNasControl128(ch,msg,r);
        onLpaControl133(ch,msg,r);
        if(msg==CBQ_CTL_SYNC){
            first91(sync91[ch]);
            // CTL synchronization is per channel; it never retires the other
            // channel's BSP client, held card-status transaction or EF cache.
            if(ch==(active89?channel89:0u))close91(1);
            else prune91();
        }else if(msg==CBQ_CTL_RELEASE_CLIENT_ID&&r.local_port){
            if(r.service==226&&active89&&r.cid==cid89&&ch==channel89)close91(2);
            else prune91();
        }
    }
    // Deliberately isolate registration, queries and the primary DMS route.
    // PBM shape is checked here and at the common SDU boundary.
    static bool scope91(unsigned s,unsigned m,const uint8_t *p=nullptr,unsigned n=0,bool wms128=false,bool ims129=false,bool voice130=false,bool dsds132=false,bool s2roam134=false,bool s2svc135=false){
        if(s==9&&voice130)return voiceReq130(m);
        if(s==4&&ims129)return m<=0x01u||(m>=0x20u&&m<=0x28u)||(m>=0x2au&&m<=0x30u)||m==0x32u||m==0x33u||(m>=0x35u&&m<=0x38u);
        if(s==5&&wms128)return m==0x01||m==0x20||m==0x21||m==0x22||m==0x23||m==0x24||
            m==0x30||m==0x31||m==0x32||m==0x33||m==0x34||m==0x37||m==0x47||m==0x4a||
            m==0x4c||m==0x53||m==0x59||m==0x5c||m==0x5f;
        if(s==12)return p&&policy90(s,m,p,n,false,false,false,dsds132);
        if(s==2)return m==1||m==0x54||(m>=0x20&&m<=0x26)||m==0x2c||m==0x2d||m==0x2e||m==0x30;
        if(s==3)return m==3||m==0x20||m==0x24||m==0x25||m==0x34||m==0x4d||m==0x4f||m==0x6c||(ims129&&(m==0x73||m==0x7c))||(s2roam134&&m==0x44);
        if(s==11)return m==0x20||m==0x21||m==0x24||m==0x2e||m==0x2f||m==0x47||(ims129&&m==0x34)||
            (dsds132&&(m==0x25||m==0x26||m==0x27||m==0x28));
        return s==42&&((m==0x38&&reg115(p,n))||(dsds132&&m==0x27)||(s2svc135&&(m==0x34||m==0x35))||m==0x24||m==0x25||m==0x4f);
    }

    // c99: at most one verified reopen (c93 proven). Was: at most two independently verified reopens (one per CC file transaction). Never issue a
    // second modem start, a reset or a fabricated operating-mode report.
    unsigned restart94,confirmed94,notified94,notifyRC94,localOnly94;
    unsigned sent94[CBQ_MAX_CLIENTS];
    // destValid97 marks a recorded wire peer; node 0 is the real SM8550 MPSS node.
    unsigned destination97[CBQ_MAX_CLIENTS],destValid97[CBQ_MAX_CLIENTS],peak97,rejected97,lastDel97,throttle97;
    unsigned ended95,down95,rcDown95;
    static constexpr unsigned kMaxRecoveryCycles96 = 4u;
    unsigned cycles96,done96,configs96,prevDown96,prevUp96,prevRequest96;
    // nm-r84 b1 (fix84): cycles96 counts recoveries inside the current window only. sahBase96 keeps the
    // sahOpens73 == sahBase96+cycles96+1 invariant after a stable-period decay. fix84=0 -> sahBase96 stays 0 (c136b/b13 parity).
    static constexpr unsigned kStableDecayMs96 = 180000u;
    unsigned sahBase96,total96,decay96,lastDecayMs96;
    unsigned lpaDecayMs135;
    void decayBy96(unsigned now,unsigned drop){
        sahBase96+=drop;total96+=drop;cycles96-=drop;++decay96;lastDecayMs96=now;
    }
    void decay96Tick(unsigned now){
        if(!pdxFix84(1u)||stopped91||cycles96<2u||!notified94||!confirmed94||restart94==0u||count||stallStart91||verifySlot90)return;
        if(now<notified94||now-notified94<kStableDecayMs96)return;
        decayBy96(now,cycles96-1u);
    }
    // Only a successful ES10c mutation sets lastMutateMs. Consume its
    // timestamp on the next settled loss, even at the one-cycle floor.
    void settle96(unsigned now,unsigned up){
        if(cycles96>1u && now-up>=kStableDecayMs96)decayBy96(now,cycles96-1u);
#ifdef PDX_S2SVC_135
        const unsigned t=lpa133.lastMutateMs;
        if(dsdsEn132&&lpaEn133&&t&&t!=lpaDecayMs135&&now-t<=32000u&&
           (lpa133.rebindCmd==Lpa133::kCmdEnable||lpa133.rebindCmd==Lpa133::kCmdDisable)&&
           notified94&&confirmed94&&now-notified94>=kSettled86){
            lpaDecayMs135=t;
            if(cycles96>1u)decayBy96(now,1u);
        }
#endif
    }
    void begin96(){
        if(!cycles96||!notified94||stopped91||!confirmed94||!down95||!resetRequest92)return;
        if(pdxFix84(1u))settle96(dMs(0),notified94);
        if(cycles96>=kMaxRecoveryCycles96)return;
        prevDown96=down95;prevUp96=notified94;prevRequest96=resetRequest92;
        abort91[0]=abort91[1]=ended95=down95=rcDown95=0;
        restart94=confirmed94=notified94=notifyRC94=0;
        firstPush92=firstConfig92=resetRequest92=lastResetReq132=0;
        done96=transfers89;configs96=segDone90;
    }
    unsigned lastResetReq132,recDeny132;
    // nm-r86: host-initiated reopen without a DMS reset request (watchdog or crash path inside ABM).
    unsigned mfseReg86,mfseSync86,mfseMs86,arms86,armMs86,thaws86,thawTotal86,thawMs86,badKept86,dropKept86;
    // NM-DAILY-G P15: the data call was armed (autoArm86) when the bridge stopped; arm it again once the thawed link is up.
    unsigned autoArm86,rearm86,rearmAt86,rearmTries86,rearmOk86,rearmDrop86;
    bool rearmDue86(unsigned now)const{
        return rearm86&&!stopped91&&notified94&&now-notified94>=2000u&&now-rearmAt86>=1000u;
    }
    void rearmTick86(unsigned now){
        if(!rearmDue86(now))return;
        rearmAt86=now;++rearmTries86;
        if(!arm123()){rearm86=0;++rearmOk86;}
        else if(rearmTries86>=120u){rearm86=0;++rearmDrop86;}
    }
    static constexpr unsigned kSettled86=10000u,kThawCool86=30000u,kThawForget86=900000u;
    // Called for each aborted QMUX lane before its abort time is recorded. The first lane re-bases the window, the
    // second one lands inside it. A recent explicit request keeps the original path untouched.
    // A mounted, already provisioned store can run without a configuration exchange.
    // Never accept a partial exchange or invent a push, mode indication or NAS event.
    bool healthy86()const{
        return !native_modem_ipa[IFatalMs] && native_modem_stats[0]==MGlink && !native_modem_stats[1] &&
            __atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE) && modeSeen89 && !mode89 && !lpmActive127;
    }
    bool cached86(unsigned now)const{
        return single126 && !firstPush92 && !firstConfig92 && !transfers89 && !segments89 && !segDone90 &&
            !pushReq92 && pdxFix84(0x1000u) && native_data_persist_state==2 && !native_data_persist_header &&
            !native_data_persist_errors && firstMode91 && reg101 && now-reg101>=kSettled86 &&
            healthy86() && !bad && !drop[0] && !drop[1];
    }
    // A completed configuration has already crossed a real link-up. Never
    // admit a partial transfer, a reset in flight or an unstable session.
    bool configured86(unsigned now)const{
        return firstPush92 && firstConfig92 && pushReq92 && transfers89 && segDone90 &&
            segments89 && cycles96 && cycles96<kMaxRecoveryCycles96 &&
            confirmed94 && notified94 && now-notified94>=kSettled86 &&
            pdxFix84(0x1000u) && native_data_persist_state==2 && !native_data_persist_header &&
            !native_data_persist_errors && firstMode91 && reg101 && now-reg101>=kSettled86 &&
            healthy86() && !bad && !drop[0] && !drop[1];
    }
    unsigned stopAbortC4[2];
    void noteAbortC4(unsigned lane){
        if(stopped91&&lane<2u)first91(stopAbortC4[lane]);
    }
    // Exactly one ticket per transition into a stopped state. A natural
    // reopen, a new CommCenter or any activity on a protected path wins.
    struct ReopenC3 { unsigned at,opens,exec,delay; int pid; } ticketC3;
    unsigned kickC3,triesC3,sentC3,cancelC3,lastC3;
    bool eligibleC3(unsigned now)const{
        return (stopped91==6u||stopped91==20u)&&second91&&autoArm86&&sahOpens93&&
            pdxFix84(2u)&&(cached86(now)||configured86(now))&&gIpcUp&&
            !voiceBusy132()&&!lpaBusy136b()&&!ddsSwitching132&&!uiDds135.valid&&
            !wmsSmsWin128&&triesC3<2u&&(!triesC3||now-lastC3>=kStableDecayMs96);
    }
    bool currentC3(const ReopenC3 &t,unsigned now)const{
        // stop91 snapshots before reset89/prune91; dispatch must wait for a drained queue.
        return !count&&!verifySlot90&&!stallStart91&&t.at==second91&&t.opens==sahOpens93&&t.pid>1&&
            t.pid==__atomic_load_n(&pdx_cc_pid71,__ATOMIC_ACQUIRE)&&
            t.exec==__atomic_load_n(&runs61,__ATOMIC_ACQUIRE)&&eligibleC3(now);
    }
    void scheduleC3(){
        if(verifySlot90||!eligibleC3(second91))return;
        const int pid=__atomic_load_n(&pdx_cc_pid71,__ATOMIC_ACQUIRE);
        const unsigned exec=__atomic_load_n(&runs61,__ATOMIC_ACQUIRE);
        if(pid<=1||!exec)return;
        unsigned delay=kThawCool86;
        if(thaws86&&second91-thawMs86<kThawForget86){
            const unsigned cool=kThawCool86<<(thaws86>3u?3u:thaws86);
            const unsigned age=second91-thawMs86;
            if(age<cool&&cool-age>delay)delay=cool-age;
        }
        ticketC3={second91,sahOpens93,exec,delay,pid};
        __atomic_store_n(&kickC3,1u,__ATOMIC_RELEASE);
        wake(kEvMGlink);
    }
    bool arm86(unsigned now){
        const bool cached=cached86(now);
        if(!pdxFix84(0x1000u)||stopped91||(!cycles96&&!cached))return false;
        const unsigned rr=(dsdsEn132&&lastResetReq132)?lastResetReq132:resetRequest92;
        const unsigned win=dsdsEn132?32000u:16000u,up=notified94?notified94:(cycles96?prevUp96:reg101);
        if((rr&&now-rr<=win)||!up||now-up<kSettled86||(!cached&&(!transfers89||!segDone90)))return false;
        settle96(now,up);
        if(cycles96>=kMaxRecoveryCycles96)return false;
        if(notified94)prevUp96=notified94;
        reset86(now);
        ended95=down95=0;abort91[0]=abort91[1]=0;
        ++arms86;armMs86=now;
        return true;
    }
    void reset86(unsigned now){
        resetRequest92=lastResetReq132=now;
        if(!firstPush92&&transfers89&&segDone90)firstPush92=now;
        done96=configs96=0;   // cumulative counters: this session already carried a complete configuration
        restart94=confirmed94=notified94=notifyRC94=rcDown95=recDeny132=0;
    }
    // A stop caused by the reopen gate (6) or its verification (18) used to be final, so ABM retried every 20 s forever.
    // Retry the same verified path after 30/60/120/240 s. P9: a long GLINK credit stall (20) heals the same way.
    // Every other stop reason stays final.
#ifdef PDX_S2SVC_135
    // A successful ES10c profile change followed by a completed config.
    // A read, a stale mutation or an old partial push is not evidence.
    bool profileReopen135(unsigned now)const{
        const unsigned changed=lpa133.lastMutateMs;
        return dsdsEn132&&lpaEn133&&changed&&now-changed<kThawForget86&&
            (lpa133.rebindCmd==Lpa133::kCmdEnable||lpa133.rebindCmd==Lpa133::kCmdDisable)&&
            firstPush92&&firstConfig92&&now-firstConfig92<kThawForget86&&pushReq92&&segments89&&
            firstPush92-changed<=32000u&&firstConfig92-firstPush92<=32000u&&
            transfers89>done96&&segDone90>configs96;
    }
    bool canVerifyProfile135()const{
        if(lpaBusy136b()||voiceBusy132()||ddsSwitching132||
           uiDds135.valid||wmsSmsWin128||!gIpcUp||!healthy86())return false;
        return true;
    }
#endif
    bool verifyReady135(){
        constexpr unsigned missingDms=0x400u,noSlot=0x800u;
        const unsigned deny=(!cbq_server_find(&b,2)?missingDms:0u)|
                            (cbq_free_client_slot(&b)<0?noSlot:0u);
        recDeny132=(recDeny132&~(missingDms|noSlot))|deny;
        return !deny;
    }
    bool thaw86(unsigned opens,unsigned now){
        const bool cached=cached86(now);
        if(cached&&(count||verifySlot90||stallStart91))return false;
        // A cached first session has no configuration reopen. A real, paired
        // abort after the stall makes open #2 eligible without borrowing a cycle.
        const bool first=cached&&opens==2u&&!cycles96&&!sahBase96&&stopped91==20u&&second91&&
            abort91[0]>=second91&&abort91[1]>=second91&&now-abort91[0]<=32000u&&now-abort91[1]<=32000u;
        if(!pdxFix84(0x1000u)||(stopped91!=6&&stopped91!=18&&stopped91!=20)||(opens<3u&&!first)||(!cached&&(!transfers89||!segDone90)))return false;
        // Keep the two callbacks from the previous link-up out of this attempt.
        const bool issued=second91 && ticketC3.at==second91 && triesC3 && lastC3>=second91;
        if(issued && (!stopAbortC4[0] || !stopAbortC4[1] ||
           now-stopAbortC4[0]>32000u || now-stopAbortC4[1]>32000u))return false;
        if(thawMs86&&now-thawMs86>=kThawForget86)thaws86=0;
        const unsigned since=thaws86?thawMs86:second91;
        if(now-since<(kThawCool86<<(thaws86>3u?3u:thaws86)))return false;
#ifdef PDX_S2SVC_135
        // A natural reopen can invalidate a sleeping C3 ticket before DMS
        // returns. Keep the cached session stopped until verification can
        // be queued. Do not refresh the ticket or the issued abort window.
        const bool natural=cached&&!issued&&(stopped91==20u||stopped91==6u);
        if((natural||(stopped91==6u&&profileReopen135(now)))&&!canVerifyProfile135())return false;
#endif
        prune91();            // still stopped: wipes every queued request of the dead session
        if(native_modem_ipa[IFatalMs])return false;
        reclaimLocal135();
        if(!verifyReady135())return false;
        if(verifySlot90)close91(86);
        ++thaws86;++thawTotal86;thawMs86=now;
        badKept86+=bad;bad=0;dropKept86+=drop[0]+drop[1];drop[0]=drop[1]=0;
        stopped91=second91=0;lpa133.prevStopped=0;stallStart91=0;
        if(autoArm86){rearm86=1;rearmTries86=0;rearmAt86=now;}
        cycles96=first?0u:1u;sahBase96=opens-2u-cycles96;   // sahOpens73==sahBase96+cycles96+2, as recover94 expects on entry
        reset86(now);
        down95=now;ended95=3;
        abort91[0]=issued?stopAbortC4[0]:now;
        abort91[1]=issued?stopAbortC4[1]:now;
        if(!cached){modeSeen89=modeSeen89?modeSeen89:1u;mode89=0;}   // provisional: checked94 still requires the modem to answer online
        return true;
    }
    bool ending95(unsigned channel,unsigned reads){
        const unsigned rr=(dsdsEn132&&lastResetReq132)?lastResetReq132:resetRequest92;
        const unsigned win=dsdsEn132?32000u:16000u;
        const bool orderOk=dsdsEn132?(rr!=0u&&firstPush92!=0u):(rr>=firstPush92);
        const bool cached=cached86(dMs(0));
        if(cycles96>=kMaxRecoveryCycles96||channel>1||!reads||!rr||dMs(0)-rr>win||
           (!cached&&(!orderOk||!firstPush92||transfers89<=done96||segDone90<=configs96))||
           !abort91[channel]||abort91[channel]<rr||down95||restart94||stopped91){
            recDeny132=(cycles96>=kMaxRecoveryCycles96?1u:0u)|((!rr)?2u:0u)|((!cached&&!firstPush92)?4u:0u)|((!cached&&!orderOk)?8u:0u)|
                       ((rr&&dMs(0)-rr>win)?16u:0u)|((!abort91[channel]||abort91[channel]<rr)?32u:0u)|
                       ((!cached&&(transfers89<=done96||segDone90<=configs96))?64u:0u);
            return false;
        }
        ended95|=1u<<channel;
        if(ended95!=3||bad||drop[0]||drop[1]||!modeSeen89||mode89||count||stallStart91||verifySlot90){
            recDeny132=0x100u|(ended95!=3?1u:0u)|(count?2u:0u)|(verifySlot90?4u:0u)|(bad?8u:0u)|((drop[0]||drop[1])?16u:0u)|(mode89?32u:0u);
            return false;
        }
        down95=dMs(0);recDeny132=0;return true;
    }
    bool recover94(){
        unsigned now=dMs(0);
        const unsigned rr=(dsdsEn132&&lastResetReq132)?lastResetReq132:resetRequest92;
        const unsigned win=dsdsEn132?32000u:16000u;
        const bool orderOk=dsdsEn132?(rr!=0u&&firstPush92!=0u):(rr>=firstPush92);
        if(cycles96>=kMaxRecoveryCycles96||!down95||stopped91||restart94||!rr||
           (!cached86(now)&&(!transfers89||!segDone90||!firstPush92||!orderOk))||now-rr>win||!abort91[0]||!abort91[1]||
           !modeSeen89||mode89||bad||count||drop[0]||drop[1]||stallStart91||verifySlot90){
            recDeny132|=0x200u|((!down95)?1u:0u)|(count?2u:0u)|(verifySlot90?4u:0u)|((rr&&now-rr>win)?8u:0u)|(cycles96>=kMaxRecoveryCycles96?16u:0u);
            return false;
        }
        if(!verifyReady135())return false;
        close91(17);
        ++cycles96;restart94=now;
        verify90=now-3000;verifyMode90();
        if(!verifySlot90)return false;
        return true;
    }
    void checked94(const uint8_t *q,unsigned n){
        if(restart94&&!confirmed94&&healthy86()&&dMs(0)-restart94<100&&success89(q,n)&&
           shape90(q+7,n-7)&&val90(q,n,1,1)==0)confirmed94=dMs(0);
    }
