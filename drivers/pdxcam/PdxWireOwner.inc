#include "PdxLensDrive.h"
namespace {
static WireProbe probe;
#if PDX_DEV_DIAG
static uint8_t teleRam[0x5000]; // ordinary private RAM, never mapped to the caller
static bool teleHave;               // teleRam holds a whole block, as read by the last "AFPROBE 650"
static TeleWake teleWake;
// The same object through a pointer the compiler cannot see through: its members then share one base register instead of an address each.
static TeleWake &teleRun(){TeleWake *w=&teleWake;__asm__("":"+r"(w));return *w;}
#endif
static uint32_t wireScore,wireActions,wirePending;
static uint64_t wireSequence;
static SonyShutter keys;
static bool keyProvider;
static unsigned provedKeys[2];
static WireVote grant;
static int measuredCode=-1,requestedCode=-1;
static WireLensOwner lensOwner;
static uint64_t settledFrame;
static unsigned proofFaults;
// c45: the two lenses with a driver arm themselves in every session, through the same probe and the same checks as "AFPROBE" and "AF EN 1".
// One failure and that lens stays off until the next boot. "AF EN 0" keeps it off for the session, "AF AUTO 0" for good.
static struct { unsigned on,epoch,stage,frames,bad[4],armed; } autoFocus={1,0,0,0,{},0};
static unsigned wireFaults(){return gHw.cci.nack_count+gHw.cci.recover_count;}
static int wireTx(unsigned id,unsigned reg,unsigned value,unsigned n){
    bool uw=id==563;
    if(!gHw.cci_open||!gHw.titan_ready||gHw.st.stuck||gHw.cci.bus!=unsigned(uw)||
       gHw.chip_id!=(uw?0x563:id==650?0x650:0x888))return -1;
    if(uw){
        if(!((reg==2&&n==1&&(value==0||value==64))||
             (!reg&&n==2&&(value==0x8601||(!(value&63)&&value>=367*64&&value<=655*64)))))return -1;
#if PDX_DEV_DIAG
    }else if(id==650){ // the words of the tables in PdxTeleServo.h and the one the zoom run stands at right now, nothing else
        if(n!=2||!(ts_writes(reg,value)||teleRun().s.moves(reg,value)))return -1;
#endif
    }else if(id!=888||!wireBuPacket(reg,value,n))return -1;
    unsigned length=n+(uw?1:2);
    uint32_t w[]={pdx_cci_pack_set_param(uw?12:id==650?0x1c:62),PDX_CCI_CMD_LOCK,
        PDX_CCI_CMD_WRITE|(length<<4)|((uw?reg:reg>>8)<<8)|(uw?0:(reg&255)<<16),0,0,0};
    for(unsigned i=0,j=uw?2:3;i<n;i++,j++)
        w[2+j/4]|=((value>>((n-1-i)*8))&255u)<<((j%4)*8);
    unsigned end=length>3?4:3;
    w[end]=PDX_CCI_CMD_UNLOCK;w[end+1]=PDX_CCI_CMD_REPORT;
    return pdx_cci_tx(&gHw.cci,!uw&&id!=650,w,end+2);
}
static int revokeLens(){
    grant={};measuredCode=requestedCode=-1;
    return lensOwner.shutdown();
}
static unsigned wireLens(){
    const unsigned lens[]={0,563,888,650};
    return lens[gLive.route&3];
}
// c46: SID 0x1c on CCI0 master 0. wireTx and wireAperture take their words and addresses for it from PdxTeleServo.h only.
static int wireBus(unsigned id,unsigned m,unsigned sid,unsigned reg,uint8_t *dst,unsigned n);
#if PDX_DEV_DIAG
static int teleTx(unsigned reg,unsigned word){return wireTx(650,reg,word,2);}
static int teleRx(unsigned reg,uint8_t *dst,unsigned n){return wireBus(650,0,0x1c,reg,dst,n);}
static const TeleBus teleBus={teleTx,teleRx,[]()->uint64_t{return opNow(nullptr);},[](unsigned us){IODelay(us);}};
#endif
static void wireEnd(){
    liveLock(nullptr);
#if PDX_DEV_DIAG
    teleRun().lost(teleBus);
#endif
    lensOwner={};settledFrame=0;grant={};probe={};measuredCode=requestedCode=-1;wireSequence=0;wireScore=wireActions=wirePending=0;
    keys={};keyProvider=false;
    liveUnlock(nullptr);
}
static int wireBus(unsigned id,unsigned m,unsigned sid,unsigned reg,uint8_t *dst,unsigned n){
    if(!gHw.cci_open||!gHw.titan_ready||gHw.st.stuck||
       gHw.chip_id!=(id==563?0x563:id==888?0x888:0x650)||
       !wireAperture(id,gHw.cci.bus,m,sid,reg,n))return -1;
    return pdx_read_internal(id==563,&gHw.cci,m,(uint8_t)sid,(uint16_t)reg,dst,n);
}
static void wireDrive(unsigned sensor,unsigned epoch){
    liveLock(nullptr);
    int rc=0;
    if(!grant.operatorEnabled||gLive.stop){
        rc=revokeLens();
    }else if(probe.rc||probe.epoch!=epoch||probe.sensor!=sensor||grant.epoch!=epoch||
             sensor!=wireLens()||proofFaults!=wireFaults()||!gRear.bus.inspected||!gRear.bus.calGood){
        rc=-1;
    }else if(!lensOwner.active){
        if(lensOwner.booting||lensOwner.landing)rc=lensOwner.resume();
        else{
        {const unsigned runs=wireTrace.runs+1;wireTrace=WireTrace{};wireTrace.runs=runs;}
        wireTrace.lens=sensor;wireTrace.begin=liveNow(nullptr);
        lensOwner.now=[]()->uint64_t{return liveNow(nullptr);};
        rc=lensOwner.start(grant,{wireBus,wireTx,[](unsigned ms){IOSleep(ms);},wireFaults});
        }
        wireTrace.end=liveNow(nullptr);
        const bool waiting=rc==1;
        if(waiting)rc=0;
        else{
        if(!rc)grant.position=grant.servoReady=true;
        settledFrame=gLive.sequence+2;
        }
    }else{
        rc=lensOwner.observe(lensOwner.code);
        if(!rc&&requestedCode>=0&&requestedCode!=lensOwner.code){
            rc=lensOwner.move(grant,requestedCode);
            settledFrame=gLive.sequence+2;
        }
        requestedCode=-1;
    }
    if(rc){
        if(!wireTrace.failed)wireTrace.failed=liveNow(nullptr);
        autoFocus.bad[gLive.route&3]++;
        revokeLens();probe.rc=-1;
        gLive.stop=1;gLive.sys.wake(gLive.sys.ctx);
    }else if(lensOwner.active)measuredCode=lensOwner.code;
    liveUnlock(nullptr);
}
static int wirePM(unsigned ppid,uint8_t reg,uint8_t *out,unsigned *channel){
    int apid=-1,owner=-1;
    if((ppid!=0x1ee&&ppid!=SH_SNAPSHOT_PPID&&ppid!=SH_FOCUS_PPID)||
       spmiFind(ppid,&apid,&owner)||owner||apid<0||apid>=1024)return -1;
    if(sony_shared_config_lock())return -1;
    const uint32_t map=gWin[kSpmiCore].words[BR_APID_MAP/4+apid];
    const br_arbiter arb={gWin[kSpmiCore].words,gWin[kSpmiCnfg].words,0};
    int rc=-1;
    if(((map>>8)&4095)==ppid&&!(gWin[kSpmiCnfg].words[apid]&7)&&
       (ppid==0x1ee||(reg==0x10&&(map&(1u<<24)))))
        rc=br_read8(gWin[kSpmiObs].words,&arb,apid,reg,out);
    sony_shared_config_unlock();
    if(!rc&&channel)*channel=(unsigned)apid;
    return rc;
}
static int wireKeys(uint8_t r[2],unsigned ch[2]){
    return wirePM(SH_FOCUS_PPID,0x10,r,ch)||wirePM(SH_SNAPSHOT_PPID,0x10,r+1,ch+1)||ch[0]==ch[1]?-1:0;
}
extern "C" uint64_t pdx_cam_battery(void);
extern "C" void pdx_battery_poke(void);
struct WireLightOwner {
    WireFlash lamp;
    uint64_t until,deadline;
    unsigned generation;
    bool worker,armed;
    int last;
};
static WireLightOwner light;
static int wireWrite(void *,unsigned off,uint8_t value){
    bool disable=(off==PF_MODULE||off==PF_CHANNEL)&&!value;
    if(!disable&&(!light.armed||!light.worker||
       !((off==PF_TIMER&&value==0x89)||(off==PF_CURRENT&&value==1)||
         (off==PF_MODULE&&value==128)||(off==PF_CHANNEL&&value==1))))return -1;
    if(!disable&&liveNow(nullptr)>=light.deadline)return -1;
    if(value&&(off==PF_CHANNEL||off==PF_MODULE)){
        PfSense v={};v.now_ms=liveNow(nullptr);
        if(pf_battery(&v,pdx_cam_battery()))return -1;
    }
    return opSpmiWr(nullptr,0x1ee,(uint8_t)off,value);
}
static int wireSense(void *,PfSense *v){
    uint8_t rev=0,sub=0,rt=0,a=0,b=0,res=0;
    unsigned ap=0;
    auto rd=[&](uint8_t reg,uint8_t &val){
        return wirePM(0x1ee,reg,&val,&ap)||ap!=591;
    };
    if(rd(0,rev)||rev!=1||rd(5,sub)||sub!=7||rd(16,rt)||rt||rd(6,a)||a||
       rd(7,b)||b||rd(PF_IRES,res)||(res&15)||rd(PF_MODULE,v->module)||
       rd(PF_CHANNEL,v->channels)||rd(PF_TIMER,v->timer[0])||rd(PF_CURRENT,v->current[0]))return -1;
    v->now_ms=liveNow(nullptr);
    v->ires_ok=v->timed_pulse=1;
    return pf_battery(v,pdx_cam_battery());
}
static int wireTimer(void *,uint64_t);
static WireFlashOps wireOps(){
    return {nullptr,wireSense,wireWrite,wireTimer,light.generation,light.generation,light.armed?3u:0u};
}
// Always read back darkness even if battery/OTST status stopped qualifying.
static int wireOff(int reason){
    WireFlash &f=light.lamp;
    light.armed=false;light.until=0;
    bool owned=f.touched;
    auto ops=wireOps();
    int rc=wireDark(f,ops,reason);
    if(owned){
        uint8_t m=255,c=255;
        int a=wirePM(0x1ee,PF_MODULE,&m,nullptr);
        int b=wirePM(0x1ee,PF_CHANNEL,&c,nullptr);
        f.touched=a||b||m||c;
        if(f.touched)rc=pf_stop(&f.s,PF_FAULT);
        f.s.ready=liveNow(nullptr)+250;
    }
    return light.last=rc;
}
static void wireWatchdog(void *,wait_result_t){
    IOLockLock(gFlashLock);
    while(light.armed){
        uint64_t now=liveNow(nullptr);
        if(now>=light.deadline){
            wireOff(now>light.deadline+2?PF_TIMEOUT:0);break;
        }
        unsigned ms=(unsigned)(light.deadline-now);
        IOLockUnlock(gFlashLock);IOSleep(ms);IOLockLock(gFlashLock);
    }
    if(light.lamp.touched)wireOff(PF_FAULT);
    light.worker=false;IOLockUnlock(gFlashLock);
    thread_terminate(current_thread());
}
static int wireTimer(void *,uint64_t until){
    if(until<=liveNow(nullptr))return -1;
    light.deadline=until;
    if(light.worker)return 0;
    thread_t th=nullptr;
    if(kernel_thread_start(wireWatchdog,nullptr,&th)!=KERN_SUCCESS)return -1;
    thread_deallocate(th);
    light.worker=true;return 0;
}
static unsigned wireFlash(char *out,unsigned size){
    light.until=0;
    if(light.worker||light.lamp.touched)return snprintf(out,size,"ERR FLASHPROBE busy/dirty rc=-1\n");
    pdx_battery_poke();
    // IRQ handler at 22dc..2318 reads RT_STS and STATUS1/2. No guess at thermal bits.
    static const uint8_t offsets[]={0x10,6,7,PF_MODULE,PF_IRES,PF_CHANNEL,0x42,0x43,0x44,0x45,0x3e,0x3f,0x40,0x41,0,5};
    uint8_t r[16]={};unsigned first=0;
    for(unsigned i=0;i<sizeof r;i++){
        unsigned ch=0;
        if(wirePM(0x1ee,offsets[i],r+i,&ch)||(i&&first!=ch))
            return snprintf(out,size,"ERR FLASHPROBE pp=1ee at=%x rc=-1 locked=1\n",offsets[i]);
        first=ch;
    }
    PfSense v={};PfState state={};
    if(!wireSense(nullptr,&v)&&!pf_monitor(&state,&v)&&!v.module&&!v.channels&&
       light.lamp.s.stage==PF_IDLE&&v.now_ms>=light.lamp.s.ready){
        light.until=v.now_ms+4000;
        if(!++light.generation)++light.generation;
    }
    return snprintf(out,size,"OK FLASHPROBE pp=1ee ap=%u rt=%02x status=%02x/%02x mod=%02x ires=%02x ch=%02x ma_code=%02x,%02x,%02x,%02x timer=%02x,%02x,%02x,%02x rev=%x subtype=%x otst=%x limit_ma=%u ires12500_mask=%x timer_ms=%u,%u,%u,%u hw_cutoff=unknown armed=0 eligible=%u temp_c=%d mv=%d last=%d\n",first,r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7],r[8],r[9],r[10],r[11],r[12],r[13],r[14],r[15],
        r[2]&48,wireDerate(r[2]),(~r[4])&15,wireTimerMs(r[10]),wireTimerMs(r[11]),wireTimerMs(r[12]),wireTimerMs(r[13]),!!light.until,v.temp_c,v.mv,light.last);
}
}
static int wirePark(){
#if PDX_DEV_DIAG
    liveLock(nullptr);teleRun().step(teleBus,true);int rc=revokeLens();liveUnlock(nullptr);return rc;
#else
    liveLock(nullptr);int rc=revokeLens();liveUnlock(nullptr);return rc;
#endif
}
extern "C" bool sony_shutter_channels(uint32_t *,uint32_t *,bool *);
extern "C" void sony_shutter_notify(unsigned);
extern "C" bool sony_shutter_channels(uint32_t *a,uint32_t *b,bool *sleep){
    if(!a||!b||!sleep||__atomic_load_n(&gLiveInit,__ATOMIC_ACQUIRE)!=2)return false;
    liveLock(nullptr);
    bool active=keyProvider&&wireLens()&&gLive.state==PDX_CAM_LIVE_RUNNING&&!gLive.stop;
    if(active){*a=provedKeys[0];*b=provedKeys[1];*sleep=false;}
    liveUnlock(nullptr);return active;
}
extern "C" void sony_shutter_notify(unsigned bits){
    if(__atomic_load_n(&gLiveInit,__ATOMIC_ACQUIRE)!=2)return;
    liveLock(nullptr);
    if(keyProvider&&!gLive.stop)wireActions|=bits&31;
    liveUnlock(nullptr);
}
// Called with the session's lock held, for the sensor that is running.
static bool wireArm(unsigned lens){
    const auto &b=gRear.bus;
    bool ok=!lensOwner.touched&&!grant.operatorEnabled&&!gLive.stop&&
        gLive.state==PDX_CAM_LIVE_RUNNING&&!probe.rc&&probe.sensor==lens&&
        probe.epoch==gLive.sessions&&b.inspected&&b.calGood;
    grant={};requestedCode=measuredCode=-1;
    if(ok&&lens==563){
        const uint8_t *u=b.audit+0x5650;
        ok=!__builtin_memcmp(u+0x30,"AK7377AA",8)&&wireBE(u+0x84)==367&&
            wireBE(u+0x86)==390&&wireBE(u+0x88)==655;
        grant.permit={563,0,gLive.sessions,0x7377aa,0x7377aa,0x16f028f,0x16f028f,367,655,0,0};
    }else if(ok&&lens==888){
        ok=probe.hasPos&&probe.word[0]==1&&probe.bytes==0x5650&&probe.word[1]==175&&
            probe.word[2]==805&&probe.word[3]==0x16903040&&wireBE(b.cal+0x50)==0x58b2&&
            wireBE(b.cal+0x1575)==0x7de;
        grant.permit={888,0,gLive.sessions,0x16903040,0x16903040,0x58b207de,0x58b207de,175,805,0,0};
    }else ok=false;
    grant.epoch=gLive.sessions;
    grant.identity=grant.limits=grant.operatorEnabled=ok;
    return ok;
}
static void wireAuto(){
    auto &a=autoFocus;
    const unsigned at=gLive.route&3,lens=wireLens();
    if(a.epoch!=gLive.sessions){a.epoch=gLive.sessions;a.stage=a.frames=0;}
    if(!a.on||a.stage>1||(lens!=563&&lens!=888)||a.bad[at]||gLive.stop||gLive.state!=PDX_CAM_LIVE_RUNNING||
       gLive.owner==&gCtlOwner||!gRear.bus.inspected||!gRear.bus.calGood)return;
    if(!a.stage){
        if(++a.frames<12||probe.rc==1||grant.operatorEnabled||lensOwner.touched)return;
        if(lens==888&&!(gLive.route&PDX_ALLOW_IMX888)){a.stage=3;return;}
        grant={};requestedCode=measuredCode=-1;probe={};probe.rc=1;probe.sensor=lens;probe.epoch=gLive.sessions;probe.requestPos=lens==888;
        a.stage=1;return;
    }
    if(probe.rc==1)return;
    if(wireArm(lens)){a.stage=2;a.armed++;}
    else{a.stage=3;a.bad[at]++;}
}
static void pdxWireFrame(){
    liveLock(nullptr);
    wireAuto();
    bool run=!gLive.stop&&probe.rc==1&&probe.epoch==gLive.sessions&&probe.sensor==wireLens();
    unsigned sensor=wireLens(),epoch=gLive.sessions;
    WireProbe copy=probe;
    bool buttons=keyProvider&&!gLive.stop;
    liveUnlock(nullptr);
    if(run){
        const unsigned recoveries=wireFaults();
#if PDX_DEV_DIAG
        copy.rc=wireReadChunk(copy,copy.epoch,gHw.cci.bus,wireBus,teleRam);
        if(!copy.rc&&copy.sensor==650){
            PdxRLgit v={(uint16_t)copy.word[0],(uint16_t)copy.word[1],(uint16_t)copy.word[2],(uint16_t)copy.word[3]};
            copy.hasPos=!pdxRLgitMatch(PDXR_AF,v); /* 650: chip and firmware words known */
            copy.dac=!pdxRFactory(650,{teleRam,sizeof teleRam});
        }
#else
        copy.rc=copy.sensor==650 ? -1 : wireReadChunk(copy,copy.epoch,gHw.cci.bus,wireBus,nullptr);
#endif
        if(!copy.rc&&copy.sensor==888){
            const auto &b=gRear.bus;
            if(b.calGood&&b.calBytes==PDXR_CAL_BYTES&&!pdxRCalCheck(b.cal)){
                copy.bytes=b.inspected?0x5650:PDXR_CAL_BYTES;
                copy.word[1]=wireBE(b.cal+0x84);
                copy.word[2]=wireBE(b.cal+0x88);
                copy.word[3]=pdxRBuTarget(wireBE(b.cal+0x16));
            }
        }
        liveLock(nullptr);
#if PDX_DEV_DIAG
        if(copy.sensor==650)teleHave=copy.bytes==sizeof teleRam;
#endif
        if(!gLive.stop&&gLive.sessions==copy.epoch){
            probe=copy;proofFaults=recoveries;
            if(wireFaults()!=recoveries){
                grant={};keyProvider=false;wireActions=0;
                gLive.stop=1;gLive.sys.wake(gLive.sys.ctx);
            }
        }
        liveUnlock(nullptr);
    }
    wireDrive(sensor,epoch);
#if PDX_DEV_DIAG
    // Outside the lock like every other transfer; the command thread only starts a run or reads a finished one.
    liveLock(nullptr);
    const bool wake=teleWake.busy()&&!gLive.stop&&teleWake.epoch==gLive.sessions&&wireLens()==650;
    liveUnlock(nullptr);
    if(wake){
        teleRun().step(teleBus,false);
        if(teleWake.unsafe()){
            liveLock(nullptr);gLive.stop=1;gLive.sys.wake(gLive.sys.ctx);liveUnlock(nullptr);
        }
    }
#endif
#ifndef SONY_SHUTTER_PROVIDER
    if(buttons){
        uint8_t r[2]={};unsigned ch[2]={};
        int rc=wireKeys(r,ch);
        liveLock(nullptr);
        if(keyProvider){
            bool ok=!rc&&ch[0]==provedKeys[0]&&ch[1]==provedKeys[1];
            wireActions|=sh_sample(&keys,liveNow(nullptr),ok,r[0],r[1],0);
            if(!ok)keyProvider=false;
        }
        liveUnlock(nullptr);
    }
#else
    (void)buttons;
#endif
}
static int wireReply(const void *who,uint64_t sequence,uint64_t payload,WireReply *r){
    liveLock(nullptr);
    if(gLive.owner!=who||gLive.stop||gLive.held==PDX_LIVE_NO_SLOT||
       gLive.held_sequence!=sequence||wireSequence==sequence||(payload>>44)){
        liveUnlock(nullptr);return -1;
    }
    wireSequence=sequence;wireScore=(uint32_t)payload;wirePending+=(unsigned)(payload>>32)&1;
    *r={};r->rc=-1;r->position=-1;r->sensor=wireLens();r->epoch=gLive.sessions;
    if(!wireAllow(grant,r->sensor,r->epoch,measuredCode)){
        r->armed=1;r->rc=sequence<settledFrame?1:0;r->position=measuredCode;
        r->version=grant.permit.version;r->checksum=grant.permit.checksum;
        r->low=grant.permit.low;r->high=grant.permit.high;
        int code=(int)(payload>>33)-1;
        if((payload>>32)&1)requestedCode=-1;
        else if(code>=0&&!wireAllow(grant,r->sensor,r->epoch,code))requestedCode=code;
    }
    r->events=wireActions;wireActions=0;
    liveUnlock(nullptr);return 0;
}
static bool wireDone(const char *p){
    while(*p==' '||*p=='\r'||*p=='\n')++p;
    return !*p;
}
// Called with the session's lock held. All but RESULT start one run per power-up, each only after a clean run of the one before it since boot;
// once a run with current in the motors went wrong (top=-1), nothing may start again until the next boot.
#if PDX_DEV_DIAG
static unsigned teleCmd(const char *p,char *out,unsigned size){
    static const char *const names[]={"HALL","ZERO","HOLD","DRY","NUDGE","CENTRE","WIDE","RESULT"};
    unsigned what=0;
    while(what<8&&!word(p,names[what]))++what;
    if(what==8)return 0;
    TeleWake &w=teleRun();
    const bool idle=wireDone(p)&&!w.busy();
    if(idle&&what==7&&w.run){
        unsigned n=snprintf(out,size,"%s AFSERVO run=%u level=%u epoch=%u primary=%d line=%d cleanup=%x cut=%u frames=%u wall_us=%u n=%u top=%d why=%u phase=%u period=%u place=%u drive=%d/%d last=%d/%d\n",
            w.s.good()?"OK":"ERR",w.run,w.s.level,w.epoch,w.s.primary,w.s.failed,w.s.cleanup,w.s.powerOff,w.frames,(unsigned)(w.end-w.begin),w.n,
            w.top,w.s.z.why,w.s.z.phase,w.period,w.s.z.place,w.s.z.drive[0],w.s.z.drive[1],w.s.z.last[0],w.s.z.last[1]);
        for(unsigned i=0;i<w.n&&n+32<size;i++)
            n+=snprintf(out+n,size-n,"%u:%04x:%d@%u%c",w.log[i].line,w.log[i].v,w.log[i].rc,w.log[i].at,i%8==7?'\n':' ');
        return n+snprintf(out+n,size-n,"\n");
    }
    if(idle&&w.may(what)&&!probe.rc&&teleHave&&wireLens()==650&&gLive.state==PDX_CAM_LIVE_RUNNING&&!gLive.stop&&gLive.produced>=30&&
       probe.sensor==650&&probe.epoch==gLive.sessions&&!grant.operatorEnabled&&!lensOwner.touched&&
       !(w.run&&w.epoch==gLive.sessions))w.ask(what,gLive.sessions);
    return snprintf(out,size,"%s AFSERVO run=%u state=%u\n",w.busy()?"PENDING":"ERR",w.run,w.state);
}
#endif
static unsigned wireCmd(const char *p,char *out,unsigned size){
    bool test=word(p,"FLASHPROBE");
    if(test||word(p,"FLASH")){
        if(!liveReady()||!gFlashLock)return snprintf(out,size,"ERR FLASH rc=-1\n");
        IOLockLock(gFlashLock);
        unsigned n=0;
        if(test&&wireDone(p))n=wireFlash(out,size);
        else{
            bool set=!test&&word(p,"ARMED"),off=set&&word(p,"0")&&wireDone(p);
            bool on=set&&!off&&word(p,"1")&&wireDone(p);
            int rc=-1;
            if(off)rc=wireOff(0);
            else if(on&&!light.worker&&!light.lamp.touched&&liveNow(nullptr)<light.until){
                light.until=0;light.armed=true;
                auto ops=wireOps();
                rc=wireFlashStart(light.lamp,ops,{PF_PULSE,1,1,100,0});
                if(rc)wireOff(PF_FAULT);
            }
            n=snprintf(out,size,"%s FLASH rc=%d armed=%u dirty=%u last=%d\n",rc?"ERR":"OK",rc,
                light.armed,light.lamp.touched,light.last);
        }
        IOLockUnlock(gFlashLock);return n;
    }
    bool button=word(p,"SHUTTER"),af=!button&&word(p,"AFPROBE");
    if(!button&&!af&&!word(p,"AF"))return 0;
    if(!liveReady())return snprintf(out,size,"ERR WIRE rc=-1\n");
    if(button){
        bool set=word(p,"EN"),enable=set&&word(p,"1"),disable=set&&!enable&&word(p,"0");
        if((set&&!enable&&!disable)||!wireDone(p))return snprintf(out,size,"ERR SHUTTER rc=-1\n");
        uint8_t r[2]={};unsigned ch[2]={};
        int rc=disable?0:wireKeys(r,ch);
        liveLock(nullptr);
        if(set){
            keyProvider=false;keys={};wireActions=0;
            if(enable){
                if(!rc&&wireLens()&&(r[0]&r[1]&1)&&gLive.state==PDX_CAM_LIVE_RUNNING&&!gLive.stop){
                    provedKeys[0]=ch[0];provedKeys[1]=ch[1];keyProvider=true;
                }else rc=-1;
            }
        }
        unsigned on=keyProvider;liveUnlock(nullptr);
        return snprintf(out,size,"%s SHUTTER rc=%d en=%u sampled=%u focus78f=%u/%x snap78e=%u/%x\n",rc?"ERR":"OK",rc,on,!disable&&!rc,ch[0],r[0],ch[1],r[1]);
    }
    liveLock(nullptr);
    unsigned lens=wireLens();
    if(!af){
        if(word(p,"AUTO")){
            const bool no=word(p,"0"),yes=!no&&word(p,"1"),good=wireDone(p);
            if(good&&(no||yes)){autoFocus.on=yes;if(yes)for(unsigned &n:autoFocus.bad)n=0;}
            const auto a=autoFocus;
            const unsigned cal=gRear.bus.calGood,seen=gRear.bus.inspected;
            liveUnlock(nullptr);
            return snprintf(out,size,"%s AF AUTO on=%u stage=%u armed=%u bad=%u/%u cal=%u/%u boot=%u step=%u rc=%d ms=%u waits=%u again=%u\n",good?"OK":"ERR",a.on,a.stage,a.armed,
                a.bad[1],a.bad[2],cal,seen,gAutoCal.state,gAutoCal.step,gAutoCal.rc,gAutoCal.ms,gAutoCal.waits,gAutoCal.again);
        }
        bool en=word(p,"EN"),off=en&&word(p,"0")&&wireDone(p);
        bool on=en&&!off&&word(p,"1")&&wireDone(p);
        const bool ok=on&&wireArm(lens);
        if(!on){grant={};requestedCode=measuredCode=-1;}
        autoFocus.epoch=gLive.sessions;autoFocus.stage=3;
        bool pending=ok||lensOwner.touched;
        liveUnlock(nullptr);
        return snprintf(out,size,"%s AF rc=%d armed=%u pending=%u\n",off||ok?"OK":"ERR",off||ok?0:-1,ok,pending);
    }
#if PDX_DEV_DIAG
    {
        const char *q=p;
        if(word(q,"650")){const unsigned n=teleCmd(q,out,size);if(n){liveUnlock(nullptr);return n;}}
    }
#endif
    const bool trace=word(p,"TRACE")&&wireDone(p);
    bool poll=trace||wireDone(p);
#if PDX_DEV_DIAG
    unsigned request=word(p,"563")?563:word(p,"IMX888")?888:word(p,"650")?650:0;
#else
    unsigned request=word(p,"563")?563:word(p,"IMX888")?888:0;
#endif
    if(!poll){
        bool pos=request==888&&word(p,"POS");
        if(!request||!wireDone(p)||request!=lens||gLive.state!=PDX_CAM_LIVE_RUNNING||gLive.stop||
#if PDX_DEV_DIAG
           (lens==888&&!(gLive.route&PDX_ALLOW_IMX888))||probe.rc==1||grant.operatorEnabled||lensOwner.touched||teleWake.busy()){
#else
           (lens==888&&!(gLive.route&PDX_ALLOW_IMX888))||probe.rc==1||grant.operatorEnabled||lensOwner.touched){
#endif
            liveUnlock(nullptr);return snprintf(out,size,"ERR AFPROBE rc=-1 active=%u\n",lens);
        }
#if PDX_DEV_DIAG
        if(lens==650)teleHave=false;
#endif
        grant={};requestedCode=measuredCode=-1;probe={};probe.rc=1;probe.sensor=lens;probe.epoch=gLive.sessions;probe.requestPos=pos;
    }
    unsigned errors=grant.operatorEnabled?lensOwner.fault:proofFaults;
    int position=measuredCode;unsigned active=lensOwner.active,dirty=lensOwner.touched;
    const WireTrace tr=wireTrace;
    WireProbe s=probe;unsigned armed=grant.operatorEnabled;unsigned score=wireScore,requests=wirePending;
    liveUnlock(nullptr);
    if(trace){
        const WireTrace &t=tr;
        unsigned m=(unsigned)snprintf(out,size,"OK AFTRACE runs=%u lens=%u step=%u why=%u reg=%x state=%x polls=%u reads=%u first_bad=%u/%u/%x/%x/%u pos=%08x want=%u settle=%u off=%u init=%u fail=%u frames=%u busy=%x\n",
            t.runs,t.lens,t.step,t.why,t.reg,t.state,t.polls,t.reads,t.bad,t.badWhy,t.badReg,t.badState,t.badPolls,t.pos,t.want,t.settle,t.off,
            (unsigned)((t.end-t.begin)/1000),t.failed?(unsigned)((t.failed-t.begin)/1000):0,t.frames,t.busy);
        for(unsigned i=0;i<wirePlaceCount&&m+32<size;i++){
            const WirePlace &w=wirePlaces[i];
            m+=(unsigned)snprintf(out+m,size-m,"%s%u:%x/%x@%u",i%8?" ":"\nat ",w.want,w.at,w.rest,w.ms);
        }
        if(m+2<size){out[m++]='\n';out[m]=0;}
        return m;
    }
    if(!s.sensor)return snprintf(out,size,"ERR AFPROBE no current sample rc=-1\n");
    unsigned n=snprintf(out,size,"%s AFPROBE lens=%u epoch=%u rc=%d raw=%x/%x/%x/%x bytes=%u check=%u score=%u rescan=%u armed=%u active=%u dirty=%u code=%d bus_at_probe=%u\n",
        s.rc<0?"ERR":s.rc?"PENDING":"OK",s.sensor,s.epoch,s.rc,s.word[0],s.word[1],s.word[2],s.word[3],s.bytes,s.curve.checked,score,requests,armed,active,dirty,position,errors);
    if(!s.rc&&n<size&&s.sensor==888)
        n+=snprintf(out+n,size-n,"pos_read=%u dac_code=%u bits76=%u bit5=%u cache=%u fw_target=%x sample=prearm\n",
             (unsigned)s.hasPos,s.dac,s.status2,s.status1,s.bytes,s.word[3]);
    if(!s.rc&&n<size&&s.sensor==563)
        n+=snprintf(out+n,size-n,"init_candidate=%u move_candidate=%u move_pad=%u sample=prearm\n",
            ((s.word[0]&15)<<8)|(s.word[0]>>8),s.word[0]>>6,s.word[0]&63);
    if(!s.rc&&n<size&&s.sensor==650)n+=snprintf(out+n,size-n,"id_ok=%u factory_ok=%u\n",(unsigned)s.hasPos,s.dac);
    if(s.curve.checked&&!s.rc)for(unsigned i=0;i<9&&n<size;++i)
        n+=snprintf(out+n,size-n,"k=%d A=%d B=%d C=%d\n",af_keys[i],s.curve.raw[0][i],s.curve.raw[1][i],s.curve.raw[2][i]);
    return n<size?n:size-1;
}
