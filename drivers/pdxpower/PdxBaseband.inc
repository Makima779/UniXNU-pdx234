// M7.1 discovery and local session lifecycle only. No modem or user memory I/O.
extern "C" void proc_selfname(char *,int);
struct BBTrace {unsigned matches,cc,opens,ccOpen,accepted,methods,last,first,opened,closed;};
static BBTrace bt[6]; // c66: slot5 = ApplePPM
static unsigned ppmHide66,ppmHideEv66;
static unsigned sel369,sel3G69,sel3Last69; // c69: sel 3 answers / answers with gGlinkMStarted=1 / last glink
static unsigned ctl67[2],ctlLast67[2]; // c67: [0]=sel 1 PowerOnModem, [1]=sel 22 SetManagerState
static unsigned bbStage;
extern "C" unsigned pdx_fw70_count;
extern "C" int pdx_fw70_error;
static bool bbCC(){
    char n[17]={};proc_selfname(n,sizeof n);return !strcmp(n,"CommCenter");
}
static void bbInc(unsigned &v){__atomic_fetch_add(&v,1u,__ATOMIC_RELAXED);}
extern "C" int proc_selfpid(void);
extern "C" proc_t proc_find(int);
extern "C" int proc_rele(proc_t);
extern "C" void proc_name(int,char *,int);
extern "C" void psignal(proc_t,int);
extern "C" int pdx_cc_pid71;
static unsigned ccSys86,ccIO86,otherOne86,otherZero86;
static unsigned ccHealB13,ccHealMsB13,ccHeal84[4]; // b1: [0]=skipName [1]=busy-defer [2]=deadline ms [3]=fix84 mode
extern "C" boolean_t task_get_platform_binary(task_t);
struct BB62Event { unsigned ready,ms,pid; char text[212]; };
#if PDX_DEV_DIAG
#define EV62N 1536u // c73: was 512 (c72 dropped 93)
static BB62Event ev62[EV62N];
static unsigned used62;
static BB62Event *alloc62(){
    unsigned i=__atomic_fetch_add(&used62,1u,__ATOMIC_RELAXED);
    if(i>=EV62N)return nullptr;
    auto *e=&ev62[i];e->ms=lossClock();e->pid=(unsigned)proc_selfpid();return e;
}
#else
static BB62Event *alloc62(){return nullptr;}
#endif
static void event62(const char *op,const char *key,unsigned slot,unsigned code,unsigned a,unsigned b,unsigned rc){
    auto *e=alloc62();if(!e)return;
    char name[34]={};proc_selfname(name,sizeof name);
    snprintf(e->text,sizeof e->text,"%s name=%.32s key=%.90s slot=%u code=%u a=%u b=%u rc=%x",op,name,key,slot,code,a,b,rc);
    nstore(e->ready,1);
}
extern "C" void bb_io63(const char *,const char *,unsigned,unsigned);
static int bbSlot64(const char *c){
    if(!c)return -1;
    if(!strcmp(c,"AppleBaseband")||!strcmp(c,"AppleBasebandUserClient"))return 0; // c65
    if(!strcmp(c,"ApplePPM")||!strcmp(c,"ApplePPMUserClient"))return 5; // c66
    if(!strcmp(c,"AppleIPAppender")||!strcmp(c,"AppleIPAppenderUserClient"))return 4;
    if(!strcmp(c,"AppleBasebandPCIControl")||!strcmp(c,"AppleBasebandPCIControlUserClient"))return 1;
    if(!strcmp(c,"AppleBasebandPCIInterface")||!strcmp(c,"AppleBasebandPCIUserClient"))return 2;
    return -1;
}
extern "C" void bb_io63(const char *op,const char *cls,unsigned type,unsigned rc){
    int sl=bbSlot64(cls);
    if(sl>=0)event62(op,cls,(unsigned)sl,type,0,0,rc);
}
extern "C" void bb_exit62(int,int,unsigned,unsigned long long,const char *,unsigned);
extern "C" void bb_exit62(int pid,int rv,unsigned ns,unsigned long long reason,const char *msg,unsigned len){
    auto *e=alloc62();if(!e)return;
    e->pid=(unsigned)pid;
    char reasonText[132]={};unsigned digits=0;
    for(unsigned i=0;msg && i<len && i<sizeof(reasonText)-1 && msg[i];i++){
        char ch=msg[i];digits=(ch>='0'&&ch<='9')?digits+1:0;
        reasonText[i]=digits>4?'*':(ch>=32&&ch<=126?ch:' ');
    }
    snprintf(e->text,sizeof e->text,"exit rv=%x sig=%u ns=%u reason=%llx desc=%s",rv,(unsigned)rv&127,ns,reason,reasonText);
    nstore(e->ready,1);
}
extern "C" void bb_fault62(int,unsigned long long,unsigned long long,unsigned long long,unsigned long long,unsigned long long,unsigned long long);
extern "C" void bb_fault62(int pid,unsigned long long x0,unsigned long long pc,unsigned long long lr,unsigned long long a,unsigned long long b,unsigned long long c){
    auto *e=alloc62();if(!e)return;e->pid=(unsigned)pid;
    snprintf(e->text,sizeof e->text,"fault pc=%llx lr=%llx frame=%llx,%llx,%llx x0=%llx",pc,lr,a,b,c,x0);
    nstore(e->ready,1);
}
#if PDX_DEV_DIAG
static unsigned page62(const char *s,char *out,unsigned size){
    unsigned at=0;
    while(*s>='0' && *s<='9' && at<=EV62N)at=10*at+(*s++-'0');
    unsigned total=nload(used62),limit=total>EV62N?EV62N:total;
    if(*s || at>limit || size<512)return snprintf(out,size,"bad cursor\n");
    unsigned n=0;
    for(;at<limit && n+330<size;at++){
        auto &e=ev62[at];if(!nload(e.ready))break;
        n+=snprintf(out+n,size-n,"%u %u pid=%u %s\n",at,e.ms,e.pid,e.text);
    }
    return n+snprintf(out+n,size-n,"next=%u count=%u drop=%u\n",at,limit,total-limit);
}
#endif
static volatile unsigned resetMapArmed95 = 0;
#include "PdxBoot73.inc"
// c74: argument shape/values of every slot 0/2/3 method (event key) and SetBasebandState (27) / get (26).
static unsigned st74,st74n,st74hi,get74n,st74ms;
#if PDX_DEV_DIAG
static void args74(char *k,unsigned sz,IOExternalMethodArguments *a){
    const unsigned n=a->scalarInputCount;
    const unsigned long long v0=n>0&&a->scalarInput?a->scalarInput[0]:0,v1=n>1&&a->scalarInput?a->scalarInput[1]:0;
    snprintf(k,sz,"n=%u v=%llx,%llx si=%u sid=%u so=%u sod=%u sc=%u as=%u",n,v0,v1,a->structureInputSize,
        a->structureInputDescriptor?(unsigned)a->structureInputDescriptor->getLength():0u,a->structureOutputSize,
        a->structureOutputDescriptor?(unsigned)a->structureOutputDescriptor->getLength():0u,
        a->scalarOutputCount,a->asyncWakePort!=MACH_PORT_NULL?a->asyncReferenceCount:0u);
}
#endif
static unsigned status74(char *out,unsigned size){
    return snprintf(out,size,"c74 st27=%u hi=%u n27=%u n26=%u ms=%u\n",nload(st74),nload(st74hi),nload(st74n),nload(get74n),nload(st74ms));
}
// c127: Lightweight AppleIPAppender 21-selector state (zero lock nesting, atomic pdpBlocked127 in br76).
struct Appender127 {
    uint32_t flowIds[16];
    uint32_t enabled, dormancyInterval, dormancyParam, lpThrottleEn, lpThrottleAct, blockCalls;
    int32_t linkQuality;
} appender127St;
static IOReturn appenderZeroStruct127(IOExternalMethodArguments *a){
    if(a->structureOutput&&a->structureOutputSize)bzero(a->structureOutput,a->structureOutputSize);
    if(a->structureOutputDescriptor){
        const IOByteCount len=a->structureOutputDescriptor->getLength();
        if(len&&len<=4096u){
            uint8_t z[64]={};
            for(IOByteCount off=0;off<len;off+=sizeof z){
                const IOByteCount chunk=len-off<sizeof z?len-off:sizeof z;
                a->structureOutputDescriptor->writeBytes(off,z,chunk);
            }
        }
    }
    return kIOReturnSuccess;
}
static IOReturn appenderZeroMixed127(IOExternalMethodArguments *a){
    appenderZeroStruct127(a);
    if(a->scalarOutput&&a->scalarOutputCount){
        for(uint32_t i=0;i<a->scalarOutputCount;++i)a->scalarOutput[i]=0;
    }
    return kIOReturnSuccess;
}
static IOReturn appender127(uint32_t sel,IOExternalMethodArguments *a){
    bbInc(bt[4].methods);nstore(bt[4].last,sel);
    if(!a)return kIOReturnBadArgument;
    switch(sel){
    case 0: {
        uint32_t tc=0,fid=0;
        if(a->structureInput&&a->structureInputSize>=8){
            const auto *p=(const uint32_t*)a->structureInput;tc=p[0];fid=p[1];
        }else if(a->scalarInput&&a->scalarInputCount>=2){
            tc=(uint32_t)a->scalarInput[0];fid=(uint32_t)a->scalarInput[1];
        }
        if(tc<16)__atomic_store_n(&appender127St.flowIds[tc],fid,__ATOMIC_RELAXED);
        return kIOReturnSuccess;
    }
    case 1: {
        const uint32_t tc=(a->scalarInput&&a->scalarInputCount>=1)?(uint32_t)a->scalarInput[0]:0u;
        if(tc<16)__atomic_store_n(&appender127St.flowIds[tc],0u,__ATOMIC_RELAXED);
        return kIOReturnSuccess;
    }
    case 2: {
        const uint32_t tc=(a->scalarInput&&a->scalarInputCount>=1)?(uint32_t)a->scalarInput[0]:0u;
        const uint32_t fid=tc<16?__atomic_load_n(&appender127St.flowIds[tc],__ATOMIC_RELAXED):0u;
        if(a->scalarOutput&&a->scalarOutputCount>=1){a->scalarOutput[0]=fid;a->scalarOutputCount=1;}
        return kIOReturnSuccess;
    }
    case 3: {
        const uint32_t en=(a->scalarInput&&a->scalarInputCount>=1&&a->scalarInput[0]!=0)?1u:0u;
        __atomic_store_n(&appender127St.enabled,en,__ATOMIC_RELAXED);
        if(a->scalarOutput&&a->scalarOutputCount>=1){a->scalarOutput[0]=en;a->scalarOutputCount=1;}
        return kIOReturnSuccess;
    }
    case 4: {
        if(a->structureInput&&a->structureInputSize>=8){
            const auto *p=(const uint32_t*)a->structureInput;
            __atomic_store_n(&appender127St.dormancyInterval,p[0],__ATOMIC_RELAXED);
            __atomic_store_n(&appender127St.dormancyParam,p[1],__ATOMIC_RELAXED);
        }
        return kIOReturnSuccess;
    }
    case 5:
        if(a->scalarOutput&&a->scalarOutputCount>=1){a->scalarOutput[0]=0;a->scalarOutputCount=1;}
        return kIOReturnSuccess;
    case 6:
        return appenderZeroStruct127(a);
    case 7: {
        appenderZeroStruct127(a);
        const uint8_t en=__atomic_load_n(&appender127St.enabled,__ATOMIC_RELAXED)?1u:0u;
        if(a->structureOutput&&a->structureOutputSize>=1)((uint8_t*)a->structureOutput)[0]=en;
        else if(a->structureOutputDescriptor&&a->structureOutputDescriptor->getLength()>=1)
            a->structureOutputDescriptor->writeBytes(0,&en,1);
        return kIOReturnSuccess;
    }
    case 8:
        if(a->scalarInput&&a->scalarInputCount>=1)
            __atomic_store_n(&appender127St.linkQuality,(int32_t)a->scalarInput[0],__ATOMIC_RELAXED);
        return kIOReturnSuccess;
    case 9:
    case 11:
        return kIOReturnSuccess;
    case 10:
    case 12:
    case 18:
        return appenderZeroMixed127(a);
    case 13:
        __atomic_store_n(&appender127St.lpThrottleEn,(a->scalarInput&&a->scalarInputCount>=1&&a->scalarInput[0]!=0)?1u:0u,__ATOMIC_RELAXED);
        return kIOReturnSuccess;
    case 14:
        __atomic_store_n(&appender127St.lpThrottleAct,(a->scalarInput&&a->scalarInputCount>=1&&a->scalarInput[0]!=0)?1u:0u,__ATOMIC_RELAXED);
        return kIOReturnSuccess;
    case 15:
    case 19:
        return appenderZeroStruct127(a);
    case 16: {
        if(!a->scalarInput||a->scalarInputCount<2||a->scalarInput[0]>=8u)return kIOReturnBadArgument;
        const uint32_t idx=(uint32_t)a->scalarInput[0];
        const bool blk=a->scalarInput[1]!=0;
        if(blk)__atomic_fetch_or(&br76.pdpBlocked127,1u<<idx,__ATOMIC_RELEASE);
        else __atomic_fetch_and(&br76.pdpBlocked127,~(1u<<idx),__ATOMIC_RELEASE);
        bbInc(appender127St.blockCalls);
        return kIOReturnSuccess;
    }
    case 17:
        if(a->scalarOutput&&a->scalarOutputCount>=1){a->scalarOutput[0]=0;a->scalarOutputCount=1;}
        return kIOReturnSuccess;
    case 20:
        return kIOReturnSuccess;
    default:
        return kIOReturnUnsupported;
    }
}
class PdxBBClient : public IOUserClient {
    OSDeclareDefaultStructors(PdxBBClient)
public:
    unsigned slot,active,dirs72,proto73;
    Passive81 passive81;
    bool closing73; // lk73, final close only
    IOReturn clientClose() override {
        if(proto73==4 && lk73)stop81(passive81,active,true,true);
        if(proto73<4 && lk73)abort73(proto73,this,&closing73); // c73
        nstore(dirs72,0);nstore(active,0);if(!isInactive())terminate();return kIOReturnSuccess;
    }
    task_t owner62;
    bool baseReady62;
    IOReturn readBase62(uint32_t sel, IOExternalMethodArguments *a){
        // c67: libTelephonyBasebandDynamic PowerOnModem (sel 1) / SetManagerState (sel 22) =
        // CallMethod(ctx,sel,&u64,1,NULL,0) on an InitContext'd (sel 15) connection. Record only, no action.
        if(a && (sel==26 || sel==27) && !a->asyncReferenceCount && !a->structureInputDescriptor && !a->structureOutputDescriptor &&
           !a->structureInputSize && !a->structureOutputSize){
            if(sel==27 && a->scalarInputCount==1 && a->scalarInput && !a->scalarOutputCount){
                const unsigned v=(unsigned)a->scalarInput[0];
                if(v==2)bbInc(ev79.s2);if(v==3)bbInc(ev79.s3);
                nstore(st74,v);nstore(st74hi,(unsigned)(a->scalarInput[0]>>32));bbInc(st74n);nstore(st74ms,lossClock());
                event62("st74","SetBasebandState",0,27,v,baseReady62?1u:0u,0);
                return kIOReturnSuccess;
            }
            if(sel==26 && !a->scalarInputCount && a->scalarOutputCount==1 && a->scalarOutput){
                a->scalarOutput[0]=nload(st74);bbInc(get74n);
                event62("st74","GetBasebandState",0,26,nload(st74),baseReady62?1u:0u,0);
                return kIOReturnSuccess;
            }
        }
        if(a && (sel==1 || sel==22) && !a->asyncReferenceCount && !a->structureInputDescriptor && !a->structureOutputDescriptor &&
           a->scalarInputCount==1 && a->scalarInput && !a->scalarOutputCount && !a->structureInputSize && !a->structureOutputSize){
            if(!baseReady62)return kIOReturnNotReady;
            const unsigned k=sel==1?0:1,v=(unsigned)a->scalarInput[0];
            bbInc(ctl67[k]);nstore(ctlLast67[k],v);
            event62("ctl67",sel==1?"PowerOnModem":"SetManagerState",0,sel,v,(unsigned)(a->scalarInput[0]>>32),0);
            return kIOReturnSuccess;
        }
        if(!a || a->asyncReferenceCount || a->structureInputDescriptor || a->structureOutputDescriptor ||
           a->structureOutputSize || a->scalarInputCount)return kIOReturnBadArgument;
        // 24A446: identification only. No payload retention and no control side effects.
        if(sel==15){
            if(a->scalarOutputCount || a->structureInputSize!=64 || !a->structureInput)return kIOReturnBadArgument;
            baseReady62=true;return kIOReturnSuccess;
        }
        // ResetDetection starts with a separate service connection before SelfIdentify.
        // Only the no-input, single-scalar status read is available on that connection.
        if(!baseReady62 && sel!=3)return kIOReturnNotReady;
        if((sel==16||sel==17||sel==18||sel==23||sel==42)&&!a->structureInputSize&&a->scalarOutputCount==1&&a->scalarOutput){
            a->scalarOutput[0]=sel==23?nload(ctlLast67[1]):(sel==18&&native_modem_ipa[IFatalMs]?1:0);
            return kIOReturnSuccess;
        }
        if(sel!=3 && sel!=11)return kIOReturnUnsupported;
        if(a->structureInputSize || a->scalarOutputCount!=1 || !a->scalarOutput)return kIOReturnBadArgument;
        // c69: sel 3 = CBC_GET_RESET (upstream always 0 = not held in reset). Read only, with fatal mirrored.
        if(sel==3){
            const unsigned g=__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE)?1u:0u;
            Ga5Trace::first(ga5.reset);
            bbInc(sel369);if(g)bbInc(sel3G69);nstore(sel3Last69,g);
            event62("sel369","GetReset",0,3,g,native_modem_ipa[IFatalMs]?1u:0u,0);
            a->scalarOutput[0]=native_modem_ipa[IFatalMs]?1:0;return kIOReturnSuccess;
        }
        if(!__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE) || native_modem_ipa[IFatalMs])return kIOReturnNotReady;
        // Only answer when the read-only modem status actually confirms readiness.
        a->scalarOutput[0]=sel==11?1:0;
        return kIOReturnSuccess;
    }
    IOReturn externalMethod(uint32_t sel,IOExternalMethodArguments *a,IOExternalMethodDispatch *,OSObject *,void *) override {
        IOReturn rc=kIOReturnNotPermitted;
        if(!isInactive() && current_task()==owner62){
            if(slot==0){
                bbInc(bt[0].methods);nstore(bt[0].last,sel);
                rc=readBase62(sel,a);
            }else if(slot==4)rc=appender127(sel,a);
            else if(slot==5)rc=ppm66(sel,a);
            else rc=localMethod62(sel,a);
        }
#if PDX_DEV_DIAG
        char k74[96]="-";
        if(a && slot!=4 && slot!=5)args74(k74,sizeof k74,a); // c74
        event62("method",k74,slot,sel,a?a->structureInputSize:0,a?(a->scalarInputCount<<16)|a->scalarOutputCount:0,rc);
#endif
        return rc;
    }
    // c66: 24A446 ApplePPMUserClient table (49 sels). CPMS os_crashes when ack (31) fails
    // (_suppressAssert=0). Register/ack inputs are accepted and dropped; no budgets, no notifications.
    IOReturn ppm66(uint32_t sel,IOExternalMethodArguments *a){
        bbInc(bt[5].methods);nstore(bt[5].last,sel);
        if(!a || a->asyncReferenceCount || a->structureInputDescriptor || a->structureOutputDescriptor)return kIOReturnBadArgument;
        const unsigned need=sel==26?220u:sel==44?1100u:sel==31?24u:sel==46?120u:0u;
        if(!need)return kIOReturnUnsupported;
        if(a->scalarInputCount || a->scalarOutputCount || a->structureOutputSize ||
           a->structureInputSize!=need || !a->structureInput)return kIOReturnBadArgument;
        return kIOReturnSuccess;
    }
    IOReturn localMethod62(uint32_t sel,IOExternalMethodArguments *a){
        if(isInactive() || !bbCC())return kIOReturnNotPermitted;
        BBTrace &b=bt[slot];bbInc(b.methods);nstore(b.last,sel);
        if(proto73==4){
            if(!lk73)return kIOReturnNotReady;
            if(sel>=2 && sel<=5)return io81(passive81,active,sel,a);
        }
        // c73: pbl registers/SendImage, SAHARA device end and qmux shells (PdxBoot73.inc). RAM only.
        if((slot==2 || slot==3) && proto73<4 && sel>=2 && sel<=5){
            if(!nload(active))return kIOReturnNotOpen;
            return chan73(proto73,this,&closing73,owner62,sel,a);
        }
        if((slot==2 || slot==3) && proto73<4 && sel==6 && lk73)abort73(proto73,this);
        // Only the local interface owns these virtual direction states. No DMA or modem access.
        if ((slot==2 || slot==3) && (sel==6 || sel==7)) {
            if(!nload(active))return kIOReturnNotOpen;
            if(!a || a->scalarInputCount!=1 || !a->scalarInput || a->scalarInput[0]>3 ||
               a->scalarOutputCount || a->structureInputSize || a->structureOutputSize ||
               a->structureInputDescriptor || a->structureOutputDescriptor ||
               !a->asyncWakePort || !a->asyncReference || a->asyncReferenceCount!=3)
                return kIOReturnBadArgument;
            if(proto73==4 && sel==6){
                IOReturn cancel=stop81(passive81,active,false,false);
                if(cancel!=kIOReturnSuccess)return cancel;
            }
            const unsigned dir=(unsigned)a->scalarInput[0], mask=1u<<dir;
            OSAsyncReference64 ref={};
            memcpy(ref,a->asyncReference,3*sizeof(ref[0]));
            const unsigned old=sel==7 ? __atomic_fetch_or(&dirs72,mask,__ATOMIC_ACQ_REL)
                                      : __atomic_fetch_and(&dirs72,~mask,__ATOMIC_ACQ_REL);
            io_user_reference_t args[1]={};
            const IOReturn reply=sendAsyncResult64(ref,kIOReturnSuccess,args,0);
            event62("async72",sel==7?"start done args=0 rc=0":"abort done args=0 rc=0",slot,sel,dir,old,reply); // c74
            if(reply!=kIOReturnSuccess) {
                if(old&mask)__atomic_fetch_or(&dirs72,mask,__ATOMIC_ACQ_REL);
                else __atomic_fetch_and(&dirs72,~mask,__ATOMIC_ACQ_REL);
                return reply;
            }
            releaseAsyncReference64(ref);
            return kIOReturnSuccess;
        }
        if(sel>1) {
            if(a && sel==5 && slot==2 && a->scalarInputCount==1 && a->scalarInput)
                event62("reg72","readRegister",slot,sel,(unsigned)a->scalarInput[0],
                    a->structureOutputDescriptor?(unsigned)a->structureOutputDescriptorSize:a->structureOutputSize,
                    kIOReturnUnsupported);
            else if(a)event62("io72","shape",slot,sel,a->asyncReferenceCount,
                a->structureOutputDescriptor?(unsigned)a->structureOutputDescriptorSize:a->structureOutputSize,
                kIOReturnUnsupported);
            return kIOReturnUnsupported;
        }
        if(!a || a->asyncReferenceCount || a->structureInputSize || a->structureInputDescriptor ||
           a->structureOutputSize || a->structureOutputDescriptor || a->scalarOutputCount ||
           a->scalarInputCount!=(sel==0?1u:0u) || (!sel && (!a->scalarInput || a->scalarInput[0])))return kIOReturnBadArgument;
        if(proto73==4){
            IOReturn rc=sel==0?open81(passive81,active):stop81(passive81,active,true,false);
            if(rc==kIOReturnSuccess){if(sel==0)bbInc(b.opened);else{nstore(dirs72,0);bbInc(b.closed);}}
            return rc;
        }
        if(sel==0){
            if(__atomic_exchange_n(&active,1u,__ATOMIC_ACQ_REL))return kIOReturnBusy;
            if(proto73<4)Ga5Trace::first(ga5.open[proto73]);
            bbInc(b.opened);if(proto73==0)sahOpen73(); // c73
        }else{
            if(!__atomic_exchange_n(&active,0u,__ATOMIC_ACQ_REL))return kIOReturnNotOpen;
            if(proto73<4 && lk73)abort73(proto73,this); // c73
            nstore(dirs72,0);bbInc(b.closed);
        }
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(PdxBBClient,IOUserClient)
// c64: sandbox whitelists CommCenter by UserClient class name; use the 24A446 names.
#define BB_UC(C) class C : public PdxBBClient { OSDeclareDefaultStructors(C) }; OSDefineMetaClassAndStructors(C,PdxBBClient)
// c65: slot0 also uses the real 24A446 class name (behaviour unchanged).
BB_UC(AppleBasebandUserClient)
BB_UC(ApplePPMUserClient) // c66
BB_UC(AppleIPAppenderUserClient)
BB_UC(AppleBasebandPCIControlUserClient)
BB_UC(AppleBasebandPCIUserClient)
#undef BB_UC
extern "C" boolean_t IOTaskHasEntitlement(task_t task, const char *entitlement);
class PdxBBService : public IOService {
    OSDeclareDefaultStructors(PdxBBService)
public:
    unsigned slot,proto73;
    bool matchPropertyTable(OSDictionary *d,SInt32 *score) override {
        bool hit=IOService::matchPropertyTable(d,score);
        if(hit){bbInc(bt[slot].matches);if(bbCC())bbInc(bt[slot].cc);}
        return hit;
    }
    using IOService::newUserClient;
    IOReturn newUserClient(task_t task,void *security,UInt32 type,OSDictionary *props,IOUserClient **out) override {
        const bool same=task && task==current_task();
        const bool platform=same && task_get_platform_binary(task);
        IOReturn rc=open62(task,security,type,props,out,same,platform);
        OSString *proto=OSDynamicCast(OSString,getProperty("ABPInterfaceProtocol"));
        event62("open",proto?proto->getCStringNoCopy():"-",slot,type,same,platform,rc);
        return rc;
    }
    IOReturn open62(task_t task,void *security,UInt32 type,OSDictionary *props,IOUserClient **out,bool same,bool platform){
        if(!out)return kIOReturnBadArgument;
        *out=nullptr;
        BBTrace &b=bt[slot];bbInc(b.opens);
        bool cc=bbCC();
        if((slot==4 && !platform) || !same || (slot? !cc : !platform))return kIOReturnNotPermitted;
        if(cc)bbInc(b.ccOpen);
        if(type)return kIOReturnUnsupported;
        unsigned zero=0;
        __atomic_compare_exchange_n(&b.first,&zero,lossClock(),false,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
        PdxBBClient *u=nullptr;const char *ent=nullptr;
        switch(slot){
        case 1:u=OSTypeAlloc(AppleBasebandPCIControlUserClient);ent="com.apple.driver.AppleBasebandPCIControl.user-access";break;
        case 2:case 3:u=OSTypeAlloc(AppleBasebandPCIUserClient);ent="com.apple.driver.AppleBasebandPCI.user-access";break;
        case 4:u=OSTypeAlloc(AppleIPAppenderUserClient);ent="com.apple.driver.AppleIPAppender.user-access";break;
        case 5:u=OSTypeAlloc(ApplePPMUserClient);break; // c66
        default:u=OSTypeAlloc(AppleBasebandUserClient);ent="com.apple.driver.AppleBaseband.user-access";break; // c65: name not in 24A446 KC, record only
        }
        if(ent)event62("ent",ent+17,slot,type,IOTaskHasEntitlement(task,ent)?1:0,0,0); // record only, c64 does not enforce
        if(!u)return kIOReturnNoMemory;
        memset(&u->passive81,0,sizeof(u->passive81));u->slot=slot;u->proto73=proto73;u->active=0;u->dirs72=0;u->closing73=false;u->owner62=task;u->baseReady62=false;
        if(!u->initWithTask(task,security,type,props) || !u->attach(this)){u->release();return kIOReturnError;}
        if(!u->start(this)){u->detach(this);u->release();return kIOReturnError;}
        *out=u;bbInc(b.accepted);return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(PdxBBService,IOService)
#define BB_CLASS(C) class C : public PdxBBService { OSDeclareDefaultStructors(C) }; OSDefineMetaClassAndStructors(C,PdxBBService)
BB_CLASS(AppleBaseband)
BB_CLASS(AppleBasebandPCIControl)
class AppleBasebandPCIInterface : public PdxBBService {
    OSDeclareDefaultStructors(AppleBasebandPCIInterface)
    bool protocol70(OSDictionary *d) {
        if(!d)return false;
        OSObject *wanted=d->getObject("ABPInterfaceProtocol");
        if(!wanted)return true;
        OSString *ours=OSDynamicCast(OSString,getProperty("ABPInterfaceProtocol"));
        OSString *request=OSDynamicCast(OSString,wanted);
        return ours && request && ours->isEqualTo(request);
    }
public:
    bool matchPropertyTable(OSDictionary *d,SInt32 *score) override {
        return protocol70(d) && PdxBBService::matchPropertyTable(d,score);
    }
    bool matchPropertyTable(OSDictionary *d) override {
        return protocol70(d) && IOService::matchPropertyTable(d);
    }
};
OSDefineMetaClassAndStructors(AppleBasebandPCIInterface,PdxBBService)
BB_CLASS(AppleIPAppender)
#undef BB_CLASS
// c66: CPMS.framework (ABM CPMSModule) needs IOService "ApplePPM" with CPMSSupported.
// Visible to CommCenter only: other CPMS clients (backboardd/CoreBrightness, audio, powerlog) keep c65 behaviour.
class ApplePPM : public PdxBBService {
    OSDeclareDefaultStructors(ApplePPM)
public:
    bool matchPropertyTable(OSDictionary *d,SInt32 *score) override {
        if(!bbCC()){
            bbInc(ppmHide66);
            if(__atomic_fetch_add(&ppmHideEv66,1u,__ATOMIC_RELAXED)<24)event62("hide","ApplePPM",5,0,0,0,0);
            return false;
        }
        return PdxBBService::matchPropertyTable(d,score);
    }
    using PdxBBService::copyProperty;
    OSObject *copyProperty(const char *k) const override {
        if(k && !strcmp(k,"CPMSSupported")){
            const bool cc=bbCC();
            event62("prop",k,5,0,cc,0,0);
            return cc?OSNumber::withNumber(1ULL,32):nullptr;
        }
        return PdxBBService::copyProperty(k);
    }
};
OSDefineMetaClassAndStructors(ApplePPM,PdxBBService)
// c68: CC (libPCITransport PDPListener / ApplePDPHelper) looks up AppleBasebandPCI{,MAV,ICE}PDPManager and finds none.
// Qualcomm path = MAV variant (upstream coachz_baseband.cpp). Plain services, nothing behind them, no user client.
class AppleBasebandPCIPDPManagerBase : public IOService { OSDeclareDefaultStructors(AppleBasebandPCIPDPManagerBase) };
OSDefineMetaClassAndStructors(AppleBasebandPCIPDPManagerBase,IOService)
class AppleBasebandPCIPDPManager : public AppleBasebandPCIPDPManagerBase { OSDeclareDefaultStructors(AppleBasebandPCIPDPManager) };
OSDefineMetaClassAndStructors(AppleBasebandPCIPDPManager,AppleBasebandPCIPDPManagerBase)
// c124: pdp_ip0 carries the CC-dialled IPv4 bearer (ModemCc124.inc). pdp_ip1 and IPv6 stay closed and are counted.
// c110: The manager owns only the ifnets it creates. DLIL can
// complete detach after IOService::stop, so callbacks never dereference it.
struct Pdp110 {
    static constexpr unsigned mtu=1400,kMaxPdp129=4;
    static unsigned unitCap129(){return imsEnabled129()?kMaxPdp129:2u;}
    static const char *name(unsigned u){
        static const char *const kNames[kMaxPdp129]={"pdp_ip0","pdp_ip1","pdp_ip2","pdp_ip3"};
        return kNames[u<kMaxPdp129?u:0u];
    }
    struct Status {
        unsigned rc,mask,ms,removed;
        unsigned chg,plumb[2],plumbRc,exists;  // protocol mask changes; plumber calls v4/v6, last result, already attached
        unsigned io[6],ioLast,closed[2];       // mtu flags addr multi other, refused mtu; last other; pre/tx refused
    };
    static unsigned regRc[2],registered;
    static Status status[kMaxPdp129];
    ifnet_t owned[kMaxPdp129];
    static void hit(unsigned &x){__atomic_fetch_add(&x,1u,__ATOMIC_RELAXED);}
    static unsigned bit(protocol_family_t af){return af==PF_INET?1u:af==PF_INET6?2u:0u;}
    static errno_t add(ifnet_t f,protocol_family_t af,const struct ifnet_demux_desc *,uint32_t){
        unsigned u=ifnet_unit(f),v=bit(af);
        if(u>=unitCap129()||!v)return EPROTONOSUPPORT;
        __atomic_fetch_or(&status[u].mask,v,__ATOMIC_RELAXED);
        hit(status[u].chg);
        return 0;
    }
    static errno_t del(ifnet_t f,protocol_family_t af){
        unsigned u=ifnet_unit(f),v=bit(af);
        if(u>=unitCap129()||!v)return EPROTONOSUPPORT;
        __atomic_fetch_and(&status[u].mask,~v,__ATOMIC_RELAXED);
        hit(status[u].chg);
        return 0;
    }
    static errno_t demux(ifnet_t,mbuf_t m,char *,protocol_family_t *af){
        uint8_t h=0;
        if(!m||!af||mbuf_copydata(m,0,1,&h))return EINVAL;
        if((h>>4)==4)*af=PF_INET;
        else if((h>>4)==6)*af=PF_INET6;
        else return EPROTONOSUPPORT;
        return 0;
    }
    static errno_t pre(ifnet_t f,protocol_family_t af,mbuf_t *,const struct sockaddr *,void *,char *,char *){
        const unsigned u=ifnet_unit(f);
        const bool unitOk=(!u)||(imsEnabled129()&&u<kMaxPdp129);
        if(unitOk&&(af==PF_INET||(af==PF_INET6&&ccV6Enabled127())))return 0;
        if(u<kMaxPdp129)hit(status[u].closed[0]);
        return ENETDOWN; // DLIL still owns the packet here.
    }
    static errno_t tx(ifnet_t f,mbuf_t m){
        const unsigned u=ifnet_unit(f);
        if(!u)return ccOutput124(m);
        if(imsEnabled129()&&u<kMaxPdp129)return ccOutputMux129((uint8_t)(u+1u),m);
        if(u<kMaxPdp129)hit(status[u].closed[1]);
        if(m)mbuf_freem_list(m);
        return ENETDOWN;
    }
    // Only ccRxMux129/ccRx6Mux129 feed this, after matching the bearer address/prefix.
    static errno_t rx(ifnet_t f,protocol_family_t af,mbuf_t m,char *){
        if(!m)return 0;
        const unsigned u=ifnet_unit(f);
        const bool unitOk=(!u)||(imsEnabled129()&&u<kMaxPdp129);
        if(!unitOk||(af!=PF_INET&&!(af==PF_INET6&&ccV6Enabled127()))||proto_input(af,m)){hit(cc124.protoFail);mbuf_freem(m);}
        return 0;
    }
    static errno_t attachProto(ifnet_t f,protocol_family_t af){
        struct ifnet_attach_proto_param a={};
        a.input=rx;a.pre_output=pre;
        return ifnet_attach_protocol(f,af,&a);
    }
    // in_control/in6_control call this when an address is set and the protocol is not attached. configd may have unplumbed it.
    static errno_t plumb(ifnet_t f,protocol_family_t af){
        const unsigned u=ifnet_unit(f),v=bit(af);
        if(u>=unitCap129()||!v)return EPROTONOSUPPORT;
        errno_t e=attachProto(f,af);
        hit(status[u].plumb[v-1]);
        nstore(status[u].plumbRc,(unsigned)e);
        if(e==EEXIST){hit(status[u].exists);e=0;}
        return e;
    }
    // Once per boot, kept: the callbacks are static and cover pdp_ip0..3.
    static void plumbers(){
        unsigned no=0;
        if(!__atomic_compare_exchange_n(&registered,&no,1u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
        regRc[0]=(unsigned)proto_register_plumber(PF_INET,IFNET_FAMILY_CELLULAR,plumb,nullptr);
        regRc[1]=(unsigned)proto_register_plumber(PF_INET6,IFNET_FAMILY_CELLULAR,plumb,nullptr);
    }
    static errno_t ioctl110(ifnet_t f,unsigned long op,void *arg){
        const unsigned u=ifnet_unit(f);
        auto &s=status[u<kMaxPdp129?u:1u];
        switch(op){
        case SIOCSIFMTU:
            hit(s.io[0]);
            if(arg){
                const int reqMtu=((struct ifreq*)arg)->ifr_mtu;
                if(ccV6Enabled127()? (reqMtu>=1280&&reqMtu<=1500) : (reqMtu==(int)mtu)){
                    ifnet_set_mtu(f,(uint32_t)reqMtu);
                    return 0;
                }
            }
            hit(s.io[5]);return EINVAL;
#ifdef SIOCGIFDEVMTU
        case SIOCGIFDEVMTU:
            if(!arg)return EINVAL;
            ((struct ifreq*)arg)->ifr_devmtu.ifdm_current=(int)ifnet_mtu(f);
            ((struct ifreq*)arg)->ifr_devmtu.ifdm_min=1280;
            ((struct ifreq*)arg)->ifr_devmtu.ifdm_max=1500;
            return 0;
#endif
        case SIOCSIFFLAGS:hit(s.io[1]);return 0;
        case SIOCSIFADDR:case SIOCAIFADDR:case SIOCDIFADDR:hit(s.io[2]);return 0;
        case SIOCADDMULTI:case SIOCDELMULTI:hit(s.io[3]);return 0;
        default:hit(s.io[4]);nstore(s.ioLast,(unsigned)op);return EOPNOTSUPP;
        }
    }
    static bool hasAddr(ifnet_t f){
        ifaddr_t *list=nullptr;
        sockaddr_in a={};
        if(!f||ifnet_get_address_list_family(f,&list,AF_INET)||!list)return false;
        if(list[0])ifaddr_address(list[0],(sockaddr*)&a,sizeof a);
        ifnet_free_address_list(list);
        return a.sin_addr.s_addr!=0;
    }
    static bool hasAddr6(ifnet_t f){
#ifdef AF_INET6
        ifaddr_t *list=nullptr;
        if(!f||ifnet_get_address_list_family(f,&list,AF_INET6)||!list)return false;
        bool found=false;
        for(unsigned i=0;list[i];++i){
            uint8_t raw[32]={};
            if(!ifaddr_address(list[i],(sockaddr*)raw,sizeof raw)&&raw[1]==AF_INET6&&raw[0]>=24u){
                const uint8_t *b=raw+8u;
                if(b[0]==0xffu||(b[0]==0xfeu&&(b[1]&0xc0u)==0x80u))continue;
                uint8_t hi15=0;for(unsigned k=0;k<15;++k)hi15|=b[k];
                if(!hi15&&b[15]<=1u)continue;
                found=true;break;
            }
        }
        ifnet_free_address_list(list);
        return found;
#else
        (void)f;
        return false;
#endif
    }
    static void detached(ifnet_t f){
        unsigned u=ifnet_unit(f);
        if(u<kMaxPdp129)__atomic_fetch_add(&status[u].removed,1u,__ATOMIC_RELAXED);
        ifnet_release(f);
    }
    int attach(unsigned u){
        ifnet_t f=nullptr;
        int e=ifnet_find_by_name(name(u),&f);
        if(!e){ifnet_release(f);return EEXIST;}
        if(e!=ENXIO)return e;
        struct ifnet_init_eparams p={};
        p.ver=IFNET_INIT_CURRENT_VERSION;p.len=sizeof p;
        p.flags=IFNET_INIT_LEGACY|IFNET_INIT_NX_NOAUTO;
        p.name="pdp_ip";p.unit=u;p.type=IFT_CELLULAR;p.family=IFNET_FAMILY_CELLULAR;
        p.demux=demux;p.output=tx;p.add_proto=add;p.del_proto=del;p.detach=detached;p.ioctl=ioctl110;
        e=ifnet_allocate_extended(&p,&f);
        if(e||!f)return e?e:ENOMEM;
#ifdef PDX_FAST5G136_STATE_DEFINED
        if(fast5gEnabled136(fast5g136)){
            ifnet_set_baudrate(f,2000000000ULL);
            ifnet_set_eflags(f,IFEF_ENQUEUE_MULTI,IFEF_ENQUEUE_MULTI);
        }
#endif
        if((e=ifnet_set_mtu(f,mtu))||(e=ifnet_set_flags(f,IFF_POINTOPOINT|IFF_MULTICAST|IFF_NOARP,0xffff))||
           (e=ifnet_set_hdrlen(f,0))||(e=ifnet_set_addrlen(f,0))||(e=ifnet_attach(f,nullptr))){
            ifnet_release(f);return e;
        }
#ifdef PDX_FAST5G136_STATE_DEFINED
        if(fast5gEnabled136(fast5g136)){
            pdx_if_bw136 obw={200000000ULL,500000000ULL}, ibw={1000000000ULL,2000000000ULL};
            pdx_ifnet_set_bw136(f,&obw,&ibw);
        }
#endif
        owned[u]=f;
        if(((e=attachProto(f,PF_INET))&&e!=EEXIST)||((e=attachProto(f,PF_INET6))&&e!=EEXIST))return e;
        // dlil_handle_proto_attach sets IFF_UP even without a data session.
        e=ifnet_set_flags(f,0,IFF_UP|IFF_RUNNING);
        if(!e&&(!u||imsEnabled129())&&!ifnet_reference(f)){
            // The data worker keeps this reference for good: it may still be using f after shutdown().
            if(!u)__atomic_store_n(&pdpIf124,f,__ATOMIC_RELEASE);
            __atomic_store_n(&pdpIfs129[u],f,__ATOMIC_RELEASE);
        }
        return e;
    }
    void shutdown(){
        __atomic_store_n(&pdpIf124,(ifnet_t)nullptr,__ATOMIC_RELEASE);
        for(unsigned u=0;u<kMaxPdp129;++u)__atomic_store_n(&pdpIfs129[u],(ifnet_t)nullptr,__ATOMIC_RELEASE);
        for(auto &slot:owned){
            ifnet_t f=slot;slot=nullptr;
            if(f)ifnet_detach(f); // DLIL unplumbs all families before detached().
        }
    }
    void publish(){
        plumbers();
        const unsigned cap=unitCap129();
        for(unsigned u=0;u<cap;++u){
            int e=attach(u);
            nstore(status[u].rc,(unsigned)e);nstore(status[u].ms,dMs(0));
            if(e&&e!=EEXIST){shutdown();break;}
        }
    }
    static unsigned report(char *out,unsigned size){
        if(!size)return 0;
        unsigned n=0;
        const unsigned cap=unitCap129();
        for(unsigned u=0;u<cap&&n+1<size;++u){
            ifnet_t f=nullptr;
            int e=ifnet_find_by_name(name(u),&f);
            const int w=snprintf(out+n,size-n,"%s rc=%u ms=%u lookup=%d idx=%u family=%u type=%u mtu=%u flags=%x proto=%u removed=%u"
                " addr=%u addr6=%u chg=%u plumb=%u/%u:%u ex=%u io=%u/%u/%u/%u/%u bad=%u last=%x shut=%u/%u\n",
                name(u),nload(status[u].rc),nload(status[u].ms),e,f?(unsigned)ifnet_index(f):0u,
                f?(unsigned)ifnet_family(f):0u,f?(unsigned)ifnet_type(f):0u,f?(unsigned)ifnet_mtu(f):0u,
                f?(unsigned)ifnet_flags(f):0u,nload(status[u].mask),nload(status[u].removed),
                (unsigned)hasAddr(f),(unsigned)hasAddr6(f),nload(status[u].chg),nload(status[u].plumb[0]),nload(status[u].plumb[1]),nload(status[u].plumbRc),
                nload(status[u].exists),nload(status[u].io[0]),nload(status[u].io[1]),nload(status[u].io[2]),nload(status[u].io[3]),
                nload(status[u].io[4]),nload(status[u].io[5]),nload(status[u].ioLast),nload(status[u].closed[0]),nload(status[u].closed[1]));
            if(w>0)n=(unsigned)w>=size-n?size-1u:n+(unsigned)w;
            if(f)ifnet_release(f);
        }
        if(n+1<size){
            const int w=snprintf(out+n,size-n,"plumber reg=%u rc=%u/%u\n",nload(registered),nload(regRc[0]),nload(regRc[1]));
            if(w>0)n=(unsigned)w>=size-n?size-1u:n+(unsigned)w;
        }
        return n<size?n:size;
    }
};
Pdp110::Status Pdp110::status[Pdp110::kMaxPdp129]={};
unsigned Pdp110::regRc[2]={},Pdp110::registered=0;

class AppleBasebandPCIMAVPDPManager : public AppleBasebandPCIPDPManager {
    OSDeclareDefaultStructors(AppleBasebandPCIMAVPDPManager)
    Pdp110 links;
public:
    bool start(IOService *provider) override {
        if(!AppleBasebandPCIPDPManager::start(provider))return false;
        for(auto &o:links.owned)o=nullptr;
        links.publish();
        return true;
    }
    void stop(IOService *provider) override {
        links.shutdown();
        AppleBasebandPCIPDPManager::stop(provider);
    }
};
OSDefineMetaClassAndStructors(AppleBasebandPCIMAVPDPManager,AppleBasebandPCIPDPManager)
// c68: libTelephonyBasebandDynamic RegisterForEvents passes the raw messageType to ABM; ABM ResetDetection only
// handles 0xe3ff8000 (reset detected) / 0xe3ff8001 (baseband alive -> state 0 + alive handlers). Send "alive" once,
// from our own thread, when the same condition that makes sel 3 answer (GLINK M started, no fatal) first holds.
static IOService *bbSvc68;
static unsigned alive68,aliveRc68,aliveMs68,mav68;
static_assert(iokit_vendor_specific_msg(1)==0xe3ff8001u,"vendor msg");
// The Apple-facing endpoint lost both pending read sets during a requested
// teardown. Report its link lifecycle only. No reset command goes to MPSS.
// messageClients returns aggregate errors even if ABM received the event.
static unsigned notifyLink95(bool up){
    IOService *svc=bbSvc68;
    if(!svc||!__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE)||native_modem_ipa[IFatalMs])return kIOReturnNotReady;
    const unsigned rc=svc->messageClients(up?iokit_vendor_specific_msg(1):iokit_vendor_specific_msg(0),nullptr,0);
    __atomic_store_n(&resetMapArmed95,up?1u:0u,__ATOMIC_RELEASE);
    __atomic_fetch_add(&link84[up?1:0],1u,__ATOMIC_RELAXED);nstore(link84Ms[up?1:0],(unsigned)dMs(0));
    event62("link95",up?"BasebandAlive":"BridgeDown",0,up,nload(sel369),0,rc);
    return rc;
}
// c105: the GLINK worker has no timer (c104 had a 2.5 s silent gap); wake it when the one NAS control probe is due, then exit.
// A thread of its own: bbAlive68 can stay in its waits until 59 s.
static void bbAlive68(void *,wait_result_t){
    for(unsigned i=0;i<900;i++){
        if(__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE) && !native_modem_ipa[IFatalMs])break;
        IOSleep(1000);
    }
    // c80: two independent listeners called GetReset in c79. Move the single
    // notification after registration. Preserve a finite fallback and recheck health.
    for(unsigned i=0;i<1500 && nload(sel369)<2 && !native_modem_ipa[IFatalMs];i++)IOSleep(20);
    IOService *svc=bbSvc68;
    if(!svc || !__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE) || native_modem_ipa[IFatalMs]){
        nstore(alive68,2u);event62("alive68","skip",0,1,0,0,0);return;
    }
    IOReturn rc=svc->messageClients(iokit_vendor_specific_msg(1),nullptr,0);
    __atomic_store_n(&resetMapArmed95,1u,__ATOMIC_RELEASE);
    nstore(aliveRc68,(unsigned)rc);nstore(aliveMs68,(unsigned)lossClock());nstore(alive68,1u);
    event62("alive68","BasebandAlive",0,1,nload(sel369),0,rc);
    // b13: Conservative one-shot 65 s self-heal if cold-boot CommCenter raced vmm-present (sysCC=0, ccOpen=0).
    // Never globally modifies vmm-present (preserves c86 anti-white-Apple invariant).
    // nm-r84 b1 (fix84=1): deadline = BasebandAlive + 20 s grace (floor 65 s), was a fixed 65 s from boot.
    bool fix=true;
    fix=pdxFix84(2u);
    const unsigned deadline=fix?((unsigned)lossClock()+20000u>65000u?(unsigned)lossClock()+20000u:65000u):65000u;
    nstore(ccHeal84[2],deadline);nstore(ccHeal84[3],fix?1u:0u);
    for(unsigned tries=0;;){
        while(lossClock()<deadline && !native_modem_ipa[IFatalMs]){
            if(nload(bt[0].ccOpen)+nload(bt[2].ccOpen)+nload(bt[3].ccOpen)>0u)return;
            IOSleep(500);
        }
        if(!__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE) || native_modem_ipa[IFatalMs] ||
           nload(bbStage)!=3u || (nload(bt[0].ccOpen)+nload(bt[2].ccOpen)+nload(bt[3].ccOpen))!=0u)return;
        const int pid=__atomic_load_n(&pdx_cc_pid71,__ATOMIC_ACQUIRE);
        if(pid<=1)return;
        if(!fix){
            // b13 parity path
            if(__atomic_exchange_n(&ccHealB13,1u,__ATOMIC_ACQ_REL))return;
            char cname[32]={};
            proc_name(pid,cname,(int)sizeof(cname));
            if(!strcmp(cname,"CommCenter")){
                if(proc_t tp=proc_find(pid)){
                    psignal(tp,15);proc_rele(tp);
                    nstore(ccHealMsB13,(unsigned)lossClock());
                    event62("ccHeal","SIGTERM",0,15,(unsigned)pid,nload(ccSys86),0);
                }
            }else event62("ccHeal","skipName",0,0,(unsigned)pid,nload(ccSys86),0);
            return;
        }
        // fix84: voice/LPA busy -> defer up to 6 x 5 s, never consume the one-shot flag while deferring.
        bool busy=false;
        if(lk73){IOLockLock(lk73);busy=br76.voiceBusy132()||br76.lpaBusy136b();IOLockUnlock(lk73);}
        if(busy){
            __atomic_fetch_add(&ccHeal84[1],1u,__ATOMIC_RELAXED);
            if(++tries>6)return;
            IOSleep(5000);continue;
        }
        // Pin the proc first, then read its name: the held ref keeps the pid from being reaped/reused (no TOCTOU).
        proc_t tp=proc_find(pid);
        if(!tp)return;
        char cname[32]={};
        proc_name(pid,cname,(int)sizeof(cname));
        if(strcmp(cname,"CommCenter")){
            proc_rele(tp);
            __atomic_fetch_add(&ccHeal84[0],1u,__ATOMIC_RELAXED);
            event62("ccHeal","skipName",0,0,(unsigned)pid,nload(ccSys86),0);
            return;   // flag not consumed
        }
        // Revalidate after the proc lookup. A late open or a replacement PID wins.
        if(__atomic_load_n(&pdx_cc_pid71,__ATOMIC_ACQUIRE)!=pid||
           nload(bt[0].ccOpen)||nload(bt[2].ccOpen)||nload(bt[3].ccOpen)||
           native_modem_ipa[IFatalMs]||!__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE)){proc_rele(tp);return;}
        if(__atomic_exchange_n(&ccHealB13,1u,__ATOMIC_ACQ_REL)){proc_rele(tp);return;}
        psignal(tp,15); // SIGTERM: launchd immediately respawns CommCenter
        proc_rele(tp);
        nstore(ccHealMsB13,(unsigned)lossClock());
        event62("ccHeal","SIGTERM",0,15,(unsigned)pid,nload(ccSys86),1);
        return;
    }
}
// c60: preserve the physical DT and defer the runtime identity until the root volume is mounted.
static char oldTarget60[64],target60[64];
static unsigned id60,at60;
static IORegistryEntry *tree60;
static unsigned udidVer88;
static unsigned query60[10][2],found60[3][2];
extern "C" void pdx_bb_identity60(void);
extern "C" void pdx_bb_identity60(void){
    if(__atomic_exchange_n(&id60,1u,__ATOMIC_ACQ_REL))return;
    at60=lossClock();
    auto *platform=IOService::getPlatform();
    IORegistryEntry *p=platform?platform->getProvider():nullptr;
    if(!p || !gIODTPlane)return;
    platform->getTargetName(oldTarget60,sizeof oldTarget60);
    static const char sony[]="somc,pdx234-generic\0qcom,sm8550";
    static const char model[]="D27AP\0somc,pdx234-generic\0qcom,sm8550";
    OSData *v=OSDynamicCast(OSData,p->getProperty("compatible"));
    unsigned flags=1;
    if(v && v->getLength()==sizeof sony && !memcmp(v->getBytesNoCopy(),sony,sizeof sony)){
        flags|=2;
        if(p->setProperty("compatible",(void *)model,sizeof model))flags|=4;
    }
    if(platform->getTargetName(target60,sizeof target60) && !strcmp(target60,"D27AP"))flags|=8;
    IORegistryEntry *prod=IORegistryEntry::fromPath("/product",gIODTPlane);
    if(prod){
        if(!prod->getProperty("baseband-chipset") && prod->setProperty("baseband-chipset",(void *)"mav22",6))flags|=16;
        // 24A446 MG accepts exactly four native-endian bytes. Preserve firmware values.
        uint32_t version=2, actual=0;
        if(!prod->getProperty("udid-version"))
            prod->setProperty("udid-version",(void *)&version,sizeof version);
        OSData *data=OSDynamicCast(OSData,prod->getProperty("udid-version"));
        if(data && data->getLength()==sizeof actual){
            memcpy(&actual,data->getBytesNoCopy(),sizeof actual);
            nstore(udidVer88,actual);
        }
        prod->release();
    }
    nstore(id60,flags);
}
// c61: change only the public runtime default, after storage and system startup.
// c86: keep the defaults entry for identity checks and readback; never change it.
static unsigned atVM61,vm61;
#include "PdxReopenC3.inc"
static IORegistryEntry *defaults86;
extern "C" int pdx_is_cc86(void);
extern "C" int pdx_sys_vmm86(int);
extern "C" int pdx_sys_vmm86(int value){
    if(pdx_is_cc86()){bbInc(ccSys86);return 0;}
    bbInc(value?otherOne86:otherZero86);
    return value;
}
extern "C" bool pdx_io_vmm86(const void *);
extern "C" bool pdx_io_vmm86(const void *entry){
    if(!entry || entry!=__atomic_load_n(&defaults86,__ATOMIC_ACQUIRE) || !pdx_is_cc86())return false;
    bbInc(ccIO86);return true;
}
static unsigned global86(){
    auto *d=__atomic_load_n(&defaults86,__ATOMIC_ACQUIRE);
    if(!d)return 0;
    OSObject *obj=d->copyProperty("vmm-present");
    OSData *v=OSDynamicCast(OSData,obj);
    const uint32_t one=1;
    bool ok=v && v->getLength()==4 && !memcmp(v->getBytesNoCopy(),&one,4);
    if(obj)obj->release();
    return ok?1u:0u;
}
/* Diagnostic for the first open result of each known BBUpdater input.
 * Never retain a path, file data, or unrecognized component names. */
extern "C" int pdx_cc_pid71;
int pdx_cc_pid71;
extern "C" volatile unsigned pdx_cc_amfi130b;
volatile unsigned pdx_cc_amfi130b;
extern "C" volatile unsigned pdx_cc_env130b;
volatile unsigned pdx_cc_env130b;
extern "C" void pdx_fw_open71(const char *,unsigned,unsigned,int);
extern "C" void pdx_fw_open71(const char *path,unsigned op,unsigned flags,int err) {
    if (op>3 || !bbCC() || !path) return;
    const auto has=[path](const char *key){for(auto s=path;*s;++s)if(*s=='/' && !strncmp(s,key,strlen(key)))return true;return false;}; const bool fw=has("/firmware/Baseband/Mav22");
    const bool scratch=has("/bbfs") || has("/baseband_data");
    if (!fw && !scratch) return;
    const char *base=path;
    for (const char *p=path;*p;++p) if(*p=='/')base=p+1;
    static const char *const names[]={"sbl1.mbn","restoresbl1.mbn","qdsp6sw.mbn","bbcfg.mbn",
        "Info.plist","Options.plist","xbl_cfg.elf","xbl_support.elf","aop.mbn","sec.elf",
        "multi_image_qti.mbn","apps.mbn","hyp.mbn","multi_image.mbn","apdp.mbn","acdb.mbn","devcfg.mbn",
        "tz.mbn","uefi.elf","efs1","efs2","efs3","bbfs","baseband_data","Mav22","backup"};
    const unsigned count=sizeof(names)/sizeof(names[0]);
    unsigned i=0;
    for (;i<count;++i) if(!strcmp(base,names[i]))break;
    static unsigned seen[16];
    const unsigned which=(op<<2)|(err?2u:0u)|((flags&0x200)?1u:0u);
    if (__atomic_fetch_or(&seen[which],1u<<i,__ATOMIC_RELAXED)&(1u<<i))return;
    static const char *const ops[]={"fwopen","fwstat","fwaccess","fwmkdir"};
    event62(ops[op],i<count?names[i]:(scratch?"bbfs":"Mav22"),0,which,flags,0,(unsigned)err);
}

extern "C" void pdx_cc_start61(int child_pid);
extern "C" void pdx_cc_start61(int child_pid){
    const int pid=(child_pid>0)?child_pid:proc_selfpid();
    Ga5Trace::first(ga5.exec);Ga5Trace::put(ga5.lastExec,lossClock());
    __atomic_store_n(&pdx_cc_pid71,pid,__ATOMIC_RELEASE);
    event62("exec","CommCenter",0,0,(unsigned)pid,(unsigned)proc_selfpid(),0);
    if(__atomic_fetch_add(&runs61,1u,__ATOMIC_ACQ_REL))return;
    nstore(atVM61,lossClock());
    if(!gIODTPlane || (nload(id60)&8)==0)return;
    IORegistryEntry *d=IORegistryEntry::fromPath("/defaults",gIODTPlane);
    if(!d)return;
    __atomic_store_n(&defaults86,d,__ATOMIC_RELEASE); // retain fromPath reference for boot lifetime
    nstore(vm61,global86());
}
// Trace only the public hardware model and fixed baseband markers. No request data retained.
static unsigned ev61[3][20],when61[3][20],ser61[3][5];
static int who61(){
    char name[17]={};proc_selfname(name,sizeof name);
    return !strcmp(name,"CommCenter")?0:!strcmp(name,"launchd")?1:2;
}
static void mark61(int w,unsigned k){
    unsigned z=0;
    __atomic_compare_exchange_n(&when61[w][k],&z,lossClock(),false,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
    bbInc(ev61[w][k]);
}
extern "C" void pdx_hw61(unsigned kind);
extern "C" void pdx_hw61(unsigned kind){if(kind<20)mark61(0,kind);}
extern "C" void pdx_props61(const void *,const void *,unsigned,unsigned);
extern "C" void pdx_props61(const void *node,const void *data,unsigned len,unsigned rc){
    if(!tree60 || node!=tree60)return;
    const int w=who61();
    const unsigned char *p=(const unsigned char *)data;
    unsigned count=0,seen=0;
    if(p && len>=8 && len<=8192){
        uint32_t first=0,dict=0;
        memcpy(&first,p,4);memcpy(&dict,p+4,4);
        if((first&255)==0xd3 && (dict&0x7f000000)==0x01000000)count=dict&0xffffff;
        for(unsigned i=0;i+8<=len;i++){
            if(!memcmp(p+i,"baseband",8))seen|=1;
            if(!memcmp(p+i,"name",4))seen|=2;
            if(i+11<=len&&!memcmp(p+i,"device_type",11))seen|=4;
        }
    }
    nstore(ser61[w][0],rc);nstore(ser61[w][1],len);nstore(ser61[w][2],count);
    nstore(ser61[w][3],seen);
    if(!rc&&count&&seen)bbInc(ser61[w][4]);
    mark61(w,3);
}
extern "C" void pdx_key61(const char *,unsigned);
extern "C" void pdx_key61(const char *key,unsigned hit){
    if(!key)return;
    if(!strcmp(key,"baseband-chipset"))mark61(who61(),hit?9:10);
    else if(!strcmp(key,"BasebandRadioType"))mark61(who61(),hit?11:12);
    else if(!strcmp(key,"euicc-chip-id"))mark61(who61(),13);
}
static unsigned bbDiag61(char *out,unsigned size){
    unsigned n=snprintf(out,size,"exec=%u at=%u vm=%u global86=%u sysCC=%u ioCC=%u other1=%u other0=%u udidVer88=%u ccPid=%d ccHeal=%u@%u\n",nload(runs61),nload(atVM61),nload(vm61),global86(),nload(ccSys86),nload(ccIO86),nload(otherOne86),nload(otherZero86),nload(udidVer88),__atomic_load_n(&pdx_cc_pid71,__ATOMIC_ACQUIRE),nload(ccHealB13),nload(ccHealMsB13));
    for(unsigned w=0;w<3 && n<size;w++){
        auto &s=ser61[w];
        n+=snprintf(out+n,size-n,"who=%u rc=%x len=%u count=%u keys=%x good=%u",w,nload(s[0]),nload(s[1]),nload(s[2]),nload(s[3]),nload(s[4]));
        for(unsigned i=0;i<20 && n<size;i++){
            unsigned count=nload(ev61[w][i]);
            if(count)n+=snprintf(out+n,size-n," %u=%u@%u",i,count,nload(when61[w][i]));
        }
        if(n<size)n+=snprintf(out+n,size-n,"\n");
    }
    return n<size?n:size;
}

extern "C" void pdx_bb_seen60(unsigned,const char *,const void *);
extern "C" void pdx_bb_seen60(unsigned kind,const char *key,const void *obj){
    if(kind>=10)return;
    if(kind<3 && key && (!strcmp(key,"AppleIPAppender") || !strcmp(key,"AirshipDaleBasebandDataPlane") || !strcmp(key,"AppleConvergedIPCPDPManager"))){
        event62("lookup",key,4,kind,obj?1:0,0,0);
        return;
    }
    if(kind==9){
        if(!obj || obj!=tree60)return;
    }else if(kind>=7){
        if(!key || (kind==7 ? strcmp(key,"IODeviceTree:/baseband") : strcmp(key,"baseband")))return;
    }else{
        if(!key || strncmp(key,"AppleBaseband",13))return;
        if(kind<3){
            if(!strcmp(key,"AppleBasebandPCIControl"))kind=1;
            else if(!strcmp(key,"AppleBasebandPCIInterface"))kind=2;
            else if(strcmp(key,"AppleBaseband"))kind=6;
        }
    }
    if(kind<=6)event62("lookup",key,kind,0,obj?1:0,0,0);
    if(kind==7)mark61(who61(),obj?0:1);
    if(kind==8)mark61(who61(),2);
    if(kind==9)mark61(who61(),4);
    unsigned cc=bbCC()?1:0;
    bbInc(query60[kind][cc]);
    if(kind<3 && obj)bbInc(found60[kind][cc]);
}
static unsigned bbIdentity60(char *out,unsigned size){
    unsigned n=snprintf(out,size,"id=%u at=%u before=%.63s target=%.63s stage=%u\n",nload(id60),at60,oldTarget60,target60,nload(bbStage));
    for(unsigned i=0;i<10 && n<size;i++)
        n+=snprintf(out+n,size-n,"%u other=%u cc=%u hitOther=%u hitCC=%u\n",i,nload(query60[i][0]),nload(query60[i][1]),
            i<3?nload(found60[i][0]):0,i<3?nload(found60[i][1]):0);
    return n<size?n:size;
}


static bool bbTree(){
    if(!gIODTPlane)return false;
    IORegistryEntry *root=IORegistryEntry::fromPath("/",gIODTPlane);
    if(!root)return false;
    IORegistryEntry *old=IORegistryEntry::fromPath("/baseband",gIODTPlane);
    if(old){old->release();root->release();return false;}
    IORegistryEntry *n=OSTypeAlloc(IORegistryEntry);
    bool ok=n && n->init() && n->setProperty("name",(void *)"baseband",9) && n->setProperty("device_type",(void *)"baseband",9);
    if(ok){
        n->setName("baseband");n->setName("baseband",gIODTPlane);
        ok=n->attachToParent(root,gIODTPlane);
        if(ok){
            IORegistryEntry *v=IORegistryEntry::fromPath("/baseband",gIODTPlane);
            ok=v==n && !strcmp(n->getName(),"baseband") && n->getProperty("name");
            if(v)v->release();
            if(!ok)n->detachFromParent(root,gIODTPlane);else __atomic_store_n(&tree60,n,__ATOMIC_RELEASE);
        }
    }
    if(n)n->release();
    root->release();return ok;
}
extern "C" void pdx_bb_early(void);
extern "C" void pdx_bb_early(void){
    if(__atomic_exchange_n(&bbStage,1u,__ATOMIC_ACQ_REL))return;
    IOService *p=IOService::getResourceService();
    if(!p)return;
    if(!lk73)lk73=IOLockAlloc(); // c73
    static const char *const proto70[]={"sahara","qmux1","pbl","qmux2","refs"};
    PdxBBService *s[7]={OSTypeAlloc(AppleBaseband),OSTypeAlloc(AppleBasebandPCIControl),
                        OSTypeAlloc(AppleBasebandPCIInterface),OSTypeAlloc(AppleBasebandPCIInterface),
                        OSTypeAlloc(AppleBasebandPCIInterface),OSTypeAlloc(AppleBasebandPCIInterface),OSTypeAlloc(AppleBasebandPCIInterface)};
    unsigned started=0;
    for(unsigned i=0;i<7;i++){
        if(!s[i] || !s[i]->init())break;
        s[i]->slot=i==6?3:(i<4?i:i-2); // slot 2 boot, slot 3 QMUX
        s[i]->proto73=i>=2?i-2:0xffu; // c73: 0 sahara 1 qmux1 2 pbl 3 qmux2 4 refs
        if(i>=2 && !s[i]->setProperty("ABPInterfaceProtocol",proto70[i-2]))break;
        if(!s[i]->attach(p))break;
        if(!s[i]->start(p)){s[i]->detach(p);break;}
        started++;
    }
    if(started==7 && bbTree()){
        nstore(bbStage,2);
        for(int i=6;i>=0;i--)s[i]->registerService();
        // Separate optional service. Do not shadow an existing provider.
        IOService *prior=IOService::copyMatchingService(IOService::serviceMatching("AppleIPAppender"));
        if(prior){prior->release();event62("existing","AppleIPAppender",4,0,0,0,0);}
        else {
            auto *app=OSTypeAlloc(AppleIPAppender);
            bool ok=false;
            if(app){
                app->slot=4;
                if(app->init() && app->attach(p)){
                    if(app->start(p)){app->registerService();ok=true;}
                    else app->detach(p);
                }
                app->release();
            }
            event62("publish","AppleIPAppender",4,0,ok,0,0);
        }
        // c66: optional ApplePPM (slot 5). Do not shadow an existing provider.
        IOService *ppmPrior=IOService::copyMatchingService(IOService::serviceMatching("ApplePPM"));
        if(ppmPrior){ppmPrior->release();event62("existing","ApplePPM",5,0,0,0,0);}
        else {
            auto *ppm=OSTypeAlloc(ApplePPM);
            bool ok=false;
            if(ppm){
                ppm->slot=5;
                if(ppm->init() && ppm->attach(p)){
                    if(ppm->start(p)){ppm->registerService();ok=true;}
                    else ppm->detach(p);
                }
                ppm->release();
            }
            event62("publish","ApplePPM",5,0,ok,0,0);
        }
        // c68: MAV PDP manager (slot 6 in lookups). Do not shadow an existing provider.
        IOService *mavPrior=IOService::copyMatchingService(IOService::serviceMatching("AppleBasebandPCIPDPManagerBase"));
        if(mavPrior){mavPrior->release();event62("existing","AppleBasebandPCIMAVPDPManager",6,0,0,0,0);}
        else {
            auto *mav=OSTypeAlloc(AppleBasebandPCIMAVPDPManager);
            bool ok=false;
            if(mav){
                if(mav->init() && mav->attach(p)){
                    if(mav->start(p)){mav->registerService();ok=true;}
                    else mav->detach(p);
                }
                mav->release();
            }
            nstore(mav68,ok?1u:2u);
            event62("publish","AppleBasebandPCIMAVPDPManager",6,0,ok,0,0);
        }
        bbSvc68=s[0];
        thread_t th68=nullptr;
        const kern_return_t kr68=kernel_thread_start(bbAlive68,nullptr,&th68);
        if(kr68==KERN_SUCCESS && th68)thread_deallocate(th68);
        event62("thread68","alive",0,0,kr68==KERN_SUCCESS,0,(unsigned)kr68);
        nstore(bbStage,3);
    }else{
        while(started){--started;s[started]->stop(p);s[started]->detach(p);}
    }
    for(auto *v:s)if(v)v->release();
}
// Short command accepts optional space-separated arguments; alias is query-only.
static __attribute__((noinline)) const char *bbArgs76(const char *op,const char *key,const char *alias){
    if(!strcmp(op,alias))return "";
    while(*key)if(*op++!=*key++)return nullptr;
    if(*op&&*op!=' ')return nullptr;
    while(*op==' ')++op;
    return op;
}
static __attribute__((noinline)) bool bbToggle76(const char *q,int &value){
    if(*q!='0'&&*q!='1')return false;
    const char *r=q+1;
    while(*r==' ')++r;
    if(*r)return false;
    value=*q-'0';
    return true;
}
static unsigned bbProbe(const char *op,char *out,unsigned size){
    if(!strcmp(op,"pdp110"))return Pdp110::report(out,size);
    if(!strcmp(op,"trace"))return bbIdentity60(out,size);
    if(!strcmp(op,"diag"))return bbDiag61(out,size);
#if PDX_DEV_DIAG
    if(!strncmp(op,"events ",7))return page62(op+7,out,size);
#endif
#if PDX_DEV_DIAG
    if(!strcmp(op,"empty93-once")&&lk73){
        IOLockLock(lk73);
        auto &x=br76;
        unsigned now=dMs(0);
        bool accept=!x.arm93&&!x.stopped91&&!native_modem_ipa[IFatalMs]&&sahOpens73==1&&
            now>=56000&&now<72000&&x.modeSeen89&&x.mode89==0&&x.card89&&x.tape.latest92.primary==1&&
            x.tape.latest92.secondary==1&&x.tape.latest92.eligible&&x.tape.latest92.state==1&&!x.firstReset91;
        if(accept){x.arm93=now;x.stage93=1;x.auto93Tried=3;x.at106[1]=x.when93=now;}
        IOLockUnlock(lk73);
        if(accept)wake(kEvMGlink);
        return snprintf(out,size,"once93 accepted=%u ms=%u\n",(unsigned)accept,now);
    }
    if(!strcmp(op,"usage125")||!strncmp(op,"usage125 ",9)){
        const char *q=op+8;while(*q==' ')++q;
        int set=-1;
        if(*q){
            if((*q!='0'&&*q!='1')||(q[1]&&q[1]!=' '))return snprintf(out,size,"usage: MODEM bb usage125 [0|1]\n");
            const char *r=q+1;while(*r==' ')++r;
            if(*r)return snprintf(out,size,"usage: MODEM bb usage125 [0|1]\n");
            set=*q-'0';
        }
        if(!lk73)return snprintf(out,size,"usage125 not ready\n");
        IOLockLock(lk73);
        auto &u=br76.u125;
        if(set>=0)u.en=(uint8_t)set;
        const auto snap=u;
        IOLockUnlock(lk73);
        return snprintf(out,size,"usage125 en=%u rounds=%u port=%x preUsage=%d preVoice=%d setRes=%d setErr=%d ms=%u postUsage=%d postVoice=%d skip=%u late=%u bad=%u lpm=%u rateSkip=%u\n",
            snap.en,snap.rounds,snap.port,
            snap.preUsageHave?snap.preUsage:-1,snap.preVoiceHave?snap.preVoice:-1,
            snap.setHave?(int)snap.setRes:-1,snap.setHave?(int)snap.setErr:-1,snap.setMs,
            snap.postUsageHave?snap.postUsage:-1,snap.postVoiceHave?snap.postVoice:-1,
            snap.skip,snap.late,snap.bad,(unsigned)snap.lpmSeen,snap.rateSkip);
    }
    if(!strcmp(op,"auto93")||!strncmp(op,"auto93 ",7)){
        const char *q=op+6;while(*q==' ')++q;
        int set=-1;
        if(*q){
            if((*q!='0'&&*q!='1')||(q[1]&&q[1]!=' '))return snprintf(out,size,"usage: MODEM bb auto93 [0|1]\n");
            const char *r=q+1;while(*r==' ')++r;
            if(*r)return snprintf(out,size,"usage: MODEM bb auto93 [0|1]\n");
            set=*q-'0';
        }
        if(!lk73)return snprintf(out,size,"auto93 not ready\n");
        IOLockLock(lk73);
        auto &x=br76;
        if(set>=0)x.auto93En=(uint8_t)set;
        const unsigned retry=x.retries93,late=x.late93,to=x.timeouts93;
        const unsigned en=x.auto93En,tried=x.auto93Tried,arm=x.arm93,st=x.stage93,why=x.reason93,res=x.result93,err=x.error93;
        const unsigned rdy=(unsigned)x.canArm93(dMs(0),native_modem_ipa[IFatalMs]!=0);
        IOLockUnlock(lk73);
        if(set==1)wake(kEvMGlink);
        return snprintf(out,size,"auto93 en=%u tried=%u arm=%u st=%u why=%u rc=%x/%x ready=%u retry=%u late=%u to=%u\n",en,tried,arm,st,why,res,err,rdy,retry,late,to);
    }
    if(!strcmp(op,"naspool")||!strncmp(op,"naspool ",8)){
        const char *q=op+7;while(*q==' ')++q;
        int set=-1;
        if(*q){
            if((*q!='0'&&*q!='1')||(q[1]&&q[1]!=' '))return snprintf(out,size,"usage: MODEM bb naspool [0|1]\n");
            const char *r=q+1;while(*r==' ')++r;
            if(*r)return snprintf(out,size,"usage: MODEM bb naspool [0|1]\n");
            set=*q-'0';
        }
        if(!lk73)return snprintf(out,size,"naspool not ready\n");
        IOLockLock(lk73);
        auto &x=br76;
        if(set>=0)x.setNasPool128(set!=0);
        const unsigned en=x.nasPoolEn128,rL=x.nasRealLive128(),rP=x.peak105;
        const unsigned vL=x.nasVirtLive128(),vP=x.nasVirtPeak128;
        const unsigned p0=x.nasPool128[0].slot1?x.nasPool128[0].port:0u,b0=x.nasPool128[0].bindState;
        const unsigned p1=x.nasPool128[1].slot1?x.nasPool128[1].port:0u,b1=x.nasPool128[1].bindState;
        const unsigned bLoc=x.nasBindLocal128,bOk=x.nasPoolBindOk128,bErr=x.nasPoolBindErr128;
        const unsigned tRm=x.nasTxnRemap128,tAb=x.nasTxnAbandoned128,tTm=x.nasTxnTimeout128,tMs=x.nasTxnMiss128;
        const unsigned orM=x.nasIndOrMerged128,f0=x.nasPool128[0].fanoutCnt,f1=x.nasPool128[1].fanoutCnt;
        IOLockUnlock(lk73);
        if(set>=0)wake(kEvMGlink);
        return snprintf(out,size,"naspool en=%u nasRealLive=%u nasRealPeak=%u nasVirtLive=%u nasVirtPeak=%u p0=%x/%u p1=%x/%u bind=%u/%u/%u txn=%u/%u/%u/%u or=%u fanout=%u/%u\n",
            en,rL,rP,vL,vP,p0,b0,p1,b1,bLoc,bOk,bErr,tRm,tAb,tTm,tMs,orM,f0,f1);
    }
    if(!strcmp(op,"wms128")||!strncmp(op,"wms128 ",7)){
        const char *q=op+6;while(*q==' ')++q;
        int set=-1;
        if(*q){
            if((*q!='0'&&*q!='1')||(q[1]&&q[1]!=' '))return snprintf(out,size,"usage: MODEM bb wms128 [0|1]\n");
            const char *r=q+1;while(*r==' ')++r;
            if(*r)return snprintf(out,size,"usage: MODEM bb wms128 [0|1]\n");
            set=*q-'0';
        }
        if(!lk73)return snprintf(out,size,"wms128 not ready\n");
        IOLockLock(lk73);
        auto &x=br76;
        if(set>=0)x.setWms128(set!=0);
        const unsigned en=x.wmsEn128,wL=x.wmsLive128,wP=x.wmsPeak128,wD=x.wmsDel128;
        const unsigned wTx=x.wmsTx128,wRx=x.wmsRx128,wAck=x.wmsAck128,wInj=x.wmsInj13_128,wErr=x.wmsErr128,wLast=x.wmsLastErr128;
        const unsigned wOk=x.wmsTxOk128,wWin=x.wmsSmsWin128,wWC=x.wmsWinCnt128,wWR=x.wmsWinRestores128,wRp=x.wmsReplay128;
        IOLockUnlock(lk73);
        if(set>=0)wake(kEvMGlink);
        return snprintf(out,size,"wms128 en=%u wmsLive=%u wmsPeak=%u wmsDel=%u wmsTx=%u wmsRx=%u wmsAck=%u wmsInj13=%u wmsErr=%u lastErr=%x txOk=%u win=%u/%u/%u/%u\n",
            en,wL,wP,wD,wTx,wRx,wAck,wInj,wErr,wLast,wOk,wWin,wWC,wWR,wRp);
    }
    if(!strcmp(op,"imss128")||!strncmp(op,"imss128 ",8)){
        const char *q=op+7;while(*q==' ')++q;
        int set=-1;
        if(*q){
            if((*q!='0'&&*q!='1')||(q[1]&&q[1]!=' '))return snprintf(out,size,"usage: MODEM bb imss128 [0|1]\n");
            const char *r=q+1;while(*r==' ')++r;
            if(*r)return snprintf(out,size,"usage: MODEM bb imss128 [0|1]\n");
            set=*q-'0';
        }
        if(!lk73)return snprintf(out,size,"imss128 not ready\n");
        IOLockLock(lk73);
        auto &x=br76;
        if(set>=0){
            x.imssEn128=(uint8_t)set;
            if(!set&&x.imss128.slot1){x.closeImssPort128();x.imss128.stage=Bridge76::ImssIdle128;x.prune91();}
        }
        const unsigned en=x.imssEn128;
        const auto s=x.imss128;
        IOLockUnlock(lk73);
        if(set>=0)wake(kEvMGlink);
        return snprintf(out,size,"imss128 en=%u st=%u closed=%u port=%x bind=%d/%d set=%d/%d tmo=%u fb=%u ms=%u\n",
            en,(unsigned)s.stage,(unsigned)s.closed,s.port,
            s.bindHave?(int)s.bindRes:-1,s.bindHave?(int)s.bindErr:-1,
            s.setHave?(int)s.setRes:-1,s.setHave?(int)s.setErr:-1,
            s.tmoCnt,(unsigned)s.fb2Tlv,s.doneMs);
    }
#endif
    if(!strcmp(op,"voice130")||!strncmp(op,"voice130 ",9)){
        if(op[8]&&strcmp(op+9,"0")&&strcmp(op+9,"1"))return snprintf(out,size,"usage: MODEM bb voice130 [0|1]\n");
        if(!lk73)return snprintf(out,size,"voice130 not ready\n");
        IOLockLock(lk73);
        auto &x=br76;
        if(op[8]){
            x.voice130=(op[9]=='1');
            __atomic_store_n(&voiceEnabled130,x.voice130,__ATOMIC_RELEASE);
        }
        unsigned en=x.voice130,live=x.voiceLive,peak=x.voicePeak,del=x.voiceDel,strip=x.voice20Strip;
        unsigned ok=x.voice64Ok,aud=x.audioE1Ok,nas=x.nas5562Ok,e4=x.nasE4Ind;
        IOLockUnlock(lk73);
        return snprintf(out,size,"voice130 en=%u voiceLive=%u voicePeak=%u voiceDel=%u voice20Strip=%u voice64Ok=%u audioE1Ok=%u nas5562Ok=%u pdp1UdpTx=%u pdp1UdpRx=%u pdp1RtpTx=%u pdp1RtpRx=%u ccAmfi=%u ccEnv=%u nasE4Ind=%u\n",
            en,live,peak,del,strip,ok,aud,nas,__atomic_load_n(udp130+1,__ATOMIC_RELAXED),__atomic_load_n(udp130,__ATOMIC_RELAXED),
            __atomic_load_n(rtp130+1,__ATOMIC_RELAXED),__atomic_load_n(rtp130,__ATOMIC_RELAXED),__atomic_load_n(&pdx_cc_amfi130b,__ATOMIC_RELAXED),__atomic_load_n(&pdx_cc_env130b,__ATOMIC_RELAXED),e4);
    }
    if(!strcmp(op,"ims129")||!strncmp(op,"ims129 ",7)){
        const char *q=op+6;while(*q==' ')++q;
        int set=-1,setUsage=-1,trigMsg=0,trigVal=0;
        if(*q){
            if(bbToggle76(q,set)){
            }else if(!strncmp(q,"usage ",6)){
                const char *r=q+6;while(*r==' ')++r;
                if((*r!='1'&&*r!='2')||(r[1]&&r[1]!=' '))return snprintf(out,size,"usage: MODEM bb ims129 [0|1|usage 1|usage 2|e6 0|1|vonr 0|1]\n");
                const char *e=r+1;while(*e==' ')++e;
                if(*e)return snprintf(out,size,"usage: MODEM bb ims129 [0|1|usage 1|usage 2|e6 0|1|vonr 0|1]\n");
                setUsage=*r-'0';
            }else if(!strncmp(q,"e6 ",3)||!strncmp(q,"vonr ",5)){
                const bool isE6=(q[0]=='e');
                const char *r=q+(isE6?3:5);while(*r==' ')++r;
                if((*r!='0'&&*r!='1')||(r[1]&&r[1]!=' '))return snprintf(out,size,"usage: MODEM bb ims129 [0|1|usage 1|usage 2|e6 0|1|vonr 0|1]\n");
                const char *e=r+1;while(*e==' ')++e;
                if(*e)return snprintf(out,size,"usage: MODEM bb ims129 [0|1|usage 1|usage 2|e6 0|1|vonr 0|1]\n");
                trigMsg=isE6?0xe6:0x10b;trigVal=*r-'0';
            }else{
                return snprintf(out,size,"usage: MODEM bb ims129 [0|1|usage 1|usage 2|e6 0|1|vonr 0|1]\n");
            }
        }
        if(!lk73)return snprintf(out,size,"ims129 not ready\n");
        IOLockLock(lk73);
        auto &x=br76;
        if(set>=0){
            x.setIms129(set!=0);
            __atomic_store_n(&imsEn129Atom,(unsigned)set,__ATOMIC_RELEASE);
        }
        if(setUsage>0)x.triggerUsage129((uint8_t)setUsage);
        if(trigMsg>0)x.triggerNasIms129((uint16_t)trigMsg,(uint32_t)trigVal);
        const unsigned en=x.imsEn129;
        const unsigned req=x.imsReqC4,deny=x.imsDenyC4,tx=x.imsTxC4,err=x.imsErrC4;
        const auto &d4=x.slotMux129(1u,0u);
        const auto &d6=x.slotMux129(1u,1u);
        const unsigned p1V4=(unsigned)(d4.state==Bridge76::Live123&&d4.ip!=0);
        const unsigned p1V6=(unsigned)(d6.state==Bridge76::Live123&&d6.ip6Valid!=0);
        const unsigned p1Pcscf=d4.pcscfCnt129+d6.pcscfCnt129;
        // One lock snapshot per family. Bytes (high to low): live IP,
        // slot subscription, QMAP ID, host subscription, host mux, host family.
        auto binding=[&](unsigned unit,unsigned family)->unsigned long long{
            const auto &d=x.slotMux129(unit,family);
            const auto *r=x.find123(d.port);
            const bool live=d.state==Bridge76::Live123&&!d.zombie&&(family?d.ip6Valid!=0:d.ip!=0);
            return ((unsigned long long)live<<40)|((unsigned long long)d.sub132<<32)|
                   ((unsigned)d.muxId129<<24)|(r?(r->sub<<16)|(r->mux<<8)|r->fam:0u);
        };
        const auto b14=binding(1,0),b16=binding(1,1),b24=binding(2,0),b26=binding(2,1);
        const unsigned p1Dad=x.dadMux129[0].sent,p2Dad=x.dadMux129[1].sent;
        const unsigned p2Pcscf=x.slotMux129(2,0).pcscfCnt129+x.slotMux129(2,1).pcscfCnt129;
        const unsigned qL=x.qosLive129,qP=x.qosPeak129,qD=x.qosDel129,q2b=x.qos2bRewrite129;
        const unsigned wL=x.wdsLive127,wP=x.wdsPeak127,nRL=x.nasRealLive128();
        const unsigned mv=x.mavimsOk129,au=x.audioOk129,uac=x.nasUac1007_129;
        const unsigned nE6=x.nasImsE6_129,n10B=x.nasIms10B_129,nPatch=x.nasImsPrefPatch129;
        const unsigned s20Rw=x.start20Rewrite129,s20Fb=x.start20Fallback129;
        const unsigned msOk=x.ms52Ok129,msInd=x.ms52Ind129,uAuth=x.uimAuth129;
        const unsigned uTarget=x.u125.targetUsage129?x.u125.targetUsage129:2u;
        const int uPost=x.u125.postUsageHave?x.u125.postUsage:-1;
        IOLockUnlock(lk73);
        if(set>=0||setUsage>0||trigMsg>0)wake(kEvMGlink);
        const auto &m1=muxData129[1];
        const unsigned p1Up=nload(m1.ifUp);
        const auto &m2=muxData129[2];
        return snprintf(out,size,
            "ims129 en=%u pdp1Up=%u pdp1V4=%u pdp1V6=%u pdp1Pcscf=%u pdp1Dad5561=%u pdp1Tx=%u pdp1Rx=%u pdp1EspTx=%u pdp1EspRx=%u "
            "qosLive=%u qosPeak=%u qosDel=%u qos2bRewrite=%u wdsLive=%u wdsPeak=%u nasRealLive=%u "
            "mavims=%u audio=%u uac1007=%u nasIms=%u/%u/%u s20rw=%u/%u u125=%u/%d ms52=%u/%u uimAuth=%u "
            "bind46=%llx/%llx/%llx/%llx pdp2Up=%u pdp2EspTx=%u pdp2EspRx=%u pdp1Drop=%u/%u/%u "
            "pdp2Tx=%u pdp2Rx=%u pdp2Pcscf=%u pdp2Dad=%u pdp2Drop=%u/%u/%u rxDst=%u/%u qmapBad=%u/%u imsC4=%u/%u/%u/%u\n",
            en,p1Up,p1V4,p1V6,p1Pcscf,p1Dad,m1.tx,m1.rx,m1.espTx,m1.espRx,
            qL,qP,qD,q2b,wL,wP,nRL,mv,au,uac,nE6,n10B,nPatch,s20Rw,s20Fb,uTarget,uPost,msOk,msInd,uAuth,
            b14,b16,b24,b26,nload(m2.ifUp),m2.espTx,m2.espRx,m1.txBad,m1.txSrc,m1.rxDrop,
            m2.tx,m2.rx,p2Pcscf,p2Dad,m2.txBad,m2.txSrc,m2.rxDrop,
            nload(m1.rxDst),nload(m2.rxDst),nload(cn.st.badMux),nload(cn.st.bad),req,deny,tx,err);
    }
    if(!strncmp(op,"c76",3))return status76(op+3,out,size);
    if(const char *q=bbArgs76(op,"dsds","dsds132")){
        if(!lk73)return snprintf(out,size,"dsds132 not ready\n");
        int set=-1,swTarget=0;
        if(*q){
            if(bbToggle76(q,set)){
            }else if(!strncmp(op,"dsds dds ",9)){
                const char *r=op+9;while(*r==' ')++r;
                if((*r!='1'&&*r!='2')||(r[1]&&r[1]!=' '))return snprintf(out,size,"usage: MODEM bb dsds [0|1|dds 1|dds 2]\n");
                const char *e=r+1;while(*e==' ')++e;
                if(*e)return snprintf(out,size,"usage: MODEM bb dsds [0|1|dds 1|dds 2]\n");
                swTarget=*r-'0';
            }else{
                return snprintf(out,size,"usage: MODEM bb dsds [0|1|dds 1|dds 2]\n");
            }
        }
        unsigned swRc=0u;
        IOLockLock(lk73);
        auto &x=br76;
        if(set>=0)x.setDsds132(set!=0);
        if(swTarget>0){
            if(!x.dsdsEn132)swRc=3u;
            else if(x.voiceBusy132())swRc=4u;
            else if(swTarget==2&&(x.tape.states[1]!=1u||x.tape.latest92.secondary!=2u))swRc=5u;
            else if(dds123.cur==(unsigned)swTarget&&!ddsSwBusy132()){
                x.activeDds132=(unsigned)swTarget;swRc=0u;
            }else{
                swRc=ddsSwStart132((unsigned)swTarget,0u);
                if(swRc==0u)x.beginDdsSwitch132();
            }
        }
        const unsigned en=x.dsdsEn132;
        const unsigned pri=x.tape.latest92.primary,sec=x.tape.latest92.secondary;
        const unsigned sSt=x.sec132.stage,sWhy=x.sec132.reason,sRes=x.sec132.result,sErr=x.sec132.error;
        const unsigned nRL=x.nasRealLive128();
        const unsigned p0=x.nasPool128[0].slot1?x.nasPool128[0].port:0u,b0=x.nasPool128[0].bindState;
        const unsigned p1=x.nasPool128[1].slot1?x.nasPool128[1].port:0u,b1=x.nasPool128[1].bindState;
        const unsigned m4bAck=x.nas4b132.ackMask,m4bWant=x.nas4b132.wantMask,m4bOk=x.nas4b132.okCnt,m4bErr=x.nas4b132.errCnt;
        const auto sn0=x.subNet132[0],sn1=x.subNet132[1];
        const unsigned wL=x.wdsLive127;
        const auto s2e=x.sub2DialErr132;
        const unsigned u6e=x.uim6eSeen132,pPass=x.uimPinPass132,pDeny=x.uimPinDeny132,secEf=x.secEfOk132;
        const unsigned aDds=x.activeDds132,swFlag=x.ddsSwitching132;
        const unsigned sElig=x.tape.sec132.eligible,sApps=x.tape.sec132.apps,sPin=x.tape.sec132.pin,rDeny=x.recDeny132;
        IOLockUnlock(lk73);
        if(set>=0||(swTarget>0&&swRc==0u))wake(kEvMGlink);
        const unsigned p0v4=nload(muxData129[0].v4Up),p0v6=nload(muxData129[0].v6Up);
        const unsigned p1v4=nload(muxData129[1].v4Up),p1v6=nload(muxData129[1].v6Up);
        return snprintf(out,size,
            "dsds132 dsdsEn=%u pri=%u sec=%u secSt=%u/%u/%x/%x secCard=%u/%u/%u nasRealLive=%u p0=%x/%u p1=%x/%u "
            "nas4bMask=0x%02x/0x%02x/%u/%u dds=%u/%u/%u/%u/%u "
            "s1=%s/%u/%u/%u/%u s2=%s/%u/%u/%u/%u/%u wdsLive=%u pdp0=%u/%u pdp1=%u/%u "
            "s2Err=%u/%u/%u uim6e=%u pin=%u/%u secEf=%u swRc=%u recDeny=%x\n",
            en,pri,sec,sSt,sWhy,sRes,sErr,sElig,sApps,sPin,nRL,p0,b0,p1,b1,
            m4bAck,m4bWant,m4bOk,m4bErr,dds123.cur,aDds,ddsSw132.st,swFlag,ddsSw132.okCnt,
            Bridge76::ratName132(sn0.rat),(unsigned)sn0.reg,(unsigned)sn0.mcc,(unsigned)sn0.mnc,sn0.rej68Cnt,
            Bridge76::ratName132(sn1.rat),(unsigned)sn1.reg,(unsigned)sn1.mcc,(unsigned)sn1.mnc,sn1.rej68Cnt,sn1.lastRejCause,
            wL,p0v4,p0v6,p1v4,p1v6,s2e.c7Rej,s2e.s20Rej,s2e.s20Err,u6e,pPass,pDeny,secEf,swRc,rDeny);
    }
    if(const char *q=bbArgs76(op,"lpa","lpa133")){
        if(!lk73)return snprintf(out,size,"lpa133 not ready\n");
        int set=-1;
        if(*q){
            if(!bbToggle76(q,set)){
                return snprintf(out,size,"usage: MODEM bb lpa [0|1]\n");
            }
        }
        IOLockLock(lk73);
        auto &x=br76;
        if(set>=0)x.setLpa133(set!=0);
        const unsigned en=x.lpaEn133;
        const auto &l=x.lpa133;
        const unsigned vRx=l.vinylRx,vTx=l.vinylTx,vInd=l.vinylInd,vDeny=l.vinylDeny;
        const unsigned oCh=l.openChCnt,ap=l.apduCnt,cCh=l.closeChCnt,uErr=l.uimErrCnt,oRty=l.openRetryCnt;
        const unsigned cList=l.cntList,cEid=l.cntEid,cInfo=l.cntInfo,cCaps=l.cntCaps,cCsn=l.cntCsn;
        const unsigned cEn=l.cntEnable,cDis=l.cntDisable,cDel=l.cntDelete,cRst=l.cntReset;
        const unsigned cChl=l.cntChal,cAth=l.cntAuth,cPrp=l.cntPrep,cBpp=l.cntBpp,cCan=l.cntCancel,cSes=l.cntSess,cOth=l.cntOther;
        const unsigned lCmd=l.lastCmd,lSw=l.lastSw,lErr=l.lastErr,lRsn=l.lastReason,lDny=l.lastDenyMsg;
        const unsigned s2Ref=l.slot2Refresh,sReb=l.secRebind,s1Drp=l.slot1Drops;
        const unsigned s2St=x.tape.states[1],s2Ap=x.tape.apps[1],s2Sec=x.tape.latest92.secondary,s2El=x.tape.sec132.eligible;
        const unsigned chOp=l.chOpen,chId=l.chId,stp=l.step,ses=l.session,rebP=l.rebindPending;
        const unsigned cHit=l.cacheHit,cStr=l.cacheStore,cInv=l.cacheInv,bf2d=l.bf2dFixCnt,rfP=l.refreshPatched,eidV=l.eidValid;
        IOLockUnlock(lk73);
        if(set>=0)wake(kEvMGlink);
        return snprintf(out,size,
            "lpa133 lpaEnabled=%u eidValid=%u vinylRx=%u vinylTx=%u vinylInd=%u vinylDeny=%u "
            "openCh=%u apdu=%u closeCh=%u err=%u openRetry=%u "
            "cmdCnt=%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u/%u "
            "lastCmd=0x%02x lastSw=0x%04x lastErr=0x%x lastReason=%u lastDeny=0x%x "
            "slot2Refresh=%u secRebind=%u slot2State=%u/%u/%u/%u slot1Drops=%u "
            "ch=%u/%u step=%u sess=%u rebP=%u cache=%u/%u/%u bf2dFix=%u rfPatch=%u\n",
            en,eidV,vRx,vTx,vInd,vDeny,
            oCh,ap,cCh,uErr,oRty,
            cList,cEid,cInfo,cCaps,cCsn,cEn,cDis,cDel,cRst,cChl,cAth,cPrp,cBpp,cCan,cSes,cOth,
            lCmd,lSw,lErr,lRsn,lDny,
            s2Ref,sReb,s2St,s2Ap,s2Sec,s2El,s1Drp,
            chOp,chId,stp,ses,rebP,cHit,cStr,cInv,bf2d,rfP);
    }
    if(const char *q=bbArgs76(op,"s2roam","s2diag134")){
        if(!lk73)return snprintf(out,size,"s2diag134 not ready\n");
        int setEn=-1;
        uint8_t act=0u;
        if(*q){
            if(bbToggle76(q,setEn)){
            }else if(!strcmp(q,"kick"))act=1u;
            else if(!strcmp(q,"lte"))act=2u;
            else if(!strcmp(q,"nr"))act=3u;
            else if(!strcmp(q,"reg"))act=4u;
            else if(!strcmp(q,"pref34"))act=5u;
            else if(!strcmp(q,"bounce"))act=6u;
            else return snprintf(out,size,"usage: MODEM bb s2roam [0|1|kick|lte|nr|reg|pref34|bounce]\n");
        }
        IOLockLock(lk73);
        auto &x=br76;
        if(setEn>=0)x.setS2Roam134(setEn!=0);
        if(act)x.triggerS2Action134(act);
        const unsigned en=x.s2RoamEn134;
        const auto r=x.s2Roam134;
        const auto sn1=x.subNet132[1];
        const unsigned f1=x.nasPool128[1].fanoutCnt;
        const unsigned p1=x.nasPool128[1].slot1?x.nasPool128[1].port:0u;
        const unsigned b1=x.nasPool128[1].bindState;
        const unsigned appSt=x.tape.sec132.state,gwRdy=x.tape.gwSecReady132,apps=x.tape.sec132.apps,pin=x.tape.sec132.pin;
        IOLockUnlock(lk73);
        if(setEn>=0||act)wake(kEvMGlink);
        const int lteRsrp=(r.sigValid&1u)?(int)r.lteRsrp:-999;
        const int nrRsrp=(r.sigValid&2u)?(int)r.nrRsrp:-999;
        const int rssi=(r.sigValid&4u)?(int)r.rssi:-999;
        return snprintf(out,size,
            "s2diag134 en=%u ep=%u st=%u/%u/%u/%u/%x/%x p1=%x/%u appSt=%u/%u/%u/%u "
            "pref=%u/m:0x%x/r:0x%x/n:%u/d:%u/rr:%u/u:%u/v:%u/dm:0x%x "
            "s2=%s/%u/%u/%u/%u srv=%u/%u/%u/%u sig=%d/%d/%d "
            "ind=%u/%u/%u/%u rej=%u/r%x/d%u/c%u/%u-%u "
            "nas33=%u/%u/%u ind03=%u/%u reg22=%u/%u bnc=%u/%u/%u sa=%u fanout1=%u\n",
            en,r.epoch,(unsigned)r.step,r.rounds,(unsigned)r.lteOnly,(unsigned)r.lteFbDone,r.lastRes,r.lastErr,
            p1,b1,appSt,gwRdy,apps,pin,
            (unsigned)r.prefValid,(unsigned)r.modePref,(unsigned)r.roamPref,(unsigned)r.netSelPref,
            r.srvDomain,r.regRestrict,r.usagePref,r.voiceDomain,(unsigned)r.disabledModes,
            Bridge76::ratName132(sn1.rat),(unsigned)sn1.reg,(unsigned)sn1.roam,(unsigned)sn1.mcc,(unsigned)sn1.mnc,
            (unsigned)r.srvStatus,(unsigned)r.srvCap,(unsigned)r.lteSrvSt,(unsigned)r.nrSrvSt,
            lteRsrp,nrRsrp,rssi,
            r.ind24Cnt,r.ind4eCnt,r.ind4fCnt,r.ind51Cnt,
            r.rej68Cnt,(unsigned)r.lastRejRat,(unsigned)r.lastRejDomain,(unsigned)r.lastRejCause,
            (unsigned)r.lastRejMcc,(unsigned)r.lastRejMnc,
            r.nas33Ok,r.nas33Err,r.nas33Deny,r.ind03Ok,r.ind03Err,r.reg22Ok,r.reg22Err,
            (unsigned)r.bounceDone,r.bounceCnt,(unsigned)r.bounceBusy,(unsigned)r.simAvail,f1);
    }
    if(!strcmp(op,"c73"))return status73(out,size);
    if(!strcmp(op,"stop20")){   // NM-DAILY-G: exercise the thaw + re-arm path
        if(!lk73)return snprintf(out,size,"stop20 not ready\n");
        IOLockLock(lk73);br76.stop91(20);const unsigned s=br76.stopped91,a=br76.autoArm86;IOLockUnlock(lk73);
        return snprintf(out,size,"stop20 stop=%u autoArm=%u\n",s,a);
    }
    if(!strcmp(op,"rst84")||!strncmp(op,"rst84 ",6)){
        if(!lk73)return snprintf(out,size,"rst84 not ready\n");
        const char *q=(!strncmp(op,"rst84 ",6))?(op+6):"";
        while(*q==' ')++q;
        int setEn=-1;
        if(*q){
            if((*q=='0'||*q=='1')&&!q[1])setEn=*q-'0';
            else return snprintf(out,size,"usage: MODEM bb rst84 [0|1]\n");
        }
        IOLockLock(lk73);
        auto &x=br76;
        if(setEn>=0)pdxFix84Set(setEn?(pdxFix84Mask()|3u):(pdxFix84Mask()&~3u));
        unsigned n=snprintf(out,size,"rst84 fix=%x cyc=%u base=%u total=%u decay=%u@%u stop=%u deny=0x%x sahOpen=%u notified=%u restart=%u linkDown=%u@%u linkUp=%u@%u heal=%u@%u skip=%u busy=%u dl=%u\n",
            pdxFix84Mask(),x.cycles96,x.sahBase96,x.total96,x.decay96,x.lastDecayMs96,x.stopped91,x.recDeny132,sahOpens73,x.notified94,x.restart94,
            nload(link84[0]),nload(link84Ms[0]),nload(link84[1]),nload(link84Ms[1]),nload(ccHealB13),nload(ccHealMsB13),nload(ccHeal84[0]),nload(ccHeal84[1]),nload(ccHeal84[2]));
        if(n<size)n+=snprintf(out+n,size-n,"r86 mfse=%u/%u@%u arm=%u@%u thaw=%u/%u@%u kept=%u/%u\n",
            x.mfseReg86,x.mfseSync86,x.mfseMs86,x.arms86,x.armMs86,x.thaws86,x.thawTotal86,x.thawMs86,x.badKept86,x.dropKept86);
        if(n<size)n+=snprintf(out+n,size-n,"c3 scheduled=%u tries=%u sent=%u cancel=%u last=%u fresh=%u/%u rearm=%u/%u/%u\n",
            x.ticketC3.at,x.triesC3,x.sentC3,x.cancelC3,x.lastC3,x.stopAbortC4[0],x.stopAbortC4[1],x.rearmTries86,x.rearmOk86,x.rearmDrop86);
        for(unsigned i=0;i<8&&i<rst84n&&n<size;i++){
            const Rst84 &e=rst84[(rst84n-1-i)%8];
            n+=snprintf(out+n,size-n,"r%u ms=%u open=%u cyc=%u base=%u stop=%u deny=0x%x f=%u\n",i,e.ms,e.opens,e.cyc,e.base,e.stop,e.deny,e.flags);
        }
        IOLockUnlock(lk73);
        return n<size?n:size;
    }
#if PDX_DEV_DIAG
    if(!strcmp(op,"voice86")||!strncmp(op,"voice86 ",8)){
        if(!lk73)return snprintf(out,size,"voice86 not ready\n");
        if(op[7]){
            const char *q=op+8;
            if(q[0]=='0'&&(q[1]=='x'||q[1]=='X'))q+=2;
            unsigned c=(unsigned)*q;
            if(!c||q[1]||!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))
                return snprintf(out,size,"usage: MODEM bb voice86 [0-f]\n");
            __atomic_store_n(&gVoice86,c<='9'?c-'0':(c|32u)-'a'+10u,__ATOMIC_RELAXED);
        }
        IOLockLock(lk73);
        // QRTR discovery only, no QMI transaction or change of subscription.
        unsigned instances[3]={},overflow[3]={};
        for(unsigned i=0;i<CBQ_MAX_SERVERS;++i){
            const auto &srv=br76.b.server[i];
            if(!srv.present)continue;
            unsigned j=srv.service==0x12?0:srv.service==0x21?1:srv.service==0x24?2:3;
            if(j>=3)continue;
            if(srv.instance<32)instances[j]|=1u<<srv.instance;else ++overflow[j];
        }
        unsigned n=(unsigned)snprintf(out,size,"voice86 mask=%x pass=%u reject=%u over=%u ims=%x/%u imsa=%x/%u pdc=%x/%u s2mux=%u active=%u audioE1=%u media10s=%u firstSah=%u lateUntil=%u\n",
            mask86(),gPass86,gReject86,gDeny85Over,instances[0],overflow[0],instances[1],overflow[1],
            instances[2],overflow[2],br76.s2ImsUp135(),(unsigned)br76.voiceActive132,br76.audioE1Ok,(unsigned)mediaBusy87(dMs(0)),br76.firstSah87,br76.lateUntil87);
        for(unsigned i=0;i<gDeny85N&&n+140<size;++i){
            const Deny85 &e=gDeny85[i];
            if(e.s!=9)continue;
            n+=(unsigned)snprintf(out+n,size-n,"m=%x h=%u",e.m,e.hits);
            for(unsigned k=0;k<e.nt;++k)n+=(unsigned)snprintf(out+n,size-n," %x/%u",e.t[k],e.l[k]);
            n+=(unsigned)snprintf(out+n,size-n," +%x\n",e.more);
        }
        IOLockUnlock(lk73);
        return n<size?n:size;
    }
    if(!strcmp(op,"deny85")||!strcmp(op,"feat85")||!strncmp(op,"feat85 ",7)){
        if(!lk73)return snprintf(out,size,"feat85 not ready\n");
        const char *q=(!strncmp(op,"feat85 ",7))?(op+7):"";
        while(*q==' ')++q;
        if(q[0]=='0'&&(q[1]=='x'||q[1]=='X'))q+=2;
        if(*q){
            if(q[1]||!((q[0]>='0'&&q[0]<='7')))return snprintf(out,size,"usage: MODEM bb feat85 [hex<=7]\n");
            pdxFeat85Set((uint32_t)(q[0]-'0'));
        }
        IOLockLock(lk73);
        unsigned n=(unsigned)snprintf(out,size,"feat85 mask=%x nas33=%u/%u mode=%x noNr=%u nrCancel=%u cb=%u/%u cat=%u/%u fail=%x deny85=%u over=%u\n",
            pdxFeat85Mask(),gF85[0],gF85[1],gF85[6],gF85[8],gF85[9],gF85[2],gF85[3],gF85[4],gF85[5],gF85[7],gDeny85N,gDeny85Over);
        for(unsigned i=0;i<gDeny85N&&n+160u<size;++i){
            const Deny85 &e=gDeny85[i];
            n+=(unsigned)snprintf(out+n,size-n,"d s=%x m=%x n=%u h=%u",e.s,e.m,e.n,e.hits);
            for(unsigned k=0;k<e.nt&&n+24u<size;++k){
                if(e.l[k]&&e.l[k]<=4u&&(e.s==3u||e.s==5u||e.s==10u))
                    n+=(unsigned)snprintf(out+n,size-n," %x/%u=%x",(unsigned)e.t[k],(unsigned)e.l[k],(unsigned)e.v[k]);
                else n+=(unsigned)snprintf(out+n,size-n," %x/%u",(unsigned)e.t[k],(unsigned)e.l[k]);
            }
            if(e.more&&n+8u<size)n+=(unsigned)snprintf(out+n,size-n," +%x",e.more);
            if(n+1u<size){out[n++]='\n';out[n]=0;}
        }
        IOLockUnlock(lk73);
        return n<size?n:size;
    }
#endif
    if(!strcmp(op,"fix84")||!strncmp(op,"fix84 ",6)){
        if(!lk73)return snprintf(out,size,"fix84 not ready\n");
        const char *q=(!strncmp(op,"fix84 ",6))?(op+6):"";
        while(*q==' ')++q;
        if(q[0]=='0'&&(q[1]=='x'||q[1]=='X'))q+=2;
        if(*q){
            uint32_t m=0;unsigned d=0;
            for(;*q&&d<4u;++q,++d){
                const char c=*q;
                const int v=(c>='0'&&c<='9')?c-'0':(c>='a'&&c<='f')?c-'a'+10:(c>='A'&&c<='F')?c-'A'+10:-1;
                if(v<0)return snprintf(out,size,"usage: MODEM bb fix84 [hex<=1fff]\n");
                m=(m<<4)|(uint32_t)v;
            }
            if(*q||m>0x1fffu)return snprintf(out,size,"usage: MODEM bb fix84 [hex<=1fff]\n");
            pdxFix84Set(m);
        }
        IOLockLock(lk73);
        const auto &x=br76;const auto &s=x.s84;const auto &r=x.s2Roam134;
        const unsigned n=snprintf(out,size,"fix84 mask=%03x lte=%u/auto%u retry=%u clr=%u/%u/%u nrRest=%u/%u full=%u heal=%u/%u cool=%u abort=%u s1rd=%u/%u/%u skipMan=%u mode=%u/%04x rej68np=%u vinUnk=%u/0x%x inCap=%u dl6c=%u 6c=%u/%u/%u/%x\n",
            pdxFix84Mask(),(unsigned)r.lteOnly,(unsigned)s.autoLte,s.lteRetry,s.lteClrLpm,s.lteClrPlmn,s.lteClrTimer,(unsigned)s.nrRestore,s.nrRestoreOk,
            s.lteFullSince,(unsigned)x.s2Stab136b.healCount,s.healTotal,x.coolMs84(),s.bounceAbort,s.s1ReadOk,s.s1ReadErr,s.s1ReadBad,s.s1SkipManual,s.s1ModeUsed,(unsigned)s.s1Mode,
            s.rej68NoPlmn,x.lpa133.vinylUnk84,x.lpa133.lastUnkSub84,x.lpa133.inCap84(),(unsigned)pdxFix84(0x400u),g6c84[0],g6c84[1],g6c84[2],g6c84[3]);
        IOLockUnlock(lk73);
        return n<size?n:size;
    }
    if(!strcmp(op,"c74"))return status74(out,size);
    if(!strcmp(op,"s2stab136b")||!strcmp(op,"s2stab")||!strncmp(op,"s2stab ",7)){
        if(!lk73)return snprintf(out,size,"s2stab136b not ready\n");
        const char *q=(!strncmp(op,"s2stab ",7))?(op+7):"";
        while(*q==' ')++q;
        int setEn=-1;
        if(*q){
            if((*q=='0'||*q=='1')&&(!q[1]||q[1]==' ')){
                const char *r=q+1;while(*r==' ')++r;
                if(*r)return snprintf(out,size,"usage: MODEM bb s2stab [0|1]\n");
                setEn=*q-'0';
            }else{
                return snprintf(out,size,"usage: MODEM bb s2stab [0|1]\n");
            }
        }
        IOLockLock(lk73);
        auto &x=br76;
        if(setEn>=0)x.setS2Stab136b(setEn!=0);
        const unsigned en=x.s2StabEn136b;
        const auto st=x.s2Stab136b;
        const unsigned set33Stg=x.s2Roam134.set33Slim;
        const unsigned s1Drp=x.lpa133.slot1Drops;
        IOLockUnlock(lk73);
        if(setEn>=0)wake(kEvMGlink);
        return snprintf(out,size,
            "s2stab136b en=%u rej=%u/%u/r%x/c%u/%u-%u rejFb=%u/%u "
            "heal=%u/%u/%u/%u/%u profSync=%u "
            "s1=%u/%u/%u/%u/%u/%u/%u s1Drop=%u lpmFilt=%u vDeny1000=%u/0x%02x/%u set33=%u/%u\n",
            en,(unsigned)st.rejStreak,(unsigned)st.rejPostLteStreak,(unsigned)st.lastRat,(unsigned)st.lastCause,
            (unsigned)st.rejPlmnMcc,(unsigned)st.rejPlmnMnc,st.rejLteFbCnt,st.rejBounceCnt,
            (unsigned)st.healCount,(unsigned)Bridge76::kS2HealMax136b,st.healCnt,st.healResetCnt,(unsigned)st.healActive,
            st.profileSyncCnt,
            (unsigned)st.s1Step,(unsigned)st.s1GuardUsed,st.s1GuardCnt,st.s1Reg22Ok,st.s1Reg22Err,st.s1Set33Ok,st.s1Set33Err,
            s1Drp,st.s1LpmDropFiltered,st.vinylDeny0x1000Cnt,(unsigned)st.lastVinylDenySub,(unsigned)st.lastVinylDenyLen,
            set33Stg,st.set33MinOk);
    }
    if(!strcmp(op,"fast5g136")||!strcmp(op,"fast5g")||!strncmp(op,"fast5g ",7)){
        bool chg=false;
        const unsigned r=fast5gCmd136(fast5g136,op,out,size,chg);
        if(chg) nkick();
        return r;
    }
    if(!strncmp(op,"num4 ",5)&&op[5]>='0'&&op[5]<='4'&&!op[6]){
        if(!lk73)return snprintf(out,size,"num4 unavailable\n");
        const unsigned f=op[5]-'0';
        IOLockLock(lk73);
        const auto &x=br76;
        unsigned n=snprintf(out,size,"num4 file=%u lost=%u writesBlocked=%u imsReq=%u imsDeny=%u imsWhy=%u imsTx=%u imsRx=%u imsErr=%u imsUp=%u\n",
            f,x.numLostC4,x.numWriteC4,x.imsReqC4,x.imsDenyC4,x.imsWhyC4,x.imsTxC4,x.imsRxC4,x.imsErrC4,x.imsUpC4);
        for(unsigned i=0;i<(f==4u?1u:9u)&&n<size;++i){
            const auto &r=x.numRowsC4[9u*f+i];if(!r.req)continue;
            n+=snprintf(out+n,size-n,"row=%u req=%u pass=%u block=%u why=%u reply=%u err=%u cardFail=%u invalid=%u allFF=%u nonEmpty=%u bcdLen=%u rec=%u\n",
                i,r.req,r.pass,r.block,r.reason,r.reply,r.err,r.cardFail,r.invalid,r.blank,r.present,r.bcdLen,r.record);
        }
        IOLockUnlock(lk73);
        return n<size?n:snprintf(out,size,"num4 overflow\n");
    }
    if(const char *q=bbArgs76(op,"s2svc","s2svc135")){
        if(!lk73)return snprintf(out,size,"s2svc135 not ready\n");
        int setEn=-1;
        bool doResetBytes=false;
        bool doSetCap=false;
        uint32_t newCap=0u;
        const char *setApn=nullptr;
        if(*q){
            if(bbToggle76(q,setEn)){
            }else if(!strcmp(q,"resetbytes")){
                doResetBytes=true;
            }else if(!strncmp(q,"cap ",4)){
                const char *r=q+4;while(*r==' ')++r;
                if(!*r)return snprintf(out,size,"usage: MODEM bb s2svc [0|1|cap <bytes>|apn <name|->|resetbytes]\n");
                uint64_t val=0u;
                while(*r>='0'&&*r<='9'){val=val*10u+(uint64_t)(*r-'0');if(val>0x40000000ull)return snprintf(out,size,"s2svc cap too large\n");++r;}
                while(*r==' ')++r;
                if(*r)return snprintf(out,size,"usage: MODEM bb s2svc [0|1|cap <bytes>|apn <name|->|resetbytes]\n");
                doSetCap=true;newCap=(uint32_t)val;
            }else if(!strncmp(q,"apn ",4)){
                const char *r=q+4;while(*r==' ')++r;
                if(!*r)return snprintf(out,size,"usage: MODEM bb s2svc [0|1|cap <bytes>|apn <name|->|resetbytes]\n");
                setApn=r;
            }else{
                return snprintf(out,size,"usage: MODEM bb s2svc [0|1|cap <bytes>|apn <name|->|resetbytes]\n");
            }
        }
        bool apnOk=true;
        IOLockLock(lk73);
        auto &x=br76;
        if(setEn>=0){
            x.setS2Svc135(setEn!=0);
            __atomic_store_n(&s2SvcEnAtom135,(unsigned)x.s2SvcEn135,__ATOMIC_RELEASE);
        }
        if(setApn)apnOk=x.setS2ApnOverride135(setApn);
        const unsigned en=x.s2SvcEn135;
        const auto sv=x.s2Svc135;
        const unsigned aDds=x.activeDds132;
        const unsigned s2V4=x.s2WdsV4Up135(),s2V6=x.s2WdsV6Up135(),s2Ims=x.s2ImsUp135(),s2Have=x.have2_135,s2Trace=x.s2IdTrace135;
        const auto ef=x.efC3;
        IOLockUnlock(lk73);
        if(!apnOk)return snprintf(out,size,"s2svc bad apn\n");
        if(doResetBytes){
            __atomic_store_n(&s2TxBytes135,0ull,__ATOMIC_RELEASE);
            __atomic_store_n(&s2RxBytes135,0ull,__ATOMIC_RELEASE);
            __atomic_store_n(&s2CapHit135,0u,__ATOMIC_RELEASE);
            __atomic_store_n(&s2CapTrippedTx135,0u,__ATOMIC_RELEASE);
        }
        if(doSetCap)__atomic_store_n(&s2CapBytes135,newCap,__ATOMIC_RELEASE);
        if(setEn>=0)wake(kEvMGlink);
        const uint64_t txB=__atomic_load_n(&s2TxBytes135,__ATOMIC_RELAXED);
        const uint64_t rxB=__atomic_load_n(&s2RxBytes135,__ATOMIC_RELAXED);
        const uint32_t capB=__atomic_load_n(&s2CapBytes135,__ATOMIC_ACQUIRE);
        const uint32_t capH=__atomic_load_n(&s2CapHit135,__ATOMIC_RELAXED);
        const unsigned rtpRx=__atomic_load_n(&s2Rtp135[0],__ATOMIC_RELAXED);
        const unsigned rtpTx=__atomic_load_n(&s2Rtp135[1],__ATOMIC_RELAXED);
        return snprintf(out,size,
            "s2svc135 en=%u ddsUiSw=%u/%u/%u activeDds=%u/%u "
            "s2Wds=%u/%u/%u/%u/%u/%u s2Ims=%u/%u/%u s2Dsd34=%u/%u s2Act=%u/%u s2IdTrace=%u "
            "efRead=%u/%u/%u efAttr=%u/%u/%u efPass=%u/%u efBlock=%u/%u efSlotDeny=%u/%u "
            "s2Voice=%u/%x/%x/%u/%u/%u/%u s2Rtp=%u/%u "
            "s2Hplmn=%u-%02u s2Spn=%s s2TxBytes=%llu s2RxBytes=%llu capBytes=%u capHit=%u\n",
            en,sv.ddsUiSwCnt,sv.ddsUiSwOk,sv.ddsUiSwErr,aDds,dds123.cur,
            sv.s2WdsBind,sv.s2WdsStart,sv.s2WdsUp,s2V4,s2V6,sv.s2WdsApnLen,
            s2Ims,sv.s2ImsAuth34,sv.s2NasE4,sv.s2Dsd34Tx,sv.s2DataRoam,s2Have,sv.s2ActInd,s2Trace,
            ef.seen[0],ef.seen[1],ef.seen[2],ef.attrs[0],ef.attrs[1],ef.attrs[2],
            ef.admit[0],ef.admit[1],ef.blocked[0],ef.blocked[1],ef.slotDeny[0],ef.slotDeny[1],
            sv.s2VoiceDial,sv.s2VoiceRspRes,sv.s2VoiceRspErr,sv.s2VoiceInd2e,sv.s2VoiceCallSt,sv.s2VoiceMode,sv.s2VoiceEndCause,
            rtpTx,rtpRx,
            (unsigned)sv.s2HomeMcc,(unsigned)sv.s2HomeMnc,sv.s2Spn[0]?sv.s2Spn:"-",
            (unsigned long long)txB,(unsigned long long)rxB,capB,capH);
    }
    unsigned n=snprintf(out,size,"stage=%u\n",nload(bbStage));
    for(unsigned i=0;i<6 && n<size;i++){
        BBTrace &b=bt[i];
        n+=snprintf(out+n,size-n,"%u match=%u cc=%u open=%u ccOpen=%u accepted=%u methods=%u last=%u firstMs=%u opened=%u closed=%u\n",
            i,nload(b.matches),nload(b.cc),nload(b.opens),nload(b.ccOpen),nload(b.accepted),nload(b.methods),nload(b.last),nload(b.first),nload(b.opened),nload(b.closed));
    }
    if(n<size)n+=snprintf(out+n,size-n,"c70 files=%u fwErr=%d\n",pdx_fw70_count,pdx_fw70_error);
    if(n<size)n+=snprintf(out+n,size-n,"ppmHide=%u\n",nload(ppmHide66)); // c66
    if(n<size)n+=snprintf(out+n,size-n,"ctl67 pom=%u pomLast=%u sms=%u smsLast=%u\n",
        nload(ctl67[0]),nload(ctlLast67[0]),nload(ctl67[1]),nload(ctlLast67[1])); // c67
    if(n<size)n+=snprintf(out+n,size-n,"c68 mav=%u alive=%u aliveRc=%x aliveMs=%u\n",
        nload(mav68),nload(alive68),nload(aliveRc68),nload(aliveMs68)); // c68
    if(n<size)n+=snprintf(out+n,size-n,"c69 sel3=%u sel3Glink=%u sel3Last=%u\n",
        nload(sel369),nload(sel3G69),nload(sel3Last69)); // c69
    if(n<size)n+=status73(out+n,size-n); // c73
    if(n<size)n+=status74(out+n,size-n); // c74
    return n<size?n:size;
}
