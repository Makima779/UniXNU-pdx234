// c73: local channel layer for AppleBasebandPCIInterface pbl/sahara/qmux1/qmux2. RAM only:
// no MPSS, no DMA. pbl registers and SendImage are answered by PdxSahara73.h values, the SAHARA device end
// asks for SBL (0x15) and drops the bytes, qmux writes are counted and the first bytes logged (c74 bridges them).
#include "PdxSahara73.h"
struct Frame73 { unsigned len; uint8_t d[64]; };
// One owned task reference per pending read. Queue moves transfer ownership.
struct Read73 { void *owner; task_t task; mach_vm_address_t addr; unsigned len; OSAsyncReference64 ref; };
struct Chan73 {
    Frame73 q[16]; unsigned head,count;
    Read73 r[8]; unsigned nr;
    unsigned writes,wbytes,reads,rdone,drop,aborts,rsync,timeouts;
};
// sendAsyncResult64 is a protected static; reach it through a never-instantiated subclass.
struct Async73 : public IOUserClient {
    static IOReturn send(OSAsyncReference64 r,IOReturn rc,io_user_reference_t *v,UInt32 n){return sendAsyncResult64(r,rc,v,n);}
};
static Chan73 ch73[4];               // ABPInterfaceProtocol index: 0 sahara 1 qmux1 2 pbl 3 qmux2

static Sah73 sah73;
static unsigned boot73,img73,imgBytes73,imgHead73[4],reg73[3],regOther73,regLast73,sahOpens73;
// nm-r84 b1: reset-loop ring {ms, sahOpens, cycles96, base, stopped, recDeny, check|sent<<1}
struct Rst84 { unsigned ms,opens,cyc,base,stop,deny,flags; };
static Rst84 rst84[8];static unsigned rst84n,link84[2],link84Ms[2];
static const char *const pname73[4]={"sahara","qmux1","pbl","qmux2"};
static void push73(unsigned p,const void *d,unsigned n){   // lk73 held
    Chan73 &c=ch73[p];
    if(c.count>=16 || n>sizeof c.q[0].d){c.drop++;return;}
    Frame73 &f=c.q[(c.head+c.count)%16];f.len=n;memcpy(f.d,d,n);c.count++;
    IOLockWakeup(lk73,&ch73[p],false);
}
static void sahEmitK73(void *,const void *p,unsigned n){push73(0,p,n);}
static void sahNoteK73(void *,const char *w,unsigned a,unsigned b,unsigned st){event62("sah73",w,2,st,a,b,0);}
static bool lock73(){return lk73!=nullptr;} // allocated once in pdx_bb_early
// Copy n bytes to the reader's buffer and complete its async call with one argument, the byte count.
static unsigned delivered83[4]; // EID response, Tape ack, segments, failed delivery
static void finish73(Read73 &r,IOReturn rc,const uint8_t *d,unsigned n){
    if(d && n){
        if(n>r.len)n=r.len;
        IOMemoryDescriptor *m=IOMemoryDescriptor::withAddressRange(r.addr,n,kIODirectionIn,r.task);
        bool ok=m && m->prepare()==kIOReturnSuccess;
        if(ok){ok=m->writeBytes(0,d,n)==n;m->complete();}
        if(m)m->release();
        if(!ok){rc=kIOReturnVMError;n=0;}
    }else n=0;
    io_user_reference_t args[1]={n};
    IOReturn sent=Async73::send(r.ref,rc,args,1);
    if(sent!=kIOReturnSuccess||rc==kIOReturnVMError){
        __atomic_fetch_add(&ga5.deliveryErr,1u,__ATOMIC_RELAXED);
        Ga5Trace::put(ga5.deliveryAt,lossClock());
    }
    if(d && n>=13 && d[0]==1 && d[3]==0x80 && d[4]==229){
        unsigned m83=cbq_rd16(d+9);
        unsigned idx=m83==0x1004?0:m83==0x1002?1:m83==0x1003?2:3;
        if(idx!=3)__atomic_fetch_add(&delivered83[sent||rc||cbq_rd16(d+1)+1u!=n?3:idx],1u,__ATOMIC_RELAXED);
    }
    IOUserClient::releaseAsyncReference64(r.ref);
    task_deallocate(r.task); // outside lk73, including abort, VM and send failures
}
static void drain73(unsigned p){
    for(;;){
        Read73 r;Frame73 f={};Packet76 *pkt=nullptr;bool got=false;
        IOLockLock(lk73);
        Chan73 &c=ch73[p];
        if(c.nr && c.nr<=8 && c.count){
            r=c.r[0];memmove(&c.r[0],&c.r[1],(--c.nr)*sizeof c.r[0]);
            if(p&1){pkt=br76.rx[p/2].take();c.count=br76.rx[p/2].count;}
            else {f=c.q[c.head];c.head=(c.head+1)%16;c.count--;}
            c.rdone++;got=true;
        }
        IOLockUnlock(lk73);
        if(!got)return;
        finish73(r,kIOReturnSuccess,pkt?pkt->d:f.d,pkt?pkt->len:f.len);Queue76::done(pkt);
    }
}
static void drainRemote76(){
    for(unsigned p=1;p<=3;p+=2){
        IOLockLock(lk73);
        auto &c=ch73[p];c.count=br76.rx[p/2].count;c.drop=br76.drop[p/2];
        if(c.count)IOLockWakeup(lk73,&c,false);
        IOLockUnlock(lk73);
        drain73(p);
    }
}
static unsigned notifyLink95(bool up);
static void abort73(unsigned p,void *owner,bool *closing=nullptr){
    Read73 ended[8];unsigned n=0;
    IOLockLock(lk73);
    if(closing)*closing=true; // serialize final close with admission, not ordinary abort
    Chan73 &c=ch73[p];
    if(p==1||p==3){
        br76.gate109[p/2].pending=false;
        if(c.nr&&!native_modem_ipa[IFatalMs]&&sahOpens73==br76.sahBase96+br76.cycles96+1)br76.arm86(dMs(0));
        br76.noteAbortC4(p/2);
        br76.first91(br76.abort91[p/2]);
    }
    if(p==1)br76.close91(5);
    if(c.nr>8){IOLockUnlock(lk73);return;}
    for(unsigned i=0;i<c.nr;){
        if(c.r[i].owner==owner){ended[n++]=c.r[i];
            --c.nr;
            for(unsigned j=i;j<c.nr && j<7;++j)c.r[j]=c.r[j+1];}
        else i++;
    }
    const bool lost=(p==1||p==3)&&sahOpens73==br76.sahBase96+br76.cycles96+1&&!native_modem_ipa[IFatalMs]&&br76.ending95(p/2,n);
    c.aborts+=n;IOLockWakeup(lk73,&ch73[p],false);
    IOLockUnlock(lk73);
    for(unsigned i=0;i<n;i++)finish73(ended[i],kIOReturnAborted,nullptr,0);
    if(lost){
        unsigned rc=notifyLink95(false);
        IOLockLock(lk73);
        br76.rcDown95=rc;
        if(rc!=kIOReturnSuccess&&rc!=kIOReturnUnsupported)br76.stop91(19);
        IOLockUnlock(lk73);
    }
}

static void sahOpen73(){
    if(!lock73())return;
    IOLockLock(lk73);
    const unsigned sent=boot73;boot73=0;sahOpens73++;br76.sahOpens93=sahOpens73;
    br76.firstOpen87(dMs(0));
    if(sent&&br76.healthy86())br76.thaw86(sahOpens73,dMs(0));
    bool check=sent&&sahOpens73==br76.sahBase96+br76.cycles96+2&&br76.healthy86()&&br76.recover94();
    if(sahOpens73>1&&!check)br76.stop91(6);
    {Rst84 &e=rst84[rst84n++%8];e={dMs(0),sahOpens73,br76.cycles96,br76.sahBase96,br76.stopped91,br76.recDeny132,(check?1u:0u)|(sent?2u:0u)};}
    if(sent){
        if(sahOpens73==1)br76.close91(7);
        ch73[0].count=0;ch73[0].head=0;
        sah73.emit=sahEmitK73;sah73.note=sahNoteK73;sah73.ctx=nullptr;
        sahReset73(&sah73);sahHello73(&sah73,0);
    }
    // A denied abort may have skipped BridgeDown. Clear the old reset
    // subscription during Sahara boot, before another Alive can be queued.
    const bool flushResetMap = sahOpens73 > 1u && sent &&
        __atomic_load_n(&resetMapArmed95,__ATOMIC_ACQUIRE) != 0u && !native_modem_ipa[IFatalMs];
    IOLockUnlock(lk73);
    if(flushResetMap)notifyLink95(false);
    if(check){
        wake(kEvMGlink);
        // Serialize the host-side handoff, never sleep in the GLINK worker.
        bool verified=false;
        for(unsigned i=0;i<35;++i){
            IOSleep(2);
            IOLockLock(lk73);
            verified=br76.confirmed94&&br76.healthy86()&&!br76.stopped91&&sahOpens73==br76.sahBase96+br76.cycles96+1;
            IOLockUnlock(lk73);
            if(verified||native_modem_ipa[IFatalMs])break;
        }
        unsigned rc=verified&&!native_modem_ipa[IFatalMs]?notifyLink95(true):kIOReturnNotReady;
        bool notified=verified&&(rc==kIOReturnSuccess||rc==kIOReturnUnsupported);
        IOLockLock(lk73);
        br76.notifyRC94=rc;
        if(notified&&br76.healthy86())br76.notified94=dMs(0);else br76.stop91(18);
        IOLockUnlock(lk73);
    }
    event62("sah73","open",2,sent,sahOpens73,0,0);
}
static bool async73(IOExternalMethodArguments *a){return a->asyncWakePort!=MACH_PORT_NULL && a->asyncReference && a->asyncReferenceCount>=3;}
static void reply73(IOExternalMethodArguments *a,IOReturn rc,unsigned cnt,uint64_t x,uint64_t y){
    OSAsyncReference64 ref={};memcpy(ref,a->asyncReference,3*sizeof(ref[0]));
    io_user_reference_t args[2]={x,y};
    Async73::send(ref,rc,args,cnt);
    IOUserClient::releaseAsyncReference64(ref);
}
// Input bytes of a write/sendImage: inline, OOL descriptor, or (async) scalar address+length in the caller task.
static uint8_t *in73(IOExternalMethodArguments *a,task_t task,unsigned &len,unsigned cap,unsigned keep){
    IOMemoryDescriptor *m=nullptr;bool own=false;
    if(async73(a)){
        if(a->scalarInputCount<2 || !a->scalarInput)return nullptr;
        len=(unsigned)a->scalarInput[1];
        if(!len)return nullptr;
        m=IOMemoryDescriptor::withAddressRange(a->scalarInput[0],len,kIODirectionOut,task);own=true;
    }else if(a->structureInputDescriptor){m=a->structureInputDescriptor;len=(unsigned)m->getLength();}
    else{
        len=a->structureInputSize;
        if(!len || !a->structureInput)return nullptr;
    }
    const unsigned n=len<keep?len:keep;
    if(!n || len>cap){if(own&&m)m->release();return nullptr;}
    uint8_t *b=(uint8_t*)IOMallocData(n);
    bool ok=b!=nullptr;
    if(ok && m){ok=m->prepare()==kIOReturnSuccess;if(ok){ok=m->readBytes(0,b,n)==n;m->complete();}}
    else if(ok)memcpy(b,a->structureInput,n);
    if(own&&m)m->release();
    if(!ok){if(b)IOFreeData(b,n);return nullptr;}
    return b;
}
static void hex73(char *t,unsigned sz,const uint8_t *b,unsigned n){
    unsigned k=0;for(unsigned i=0;i<n && k+3<sz;i++)k+=snprintf(t+k,sz-k,"%02x",b[i]);
}
// sel 2..5 on an open channel. owner/task identify the caller's PdxBBClient.
static IOReturn chan73(unsigned p,void *owner,const bool *closing,task_t task,uint32_t sel,IOExternalMethodArguments *a){
    if(!a || p>3 || !lock73())return kIOReturnBadArgument;
    Chan73 &c=ch73[p];
    if(sel==5){                                   // readRegister: one scalar, structure output of the asked size
        if(a->scalarInputCount<1 || !a->scalarInput)return kIOReturnBadArgument;
        const unsigned reg=(unsigned)a->scalarInput[0];
        uint8_t buf[256];unsigned n=0;IOReturn rc=kIOReturnSuccess;
        if(a->structureOutputDescriptor){
            n=(unsigned)a->structureOutputDescriptor->getLength();
            if(!n || n>sizeof buf)rc=kIOReturnBadArgument;
            else{
                sahReg73(reg,buf,n);
                rc=a->structureOutputDescriptor->prepare();
                if(rc==kIOReturnSuccess){a->structureOutputDescriptor->writeBytes(0,buf,n);a->structureOutputDescriptor->complete();a->structureOutputDescriptorSize=n;}
            }
        }else if(a->structureOutput && a->structureOutputSize){
            n=a->structureOutputSize;if(n>sizeof buf)n=sizeof buf;
            sahReg73(reg,(uint8_t*)a->structureOutput,n);a->structureOutputSize=n;
        }else rc=kIOReturnBadArgument;
        if(reg==0||reg==3||reg==4)__atomic_fetch_add(&reg73[reg==0?0:reg==3?1:2],1u,__ATOMIC_RELAXED);
        else __atomic_fetch_add(&regOther73,1u,__ATOMIC_RELAXED);
        nstore(regLast73,reg);
        event62("reg73",pname73[p],2,reg,n,0,rc);
        return rc;
    }
    if(sel==4){                                   // sendImage: accepted and dropped; nothing reaches the modem
        unsigned len=0;uint8_t *h=in73(a,task,len,64u<<20,16);
        if(!h){event62("img73","bad",2,async73(a),len,0,kIOReturnBadArgument);return kIOReturnBadArgument;}
        uint32_t w[4];memcpy(w,h,16);IOFreeData(h,len<16?len:16);
        IOLockLock(lk73);if(p==2)boot73=1;img73++;imgBytes73+=len;memcpy(imgHead73,w,16);IOLockUnlock(lk73);
        char t[48];snprintf(t,sizeof t,"%s %08x%08x",pname73[p],w[0],w[1]);
        event62("img73",t,2,async73(a),len,a->scalarOutputCount,0);
        if(async73(a))reply73(a,kIOReturnSuccess,2,len,0);
        else if(a->scalarOutput && a->scalarOutputCount>=2){a->scalarOutput[0]=len;a->scalarOutput[1]=0;}
        return kIOReturnSuccess;
    }
    if(sel==2){                                   // write
        unsigned len=0;uint8_t *b=in73(a,task,len,1u<<20,1u<<20);
        if(!b){event62("w73",pname73[p],2,async73(a),len,0,kIOReturnBadArgument);return kIOReturnBadArgument;}
        IOLockLock(lk73);
        c.writes++;c.wbytes+=len;const unsigned nth=c.writes;
        if(p&1){
            Ga5Trace::first(ga5.firstWr[p/2]);Ga5Trace::put(ga5.lastWr[p/2],lossClock());
            br76.submit109(p/2,b,len);c.count=br76.rx[p/2].count;c.drop=br76.drop[p/2];
            if(c.count)IOLockWakeup(lk73,&c,false);
        }
        if(p==0)for(unsigned at=0;at<len && sah73.state!=SAH_FAIL && sah73.emit;)at+=sahFeed73(&sah73,b+at,len-at);
        IOLockUnlock(lk73);
        if(p&1)wake(kEvMGlink);
        if(p==2 && nth<=40){char t[64];hex73(t,sizeof t,b,len<24?len:24);event62("w73",t,p==1||p==3?3:2,p,len,nth,0);}
        IOFreeData(b,len);
        if(async73(a))reply73(a,kIOReturnSuccess,1,len,0);
        drain73(p);
        return kIOReturnSuccess;
    }
    if(sel==3){                                   // read
        if(async73(a)){
            if(a->scalarInputCount<2 || !a->scalarInput || !a->scalarInput[1])return kIOReturnBadArgument;
            // externalMethod verified owner62 == current_task(); pin before publishing.
            if(!task || task!=current_task())return kIOReturnNotPermitted;
            task_reference(task);
            Read73 r={};r.owner=owner;r.task=task;r.addr=a->scalarInput[0];r.len=(unsigned)a->scalarInput[1];
            memcpy(r.ref,a->asyncReference,3*sizeof(r.ref[0]));
            IOLockLock(lk73);
            const bool closed=*closing;
            const bool q=!closed && c.nr<8;if(q){c.r[c.nr++]=r;c.reads++;}
            IOLockUnlock(lk73);
            if(!q){
                task_deallocate(task);
                return closed?kIOReturnNotOpen:kIOReturnNoResources;
            }
            drain73(p);
            return kIOReturnSuccess;
        }
        uint64_t dl=0;clock_interval_to_deadline(2,kSecondScale,&dl);
        Frame73 f={};Packet76 *pkt=nullptr;bool got=false;int w=THREAD_AWAKENED;
        IOLockLock(lk73);
        c.rsync++;
        while(!c.count && w==THREAD_AWAKENED)w=IOLockSleepDeadline(lk73,&ch73[p],dl,THREAD_INTERRUPTIBLE);
        if(c.count){if(p&1){pkt=br76.rx[p/2].take();c.count=br76.rx[p/2].count;}
            else {f=c.q[c.head];c.head=(c.head+1)%16;c.count--;}
            c.rdone++;got=true;}
        else c.timeouts++;
        IOLockUnlock(lk73);
        if(!got)return kIOReturnTimeout;
        struct Cleanup76 {Packet76 *q;~Cleanup76(){Queue76::done(q);}} cleanup{pkt};
        unsigned length=pkt?pkt->len:f.len;const uint8_t *bytes=pkt?pkt->d:f.d;
        if(a->structureOutputDescriptor){
            IOMemoryDescriptor *m=a->structureOutputDescriptor;unsigned room=(unsigned)m->getLength(),n=length<room?length:room;
            if(m->prepare()!=kIOReturnSuccess)return kIOReturnVMError;
            m->writeBytes(0,bytes,n);m->complete();a->structureOutputDescriptorSize=n;
        }else if(a->structureOutput){
            unsigned n=length<a->structureOutputSize?length:a->structureOutputSize;
            memcpy(a->structureOutput,bytes,n);a->structureOutputSize=n;
        }else return kIOReturnBadArgument;
        return kIOReturnSuccess;
    }
    return kIOReturnUnsupported;
}
// c81: per user client, passive only. All mutable state below protected by lk73.
struct Passive81 {
    unsigned generation,n,dead;
    OSAsyncReference64 refs[8];
};
struct Stats81 { unsigned opens,closes,aborts,rd,pending,sync,cancel,writes,bytes,full; };
static Stats81 st81;
static IOReturn stop81(Passive81 &s,unsigned &active,bool close,bool dead){
    OSAsyncReference64 done[8];
    IOLockLock(lk73);
    if(s.n>8){IOLockUnlock(lk73);return kIOReturnBadArgument;}
    if(dead)s.dead=1;
    if(!nload(active)){IOLockUnlock(lk73);return kIOReturnNotOpen;}
    if(close){nstore(active,0);st81.closes++;}else st81.aborts++;
    s.generation++;
    unsigned count=s.n;
    for(unsigned i=0;i<count && i<8;i++)memcpy(done[i],s.refs[i],sizeof(done[i]));
    s.n=0;st81.pending-=count;st81.cancel+=count;
    IOLockWakeup(lk73,&s,false);
    IOLockUnlock(lk73);
    for(unsigned i=0;i<count;i++){
        io_user_reference_t args[1]={0};
        Async73::send(done[i],kIOReturnAborted,args,1);
        IOUserClient::releaseAsyncReference64(done[i]);
    }
    return kIOReturnSuccess;
}
static IOReturn open81(Passive81 &s,unsigned &active){
    IOLockLock(lk73);
    IOReturn rc=s.dead?kIOReturnNotOpen:(nload(active)?kIOReturnBusy:kIOReturnSuccess);
    if(rc==kIOReturnSuccess){nstore(active,1);st81.opens++;}
    IOLockUnlock(lk73);
    return rc;
}
static IOReturn io81(Passive81 &s,unsigned &active,uint32_t sel,IOExternalMethodArguments *a){
    if(!a || (sel!=2 && sel!=3))return kIOReturnUnsupported;
    const bool async=async73(a);
    if((a->asyncReferenceCount || a->asyncWakePort) && (!async || a->asyncReferenceCount!=3))return kIOReturnBadArgument;
    uint64_t len=0;
    if(async){
        if(!a->scalarInput || a->scalarInputCount<2 || !a->scalarInput[0])return kIOReturnBadArgument;
        len=a->scalarInput[1];
    }else if(sel==2)len=a->structureInputDescriptor?a->structureInputDescriptor->getLength():(a->structureInput?a->structureInputSize:0);
    else len=a->structureOutputDescriptor?a->structureOutputDescriptor->getLength():(a->structureOutput?a->structureOutputSize:0);
    if(!len || len>(1u<<20))return kIOReturnBadArgument;
    IOLockLock(lk73);
    if(!nload(active)||s.dead){IOLockUnlock(lk73);return kIOReturnNotOpen;}
    if(sel==2){
        st81.writes++;st81.bytes+=(unsigned)len;IOLockUnlock(lk73);
        if(async)reply73(a,kIOReturnSuccess,1,len,0);
        return kIOReturnSuccess;
    }
    if(async){
        if(s.n>=8){st81.full++;IOLockUnlock(lk73);return kIOReturnNoResources;}
        OSAsyncReference64 &ref=s.refs[s.n++];
        memset(ref,0,sizeof(ref));memcpy(ref,a->asyncReference,3*sizeof(ref[0]));
        st81.rd++;st81.pending++;IOLockUnlock(lk73);return kIOReturnSuccess;
    }
    const unsigned gen=s.generation;
    st81.sync++;
    while(gen==s.generation && nload(active)){
        if(IOLockSleep(lk73,&s,THREAD_INTERRUPTIBLE)!=THREAD_AWAKENED)break;
    }
    st81.sync--;st81.cancel++;IOLockUnlock(lk73);
    return kIOReturnAborted;
}

static unsigned status73(char *out,unsigned size){
    unsigned n=snprintf(out,size,"c73 reg0=%u reg3=%u reg4=%u other=%u last=%u img=%u bytes=%u head=%08x%08x boot=%u sahOpen=%u\n",
        nload(reg73[0]),nload(reg73[1]),nload(reg73[2]),nload(regOther73),nload(regLast73),nload(img73),nload(imgBytes73),
        imgHead73[0],imgHead73[1],nload(boot73),nload(sahOpens73));
    if(n<size)n+=snprintf(out+n,size-n,"sah state=%u mode=%u st=%u req=%u kb=%u cmds=%u last=%u unk=%u hello=%u\n",
        sah73.state,sah73.hostMode,sah73.hostStatus,sah73.nreq,(unsigned)(sah73.bytes>>10),sah73.cmds,sah73.last,sah73.unk,sah73.helloes);
    if(lk73 && n<size){
        IOLockLock(lk73);Stats81 t=st81;IOLockUnlock(lk73);
        n+=snprintf(out+n,size-n,"refs op=%u cl=%u ab=%u rd=%u pend=%u sync=%u cancel=%u w=%u wb=%u full=%u\n",
            t.opens,t.closes,t.aborts,t.rd,t.pending,t.sync,t.cancel,t.writes,t.bytes,t.full);
    }
    for(unsigned p=0;p<4 && n<size;p++){
        Chan73 &c=ch73[p];
        n+=snprintf(out+n,size-n,"ch %s w=%u wb=%u r=%u rd=%u rs=%u to=%u q=%u pend=%u drop=%u ab=%u\n",
            pname73[p],c.writes,c.wbytes,c.reads,c.rdone,c.rsync,c.timeouts,c.count,c.nr,c.drop,c.aborts);
    }
    return n<size?n:size;
}

#include "PdxProfile113.inc"
#include "PdxProfile114.inc"
static unsigned status76(const char *op,char *out,unsigned size){
    if(!lk73)return 0;
    unsigned start=0;
    for(;*op;op++)if(*op>='0'&&*op<='9')start=start*10+*op-'0';
    IOLockLock(lk73);
    auto &x=br76;
    if(start==9300){
        const auto &f=x.tape.first92;const auto &l=x.tape.latest92;
        unsigned used=snprintf(out,size,
          "sim92 parsed=%u firstGW=%u secondGW=%u type=%u state=%u pinState=%u upinState=%u usim=%u eligible=%u apps=%u\n"
          "currentGW=%u secondGW=%u type=%u state=%u pinState=%u upinState=%u usim=%u eligible=%u apps=%u\n"
          "pushFirst=%u pushReq=%u configFirst=%u resetReq=%u eventsLow=%x\n",
          x.tape.seen92,f.primary,f.secondary,f.kind,f.state,f.pin,f.upin,f.usim,f.eligible,f.apps,
          l.primary,l.secondary,l.kind,l.state,l.pin,l.upin,l.usim,l.eligible,l.apps,
          x.firstPush92,x.pushReq92,x.firstConfig92,x.resetRequest92,x.eventBits92);
        if(used<size)used+=snprintf(out+used,size-used,"once93 arm=%u stage=%u why=%u queued=%u sent=%u last=%u result=%u error=%u\n",
           x.arm93,x.stage93,x.reason93,x.at93,x.commit93,x.when93,x.result93,x.error93);
        if(used<size)used+=snprintf(out+used,size-used,"session94 reopen=%u confirmed=%u notified=%u localOnly=%u\n",
           x.restart94,x.confirmed94,x.notified94,x.localOnly94);
        if(used<size)used+=snprintf(out+used,size-used,"link95 ended=%u down=%u rc=%x/%x\n",
           x.ended95,x.down95,x.rcDown95,x.notifyRC94);
        if(used<size)used+=snprintf(out+used,size-used,"cycles96=%u prior=%u/%u/%u baseline=%u/%u servingMs=%u radioMask=%x sigMs=%u\n",
           x.cycles96,x.prevRequest96,x.prevDown96,x.prevUp96,x.done96,x.configs96,x.servingMs96,x.radio96,x.sigMs96);
        if(used<size)used+=snprintf(out+used,size-used,"route97 peak=%u invalid=%u lastDel=%u throttle=%u\n",
            x.peak97,x.rejected97,x.lastDel97,x.throttle97);
        IOLockUnlock(lk73);return used<size?used:size;
    }
    if(start==9400){
        auto *v=cbq_server_find(&x.b,3);
        unsigned dOk=0,dBad=0;
        for(unsigned i=0;i<x.nring100;i++){
            auto &q=x.ring100[i];if(q.s!=3||(q.verdict&255)!=1)continue;
            if(v&&q.node==v->node&&q.port==v->port)++dOk;else ++dBad;
        }
        unsigned n=snprintf(out,size,"c100 reopen=%u nas0=%u:%u/%u nas=%u:%u add=%u del=%u last=%u:%u@%u nasCid=%u ctl22=%u/%u ctl23=%u/%u ms=%u\n",
            x.reopen100,x.nasN0,x.nasP0,x.nasSeen0,v?v->node:0u,v?v->port:0u,x.nasAdd100,x.nasDel100,x.nasNode100,x.nasPort100,x.nasMs100,
            x.nasCid100,x.ctl100[0][0],x.ctl100[1][0],x.ctl100[0][1],x.ctl100[1][1],(unsigned)dMs(0));
        if(n<size)n+=snprintf(out+n,size-n,"rx raw=%u nasRaw=%u nasOk=%u uim32=%u/%u nas4e=%u/%u dms01=%u/%u destNAS ok=%u bad=%u ring=%u\n",
            x.rxRaw100,x.nasRaw100,x.nasOk100,x.indRaw100[0],x.indOk100[0],x.indRaw100[1],x.indOk100[1],x.indRaw100[2],x.indOk100[2],dOk,dBad,x.nring100);
        if(n<size)n+=snprintf(out+n,size-n,"drop stop=%u slot=%u unused=%u priv=%u np=%u frame=%u modem=%u stale85=%u bad=%u\n",
            x.drop100c[0],x.drop100c[1],x.drop100c[2],x.drop100c[3],x.drop100c[4],x.drop100c[5],x.drop100c[6],x.stale85,x.bad);
        if(n<size)n+=snprintf(out+n,size-n,"fb cache=%u at=%u hits=%u sent=%u miss=%u late=%u orphan=%u over=%u\n",
            x.cache34n,x.cache34ms,x.cache34hits,x.fb100,x.fbMiss100,x.late100,x.orphan100,x.pendOver100);
        if(n<size)n+=snprintf(out+n,size-n,"c101 reg=%u blk=%u last=%u fc conf=%u/%u resume=%u fail=%u rxres=%u txdrop=%u again=%u nocred=%u port=0x%x@%u\n",
            x.reg101,x.blk101,x.blkLast101,x.fc101[0],x.fc101[1],x.fc101[2],x.fc101[3],x.fc101[4],x.fc101[5],x.fc101[6],x.fc101[7],x.fcPort101,x.fcMs101);
        if(n<size)n+=snprintf(out+n,size-n,"c102 nas=%u over=%u strip=%u tlvs=%u ans=%u err=%u late=%u c103 3f=%u local=%u\n",x.nnas102,x.over102,x.strip102,x.stripTlv102,x.ans102,x.err102,x.late102,x.strip3f103,x.local103);
        if(n<size)n+=snprintf(out+n,size-n,"c104 n=%u ok=%u skip=%u late=%u",x.nprobe104,x.ok104,x.skip104,x.late104);
        for(unsigned i=0;i<x.nprobe104&&n<size;i++)n+=snprintf(out+n,size-n," %u/%x/%u/%x",x.probe104[i].t,x.probe104[i].port,x.probe104[i].ans,x.probe104[i].err);
        if(n<size)n+=snprintf(out+n,size-n,"\n");
        for(unsigned i=0;i<CBQ_MAX_SERVERS&&n<size;i++){
            auto &e=x.b.server[i];
            if(e.present&&e.service==3)n+=snprintf(out+n,size-n,"srv3 ver=%u inst=%u node=%u port=%u\n",e.version,e.instance,e.node,e.port);
        }
        for(unsigned i=x.ndlog100>8?x.ndlog100-8:0;i<x.ndlog100&&n<size;i++){
            auto &d=x.dlog100[i%8];
            n+=snprintf(out+n,size-n,"dl t=%u c=%u dp=%x sn=%u sp=%u s=%x m=%x f=%u\n",d.t,d.cls,d.dp,d.sn,d.sp,d.svc,d.m,d.f);
        }
        const unsigned now=dMs(0);unsigned shown=0;
        for(auto &e:x.pend100){
            if((e.state!=1&&e.state!=4&&e.state!=6)||now-e.t<=5000||shown>=24||n>=size)continue;
            ++shown;
            n+=snprintf(out+n,size-n,"age t=%u s=%x m=%x ch=%u c=%u tx=%u lp=%x ms=%u st=%u\n",e.t,e.s,e.m,e.ch,e.cid,e.txn,e.lport,now-e.t,e.state);
        }
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start==9600||start==9601){
        unsigned n=snprintf(out,size,"c106 ms=%u fatal=%u once arm=%u s2=%u s3=%u s4=%u sent=%u end=%u why=%u rc=%u/%u\n",
            (unsigned)dMs(0),(unsigned)native_modem_ipa[IFatalMs],x.arm93,x.at106[2],x.at106[3],x.at106[4],x.commit93,x.at106[5],x.reason93,x.result93,x.error93);
        if(start==9600){
            if(n<size)n+=snprintf(out+n,size-n,"probe n=%u skip=%u miss=%u late=%u\n",x.n106,x.skip106,x.miss106,x.late106);
            for(unsigned i=0;i<2*x.n106&&n<size;i++){
                auto &e=x.probe106[i];
                n+=snprintf(out+n,size-n,"p%u m=%x t=%u wire=%u p=%x ans=%u err=%x srv=%x radio=%x\n",i,e.msg,e.t,e.wire,e.port,e.ans,e.err,e.srv,e.radio);
            }
        }else{
            if(n<size)n+=snprintf(out+n,size-n,"state n=%u over=%u\n",x.nstate106,x.overState106);
            for(unsigned i=0;i<x.nstate106&&n<size;i++){
                auto &s=x.state106[i];
                n+=snprintf(out+n,size-n,"s%u ms=%u card=%u gw=%u uim=%u reg=%u radio=%x st=%u cyc=%u halt=%u live=%u sig=%x\n",
                    i,s.ms,s.card,s.gw,s.uim,s.reg,s.radio,s.stage,s.cycles,s.halt,s.live,s.sig);
            }
        }
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start==9616){
        const auto d=x.dsd115;
        IOLockUnlock(lk73);
        return snprintf(out,size,"dsd115 tx=%u rx=%u res=%u err=%u get=%u gres=%u gerr=%u slot=%u ind=%u at=%u last=%u\n",
            d.tx,d.rx,d.res,d.err,d.get,d.gres,d.gerr,d.slot,d.ind,d.at,d.last);
    }
    if(start==9614||start==9615){
        unsigned n=start==9614?page114(x,out,size):events114(x,out,size);
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start==9613){
        unsigned n=page113(x,out,size);
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start==9612){
        unsigned n=snprintf(out,size,"pbm tx=%u ind=%u clientsAtTx=%u peak=%u lost=%u\n",x.tx108,x.ind108,x.clients108,x.peak108,x.lost108);
        for(unsigned i=0;i<x.tx108&&i<32&&n<size;i++){
            const auto &e=x.pb108[i];
            n+=snprintf(out+n,size-n,"m=%x t=%u rx=%u err=%x ms=%u\n",e.msg,e.t,e.rx,e.err,e.ms);
        }
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start>=9602&&start<9612){
        unsigned first=0;const unsigned old=x.old107(first);
        unsigned n=snprintf(out,size,"c107 ms=%u fatal=%u halt=%u cyc=%u live=%u peak=%u live11=%x reg101=%u fwd=%u pass=%u blk=%u cap=%u gate=%u ans=%u err=%u max=%u old=%u@%u n4f=%u over4f=%u ind=%u overInd=%u merged=%u\n",
            (unsigned)dMs(0),(unsigned)native_modem_ipa[IFatalMs],x.stopped91,x.cycles96,x.live105,x.peak105,x.live11Port105,x.reg101,x.fwd107,x.pass107,x.blk101,x.cap107,x.gate107,
            x.sans107,x.serr107,x.smax107,old,first,x.nsig107,x.nsig107>32?x.nsig107-32:0u,x.nind107,x.nind107>64?x.nind107-64:0u,x.merged107);
        if(start<9604){
            const unsigned b=(x.nsig107>32?x.nsig107-32:0u)+(start-9602)*16;
            for(unsigned i=b;i<x.nsig107&&i<b+16&&n<size;i++){
                auto &e=x.sig107[i%32];
                n+=snprintf(out+n,size-n,"g%u t=%u p=%x np=%u how=%u wire=%u ans=%u err=%x have=%u",i,e.t,e.port,e.ports,e.how,e.wire,e.ans,e.err,e.have);
                if((e.have&1)&&n<size)n+=snprintf(out+n,size-n," lte=%d/%d/%d/%d",e.val[0],e.val[1],e.val[2],e.val[3]);
                if((e.have&2)&&n<size)n+=snprintf(out+n,size-n," nr=%d/%d",e.val[4],e.val[5]);
                if((e.have&4)&&n<size)n+=snprintf(out+n,size-n," nrq=%d",e.val[6]);
                if(n<size)n+=snprintf(out+n,size-n," tl=");
                for(unsigned k=0;k<e.nt&&n<size;k++)n+=snprintf(out+n,size-n,"%x:%u,",e.tl[k],e.ln[k]);
                if(n<size)n+=snprintf(out+n,size-n,"\n");
            }
        }else{
            const unsigned b=(x.nind107>64?x.nind107-64:0u)+(start-9604)*8;
            for(unsigned i=b;i<x.nind107&&i<b+8&&n<size;i++){
                auto &e=x.ind107[i%64];
                n+=snprintf(out+n,size-n,"i%u t=%u last=%u x=%u p=%x m=%x n=%u more=%x tl=",i,e.t,e.last,e.rep,e.port,e.m,e.n,e.more);
                for(unsigned k=0;k<e.nt&&n<size;k++)n+=snprintf(out+n,size-n,"%x:%u,",e.tl[k],e.ln[k]);
                if(n<size)n+=snprintf(out+n,size-n," v=");
                for(unsigned k=0;k+2<=e.nv&&n<size;k+=2u+e.v[k+1]){
                    n+=snprintf(out+n,size-n,"%x=",e.v[k]);
                    for(unsigned j=0;j<e.v[k+1]&&n<size;j++)n+=snprintf(out+n,size-n,"%02x",e.v[k+2+j]);
                    if(n<size)n+=snprintf(out+n,size-n,";");
                }
                if(n<size)n+=snprintf(out+n,size-n,"\n");
            }
        }
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start==9500){
        unsigned n=snprintf(out,size,"c105 ms=%u nas live=%u peak=%u@%u total=%u live11=%x@%u total11=%x@%u del=%u over=%u\n",
            (unsigned)dMs(0),x.live105,x.peak105,x.peakMs105,x.total105,x.live11Port105,x.live11Ms105,x.total11Port105,x.total11Ms105,x.ndel105,x.delOver105);
        if(n<size)n+=snprintf(out+n,size-n,"ctl done=%u first=%u t=%u wire=%u p=%x ans=%u err=%x\n",
            x.ctlDone105,x.firstAns105,x.ctl105.t,x.ctl105.wire,x.ctl105.port,x.ctl105.ans,x.ctl105.err);
        if(n<size)n+=snprintf(out+n,size-n,"int n=%u skip=%u full=%u late=%u\n",x.nint105,x.intSkip105,x.intFull105,x.late105);
        for(unsigned i=0;i<x.nint105&&n<size;i++){
            auto &e=x.int105[i];
            n+=snprintf(out+n,size-n,"i%u m=%x t=%u wire=%u p=%x ans=%u err=%x srv=%x radio=%x\n",i,e.msg,e.t,e.wire,e.port,e.ans,e.err,e.srv,e.radio);
        }
        if(n<size)n+=snprintf(out+n,size-n,"nasdel");
        for(unsigned i=0;i<x.ndel105&&n<size;i++)n+=snprintf(out+n,size-n," %u/%x/%u",x.del105[i].t,x.del105[i].port,x.del105[i].live);
        if(n<size)n+=snprintf(out+n,size-n,"\n");
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start>=9410&&start<9442){
        unsigned n=snprintf(out,size,"ring100 n=%u reopen=%u\n",x.nring100,x.reopen100);
        for(unsigned i=start-9410;i<x.nring100&&i<start-9410+16&&n<size;i++){
            auto &q=x.ring100[i];
            n+=snprintf(out+n,size-n,"r%u t=%u s=%x m=%x c=%u ch=%u tx=%u lp=%x d=%u:%u v=%x a=%x\n",
                i,q.t,q.s,q.m,q.cid,q.ch,q.txn,q.lport,q.node,q.port,q.verdict,q.ans);
        }
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start>=20000&&start<21000){
        unsigned n=snprintf(out,size,"agg used=%u overflow=%u\n",x.used,x.overflow);
        for(unsigned i=start-20000;i<x.used&&i<start-20000+40&&n<size;i++){
            auto &a=x.st[i];
            n+=snprintf(out+n,size-n,"%u s=%x m=%x n=%u w=%u tx=%u rx=%u deny=%u\n",i,a.svc,a.msg,a.len,a.hits,a.tx,a.rx,a.deny);
        }
        IOLockUnlock(lk73);return n<size?n:size;
    }
    if(start==9200){
        unsigned used=snprintf(out,size,
          "c91 sync=%u/%u abort=%u/%u halt=%u at=%u cancel=%u holdCancel=%u reset=%u why=%u total=%u stale=%u\n"
          "early bindOK=%u bindFail=%u id=%u online=%u registered=%u signal=%u card=%u ready=%u imReq=%u imRsp=%u\n"
          "wire tx=%u last=%u rxLast=%u noCredit=%u stalled=%u since=%u maxMs=%u retired=%u jobHigh=%u blocked=%u\n"
          "halt ack=%x mode=%u gw=%x ef=%x pending=%u\n"
          "gate109 ask=%u/%u ready=%u/%u timeout=%u/%u miss2=%u miss3=%u miss11=%u miss12=%u\n",
          x.sync91[0],x.sync91[1],x.abort91[0],x.abort91[1],x.stopped91,x.second91,x.canceled91,x.heldCancel91,x.firstReset91,x.whyReset91,x.resetCount91,x.stale85,
          x.firstBind91,x.firstDenied91,x.firstID91,x.firstMode91,x.firstReg91,x.firstSignal91,x.firstCard91,x.firstReady91,x.firstStage91,x.firstEF91,
          x.wireCount91,x.lastWire91,x.lastRx91,x.firstNoCredit91,x.stalled91,x.stallStart91,x.stallMs91,x.wireStale91,x.high91,x.firstBacklog91,
          x.ackBefore91,x.modeBefore91,x.gwBefore91,x.haveBefore91,x.pendingBefore91,
          x.gate109[0].at,x.gate109[1].at,x.gate109[0].ready,x.gate109[1].ready,
          x.gate109[0].timeout,x.gate109[1].timeout,x.miss[2],x.miss[3],x.miss[11],x.miss[12]);
        IOLockUnlock(lk73);return used<size?used:size;
    }
    unsigned n=snprintf(out,size,"early=%u servers=%u used=%u overflow=%u bad=%u del=%u pending=%u drop=%u/%u auto=%u started=%u ms=%u\n",
        nload(early76),x.servers,x.used,x.overflow,x.bad,x.del,x.count,x.drop[0],x.drop[1],nload(cellEnabled),nload(cellStarted),(unsigned)dMs(0));
    if(n<size)n+=snprintf(out+n,size-n,"slot=%u valid=%u ch=%u phase=%u ready=%u caps=%u served=%u reject=%u physical=%u\n",
        (unsigned)__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE),(unsigned)__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE),__atomic_load_n(&es.ch,__ATOMIC_ACQUIRE),__atomic_load_n(&es.phase,__ATOMIC_ACQUIRE),x.tape.ready,x.tape.caps,x.tape.served,x.tape.rejected,__atomic_load_n(&cellPhysical,__ATOMIC_ACQUIRE));
    if(n<size)n+=snprintf(out+n,size-n,"card=%u before=%u tlvs=%x/%x wrong=%u ok=%u existing=%u readyMs=%u closeMs=%u uimMs=%u slotMs=%u\n",x.tape.seen,x.tape.early,x.tape.types,x.tape.other,x.tape.wrong,x.tape.success,x.tape.has21,nload(ev79.ready),nload(ev79.close),nload(ev79.uim),nload(ev79.slot));
    const unsigned profiles=__atomic_load_n(&bootProfiles84,__ATOMIC_ACQUIRE);
    if(n<size)n+=snprintf(out+n,size-n,"profiles84 total=%u enabled=%u\n",profiles>>16,profiles&65535u);
    auto &z=x.tape.sizes80;
    if(n<size)n+=snprintf(out+n,size-n,"len13_19=%u/%u/%u/%u/%u/%u/%u\n",z[0],z[1],z[2],z[3],z[4],z[5],z[6]);
    auto &t=x.tape;
    if(n<size)n+=snprintf(out+n,size-n,"ext=%u stage=%u gw=%u x1=%u slots=%u states=%u/%u apps=%u/%u counted2=%x capQueued=%u nas34=%u/%u\n",
        t.extOK,t.extStage,t.gwCount,t.oneXCount,t.slots,t.states[0],t.states[1],t.apps[0],t.apps[1],t.arrays,x.cardSent82,x.nas34ok,x.nas34fail);
    if(n<size)n+=snprintf(out+n,size-n,"e5 ask=%u/%u got=%u/%u exhausted=%u invalid=%u err=%u req=%u/%u queued=%u/%u/%u\n",
        x.ask82[0],x.ask82[1],x.got82[0],x.got82[1],x.exhaust82,x.invalid82,x.err82,x.req82[0],x.req82[1],x.ok82[0],x.ok82[1],x.ok82[2]);
    if(n<size)n+=snprintf(out+n,size-n,"list83 valid=%u/%u match=%u/%u other=%u queued=%u/%u delivered=%u/%u/%u/%u\n",
        t.ready&&t.len[3]?1u:0u,t.ready&&t.len[4]?1u:0u,t.match83[0],t.match83[1],t.other83,x.ok82[3],x.ok82[4],
        nload(delivered83[0]),nload(delivered83[1]),nload(delivered83[2]),nload(delivered83[3]));
    if(n<size)n+=snprintf(out+n,size-n,"c89 modeSeen=%u mode=%u holdMs=%u cardOK=%u act=%u ef=%x passive=%x native=%x probeOK=%x segments=%u completed=%u\n",
        x.modeSeen89,x.mode89,x.delay89,x.card89,x.act89,x.have89,x.cc89,x.mask89,x.ok89,x.segments89,x.transfers89);
    if(n<size){
        n+=snprintf(out+n,size-n,"c99 apn99=%u ftN=%u ft=",x.apn99,x.nft99);
        for(unsigned i=x.nft99>8?x.nft99-8:0;i<x.nft99&&n<size;i++)n+=snprintf(out+n,size-n,"%u:%u ",x.ft99[i%8]&255,x.ft99[i%8]>>8);
        if(n<size)n+=snprintf(out+n,size-n,"\n");
    }
    if(n<size)n+=snprintf(out+n,size-n,"c90 rf=%u efN=%u ack=%x pass=%x ind=%u raw=%x conv=%u removed=%u gwPhy=%u gwReady=%u retry=%u net=%u regPlus1=%u sigMask=%x e00d=%u\n",
        x.rn90,x.en90,x.ack90,x.pass90,x.ind90,t.indMask90,t.converted90,x.absent90,t.gwPhysical90,t.gwReady90,x.retry90,x.net90,x.reg90,x.signal90,x.segDone90);
    if(start>=9000&&start<9100)for(unsigned i=start-9000;i<x.rn90&&i<start-9000+12&&n<size;i++){
        auto &v=x.rf90[i%64];
        n+=snprintf(out+n,size-n,"rf %u ms=%u k=%u tid=%u mode=%x rc=%x err=%x reason=%x hw=%x\n",i,v.ms,v.kind,v.txn,v.mode,v.result,v.error,v.reason,v.hw);
    }
    if(start>=9100&&start<9200)for(unsigned i=start-9100;i<x.en90&&i<start-9100+12&&n<size;i++){
        auto &v=x.ef90log[i%32];
        n+=snprintf(out+n,size-n,"ef %u ms=%u file=%x internal=%u rc=%x err=%x swClass=%u gw=%u\n",i,v.ms,v.file,v.internal,v.result,v.error,v.sw,v.gw);
    }
    if(start>=9450&&start<9458)for(unsigned i=(start-9450)*16;i<x.nnas102&&i<(start-9450)*16+16&&n<size;i++){
        auto &e=x.nas102[i];
        n+=snprintf(out+n,size-n,"q%u t=%u c=%u ch=%u tx=%u lp=%x m=%x n=%u sent=%u st=%u ans=%u err=%x tl=",i,e.t,e.cid,e.ch,e.txn,e.lport,e.m,e.n,e.sent,e.strip,e.ans,e.err);
        for(unsigned k=0;k<e.ntl&&n<size;k++)n+=snprintf(out+n,size-n,"%x,",e.tl[k]);
        if(n<size)n+=snprintf(out+n,size-n,"\n");
    }
    if(start>=10000)for(unsigned i=start-10000;i<x.used&&i<start-10000+12&&n<size;i++){
        auto &v=x.st[i];
        n+=snprintf(out+n,size-n,"meta %u s=%x m=%x n=%u tags=%x/%x/%x/%x high=%x/%u ok=%u err=%x\n",i,v.svc,v.msg,v.len,v.types[0],v.types[1],v.types[2],v.types[3],v.high,v.hiLen,v.passed,v.err);
    }
    for(unsigned i=0;i<256&&n<size;i++)if(x.miss[i])n+=snprintf(out+n,size-n,"miss=%x count=%u\n",i,x.miss[i]);
    for(unsigned i=start;i<x.used && n<size;i++){
        auto &a=x.st[i];
        n+=snprintf(out+n,size-n,"%u s=%x m=%x n=%u w=%u tx=%u rx=%u deny=%u\n",i,a.svc,a.msg,a.len,a.hits,a.tx,a.rx,a.deny);
    }
    IOLockUnlock(lk73);return n<size?n:size;
}
