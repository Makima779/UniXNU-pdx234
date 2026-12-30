// NM-R72 c51. Serialized by cellOwner. No SE register access.
extern "C" bool pdx_esim_vote_ldob15();
extern "C" volatile int32_t native_mic_stats[16];
extern "C" volatile uint32_t native_sony_wifi_stats[20];
static unsigned esimCommand(const char *op,char *out,unsigned size,unsigned attempt) {
    static unsigned reads, attempts, wakes;
    if(!strcmp(op,"isdr")){
        if(!lk73)return snprintf(out,size,"ISD-R unavailable\n");
        IOLockLock(lk73);
        const bool busy=(attempt>1u&&!retryLocked109(0u))||
            __atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE)||
            __atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)>=0||__atomic_load_n(&gProvPhase,__ATOMIC_ACQUIRE)||
            esPhase84()||esCh84()||!__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE)||
            br76.isdrExtBusy133||br76.lpaBusy136b()||br76.sec132.rebind133||br76.stopped91;
        if(!busy){
            if(attempt)Ga5Trace::put(ga5.isdrTries,attempt);
            br76.isdrExtBusy133=1u;
            esResult84(0u,0u,0u);
            es.closeTries=0u;
            es.started=dMs(0);
            gQmiFresh=true;
            esQueue(1);
        }
        IOLockUnlock(lk73);
        if(busy)return snprintf(out,size,"busy or no eUICC\n");
        for(unsigned j=0;j<480;j++){
            wake(kEvMGlink);IOSleep(25);
            if(!esPhase84() && !__atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE) &&
               __atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)<0)break;
        }
        // A late waiter never clears a newer owner's reservation. A live
        // request stays with the worker until reply, deadline or modem reset.
        IOLockLock(lk73);
        const unsigned endPh=esPhase84(),endCh=esCh84();
        IOLockUnlock(lk73);
        unsigned n=snprintf(out,size,"isdr phase=%u ch=%u\n",endPh,endCh);
        return n<size?n:(size?size-1:0);
    }
    const bool wake=!strcmp(op,"wake");
    if (!wake && strcmp(op,"stat")) return snprintf(out,size,"esim stat|wake\n");
    if (wake && (attempts || native_modem_stats[0] || nload(cellStarted)))
        return snprintf(out,size,"wake only once before MPSS\n");
    Window w={};
    if (!mapWindow(w,0x0f100000,0x9a000)) {unmap(w); return snprintf(out,size,"TLMM map failed\n");}
    constexpr unsigned pins[]={12,28,29,30,31,55,130,131,132,134,135,136,153};
    unsigned cfg[13],io[13];
    for(unsigned i=0;i<13;i++){
        cfg[i]=rd(w,pins[i]<<12);
        io[i]=rd(w,(pins[i]<<12)+4);
    }
    ++reads;
    int rail=native_mic_stats[2];
    unsigned addr=native_sony_wifi_stats[12];
    const char *result="stat";
    if(wake){
        ++attempts;
        auto set=[&](unsigned pin,unsigned val){
            unsigned off=pin<<12;
            if(rd(w,off)&0x800) val|=0x1000;
            wr(w,off,val);
            return (rd(w,off)&0x3ff)==(val&0x3ff);
        };
        auto firmLow=[&](){
            return (rd(w,0xc000)&0x3ff)==0x200 && !(rd(w,0xc004)&3);
        };
        auto pulse=[&](unsigned level){
            if(!firmLow()) return false;
            wr(w,0x1e004,level);
            IOSleep(12);
            return (rd(w,0x1e004)&2)==level && firmLow();
        };
        if(!pdx_esim_vote_ldob15()) result="rail-fail";
        else if(!set(55,1) || !set(31,0)) result="input-fail";
        else {
            wr(w,0xc004,0);
            bool ok=set(12,0x200);
            IOSleep(12);
            if(!ok || !firmLow()) result="firm-fail";
            else {
                wr(w,0x1e004,0);
                ok=set(30,0x200);
                IOSleep(12);
                if(ok && pulse(2) && pulse(0) && pulse(2)){ ++wakes; result="wake-ok"; }
                else result="ven-fail";
            }
        }
    }
    unsigned n=snprintf(out,size,"%s reads=%u attempts=%u wakes=%u ldob15=%x micVote=%d->%d firm=%x/%x ven=%x/%x clkreq=%x irq=%x pre:",
        result,reads,attempts,wakes,addr,rail,(int)native_mic_stats[2],rd(w,0xc000),rd(w,0xc004),
        rd(w,0x1e000),rd(w,0x1e004),rd(w,0x1f004),rd(w,0x37004));
    unmap(w);
    for(unsigned i=0;i<13 && n<size;i++) n+=snprintf(out+n,size-n," %u=%x/%x",pins[i],cfg[i],io[i]);
    if(n<size) n+=snprintf(out+n,size-n,"\n");
    return n<size?n:(size?size-1:0);
}
