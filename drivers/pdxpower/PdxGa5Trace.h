// Boot-local diagnostics. Only scalar metadata, no packet bytes, task references or identifiers.
// Timestamps are monotonic boot milliseconds except the explicitly labelled MPSS counters.
struct Ga5Trace {
    unsigned boot,queued,ready,glink,probe,probeExit,probeBlock,isdr,done;
    unsigned exec,lastExec,reset,open[4],firstWr[2],lastWr[2],deliveryErr,deliveryAt;
    unsigned bridgeRx,privateRx,otherRx,ctlRx,bridgeTx,privateTx,otherTx,ctlTx;
    unsigned early[8],earlyN[8],earlyKind[2],nasIn,nasLast,nasInd,nasReply,nasMsg;
    unsigned blockAt,blockKind,blockBytes,errAt,errCount,flowAt,flowWait,flowService;
    unsigned miss,missAt,matched,timeouts,preMask,preMs,preSub,preSubMs,armBlock,armAt,worker,workerExit;
    unsigned isdrTries,isdrLastPhase,isdrLastRes,isdrLastErr;
    unsigned irqAt,pollAt; // last MPSS GLINK interrupt and poll, also present in trimmed builds
    struct Row {unsigned key,at,reply,rc;};
    Row rows[24]; // private QMI pump is serialized. Never replace the first 24.
    unsigned sent;
    static void put(unsigned &v,unsigned x){__atomic_store_n(&v,x,__ATOMIC_RELEASE);}
    static unsigned get(const unsigned &v){return __atomic_load_n(&v,__ATOMIC_ACQUIRE);}
    static void first(unsigned &v){
        if(get(v))return;
        unsigned zero=0;
        __atomic_compare_exchange_n(&v,&zero,lossClock(),false,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
    }
    void begin(unsigned i,unsigned phase){
        unsigned n=get(sent);
        if(n<24){
            put(rows[n].key,(i<<4)|(phase&15));
            put(rows[n].at,lossClock());
        }
        if(n!=~0u)put(sent,n+1);
    }
    void finish(unsigned rc,bool timeout=false){
        unsigned n=get(sent);
        if(timeout)put(timeouts,get(timeouts)+1);else put(matched,get(matched)+1);
        if(n&&n<=24){
            auto &r=rows[n-1];
            put(r.rc,rc);put(r.reply,lossClock());
        }
    }
    void traffic(bool tx,unsigned type,unsigned local,unsigned at){
        const bool data=type==1;
        unsigned &v=!data?(tx?ctlTx:ctlRx):local==0x400b?(tx?privateTx:privateRx):
            local>=0x4100&&local<0x8000?(tx?bridgeTx:bridgeRx):(tx?otherTx:otherRx);
        put(v,at);
        const unsigned origin=get(ready);
        if(origin&&at-origin<=30000u){
            const unsigned category=!data?3u:local==0x400b?0u:local>=0x4100&&local<0x8000?1u:2u;
            const unsigned index=category*2+(tx?1:0);
            put(early[index],at);
            put(earlyN[index],get(earlyN[index])+1);
            // Only known service categories. Do not export arbitrary endpoint values.
            const unsigned kind=!data?0x100u+(type&255u):category==1?0x80u:
                local>=0x4001u&&local<=0x400du?local-0x4000u:0u;
            put(earlyKind[tx?1:0],kind);
        }
    }
    void change(unsigned &state,unsigned &stamp,unsigned value,unsigned now){
        if(get(state)!=value||!get(stamp)){put(state,value);put(stamp,now);}
    }
};
static Ga5Trace ga5;
