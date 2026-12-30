// Read the four SMEM indices even if the worker has stopped. No calls to poll().
struct LossRow {
    unsigned at,th,tt,rh,rt,irq,kick,polls,in,out,valid,busy,large,adv,partial,rx,tx,pending,slave,to;
};
static LossRow lossRows[1024];
static unsigned lossRowsN,lossRowsDrop;
static LossRow lossNow(){
    LossRow r={};r.at=lossClock();
    if(__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE)){
        const QcomGlink &g=gGlinkM;
        r.th=*g.tx.head;r.tt=*g.tx.tail;r.rh=*g.rx.head;r.rt=*g.rx.tail;
        r.in=g.rx_messages;r.out=g.tx_messages;
        if(gIpc){
            for(const auto &v:gIpc->remote)if(v.valid){
                ++r.valid;if(v.busy)++r.busy;else if(v.size>r.large)r.large=v.size;
            }
            for(unsigned i=0;i<gIpc->intent_count;i++){
                r.adv+=gIpc->local[i].advertised;r.partial+=gIpc->local[i].fill!=0;
            }
        }
    }
    r.irq=__atomic_load_n(&lossIrq.n,__ATOMIC_ACQUIRE);r.kick=lossKick.n;r.polls=lossPoll.n;
    r.rx=lossRx.n;r.tx=native_modem_hlos[HTx];r.pending=gTxCount;r.slave=gMSlave;r.to=lossTimeout.n;
    return r;
}
static void lossSample(){
    unsigned i=__atomic_load_n(&lossRowsN,__ATOMIC_RELAXED);
    if(i && lossRows[i-1].to==lossTimeout.n && lossClock()-lossRows[i-1].at<1000)return;
    if(i>=1024){++lossRowsDrop;return;}
    lossRows[i]=lossNow();__atomic_store_n(&lossRowsN,i+1,__ATOMIC_RELEASE);
}
static unsigned lossRead(const char *arg,char *out,unsigned cap){
    if(cap<128)return 0;
    const unsigned rows=__atomic_load_n(&lossRowsN,__ATOMIC_ACQUIRE);
    const unsigned bytes=__atomic_load_n(&lossUsed,__ATOMIC_ACQUIRE);
    unsigned off=0,n=0;
    const bool log=!strncmp(arg,"mlog ",5),history=!strncmp(arg,"rows ",5);
    if(log || history){
        arg+=5;
        while(*arg>='0' && *arg<='9' && off<=lossCapacity)off=off*10+(*arg++-'0');
        if(*arg || off>lossCapacity)return snprintf(out,cap,"bad offset\n");
    }
    if(log){
        unsigned take=off<bytes?bytes-off:0;
        if(take>cap-100)take=cap-100;
        n=snprintf(out,cap,"bytes=%u off=%u next=%u records=%u dropped=%u\n",bytes,off,off+take,lossRecords,lossDrop);
        if(take)memcpy(out+n,lossLog+off,take);
        out[n+take]=0;return n+take;
    }
#define LOSS_PRINT(...) do {if(n<cap)n+=snprintf(out+n,cap-n,__VA_ARGS__);}while(0)
    LOSS_PRINT("boot_ms th tt rh rt irq kicks polls glIn glOut valid busy maxFree adv partial qrRx qrTx queued smp timeouts\n");
    for(unsigned j=off;j<(history?rows:1) && n+260<cap;j++){
        LossRow r=history?lossRows[j]:lossNow();
        LOSS_PRINT("%u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %x %u\n",r.at,r.th,r.tt,r.rh,r.rt,r.irq,r.kick,r.polls,r.in,r.out,r.valid,r.busy,r.large,r.adv,r.partial,r.rx,r.tx,r.pending,r.slave,r.to);
        off=j+1;
    }
    LOSS_PRINT("rows=%u next=%u skipped=%u mlog=%u drop=%u\n",rows,off,lossRowsDrop,bytes,lossDrop);
    if(!history){
#define LOSS_EVENT(k) LOSS_PRINT(#k "=%u@%u ",__atomic_load_n(&loss##k.n,__ATOMIC_ACQUIRE),__atomic_load_n(&loss##k.at,__ATOMIC_RELAXED))
        LOSS_EVENT(Irq);LOSS_EVENT(Smp);LOSS_EVENT(Kick);LOSS_EVENT(Poll);LOSS_EVENT(Rx);LOSS_EVENT(Full);LOSS_EVENT(Timeout);LOSS_EVENT(Changed);LOSS_EVENT(Vote);LOSS_EVENT(Bcm);
#undef LOSS_EVENT
        const auto &c=lossCredit;
        LOSS_PRINT("\nchanged=%x handover=%u cx/mss=%u/%u rc=%d bcm=%u rc=%d pending=%x fifo=%u/%u broken=%u\n",lossLastChanged,gModemHandedOver,lossCx,lossMss,lossVoteRC,lossBcmOn,lossBcmRC,(unsigned)gPending,gGlinkM.tx.length,gGlinkM.rx.length,gGlinkM.broken);
        LOSS_PRINT("doneIn=%u doneOut=%u owed=%u deferred=%u retries=%u readIn=%u readDeferred=%u offered=%u ask=%u txAgain=%u noFit=%u ireq=%u grant=%u dropped=%u\n",c.doneIn,c.returned,c.owed,c.deferred,c.again,c.readIn,c.readOut,c.given,gIpc?gIpc->intent_asked:0,lossTxAgain,lossNoCredit,gGlinkM.ireq,gGlinkM.ireq_grant,gGlinkM.dropped);
        for(unsigned k=0;k<12;k++)if(lossRq[k] || lossAns[k])LOSS_PRINT("%x rx=%u tx=%u last=%u\n",0x4000+k,lossRq[k],lossAns[k],lossLast[k]);
        LOSS_PRINT("c55 kickCompleted=%u\n",__atomic_load_n(&mKickComplete,__ATOMIC_ACQUIRE));
        if(n+320<cap)n+=depthFormat(out+n,cap-n,depthNow(0,0));
    }
#undef LOSS_PRINT
    return n<cap?n:cap-1;
}
