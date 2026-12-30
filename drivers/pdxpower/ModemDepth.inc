// NM-R72 c54. Passive only. No IRQ attachment, ack, timer, power vote or SMEM writes.
// Sony PDX-234 live.dts:963,11492. Wdog is SPI 264 => INTID 296, distinct from SMP2P fatal.
static Window depthGic;
struct DepthRow {
    unsigned at,why,txn,th,tt,rh,rt;
    int sleepRC,crashRC,gic;
    unsigned size,stat[8],crashLen,signature;
};
static DepthRow depthHistory[48];
static unsigned depthCount,depthDrops;
static int depthWatch(){
    if(!depthGic.va || (rd(depthGic,4)&31u)<9u)return -1;
    const unsigned word=4*(296/32),shift=296%32;
    // Enabled, pending, active, edge. Read only; no ICC_IAR or GICD writes.
    unsigned bits=(rd(depthGic,0x100+word)>>shift)&1u;
    bits|=((rd(depthGic,0x200+word)>>shift)&1u)<<1;
    bits|=((rd(depthGic,0x300+word)>>shift)&1u)<<2;
    bits|=((rd(depthGic,0xc00+4*(296/16))>>(2*(296%16)+1))&1u)<<3;
    return (int)bits;
}
static int depthFind(const QcomSmemPartition &p,uint16_t item,uint32_t &off,uint32_t &size){
    if(p.offset>gSmem.size || p.size>gSmem.size-p.offset || p.size<64)return -10;
    int rc=qcom_smem_find(&gSmem,&p,item,&off,&size);
    if(rc)return rc;
    if(!size || off<p.offset || off-p.offset>p.size || size>p.size-(off-p.offset))return -11;
    return 0;
}
static int depthSleep(DepthRow &r){
    uint32_t off=0;
    // host 1 only. Both Sony .ko files describe LE u32,u32,u64,u64,u64.
    int rc=depthFind(gPartM,605,off,r.size);
    if(rc)return rc;
    if(r.size<32 || (off&3))return -12;
    for(unsigned i=0;i<8;i++)r.stat[i]=qcom_smem_read32(&gSmem,off+i*4);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    for(unsigned i=0;i<8;i++){
        if(r.stat[i]!=qcom_smem_read32(&gSmem,off+i*4)){
            for(unsigned &v:r.stat)v=0;
            return -13;
        }
    }
    return 0;
}
static unsigned depthDigest(uint32_t off,uint32_t size,unsigned &n){
    unsigned hash=2166136261u;
    n=0;
    while(n<size && n<120){
        unsigned ch=gSmem.base[off+n];
        if(!ch)break;
        hash=(hash^ch)*16777619u;
        ++n;
    }
    return hash;
}
static int depthCrash(DepthRow &r){
    QcomSmemPartition p={};
    int rc=qcom_smem_partition(&gSmem,QCOM_SMEM_HOST_GLOBAL,QCOM_SMEM_HOST_GLOBAL,&p);
    if(rc)return rc;
    uint32_t off=0,size=0;
    rc=depthFind(p,kMItemCrash,off,size);
    if(rc)return rc;
    unsigned n=0,m=0;
    unsigned a=depthDigest(off,size,n);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if(a!=depthDigest(off,size,m) || n!=m)return -13;
    r.signature=a;r.crashLen=n;
    return 0;
}
static DepthRow depthNow(unsigned why,unsigned txn){
    DepthRow r={};
    r.at=lossClock();r.why=why;r.txn=txn;
    r.sleepRC=r.crashRC=r.gic=-20;
    if(!__atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE))return r;
    r.th=*gGlinkM.tx.head;r.tt=*gGlinkM.tx.tail;
    r.rh=*gGlinkM.rx.head;r.rt=*gGlinkM.rx.tail;
    r.gic=depthWatch();
    r.sleepRC=depthSleep(r);
    r.crashRC=depthCrash(r);
    return r;
}
// Single writer on the existing DSP thread, append only. 1=ready 2=wire 3=timeout.
static void depthNote(unsigned why,unsigned txn){
    unsigned i=__atomic_load_n(&depthCount,__ATOMIC_RELAXED);
    if(i>=48){__atomic_fetch_add(&depthDrops,1u,__ATOMIC_RELAXED);return;}
    depthHistory[i]=depthNow(why,txn);
    __atomic_store_n(&depthCount,i+1,__ATOMIC_RELEASE);
}
static unsigned long long depthTicks(const DepthRow &r,unsigned i){
    return ((unsigned long long)r.stat[i+1]<<32)|r.stat[i];
}
static unsigned depthFormat(char *out,unsigned cap,const DepthRow &r){
    int changed=-1;
    // 421 may not yet exist at READY. Compare against first stable DSP sample.
    const unsigned count=__atomic_load_n(&depthCount,__ATOMIC_ACQUIRE);
    for(unsigned i=0;!r.crashRC && i<count;i++){
        const auto &base=depthHistory[i];
        if(base.crashRC || base.at>r.at)continue;
        changed=r.signature!=base.signature || r.crashLen!=base.crashLen;
        break;
    }
    int n=snprintf(out,cap,"d54 ms=%u why=%u txn=%u fifo=%u/%u/%u/%u wd=%d s605=%d size=%u kind=%x count=%u enter=%llu exit=%llu accum=%llu c421=%d len=%u changed=%d\n",
        r.at,r.why,r.txn,r.th,r.tt,r.rh,r.rt,r.gic,r.sleepRC,r.size,r.stat[0],r.stat[1],
        depthTicks(r,2),depthTicks(r,4),depthTicks(r,6),r.crashRC,r.crashLen,changed);
    return n>0 && (unsigned)n<cap?(unsigned)n:0;
}
static unsigned depthRead(const char *arg,char *out,unsigned cap){
    if(cap<400)return 0;
    unsigned i=0,n=0;
    while(*arg>='0' && *arg<='9' && i<=48)i=i*10+(*arg++-'0');
    unsigned count=__atomic_load_n(&depthCount,__ATOMIC_ACQUIRE);
    if(*arg || i>count)return snprintf(out,cap,"bad offset\n");
    while(i<count && cap-n>=400){
        unsigned used=depthFormat(out+n,cap-n,depthHistory[i]);
        if(!used)break;
        n+=used;++i;
    }
    n+=snprintf(out+n,cap-n,"depth=%u next=%u drop=%u\n",count,i,__atomic_load_n(&depthDrops,__ATOMIC_RELAXED));
    return n;
}
