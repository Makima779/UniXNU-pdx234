// c35: EE0 only. Control owns rings until probe succeeds, then one worker until down.
constexpr uint8_t localMac[6]={2,0x35,0x23,0x40,0,1}, peerMac[6]={2,0x35,0x23,0x40,0,2};
constexpr uint8_t netBC[6]={255,255,255,255,255,255};
static_assert(kDRingN==64 && kDRxB==2048 && kDRingB==1024,"GSI layout");
// RX & TX support full 1500 B Ethernet/IPv6 MTU (kDRxB=2048 fits 4+1500+pad).
#if __has_include("PdxFast5g136.h")
#include "PdxFast5g136.h"
#else
#include "pdxpower/PdxFast5g136.h"
#endif
#ifndef PDX_FAST5G136_STATE_DEFINED
static inline Fast5gState136 fast5gLegacyState136(){Fast5gState136 s{};s.en=0u;return s;}
static Fast5gState136 fast5g136=fast5gLegacyState136();
#endif
constexpr unsigned kNetRxMax=1500,kNetTxMax=1500,kNetQueue=1024;
static_assert(kNetRxMax+4+63<=kDRxB && !(kNetQueue&(kNetQueue-1)),"net bounds");
struct NetStats {
    uint32_t lenLow,lenHigh,wideSeen,wideValid,wideInput,wideMax;
    uint32_t badShort,badSize,badFlags,badMux,badPad,badLen,badVer,badTotal,badIhl,badSum;
    uint32_t arpInputOK,arpInputFail,rxDrain;
    uint32_t output,ipv6,dhcpIn,dhcpReject,arpSkip,badL2,badIP;
    uint32_t tx,rx,arp,discover,offer,request,ack,drop,bad,ctrl,loops,rxCode,err,glob,gfsr,ch0,ch1;
    uint32_t ev[2][4], prod[2], done[2], returned[2];
};
struct CellNet {
    IOBufferMemoryDescriptor *buf;
    uint8_t *base;
    uint64_t pa, prod[2], done[2], stamp[64], pendingSince[2];
    IOBufferMemoryDescriptor *rxBlk[8];
    IOBufferMemoryDescriptor *rxPg[64];
    uint8_t *rxVa[64];
    uint64_t rxPa[64];
    uint32_t rxDirty[64];
    mbuf_t rxSpare136;
    IOSimpleLock *lock;
    mbuf_t q[kNetQueue];
    uint8_t qMux[kNetQueue];
    unsigned qPeak,qFull,qDown;
    unsigned head,tail,wake,live,stop,closing,quiet,running,automatic,refused;
    ifnet_t iface;
    bool linkDown,addr,route,registry,probed,attempted,hit;
    unsigned probeId,fail,seq,mediaQueries,flagQueries,linkError;
    NetStats st,snapshot;
    uint8_t frame[1536], reply[600];
} cn;
unsigned nload(const unsigned &x){return __atomic_load_n(&x,__ATOMIC_ACQUIRE);}
void nstore(unsigned &x,unsigned y){__atomic_store_n(&x,y,__ATOMIC_RELEASE);}
bool netLive(){return nload(cn.live)!=0;}
unsigned n16(const uint8_t *b){return b[0]*256u+b[1];}
uint32_t n32(const uint8_t *b){return n16(b)*65536u+n16(b+2);}
void nw16(uint8_t *b,unsigned x){b[0]=x>>8; b[1]=x;}
void nw32(uint8_t *b,unsigned x){nw16(b,x>>16); nw16(b+2,x);}
bool netAlloc(){
    uint64_t ctr;
    asm volatile("mrs %0, ctr_el0":"=r"(ctr));
    if(((ctr>>16)&15)!=4 || cn.buf) return false;
    cn.lock=IOSimpleLockAlloc();
    if(!cn.lock) return false;
    auto *b=IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
        (IOOptionBits)kIODirectionInOut|(IOOptionBits)kIOMemoryPhysicallyContiguous,0x40000,0xffffff000ull);
    if(!b) return false;
    if(b->prepare()!=kIOReturnSuccess){b->release();return false;}
    IOByteCount span=0;
    uint64_t pa=b->getPhysicalSegment(0,&span,kIOMemoryMapperNone);
    auto *v=static_cast<uint8_t *>(b->getBytesNoCopy());
    if(!v || !pa || span<0x40000 || (pa&4095) || pa>(1ull<<36)-0x40000 ||
       (pa>>32)!=((pa+0x3ffff)>>32) || (pa<gD.pa+kDBlk && gD.pa<pa+0x40000)){
        b->complete(); b->release(); return false;
    }
    cn.buf=b; cn.base=v; cn.pa=pa;
    bzero(v,0x40000); cleanToPoc(v,0x40000);
    fast5g136.hwRxSlotB = kFast5gLegacyRxB136;
    fast5g136.hwRxAllocMode = 0u;
    bzero(cn.rxDirty, sizeof cn.rxDirty);
    if (fast5gAggrWanted136(fast5g136)) {
        auto overlapRange = [&](uint64_t a0, uint64_t asz, uint64_t b0, uint64_t bsz) -> bool {
            return a0 < b0 + bsz && b0 < a0 + asz;
        };
        auto validSeg = [&](uint64_t p, uint64_t sz, uint32_t prevBlks, uint32_t strideSlots) -> bool {
            if (!p || (p & 4095ull) || p > (1ull << 36) - sz || ((p >> 32) != ((p + sz - 1ull) >> 32))) return false;
            if (overlapRange(p, sz, gD.pa, kDBlk) || overlapRange(p, sz, cn.pa, 0x40000ull)) return false;
            for (uint32_t k = 0; k < prevBlks; ++k) {
                if (overlapRange(p, sz, cn.rxPa[k * strideSlots], 0x40000ull)) return false;
            }
            return true;
        };
        // Mode 3 (preferred): 8 x 256 KiB physically contiguous blocks -> 64 x 32 KiB RX slots (2 MiB)
        bool ok32 = true;
        for (uint32_t c = 0; c < 8u; ++c) {
            auto *rb = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
                (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, 0x40000, 0xffffff000ull);
            if (!rb || rb->prepare() != kIOReturnSuccess) { if (rb) rb->release(); ok32 = false; break; }
            IOByteCount rspan = 0;
            uint64_t rpa = rb->getPhysicalSegment(0, &rspan, kIOMemoryMapperNone);
            auto *rv = static_cast<uint8_t *>(rb->getBytesNoCopy());
            if (!rv || rspan < 0x40000 || !validSeg(rpa, 0x40000ull, c, 8u)) {
                rb->complete(); rb->release(); ok32 = false; break;
            }
            bzero(rv, 0x40000); cleanToPoc(rv, 0x40000);
            cn.rxBlk[c] = rb;
            for (uint32_t j = 0; j < 8u; ++j) {
                cn.rxVa[c * 8u + j] = rv + j * kFast5gRxSlot32K136;
                cn.rxPa[c * 8u + j] = rpa + (uint64_t)j * kFast5gRxSlot32K136;
            }
        }
        if (ok32) {
            fast5g136.hwRxSlotB = kFast5gRxSlot32K136;
            fast5g136.hwRxAllocMode = 3u;
        } else {
            for (uint32_t c = 0; c < 8u; ++c) {
                if (cn.rxBlk[c]) { cn.rxBlk[c]->complete(); cn.rxBlk[c]->release(); cn.rxBlk[c] = nullptr; }
            }
            // Mode 1 fallback: 4 x 256 KiB physically contiguous blocks -> 64 x 16 KiB RX slots
            bool okBlk = true;
            for (uint32_t c = 0; c < 4u; ++c) {
                auto *rb = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
                    (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, 0x40000, 0xffffff000ull);
                if (!rb || rb->prepare() != kIOReturnSuccess) { if (rb) rb->release(); okBlk = false; break; }
                IOByteCount rspan = 0;
                uint64_t rpa = rb->getPhysicalSegment(0, &rspan, kIOMemoryMapperNone);
                auto *rv = static_cast<uint8_t *>(rb->getBytesNoCopy());
                if (!rv || rspan < 0x40000 || !validSeg(rpa, 0x40000ull, c, 16u)) {
                    rb->complete(); rb->release(); okBlk = false; break;
                }
                bzero(rv, 0x40000); cleanToPoc(rv, 0x40000);
                cn.rxBlk[c] = rb;
                for (uint32_t j = 0; j < 16u; ++j) {
                    cn.rxVa[c * 16u + j] = rv + j * kFast5gRxSlotB136;
                    cn.rxPa[c * 16u + j] = rpa + (uint64_t)j * kFast5gRxSlotB136;
                }
            }
            if (okBlk) {
                fast5g136.hwRxSlotB = kFast5gRxSlotB136;
                fast5g136.hwRxAllocMode = 1u;
            } else {
                for (uint32_t c = 0; c < 4u; ++c) {
                    if (cn.rxBlk[c]) { cn.rxBlk[c]->complete(); cn.rxBlk[c]->release(); cn.rxBlk[c] = nullptr; }
                }
                // Mode 2 fallback: 64 x single 16 KiB ARM64 pages (0 fragmentation)
                bool okPg = true;
                for (uint32_t i = 0; i < 64u; ++i) {
                    auto *rp = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
                        (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, kFast5gRxSlotB136, 0xffffff000ull);
                    if (!rp || rp->prepare() != kIOReturnSuccess) { if (rp) rp->release(); okPg = false; break; }
                    IOByteCount rspan = 0;
                    uint64_t rpa = rp->getPhysicalSegment(0, &rspan, kIOMemoryMapperNone);
                    auto *rv = static_cast<uint8_t *>(rp->getBytesNoCopy());
                    if (!rv || rspan < kFast5gRxSlotB136 || !validSeg(rpa, kFast5gRxSlotB136, 0u, 16u)) {
                        rp->complete(); rp->release(); okPg = false; break;
                    }
                    bzero(rv, kFast5gRxSlotB136); cleanToPoc(rv, kFast5gRxSlotB136);
                    cn.rxPg[i] = rp; cn.rxVa[i] = rv; cn.rxPa[i] = rpa;
                }
                if (okPg) {
                    fast5g136.hwRxSlotB = kFast5gRxSlotB136;
                    fast5g136.hwRxAllocMode = 2u;
                } else {
                    for (uint32_t i = 0; i < 64u; ++i) {
                        if (cn.rxPg[i]) { cn.rxPg[i]->complete(); cn.rxPg[i]->release(); cn.rxPg[i] = nullptr; }
                        cn.rxVa[i] = nullptr; cn.rxPa[i] = 0u;
                    }
                }
            }
        }
    }
    return true;
}
void nfail(unsigned reason){
    if(!nload(cn.fail)) nstore(cn.fail,reason);
    c30.fault=true; nstore(cn.running,0); nstore(netAbort,1);
}
bool nhealthy(CMap &m){
    if(!gIpaClk || nload(netAbort) || c30.closed) return false;
    auto &s=cn.st;
    s.ch0=dState(rd(m.g,gCh(11,0))); s.ch1=dState(rd(m.g,gCh(1,0)));
    s.err=rd(m.g,kGErrLog); s.glob=rd(m.g,0x25200); s.gfsr=smmuGlobal(m.t).gfsr;
    return !(s.err|s.glob|s.gfsr) && !native_modem_ipa[IFatalMs] && cChannels(m);
}
unsigned slotOff(unsigned r,uint64_t seq){return (r<<17)+((unsigned)(seq&63)<<11);}
[[maybe_unused]] static uint8_t *rxSlotVa136(uint64_t seq){return fast5g136.hwRxAllocMode?cn.rxVa[seq&63u]:(cn.base+slotOff(1,seq));}
[[maybe_unused]] static uint64_t rxSlotPa136(uint64_t seq){return fast5g136.hwRxAllocMode?cn.rxPa[seq&63u]:(cn.pa+slotOff(1,seq));}
[[maybe_unused]] static uint32_t rxSlotBytes136(){return fast5g136.hwRxSlotB?fast5g136.hwRxSlotB:kFast5gLegacyRxB136;}
[[maybe_unused]] void netRingDb136(const Window &g,unsigned r){
    if(!r && native_modem_tx_inject){native_modem_tx_inject=native_modem_tx_inject-1;return;}  // HEAL tx: lose this ring
    const unsigned ch=r?1:11, off=r?kDOffRx:kDOffTx;
    const unsigned next=(unsigned)(cn.prod[r]&63u);
    const uint64_t db=gD.pa+off+16u*next;
    asm volatile("dsb sy":::"memory");
    wr(g,0x24004+8*ch,(uint32_t)(db>>32)); wr(g,0x24000+8*ch,(uint32_t)db);
    __atomic_fetch_add(r?&fast5g136.rxDbWr:&fast5g136.txDbWr,1ull,__ATOMIC_RELAXED);
}
[[maybe_unused]] static void netPostChNoDb136(const Window &g,unsigned r,unsigned len,bool checkHw){
    const unsigned off=r?kDOffRx:kDOffTx;
    const uint64_t seq=cn.prod[r];
    const uint64_t maxInFlight=r?(fast5g136.hwRxPre?fast5g136.hwRxPre:kFast5gLegacyPre136)
                                :(fast5gEnabled136(fast5g136)?kFast5gTxInFlight136:kFast5gLegacyTxWin136);
    const uint32_t maxLen=r?rxSlotBytes136():2048u;
    if(seq-cn.done[r]>=maxInFlight || !len || len>maxLen || nload(netAbort)){nfail(1);return;}
    const unsigned slotIdx=(unsigned)(seq&63u);
    if(r){
        if(fast5gEnabled136(fast5g136)){
            if(cn.rxDirty[slotIdx]){
                cleanToPoc(rxSlotVa136(seq),cn.rxDirty[slotIdx]);
                cn.rxDirty[slotIdx]=0u;
            }
        }else{
            cleanToPoc(rxSlotVa136(seq),len);
        }
        dTre(off,slotIdx,rxSlotPa136(seq),(uint16_t)len);
    }else{
        const unsigned bo=slotOff(0,seq);
        const unsigned clen=fast5gEnabled136(fast5g136)?fast5gAlign64_136(len,2048u):len;
        cleanToPoc(cn.base+bo,clen);
        dTre(off,slotIdx,cn.pa+bo,(uint16_t)len);
    }
    if(checkHw && (nload(netAbort) || !gIpaClk || rd(g,kGErrLog) || rd(g,0x25200))){nfail(2);return;}
    if(!r) cn.stamp[slotIdx]=mach_absolute_time();
    const unsigned next=(unsigned)(++cn.prod[r]&63u);
    if(r){gD.rxWp=next;++gD.rxPosted;} else {gD.txWp=next;++gD.txQ;}
}
[[maybe_unused]] void netPostRxNoDb136(const Window &g){netPostChNoDb136(g,1,rxSlotBytes136(),true);}
void netPostCh(const Window &g,unsigned r,unsigned len){
    netPostChNoDb136(g,r,len,true);
    if(!nload(netAbort)) netRingDb136(g,r);
}
void netPost(const Window &g){netPostCh(g,1,rxSlotBytes136());}
bool ninput(const uint8_t *payload,unsigned len,unsigned type,bool broadcast=false){
    if(!nload(cn.running) || len>kNetRxMax) return false;
    mbuf_t m=nullptr;
    if(mbuf_allocpacket(MBUF_DONTWAIT,len+16,nullptr,&m)) return false;
    unsigned copied=0;
    for(mbuf_t a=m;a && copied<len+14;a=mbuf_next(a)){
        size_t lead=mbuf_leadingspace(a),room=mbuf_maxlen(a)-lead;
        if(a==m){
            if(room<76 || mbuf_setdata(a,(uint8_t*)mbuf_datastart(a)+lead+2,0)) break;
            room-=2;
        }
        unsigned take=room<len+14-copied?(unsigned)room:len+14-copied;
        uint8_t *v=(uint8_t*)mbuf_data(a);
        if(!copied){
            memcpy(v,broadcast?netBC:localMac,6); memcpy(v+6,peerMac,6); nw16(v+12,type);
            memcpy(v+14,payload,take-14);
        }else memcpy(v,payload+copied-14,take);
        mbuf_setlen(a,take); copied+=take;
    }
    if(copied!=len+14 || !nload(cn.running)){mbuf_freem(m); return false;}
    mbuf_pkthdr_setlen(m,copied); mbuf_pkthdr_setrcvif(m,cn.iface);
    // IPConfiguration resolves the router via BPF. Tap the complete frame once.
    bpf_tap_in(cn.iface,DLT_EN10MB,m,nullptr,0);
    mbuf_pkthdr_setheader(m,mbuf_data(m)); mbuf_adj(m,14); mbuf_setnextpkt(m,nullptr);
    struct ifnet_stat_increment_param inc={};
    inc.packets_in=1; inc.bytes_in=copied;
    return !ifnet_input(cn.iface,m,&inc);
}
bool ipValid(const uint8_t *ip,unsigned n,NetStats *rx=nullptr){
    if(n<20 || n>(rx?kNetRxMax:kNetTxMax)){
        if(rx){++rx->badLen;if(n<20) ++rx->lenLow;else ++rx->lenHigh;}
        return false;
    }
    if(rx && n>kNetTxMax) ++rx->wideSeen;
    if(ip[0]>>4!=4){if(rx) ++rx->badVer;return false;}
    if(n16(ip+2)!=n){if(rx) ++rx->badTotal;return false;}
    unsigned h=4*(ip[0]&15);
    if(h<20 || h>n){if(rx) ++rx->badIhl;return false;}
    if(dCsum(ip,h)){if(rx) ++rx->badSum;return false;}
    if(rx && n>kNetTxMax){
        ++rx->wideValid;
        if(n>rx->wideMax) rx->wideMax=n;
    }
    return true;
}
static bool ccRx124(const uint8_t *ip,unsigned len);
static bool ccRx6_127(const uint8_t *ip,unsigned len);
static bool ccTx124(CMap &m,mbuf_t packet);
struct CcRxBatch136 {
    mbuf_t head[4], tail[4];
    uint32_t pkts[4], bytes[4];
};
static bool ccRxMux129(uint8_t mux,const uint8_t *ip,unsigned len,CcRxBatch136 *batch=nullptr);
static bool ccRx6Mux129(uint8_t mux,const uint8_t *ip,unsigned len,CcRxBatch136 *batch=nullptr);
static void ccFlushRxBatch136(CcRxBatch136 &batch);
static bool ccTxMux129(CMap &m,mbuf_t packet,uint8_t mux,bool ringDb=true);
void netUnpack136(const uint8_t *p,unsigned len,CcRxBatch136 *batch){
    auto &s=cn.st;
    const bool cc=ccOwner124();
    const bool allowMulti=imsEnabled129()&&cc;
    const auto qr=fast5gParseQmapFrames136(p,len,allowMulti,[&](uint8_t mux,const uint8_t *ip,uint32_t n){
        if(cc&&n&&((ip[0]>>4)==6u)){
            if(!ccV6Enabled127()){if(mux==1u)++cc124.rxV6;else ++muxData129[(mux-1u)&3u].rxV6;return;}
            if(n<40u||n>kNetRxMax||40u+n16(ip+4)!=n){++s.bad;return;}
            ccRx6Mux129(mux,ip,n,batch);
            return;
        }
        if(!ipValid(ip,n,&s)){++s.bad;return;}
        const unsigned h=(ip[0]&15u)*4u;
        if(cc) ccRxMux129(mux,ip,n,batch);  // c124/c129/c136: pdp_ip0..3, no probe
        else if(!cn.probed){
            if(n>=h+20 && ip[9]==17 && n32(ip+12)==gDataDns1 && n32(ip+16)==gDataIp &&
               n16(ip+h)==53 && n16(ip+h+2)==0x5044 && n16(ip+h+4)==n-h &&
               n16(ip+h+8)==cn.probeId && (ip[h+10]&128) && !(ip[h+11]&15)) cn.hit=true;
        }else if(ninput(ip,n,0x800)){
            ++s.rx;
            if(n>kNetTxMax) ++s.wideInput;
        }
        else ++cn.st.drop;
    });
    s.badShort+=qr.badShort; s.badSize+=qr.badSize; s.badFlags+=qr.badFlags;
    s.badMux+=qr.badMux; s.badPad+=qr.badPad; s.bad+=qr.bad; s.ctrl+=qr.ctrl;
    fast5gRecordRxEv136(fast5g136,len,qr);
}
[[maybe_unused]] void netUnpack(const uint8_t *p,unsigned len){netUnpack136(p,len,nullptr);}
unsigned netEvents(CMap &m,unsigned r,bool doHealth=true){
    const bool f5=fast5gEnabled136(fast5g136);
    const unsigned budget=f5?kFast5gEvBudget136:kFast5gLegacyBudget136;
    const uint32_t rxMaxB=rxSlotBytes136();
    const bool useBatch=r && f5 && ccOwner124() && fast5gBatchRxEnabled136(fast5g136);
    CcRxBatch136 rxBatch={};
    unsigned count=0, evRet=0, lastRetEo=0, rxRepost=0;
    for(;count<budget && !nload(netAbort);++count){
        const unsigned i=(unsigned)(cn.done[r]&63u), eo=(r?kDOffEv1:kDOffEv0)+16u*i;
        dClean(eo,16);
        if(!(dLd32(eo+12)&0xff0000)) break;
        uint32_t *e=cn.st.ev[r];
        for(unsigned j=0;j<4;++j) e[j]=dLd32(eo+4*j);
        dClean(eo,16);
        bool stable=true;
        for(unsigned j=0;j<4;++j) if(e[j]!=dLd32(eo+4*j)) stable=false;
        if(!stable){
            if(!cn.pendingSince[r]) cn.pendingSince[r]=mach_absolute_time();
            if(dMs(cn.pendingSince[r])>20) nfail(3);
            break;
        }
        cn.pendingSince[r]=0;
        memcpy(c30.dataEv[r],e,16);
        const unsigned len=e[2]&65535u, code=e[2]>>24;
        if(r) cn.st.rxCode=code;
        const uint64_t tre=((uint64_t)e[1]<<32)|e[0];
        if(cn.done[r]>=cn.prod[r] || tre!=gD.pa+(r?kDOffRx:kDOffTx)+16u*i ||
           (e[3]>>16)!=((r?1u:11u)*256u+0x22u) || !fast5gRxCodeValid136(fast5g136,code,r!=0) ||
           (r && (!len || len>rxMaxB))){
            nfail(10+r); break;
        }
        if(r){
            uint8_t *v=rxSlotVa136(i);
            const uint32_t clen=f5?fast5gAlign64_136(len,rxMaxB):rxMaxB;
            cleanToPoc(v,clen);
            if(nload(cn.closing)) ++cn.st.rxDrain;
            else netUnpack136(v,len,useBatch?&rxBatch:nullptr);
            if(f5) cn.rxDirty[i]=clen;
            ++gD.rxEv;gD.rxBytes+=len;
        }else ++gD.txEv;
        ++cn.done[r];
        (r?gD.ev1Rp:gD.ev0Rp)=(uint32_t)(cn.done[r]&63u);
        // All four DMA writes completed before the first CPU store to this 64-byte cacheline.
        if((i&3)==3){
            if(f5){
                bzero(gD.va+eo-48,64); dClean(eo-48,64);
                lastRetEo=eo; evRet+=4u;
            }else{
                if(!nhealthy(m)){nfail(4);break;}
                bzero(gD.va+eo-48,64);dClean(eo-48,64);
                wr(m.g,0x24804+8*r,(uint32_t)((gD.pa+eo)>>32));
                wr(m.g,0x24800+8*r,(uint32_t)(gD.pa+eo));
                cn.st.returned[r]+=4;
                __atomic_fetch_add(&fast5g136.evDbWr,1ull,__ATOMIC_RELAXED);
            }
        }
        if(r && (!nload(cn.stop) || ccOwner124())){
            if(f5){
                ++rxRepost;
            }else{
                if(!nhealthy(m)){nfail(5); break;}
                bzero(rxSlotVa136(cn.prod[1]),rxMaxB);
                netPost(m.g);
            }
        }
    }
    if(useBatch) ccFlushRxBatch136(rxBatch);
    if(f5 && (evRet || rxRepost) && !nload(netAbort)){
        const bool okH=doHealth?nhealthy(m):(!nload(netAbort) && gIpaClk && !c30.closed && !native_modem_ipa[IFatalMs]);
        if(!okH){
            nfail(evRet?4:5);
        }else{
            if(evRet){
                asm volatile("dsb sy":::"memory");
                wr(m.g,0x24804+8*r,(uint32_t)((gD.pa+lastRetEo)>>32));
                wr(m.g,0x24800+8*r,(uint32_t)(gD.pa+lastRetEo));
                cn.st.returned[r]+=evRet;
                __atomic_fetch_add(&fast5g136.evDbWr,1ull,__ATOMIC_RELAXED);
            }
            if(rxRepost){
                for(unsigned k=0;k<rxRepost && !nload(netAbort);++k) netPostChNoDb136(m.g,1,rxMaxB,false);
                if(!nload(netAbort)) netRingDb136(m.g,1);
            }
        }
    }
    if(!r){
        txRetry.progress(cn.done[0]);
        if(cn.prod[0]!=cn.done[0] && dMs(cn.stamp[cn.done[0]&63u])>500){
            if(nload(netAbort) || !nhealthy(m) || !txRetry.late(cn.done[0])) nfail(6);
            else{
                cn.stamp[cn.done[0]&63u]=mach_absolute_time();
                netRingDb136(m.g,0);
            }
        }
        native_modem_heal[0]=txRetry.stalls;native_modem_heal[1]=txRetry.rings;
        native_modem_heal[2]=txRetry.recovered;native_modem_heal[3]=txRetry.longest;
    }
    return count;
}
void nsnap(){
    for(unsigned r=0;r<2;r++){cn.st.prod[r]=cn.prod[r];cn.st.done[r]=cn.done[r];}
    IOSimpleLockLock(cn.lock); cn.snapshot=cn.st; IOSimpleLockUnlock(cn.lock);
}
int netProbe(const uint8_t *f,unsigned id,char *out,unsigned size){
    CMap m={};
    if(!m.open() || !nhealthy(m) || cGateMapped(m,false)) return snprintf(out,size,"probe gated\n");
    cn.attempted=true; cn.probeId=id;
    cn.hit=false; memcpy(cn.base+slotOff(0,cn.prod[0]),f,60); netPostCh(m.g,0,60);
    for(int k=0;k<500 && !nload(netAbort);k++){
        if(!nhealthy(m)){nfail(7);break;}
        netEvents(m,0); netEvents(m,1);
        if(cn.hit && cn.done[0]==cn.prod[0]) break;
        IOSleep(5);
    }
    cn.probed=cn.hit && cn.done[0]==cn.prod[0] && !nload(netAbort);
    nsnap();
    auto &e=cn.st.ev;
    return snprintf(out,size,"probe=%u fail=%u rxCode=%u ev0=%x/%x/%x/%x ev1=%x/%x/%x/%x\n",
        cn.probed,nload(cn.fail),cn.st.rxCode,e[0][0],e[0][1],e[0][2],e[0][3],e[1][0],e[1][1],e[1][2],e[1][3]);
}

bool ndhcp(const uint8_t *u,unsigned count){
    if((nload(cn.automatic)!=1 && nload(cn.automatic)!=3) || count<248 || n16(u+4)!=count) return false;
    const uint8_t *b=u+8;
    if(b[0]!=1 || b[1]!=1 || b[2]!=6 || n32(b+24) || memcmp(b+28,localMac,6) || n32(b+236)!=0x63825363) return false;
    unsigned kind=0,req=n32(b+12),server=0;
    for(unsigned j=240;j<count-8;){
        unsigned opt=b[j++];
        if(!opt) continue;
        if(opt==255) break;
        if(j>=count-8) return false;
        unsigned l=b[j++]; if(l>count-8-j) return false;
        if(opt==53 && l==1) kind=b[j];
        if(opt==50 && l==4) req=n32(b+j);
        if(opt==54 && l==4) server=n32(b+j);
        j+=l;
    }
    if(kind==1) ++cn.st.discover;
    else if(kind==3){
        ++cn.st.request;
        if(req!=gDataIp || (server && server!=netGw)) return false;
    }else return false;
    uint8_t *ip=cn.reply,*udp=ip+20,*d=udp+8;
    bzero(ip,sizeof cn.reply);
    d[0]=2;d[1]=1;d[2]=6; memcpy(d+4,b+4,4); memcpy(d+10,b+10,2);
    nw32(d+16,gDataIp); nw32(d+20,netGw); memcpy(d+28,localMac,6);nw32(d+236,0x63825363);
    unsigned off=240;
    auto byte=[&](unsigned x){d[off++]=x;};
    auto word=[&](unsigned x){nw32(d+off,x);off+=4;};
    auto opt=[&](unsigned o,unsigned x){byte(o);byte(4);word(x);};
    byte(53);byte(1);byte(kind==1?2:5);
    opt(54,netGw); opt(51,300);opt(58,150);opt(59,262);opt(1,netMask);opt(3,netGw);
    byte(6);byte(netDns2?8:4);word(gDataDns1);if(netDns2) word(netDns2);
    byte(26);byte(2);byte(5);byte(120);byte(255);
    if(off<300) off=300;
    bool bc=(b[10]&128)!=0 || !n32(b+12);
    unsigned dst=bc?~0u:gDataIp;
    ip[0]=0x45;ip[8]=64;ip[9]=17;nw16(ip+2,off+28);nw32(ip+12,netGw);nw32(ip+16,dst);
    nw16(ip+10,dCsum(ip,20));nw16(udp,67);nw16(udp+2,68);nw16(udp+4,off+8);
    unsigned sum=dL4Csum(netGw,dst,17,udp,off+8);nw16(udp+6,sum?sum:65535);
    bool renewing=nload(cn.automatic)==3;
    if(kind==3 && !renewing){
        unsigned one=1;
        if(!__atomic_compare_exchange_n(&cn.automatic,&one,2u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) return false;
    }
    bool sent=ninput(ip,off+28,0x800,bc);
    if(kind==3 && !renewing) nstore(cn.automatic,sent?3:1);
    if(sent) ++(kind==1?cn.st.offer:cn.st.ack);
    return sent;
}
bool ntx(CMap &m,mbuf_t packet){
    ++cn.st.output;
    size_t len=mbuf_pkthdr_len(packet);
    uint8_t *f=cn.frame;
    if(len<34 || len>sizeof cn.frame || mbuf_copydata(packet,0,len,f) || memcmp(f+6,localMac,6)){
        ++cn.st.badL2;return false;
    }
    if(n16(f+12)==0x86dd){++cn.st.ipv6;return false;}
    uint8_t *ip=f+14;
    if(n16(f+12)==0x806){
        if(len<42 || n32(ip)!=0x00010800u || n32(ip+4)!=0x06040001 || memcmp(ip+8,localMac,6) ||
           n32(ip+24)!=netGw || n32(ip+14)!=gDataIp){++cn.st.arpSkip;return false;}
        nw16(ip+6,2);memcpy(ip+8,peerMac,6);nw32(ip+14,netGw);
        memcpy(ip+18,localMac,6);nw32(ip+24,gDataIp);++cn.st.arp;
        bool ok=ninput(ip,28,0x806);
        if(ok) ++cn.st.arpInputOK; else ++cn.st.arpInputFail;
        return ok;
    }
    if(n16(f+12)!=0x800){++cn.st.badL2;return false;}
    unsigned l=n16(ip+2),h=4*(ip[0]&15);
    if(l>len-14 || (l!=len-14 && len>60) || !ipValid(ip,l)){++cn.st.badIP;return false;}
    if(ip[9]==17 && l>=h+8 && !(n16(ip+6)&0x1fff) && n16(ip+h)==68 && n16(ip+h+2)==67){
        ++cn.st.dhcpIn;
        if(!(n16(ip+6)&0x2000) && ndhcp(ip+h,l-h)) return true;
        ++cn.st.dhcpReject;return false;
    }
    if(n32(ip+12)!=gDataIp || memcmp(f,peerMac,6) || n32(ip+16)>=0xe0000000u) return false;
    unsigned pad=(4-(l&3))&3;
    auto *v=cn.base+slotOff(0,cn.prod[0]);
    v[0]=pad;v[1]=1;nw16(v+2,l+pad);
    memcpy(v+4,ip,l); bzero(v+4+l,pad);
    if(!nload(cn.running) || !nhealthy(m)) return false;
    netPostCh(m.g,0,4+l+pad);
    if(nload(netAbort)) return false;
    ifnet_stat_increment_out(cn.iface,1,(uint32_t)len,0);++cn.st.tx;
    return true;
}
void nkick(){
    nstore(cn.wake,1);
    thread_wakeup((event_t)&cn.wake);
}
errno_t noutputMux129(uint8_t mux,mbuf_t m){
    bool any=false;
    while(m){
        auto next=mbuf_nextpkt(m);mbuf_setnextpkt(m,nullptr);
        IOSimpleLockLock(cn.lock);
        unsigned used=cn.tail-cn.head;
        if(!nload(cn.running)){++cn.qDown;++cn.refused;}
        else if(used>=kNetQueue){++cn.qFull;++cn.refused;}
        else {
            const unsigned qi=cn.tail++&(kNetQueue-1);
            cn.q[qi]=m;cn.qMux[qi]=mux?mux:1u;m=nullptr;any=true;
            if(used+1>cn.qPeak) cn.qPeak=used+1;
        }
        IOSimpleLockUnlock(cn.lock);
        if(m) mbuf_freem(m);
        m=next;
    }
    if(any) nkick();
    return any?0:(nload(cn.running)?ENOBUFS:ENETDOWN);
}
[[maybe_unused]] errno_t noutput(ifnet_t,mbuf_t m){return noutputMux129(1u,m);}
mbuf_t npopMux129(uint8_t &muxOut){
    IOSimpleLockLock(cn.lock);
    mbuf_t m=nullptr;
    if(cn.head!=cn.tail){
        const unsigned qi=cn.head++&(kNetQueue-1);
        m=cn.q[qi];muxOut=cn.qMux[qi]?cn.qMux[qi]:1u;
    }else muxOut=1u;
    IOSimpleLockUnlock(cn.lock);
    return m;
}
[[maybe_unused]] mbuf_t npop(){uint8_t muxDummy=1u;return npopMux129(muxDummy);}
void nlink(bool on){
    if(!cn.iface) return;
    nstore(cn.running,on);
    ifnet_set_flags(cn.iface,on?IFF_RUNNING|IFF_UP:0,IFF_RUNNING|IFF_UP);
    struct net_event_data d={};
    d.if_family=IFNET_FAMILY_ETHERNET;d.if_unit=1;strlcpy(d.if_name,"en",sizeof d.if_name);
    struct kev_msg k={};
    k.vendor_code=KEV_VENDOR_APPLE;k.kev_class=KEV_NETWORK_CLASS;k.kev_subclass=KEV_DL_SUBCLASS;
    k.event_code=on?KEV_DL_LINK_ON:KEV_DL_LINK_OFF;
    k.dv[0].data_length=sizeof d;k.dv[0].data_ptr=&d;
    nstore(cn.linkError,cellKev(&k));
}

#ifdef PDX_FAST5G136_STATE_DEFINED
// c136: Permanent GSI MMIO mapping + primary-IRQ handler for GIC SPI 432 (INTID 464, level-high).
static Window gGsiIrqWin136;
#include "../PdxIdlePace.h"
static PdxIrqStorm gStorm136;
extern "C" {volatile uint32_t native_cell_storm[2];}   // breaker trips, empty interrupts (USB "IDLE")
static uint64_t nowNs136();
void gsiIrqMask136(const Window &g){
    wr(g,kFast5gGsiIeobMsk0,0u);
    wr(g,kFast5gGsiIeobClr0,kFast5gGsiIeobEvMask);
    __atomic_store_n(&fast5g136.irqArmed,0u,__ATOMIC_RELEASE);
}
static void gsiIrqHandler136(void *){
    if(!gIpaClk || !gGsiIrqWin136.va){
        if(armcpu_spi_mask) armcpu_spi_mask(kFast5gGsiIntid136,true);
        return;
    }
    const uint32_t ieob=rd(gGsiIrqWin136,kFast5gGsiIeobStts0);
    if(ieob){
        wr(gGsiIrqWin136,kFast5gGsiIeobClr0,ieob);
        wr(gGsiIrqWin136,kFast5gGsiIeobMsk0,0u);  // NAPI-style mask until nworker drains & sleeps
        asm volatile("dsb sy":::"memory");
        __atomic_fetch_add(&fast5g136.irqHit,1ull,__ATOMIC_RELAXED);
        __atomic_store_n(&fast5g136.irqArmed,0u,__ATOMIC_RELEASE);
        __atomic_store_n(&fast5g136.irqSpurious,0u,__ATOMIC_RELAXED);
        if(nload(cn.live)){
            __atomic_fetch_add(&fast5g136.irqWake,1ull,__ATOMIC_RELAXED);
            nkick();
        }
    }else{
        wr(gGsiIrqWin136,kFast5gGsiIeobMsk0,0u);
        wr(gGsiIrqWin136,kFast5gGsiIeobClr0,kFast5gGsiIeobEvMask);
        asm volatile("dsb sy":::"memory");
        __atomic_store_n(&fast5g136.irqArmed,0u,__ATOMIC_RELEASE);
        native_cell_storm[1]=native_cell_storm[1]+1;
        if(pdx_irq_storm(&gStorm136,nowNs136()/1000000ull) && armcpu_spi_mask){
            native_cell_storm[0]=gStorm136.trips;
            armcpu_spi_mask(kFast5gGsiIntid136,true);
            __atomic_store_n(&fast5g136.irqStormMasked,1u,__ATOMIC_RELEASE);
        }
    }
}
void gsiIrqAttach136(const Window &g){
    if(__atomic_load_n(&fast5g136.irqAttached,__ATOMIC_ACQUIRE)) return;
    if(!armcpu_spi_attach){ fast5g136.irqAttachRc=-1; return; }
    if(!gGsiIrqWin136.va && !mapWindow(gGsiIrqWin136,kGsiBase,0x26000)){ fast5g136.irqAttachRc=-2; return; }
    wr(g,kFast5gGsiIntSet,1u);
    wr(g,kFast5gGsiIeobMsk0,0u);
    wr(g,kFast5gGsiIeobClr0,kFast5gGsiIeobEvMask);
    wr(g,kFast5gGsiTypeIrqMsk,kFast5gGsiTypeIeobBit);
    asm volatile("dsb sy":::"memory");
    const int rc=armcpu_spi_attach(kFast5gGsiIntid136,false,gsiIrqHandler136,nullptr,nullptr,nullptr);
    fast5g136.irqAttachRc=rc;
    if(rc==0) __atomic_store_n(&fast5g136.irqAttached,1u,__ATOMIC_RELEASE);
}
static uint64_t nowNs136(){
    uint64_t ns=0;
    absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
    return ns;
}
static bool evHeadPending136(unsigned r){
    const unsigned eo=(r?kDOffEv1:kDOffEv0)+16u*(unsigned)(cn.done[r]&63u);
    dClean(eo,16);
    return (dLd32(eo+12)&0xff0000)!=0;
}
#endif
void nworker(void *,wait_result_t){
    thread_set_thread_name(current_thread(),"pdx_cell");
    {
        CMap m={};
        if(!m.open()) nfail(20);
        unsigned idle=0;
        uint64_t drain=0;
#ifdef PDX_FAST5G136_STATE_DEFINED
        uint64_t sliceStartNs=nowNs136(), lastWorkNs=sliceStartNs;
        uint64_t lastHealthNs=0, lastGateNs=0, lastGateSig=0;
        const uint64_t cpuBase=thread_get_runtime_self();
#endif
        const bool cc=ccOwner124();
        while(!nload(netAbort)){
            const bool f5=fast5gEnabled136(fast5g136);
#ifdef PDX_FAST5G136_STATE_DEFINED
            const uint64_t loopNowNs=f5?nowNs136():0ull;
            const bool needHealth=!f5 || !lastHealthNs || (loopNowNs-lastHealthNs>=kFast5gHealthNs136);
            if(needHealth){
                if(!nhealthy(m)){nfail(21);break;}
                if(f5) lastHealthNs=loopNowNs;
            }else if(!gIpaClk || c30.closed || native_modem_ipa[IFatalMs]){
                nfail(21);break;
            }
#else
            if(!nhealthy(m)){nfail(21);break;}
#endif
            ++cn.st.loops;pdxIdleNote(PdxIdleCell);
            unsigned work=netEvents(m,0,false);
            work+=netEvents(m,1,false);
            if(nload(cn.stop)){
                if(cn.prod[0]==cn.done[0]) break;
                if(!drain) drain=mach_absolute_time();
                if(dMs(drain)>3000){nfail(22);break;}
            }else if(nload(cn.closing)){
                // Keep returning RX slots until WDS is disconnected. No BSD delivery.
                const unsigned gen=nload(cn.closing);  // 1: M6; 2 and up: one per CC bearer
                if(gen && nload(cn.quiet)!=gen){
                    while(auto pkt=npop()) mbuf_freem(pkt);
                    if(cn.prod[0]==cn.done[0]){nstore(cn.quiet,gen);if(gen>1) wake(kEvMGlink);}
                }
            }else if(nload(cn.running) && (cc || !nload(cellLost))){
                const unsigned maxBurst=f5?kFast5gTxBurst136:kFast5gLegacyBurst136;
                const uint64_t txLim=f5?kFast5gTxInFlight136:kFast5gLegacyTxWin136;
                unsigned txBatched=0;
                for(unsigned i=0;i<maxBurst && cn.prod[0]-cn.done[0]<txLim && nload(cn.running) && (cc || !nload(cellLost));++i){
                    uint8_t pktMux=1u;
                    auto pkt=npopMux129(pktMux); if(!pkt) break;
                    int g=0;
                    if(!i){
#ifdef PDX_FAST5G136_STATE_DEFINED
                        if(f5 && cc){
                            const uint64_t sig=((uint64_t)nload(cc124.gen)<<32) ^ ((uint64_t)nload(cc124.v4Up)<<16) ^
                                ((uint64_t)nload(cc124.v6Up)<<17) ^ ((uint64_t)nload(gDataIp6Valid)<<18) ^
                                ((uint64_t)__atomic_load_n(&gMuxV4Mask129,__ATOMIC_ACQUIRE)<<8) ^
                                (uint64_t)__atomic_load_n(&gMuxV6Mask129,__ATOMIC_ACQUIRE) ^
                                ((uint64_t)gDataIp<<24) ^ ((uint64_t)c30.armed<<20) ^
                                ((uint64_t)c30.closed<<21) ^ ((uint64_t)c30.fault<<22);
                            if(lastGateNs && sig==lastGateSig && loopNowNs-lastGateNs<kFast5gGateCacheNs136){
                                g=0;
                                __atomic_fetch_add(&fast5g136.gateSkip,1ull,__ATOMIC_RELAXED);
                            }else{
                                g=cGateMapped(m,true);
                                if(!g){ lastGateNs=loopNowNs; lastGateSig=sig; }
                                else lastGateNs=0;
                            }
                        }else{
                            g=cGateMapped(m,true);
                        }
#else
                        g=cGateMapped(m,true);
#endif
                    }
                    if(g && cc){  // the bearer is going away: drop, never latch netAbort
                        ++cc124.gate[g>0&&g<9?g:9];
                        for(;pkt;pkt=npopMux129(pktMux)){mbuf_freem(pkt);++cc124.gateDrop;}
                        break;
                    }
                    if(g){mbuf_freem(pkt);nfail(23);break;}
                    const bool ok=cc?ccTxMux129(m,pkt,pktMux,!f5):ntx(m,pkt);
                    if(!ok) ++cn.st.drop;
                    else if(cc && f5) ++txBatched;
                    mbuf_freem(pkt);++work;
                    if(!f5 && i==7 && cn.prod[0]-cn.done[0]<32) nstore(cn.wake,1);
                }
                if(txBatched && !nload(netAbort)) netRingDb136(m.g,0);
            }
            if(!f5 || !work || (cn.st.loops&7u)==0u) nsnap();
            if(nload(netAbort)) break;
#ifdef PDX_FAST5G136_STATE_DEFINED
            if(f5){
                if(work){
                    idle=0;
                    const uint64_t now=nowNs136();
                    lastWorkNs=now;
                    __atomic_fetch_add(&fast5g136.napiLoop,1ull,__ATOMIC_RELAXED);
                    if(now-sliceStartNs>=kFast5gYieldSliceNs136){
                        thread_yield_to_preemption();
                        __atomic_fetch_add(&fast5g136.napiYield,1ull,__ATOMIC_RELAXED);
                        sliceStartNs=nowNs136();
                    }
                    continue;
                }
                // Rings & TX queue drained: update worker CPU telemetry and release idle mbuf cache
                const uint64_t idleNow=nowNs136();
                if(cn.rxSpare136 && idleNow-lastWorkNs>=kFast5gSpareFreeNs136){
                    mbuf_freem_list(cn.rxSpare136);
                    cn.rxSpare136=nullptr;
                }
                uint64_t cpuNs=0;
                absolutetime_to_nanoseconds(thread_get_runtime_self()-cpuBase,&cpuNs);
                __atomic_store_n(&fast5g136.workerCpuUs,cpuNs/1000ull,__ATOMIC_RELAXED);
                if(__atomic_exchange_n(&cn.wake,0u,__ATOMIC_ACQ_REL)) continue;
                if(__atomic_load_n(&fast5g136.irqStormMasked,__ATOMIC_ACQUIRE) && pdx_irq_storm_over(&gStorm136,idleNow/1000000ull)){
                    gsiIrqMask136(m.g);   // quiet at the source, then listen again
                    __atomic_store_n(&fast5g136.irqStormMasked,0u,__ATOMIC_RELEASE);
                    armcpu_spi_mask(kFast5gGsiIntid136,false);
                }
                const bool useIrq=fast5gIrqEnabled136(fast5g136) &&
                                  __atomic_load_n(&fast5g136.irqAttached,__ATOMIC_ACQUIRE)!=0u &&
                                  !__atomic_load_n(&fast5g136.irqStormMasked,__ATOMIC_ACQUIRE);
                if(useIrq){
                    wr(m.g,kFast5gGsiIeobClr0,kFast5gGsiIeobEvMask);
                    wr(m.g,kFast5gGsiIeobMsk0,kFast5gGsiIeobEvMask);
                    __atomic_store_n(&fast5g136.irqArmed,1u,__ATOMIC_RELEASE);
                    asm volatile("dsb sy":::"memory");
                    // Zero-race re-check after arming GSI IEOB IRQ
                    IOSimpleLockLock(cn.lock);
                    const bool qPend=(cn.head!=cn.tail);
                    IOSimpleLockUnlock(cn.lock);
                    if(evHeadPending136(0) || evHeadPending136(1) || qPend || nload(cn.wake) || nload(cn.stop)){
                        gsiIrqMask136(m.g);
                        continue;
                    }
                    __atomic_fetch_add(&fast5g136.sleepIdle,1ull,__ATOMIC_RELAXED);
                    assert_wait_timeout((event_t)&cn.wake,THREAD_UNINT,pdx_cell_pace_ms(native_idle_enable!=0,
                        cn.prod[0]!=cn.done[0],nload(cn.running)!=0,nload(cn.closing)||nload(cn.stop)),kMillisecondScale);
                    if(__atomic_exchange_n(&cn.wake,0u,__ATOMIC_ACQ_REL)) clear_wait(current_thread(),THREAD_AWAKENED);
                    else thread_block(THREAD_CONTINUE_NULL);
                    gsiIrqMask136(m.g);
                    sliceStartNs=nowNs136();
                }else{
                    if(__atomic_load_n(&fast5g136.irqArmed,__ATOMIC_ACQUIRE)) gsiIrqMask136(m.g);
                    if(idleNow-lastWorkNs<kFast5gHotWinNs136){
                        __atomic_fetch_add(&fast5g136.sleepShort,1ull,__ATOMIC_RELAXED);
                        assert_wait_timeout((event_t)&cn.wake,THREAD_UNINT,kFast5gHotPollUs136,NSEC_PER_USEC);
                    }else{
                        if(idle<5) ++idle;
                        __atomic_fetch_add(&fast5g136.sleepIdle,1ull,__ATOMIC_RELAXED);
                        assert_wait_timeout((event_t)&cn.wake,THREAD_UNINT,1u<<idle,kMillisecondScale);
                    }
                    if(__atomic_exchange_n(&cn.wake,0u,__ATOMIC_ACQ_REL)) clear_wait(current_thread(),THREAD_AWAKENED);
                    else thread_block(THREAD_CONTINUE_NULL);
                    sliceStartNs=nowNs136();
                }
            }else{
                lastHealthNs=0; lastGateNs=0;
                if(cn.rxSpare136){ mbuf_freem_list(cn.rxSpare136); cn.rxSpare136=nullptr; }
                if(__atomic_load_n(&fast5g136.irqArmed,__ATOMIC_ACQUIRE)) gsiIrqMask136(m.g);
                if(work) idle=0; else if(idle<5) ++idle;
                if(__atomic_exchange_n(&cn.wake,0u,__ATOMIC_ACQ_REL) && (cn.st.loops&3)) continue;
                assert_wait_timeout((event_t)&cn.wake,THREAD_UNINT,1u<<idle,kMillisecondScale);
                if(__atomic_exchange_n(&cn.wake,0u,__ATOMIC_ACQ_REL)) clear_wait(current_thread(),THREAD_AWAKENED);
                else thread_block(THREAD_CONTINUE_NULL);
            }
#else
            if(work) idle=0; else if(idle<5) ++idle;
            if(__atomic_exchange_n(&cn.wake,0u,__ATOMIC_ACQ_REL) && (cn.st.loops&3)) continue;
            assert_wait_timeout((event_t)&cn.wake,THREAD_UNINT,1u<<idle,kMillisecondScale);
            if(__atomic_exchange_n(&cn.wake,0u,__ATOMIC_ACQ_REL)) clear_wait(current_thread(),THREAD_AWAKENED);
            else thread_block(THREAD_CONTINUE_NULL);
#endif
        }
#ifdef PDX_FAST5G136_STATE_DEFINED
        if(m.g.va) gsiIrqMask136(m.g);
        if(cn.rxSpare136){ mbuf_freem_list(cn.rxSpare136); cn.rxSpare136=nullptr; }
#endif
        if(nload(netAbort)) nlink(false);
        while(auto pkt=npop()) mbuf_freem(pkt);
        nsnap();
    }
    nstore(cn.live,0);
    if(ccOwner124()) wake(kEvMGlink);
    thread_terminate(current_thread());
}
errno_t nioctl(ifnet_t,unsigned long op,void *arg){
    switch(op){
    case SIOCGIFMEDIA:{
        __atomic_fetch_add(&cn.mediaQueries,1u,__ATOMIC_RELAXED);
        auto *r=(struct ifmediareq *)arg;
        r->ifm_active=r->ifm_current=IFM_ETHER|IFM_AUTO;
        r->ifm_status=IFM_AVALID|(nload(cn.running)?IFM_ACTIVE:0);
        r->ifm_mask=0;r->ifm_count=1;return 0;
    }
    case SIOCSIFMTU:return ((struct ifreq*)arg)->ifr_mtu==1400?0:EINVAL;
    case SIOCSIFFLAGS:__atomic_fetch_add(&cn.flagQueries,1u,__ATOMIC_RELAXED);return 0;
    case SIOCSIFADDR:case SIOCADDMULTI:case SIOCDELMULTI:return 0;
    default:return EOPNOTSUPP;
    }
}
void nevent(ifnet_t,const struct kev_msg *){}
// SystemConfiguration reads the hardware address from the interface's parent.
// Use a private provider instance, never add properties to the platform or en0.
bool npublish(){
    IOService *platform=IOService::getPlatform();
    auto *controller=OSTypeAlloc(IOService);
    auto *s=new PdxWired;
    auto *mac=OSData::withBytes(localMac,sizeof localMac);
    bool attached=false,started=false,linked=false,published=false;
    if(platform && controller && s && mac && controller->init() && s->init() &&
       controller->setProperty("IOMACAddress",mac) && controller->setProperty("IOBuiltin",true) &&
       s->setProperty("BSD Name","en1") && s->setProperty("IOInterfaceName","en1") &&
       s->setProperty("IOInterfaceNamePrefix","en") && s->setProperty("IOInterfaceType",6ULL,32) &&
       s->setProperty("IOInterfaceUnit",1ULL,32) && s->setProperty("IOBuiltin",true) &&
       s->setProperty("HiddenConfiguration",true) &&
       s->setProperty("IOMACAddress",mac)){
        controller->setName("PdxWiredController");
        s->setName("PdxWired");
        attached=controller->attach(platform);
        started=attached && controller->start(platform);
        linked=started && s->attach(controller);
        if(linked && s->start(controller)){
            controller->registerService();
            s->registerService();
            published=true;
        }
    }
    if(!published){
        if(linked) s->detach(controller);
        if(started) controller->stop(platform);
        if(attached) controller->detach(platform);
    }
    if(mac) mac->release();
    if(s) s->release();
    if(controller) controller->release();
    return published;
}
int nattach(bool automatic){
    ifnet_t f=nullptr;
    if(!ifnet_find_by_name("en1",&f)){ifnet_release(f);return EEXIST;}
    struct ifnet_init_eparams p={};
    p.ver=IFNET_INIT_CURRENT_VERSION;p.len=sizeof p;p.flags=IFNET_INIT_LEGACY|IFNET_INIT_NX_NOAUTO;
    p.name="en";p.unit=1;p.family=IFNET_FAMILY_ETHERNET;p.type=IFT_ETHER;
    p.output=noutput;p.demux=ether_demux;p.add_proto=ether_add_proto;p.del_proto=ether_del_proto;
    p.check_multi=ether_check_multi;p.framer=ether_frameout;p.ioctl=nioctl;p.event=nevent;
    p.broadcast_addr=netBC;p.broadcast_len=6;
    int e=ifnet_allocate_extended(&p,&f);
    if(e || !f) return e?e:ENOMEM;
    if((e=ifnet_set_mtu(f,1400)) || (e=ifnet_set_flags(f,IFF_BROADCAST|IFF_SIMPLEX|IFF_MULTICAST,0xffff)) ||
       (e=ifnet_set_hdrlen(f,14)) || (e=ifnet_set_addrlen(f,6)) || (e=ifnet_attach(f,nullptr))){
        ifnet_release(f); return e;
    }
    cn.iface=f;
    if((e=ifnet_set_lladdr(f,localMac,6)) || (e=bpf_attach(f,DLT_EN10MB,14,nullptr,nullptr))) return e;
    nstore(cn.automatic,automatic);
    thread_t t=nullptr;nstore(cn.live,1);
    if(kernel_thread_start(nworker,nullptr,&t)!=KERN_SUCCESS){nstore(cn.live,0);return ENOMEM;}
    thread_deallocate(t);
    if(nload(netAbort)) return EIO;
    // Make media and the receive path ready before service discovery can trigger output.
    if(nload(cellWifi) && automatic){cn.linkDown=true;cn.registry=npublish();return cn.registry?0:EIO;}
    nstore(cn.running,1);
    if((e=ifnet_set_flags(f,IFF_UP|IFF_RUNNING,IFF_UP|IFF_RUNNING))){
        nstore(cn.running,0);return e;
    }
    if(automatic) cn.registry=npublish();
    if(nload(netAbort)){nlink(false);return EIO;}
    nlink(true);
    return 0;
}

struct NSocket {
    socket_t so;
    ~NSocket(){if(so) sock_close(so);}
    int open(int type){
        int e=sock_socket(type==SOCK_RAW?PF_ROUTE:AF_INET,type,0,nullptr,nullptr,&so);
        if(e) return e;
        struct timeval tv={type==SOCK_RAW?1:3,0};
        e=sock_setsockopt(so,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
        return e?e:sock_setsockopt(so,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv);
    }
    int io(bool send,void *buf,size_t &len){
        struct iovec iov={buf,len};
        struct msghdr msg={};
        msg.msg_iov=&iov;msg.msg_iovlen=1;
        return send?sock_send(so,&msg,0,&len):sock_receive(so,&msg,0,&len);
    }
};
sockaddr_in nsa(unsigned ip,unsigned port=0){
    sockaddr_in a={};
    a.sin_len=sizeof a;a.sin_family=AF_INET;
    a.sin_addr.s_addr=__builtin_bswap32(ip);a.sin_port=__builtin_bswap16(port);
    return a;
}
unsigned naddr(){
    ifaddr_t *list=nullptr;
    sockaddr_in a={};
    if(cn.iface && !ifnet_get_address_list_family(cn.iface,&list,AF_INET) && list){
        if(list[0]) ifaddr_address(list[0],(sockaddr*)&a,sizeof a);
        ifnet_free_address_list(list);
    }
    return __builtin_bswap32(a.sin_addr.s_addr);
}
int naddress(bool add){
    NSocket s={};
    int e=s.open(SOCK_DGRAM); if(e) return e;
    auto ip=nsa(gDataIp),mask=nsa(netMask),bc=nsa(gDataIp|~netMask);
    if(add){
        struct ifaliasreq a={};
        strlcpy(a.ifra_name,"en1",sizeof a.ifra_name);
        memcpy(&a.ifra_addr,&ip,sizeof ip); memcpy(&a.ifra_mask,&mask,sizeof mask);
        memcpy(&a.ifra_broadaddr,&bc,sizeof bc);
        return sock_ioctl(s.so,SIOCAIFADDR,&a);
    }
    struct ifreq a={};strlcpy(a.ifr_name,"en1",sizeof a.ifr_name);
    memcpy(&a.ifr_addr,&ip,sizeof ip);
    return sock_ioctl(s.so,SIOCDIFADDR,&a);
}
// Non-scoped default only. Never replace a route. Verify index and gateway before deleting.
int nroute(unsigned op,unsigned dst,unsigned &index,unsigned &gateway){
    NSocket s={};
    int e=s.open(SOCK_RAW);if(e) return e;
    struct Route {struct rt_msghdr h; sockaddr_in d,g,m;} req={};
    auto &h=req.h;
    h.rtm_version=RTM_VERSION;h.rtm_type=op;h.rtm_seq=0x350000+(++cn.seq);
    h.rtm_addrs=RTA_DST;req.d=nsa(dst);
    h.rtm_msglen=sizeof h+sizeof req.d;
    if(op!=RTM_GET){
        h.rtm_flags=RTF_UP|RTF_GATEWAY|RTF_STATIC;
        h.rtm_index=ifnet_index(cn.iface);
        h.rtm_addrs|=RTA_GATEWAY|RTA_NETMASK;req.g=nsa(netGw);req.m=nsa(0);
        h.rtm_msglen=sizeof req;
    }
    size_t z=h.rtm_msglen;
    e=s.io(true,&req,z);if(e || z!=h.rtm_msglen) return e?e:EIO;
    if(op!=RTM_GET) return 0;
    alignas(8) uint8_t b[768];
    for(int i=0;i<8;++i){
        z=sizeof b;e=s.io(false,b,z);if(e) return e;
        auto *a=(struct rt_msghdr *)b;
        if(z<sizeof h || a->rtm_version!=RTM_VERSION || a->rtm_seq!=h.rtm_seq || a->rtm_type!=op) continue;
        if(a->rtm_errno) return a->rtm_errno;
        if(a->rtm_msglen>z || a->rtm_msglen<sizeof h) return EIO;
        index=a->rtm_index;gateway=0;
        if((a->rtm_addrs&3)==3 && a->rtm_msglen>=sizeof h+2*sizeof(sockaddr_in) && b[sizeof h]==16){
            auto *gw=b+sizeof h+16;
            if(gw[0]==16 && gw[1]==AF_INET) gateway=n32(gw+4);
        }
        return 0;
    }
    return EAGAIN;
}
int nstatic(){
    unsigned idx=0,gw=0;
    int e=nroute(RTM_GET,0,idx,gw);
    if(e!=ESRCH && e!=ENETUNREACH) return e?e:EEXIST;
    if(naddr()) return EADDRINUSE;
    e=naddress(true);if(e) return e;
    cn.addr=true;
    if(naddr()!=gDataIp) return EADDRNOTAVAIL;
    e=nroute(RTM_GET,netGw,idx,gw);
    if(e || idx!=ifnet_index(cn.iface)) return e?e:ENETUNREACH;
    e=nroute(RTM_ADD,0,idx,gw);
    if(e) return e;
    cn.route=true;
    e=nroute(RTM_GET,0,idx,gw);
    return e?e:(idx==ifnet_index(cn.iface) && gw==netGw?0:ENETUNREACH);
}
int ntest(bool tcp,char *out,unsigned size){
    unsigned dst=tcp?0xdf050505u:gDataDns1,idx=0,gw=0;
    int e=nroute(RTM_GET,dst,idx,gw);
    if(e || idx!=ifnet_index(cn.iface) || naddr()!=gDataIp)
        return snprintf(out,size,"test route=%d idx=%u gw=%x blocked\n",e,idx,gw);
    NSocket s={};
    e=s.open(tcp?SOCK_STREAM:SOCK_DGRAM);
    auto to=nsa(dst,53),src=nsa(0);
    if(!e) e=sock_connect(s.so,(sockaddr*)&to,MSG_DONTWAIT);
    struct timeval tv={4,0};
    if(e==EINPROGRESS) e=sock_connectwait(s.so,&tv);
    if(!e) e=sock_getsockname(s.so,(sockaddr*)&src,sizeof src);
    if(!e && __builtin_bswap32(src.sin_addr.s_addr)!=gDataIp) e=EADDRNOTAVAIL;
    uint8_t q[]={0,28,0x35,0x71,1,0,0,1,0,0,0,0,0,0,3,'w','w','w',2,'q','q',3,'c','o','m',0,0,1,0,1};
    size_t z=tcp?30:28;
    if(!e) e=s.io(true,q+(tcp?0:2),z);
    if(!e && z!=(tcp?30u:28u)) e=EIO;
    uint8_t b[1024]={};
    size_t got=0;
    while(!e && got<sizeof b){
        size_t n=sizeof b-got;
        e=s.io(false,b+got,n);
        if(e || !n){if(!e)e=EIO;break;}
        got+=n;
        if(!tcp || (got>=2 && got>=2+n16(b))) break;
    }
    uint8_t *r=b+(tcp?2:0);
    bool ok=!e && got>=(tcp?30u:28u) && (!tcp || n16(b)+2==got) &&
        n16(r)==0x3571 && (r[2]&128) && !(r[3]&15) && n16(r+6) && !memcmp(r+12,q+14,16);
    return snprintf(out,size,"test %s ok=%u err=%d idx=%u src=%x dst=%x:53 got=%u an=%u\n",
        tcp?"tcp":"udp",ok,e,idx,__builtin_bswap32(src.sin_addr.s_addr),dst,(unsigned)got,n16(r+6));
}
bool netDown(bool finalStop=true){
    if(finalStop) netSealed=true;
    nstore(cn.running,0);
    nstore(cn.closing,1);
    nkick();
    for(int i=0;i<200 && netLive() && !nload(cn.quiet);++i) IOSleep(5);
    unsigned idx=0,gw=0;
    if(cn.route && !nroute(RTM_GET,0,idx,gw) && idx==ifnet_index(cn.iface) && gw==netGw &&
       !nroute(RTM_DELETE,0,idx,gw)) cn.route=false;
    if(cn.addr && naddr()==gDataIp && !naddress(false)) cn.addr=false;
    if(cn.iface && !cn.linkDown){cn.linkDown=true; nlink(false);}
    if(netLive() && !nload(cn.quiet)) return false;
    if(gQmiHandle || nload(netStopPending)) return true;
    nstore(cn.stop,1);nkick();
    for(int i=0;i<700 && netLive();++i) IOSleep(5);   // the worker drains for up to 3 s
    return !netLive();
}
int netCmd(const char *arg,char *out,unsigned size){
    if(!netMode) return snprintf(out,size,"need data init net\n");
    if(!strcmp(arg,"down") && ccBusy123()) return snprintf(out,size,"down gated: cc busy\n");  // it would seal the rings
    if(!strcmp(arg,"down")){
        bool ok=netDown();
        return snprintf(out,size,"down=%u addrOwned=%u routeOwned=%u fail=%u quiet=%u live=%u\n",ok,cn.addr,cn.route,nload(cn.fail),nload(cn.quiet),netLive());
    }
    if(!strcmp(arg,"stat")){
        NetStats a={};unsigned q=0,drops=0,idx=0,gw=0,peak=0,full=0,down=0;
        if(cn.lock){
            IOSimpleLockLock(cn.lock);a=cn.snapshot;q=cn.tail-cn.head;drops=cn.refused;
            peak=cn.qPeak;full=cn.qFull;down=cn.qDown;IOSimpleLockUnlock(cn.lock);
        }
        int e=cn.iface?nroute(RTM_GET,0,idx,gw):ENXIO;
        return snprintf(out,size,"en1 up=%u live=%u fail=%u abort=%u registry=%u auto=%u index=%u ip=%x routeErr=%d default=%u via=%x dns=%x/%x\n"
            "discover=%u offer=%u request=%u ack=%u arp=%u tx=%u rx=%u drop=%u refused=%u bad=%u ctrl=%u q=%u loops=%u\n"
            "P=%llx txQ=%u txEv=%u rxPosted=%u rxEv=%u returned=%u/%u rxCode=%u ch=%u/%u errlog=%x glob=%x gfsr=%x\n"
            "ev0=%x/%x/%x/%x ev1=%x/%x/%x/%x\n"
            "media=%u flagsSet=%u kevErr=%u output=%u dhcpIn=%u dhcpReject=%u ipv6=%u arpSkip=%u badL2=%u badIP=%u arpInputOK=%u arpInputFail=%u rxDrain=%u quiet=%u pendingWDS=%u\n"
            "badShort=%u badSize=%u badFlags=%u badMux=%u badPad=%u badLen=%u badVer=%u badTotal=%u badIhl=%u badSum=%u\n"
            "lenLow=%u lenHigh=%u wideSeen=%u wideValid=%u wideInput=%u wideMax=%u qPeak=%u qFull=%u qDown=%u\n",
            nload(cn.running),netLive(),nload(cn.fail),nload(netAbort),cn.registry,nload(cn.automatic),
            cn.iface?ifnet_index(cn.iface):0,naddr(),e,idx,gw,gDataDns1,netDns2,
            a.discover,a.offer,a.request,a.ack,a.arp,a.tx,a.rx,a.drop,drops,a.bad,a.ctrl,q,a.loops,
            (unsigned long long)cn.pa,a.prod[0],a.done[0],a.prod[1],a.done[1],a.returned[0],a.returned[1],
            a.rxCode,a.ch0,a.ch1,a.err,a.glob,a.gfsr,a.ev[0][0],a.ev[0][1],a.ev[0][2],a.ev[0][3],
            a.ev[1][0],a.ev[1][1],a.ev[1][2],a.ev[1][3],
            nload(cn.mediaQueries),nload(cn.flagQueries),nload(cn.linkError),a.output,a.dhcpIn,a.dhcpReject,
            a.ipv6,a.arpSkip,a.badL2,a.badIP,a.arpInputOK,a.arpInputFail,a.rxDrain,nload(cn.quiet),nload(netStopPending),
            a.badShort,a.badSize,a.badFlags,a.badMux,a.badPad,a.badLen,a.badVer,a.badTotal,a.badIhl,a.badSum,
            a.lenLow,a.lenHigh,a.wideSeen,a.wideValid,a.wideInput,a.wideMax,peak,full,down);
    }
    if(ccBusy123()) return snprintf(out,size,"net gated: cc busy\n");
    if(!gD.up || netSealed || nload(netAbort) || !netWda || !netRuntime || !gDataDns1 || !netGw ||
       !netMask || (~netMask&(1u+~netMask)) || netGw==gDataIp || ((netGw^gDataIp)&netMask))
        return snprintf(out,size,"net gated wda=%u runtime=%u abort=%u\n",netWda,netRuntime,nload(netAbort));
    if(!strcmp(arg,"probe") && !cn.attempted) return dDns(gDataDns1,out,size);
    if(!cn.probed) return snprintf(out,size,"need probe\n");
    bool automatic=!strcmp(arg,"up auto");
    if(automatic || !strcmp(arg,"up static")){
        int e=0;
        if(!cn.iface) e=nattach(automatic);
        else {
            unsigned one=1;
            if(automatic || !netLive() || !__atomic_compare_exchange_n(&cn.automatic,&one,0u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))
                e=EBUSY;
        }
        if(!e && !automatic) e=nstatic();
        return snprintf(out,size,"up %s rc=%d registry=%u addrOwned=%u routeOwned=%u\n",
            automatic?"auto":"static",e,cn.registry,cn.addr,cn.route);
    }
    if(nload(cn.running) && (!strcmp(arg,"test udp") || !strcmp(arg,"test tcp"))) return ntest(arg[5]=='t',out,size);
    return snprintf(out,size,"net probe|up auto|up static|stat|test udp|test tcp|down\n");
}

