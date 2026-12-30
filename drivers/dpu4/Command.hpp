#pragma once
#include "Planes.hpp"
namespace pdx4 {
using Layer=native_dpu::LayerDesc;
using Key=native_dpu::SurfaceKey;
using Layout=native_dpu::UbwcInfo;
constexpr unsigned baseSlots=8,maxSlots=12;
static_assert(((1u<<maxSlots)-1u)==native_dpu::kMaxAllowedSlotMask);
constexpr unsigned slotBytes=12u<<20;
constexpr unsigned ctl=0x15000, flush=ctl+0x18;
constexpr unsigned underrunBits=(1u<<26)|(1u<<28);
inline bool validLayout(Layout u,uint64_t w,uint64_t h) {
    return u.active && u.totalBytes<=slotBytes && !(u.totalBytes&4095) &&
           sm8550_dpu9::ubwcCovers(u.totalBytes,u.pixelOffset,u.pixelPitch,u.flagPitch,w,h);
}
struct Entry {uint64_t pa; void *comp; Layout u; void *owner;};
struct Table {
    Entry rows[128]{};
    Entry *find(uint64_t pa){
        if(pa)for(auto &r:rows)if(r.pa==pa)return &r;
        return nullptr;
    }
    // No eviction of live tags. Caller serializes, retains and releases outside the lock.
    bool put(Entry e,Entry &old){
        if(!e.pa || (e.pa&4095) || !validLayout(e.u,1,1))return false;
        Entry *p=find(e.pa);
        if(p && p->owner!=e.owner && !(p->comp && p->comp==e.comp))return false;
        if(!p)for(auto &r:rows)if(!r.pa){p=&r;break;}
        if(!p)return false;
        old=*p; *p=e;return true;
    }
};
inline bool step(unsigned from,unsigned to) {return to<=4 && to<=from+1;}
struct Bus {
    uint32_t (*read)(uint32_t); // MDSS-relative, MDP starts at +0x1000
    void (*write)(uint32_t,uint32_t);
    void (*sync)();
};
struct Engine {
    Dpu9State hw{};
    Bus bus{};
    unsigned stage=0,shown=0,armed=0,dirty=0;
    bool retiring=false,drain=false,epoch=false,fault=false,quarantined=false;
    uint64_t te[2]{},since=0,teSince=0;
    unsigned prior=0,capacity=baseSlots,slotWaits=0;
    unsigned allowedSlots()const{return (1u<<capacity)-1u;}
    unsigned occupied()const{return shown|armed|prior;}
    unsigned timeouts=0,teTimeouts=0,underruns=0,rejected=0,errors=0,restores=0;
    unsigned lastMask=0,lastStatus=0,lastError=0,teCount=0,lastData=0,lastMeta=0;
    struct Pair {uint32_t reg,value;};
    // Only config registers written by the RGB programmer are journaled.
    // W1C status, flush and all owner registers are excluded.
    Pair saved[1024]{};
    unsigned count=0;
    unsigned layers[4]{},submittedLayers=0;
    // Saves the picture before the boot frame buffer goes back on glass.
    uint64_t (*keep)()=nullptr; // returns the time after its copy
    // Bounded cross-check of FLUSH with the active-address registers.
    uint64_t clearSince=0;
    unsigned addrWaits=0,addrMiss=0,missRow=0;
    static uint32_t rd(void *ctx,uint32_t off){return static_cast<Engine*>(ctx)->bus.read(0x1000+off);}
    uint32_t reg(uint32_t off){return rd(this,off);}
    static void wr(void *ctx,uint32_t off,uint32_t value){
        auto &e=*static_cast<Engine*>(ctx);
        if(off==ctl+0x1c || off==ctl+0x14 || off==ctl+0xf4 || off==ctl+0xe8){
            e.quarantined=true;return;
        }
        bool status=false;
        for(unsigned i=0;i<10;i++){
            auto base=sm8550_dpu9::ssppBase(i);
            if(off==base+kSsppUbwcMetaErr || off==base+sm8550_dpu9::kSsppUbwcErrorStatus)status=true;
        }
        if(!status && off!=flush){
            unsigned i=0;
            while(i<e.count && e.saved[i].reg!=off)++i;
            if(i==e.count){
                if(i>=1024){e.quarantined=true;return;}
                e.saved[e.count++]={off,e.reg(off)};
            }
        }
        if(!e.quarantined)e.bus.write(0x1000+off,value);
    }
    void start(Bus b){
        bus=b;
        hw.io.cookie=this; hw.io.rdMdp=rd; hw.io.wrMdp=wr;
        hw.io.rdMdss=[](void *p,uint32_t r){return static_cast<Engine*>(p)->bus.read(r);};
        hw.io.barrier=[](void *p){static_cast<Engine*>(p)->bus.sync();};
        capture(&hw);
    }
    uint64_t stamp(unsigned i){
        const unsigned a=0x36000+i*0x1000;
        auto hi=bus.read(a+0x218),lo=bus.read(a+0x214),hi2=bus.read(a+0x218);
        if(hi!=hi2){hi=hi2;lo=bus.read(a+0x214);}
        return (uint64_t(hi)<<32)|lo;
    }
    bool route(){
        if(reg(ctl+0x14)!=0xf0020000 || reg(ctl+0xf4)!=6 || reg(ctl+0xe8)!=3)return false;
        for(unsigned i=0;i<2;++i){
            unsigned a=0x36000+i*0x1000;
            if(bus.read(a+0x2b4)!=(i?0:0x80000001) || bus.read(a+0x284)!=1 ||
               !(bus.read(a+0x288)&(1u<<20)) || !(bus.read(a+0x210)&1))return false;
        }
        return true;
    }
    // R127 only calls a frame latched once VIG0/1 really scan the new address.
    // UBWC may report another address there, so never wait more than 2 ms, and
    // stop asking after four misses in a row.
    bool fetching(uint64_t now){
        bool same=true;
        for(unsigned p=0;p<2;++p)if(hw.usedPipeMask&(1u<<p)){
            const unsigned base=sm8550_dpu9::ssppBase(p);
            same&=reg(base+0xa4)==reg(base+0x14);
        }
        if(same){clearSince=0;missRow=0;return true;}
        if(missRow>=4)return true;
        if(!clearSince){clearSince=now;++addrWaits;}
        if(now-clearSince<2000)return false;
        clearSince=0;++addrMiss;++missRow;return true;
    }
    void fail(unsigned code){
        if(!fault){++errors;lastError=code;}
        fault=drain=true; stage=0;
    }
    void observe(){
        if(!dirty)return;
        const auto status=reg(0x14)&underrunBits;
        if(status){if(!lastStatus)++underruns;lastStatus=status;fail(2);}
        for(unsigned i=0;i<10;++i)if(hw.ubwcPipeMask&(1u<<i))observeAndClearPipeUbwcErrors(hw,i,true);
        if(hw.ubwcDataErrors!=lastData || hw.ubwcMetaErrors!=lastMeta){
            lastData=hw.ubwcDataErrors;lastMeta=hw.ubwcMetaErrors;fail(3);
        }
    }
    bool present(const Layer *ls,unsigned n,unsigned mask,uint32_t bg,uint64_t now,unsigned shared=0){
        if(!stage || drain || quarantined || hw.pendingFlushMask || reg(flush) || !route())return false;
        if(!ls || !n || n>(stage==1?1u:4u) || !mask || (mask&~allowedSlots()) || (mask&occupied())!=shared || unsigned(__builtin_popcount(mask))!=n)return false;
        sm8550_dpu9::rm::Plan plan{};
        Key keys[4]{};
        for(unsigned i=0;i<n;i++){
            const auto &l=ls[i]; keys[i]=l.surface;
            if(!l.active || !keys[i].first || uint64_t(l.iova)+slotBytes>0x100000000ULL)return false;
            if(l.ubwc.active){
                if(!hw.ubwcReady || !validLayout(l.ubwc,uint64_t(l.geom.sx)+l.geom.sw,uint64_t(l.geom.sy)+l.geom.sh))return false;
            }else if((uint64_t(l.geom.sy)+l.geom.sh)*l.stride>slotBytes)return false;
        }
        if(!validateAndPlan(hw,ls,n,plan))return false;
        hw.busy.setPreparing(keys,n);
        armed=mask;submittedLayers=n;
        hw.busy.arm(keys,n);
        dirty|=plan.pipeMask|hw.usedPipeMask;
        submit(&hw,ls,plan,bg);
        lastMask=hw.pendingFlushMask;since=now;
        if(quarantined)fail(7);
        return true;
    }
    void quiesce(){drain=true;}
    void restore(uint64_t now){
        unsigned m=kCtlFlushCtl|kCtlFlushLm0|kCtlFlushLm1;
        for(unsigned p=0;p<10;p++)if(dirty&(1u<<p))m|=sm8550_dpu9::rm::ctlFlushBit(p);
        // Copying the picture can take longer than the latch deadline.
        if(keep)now=keep();
        for(unsigned i=count;i;i--)bus.write(0x1000+saved[i-1].reg,saved[i-1].value);
        bus.sync();bus.write(0x1000+flush,m);bus.sync();
        hw.pendingFlushMask=lastMask=m;since=now;epoch=false;retiring=true;
    }
    // Completion of a shadow upload is independent of scanout retirement.
    // Keep a third (prior) mask until both post-latch TE samples advance.
    // A second latch may not displace its predecessor's unfinished epoch.
    bool poll(uint64_t now){
        observe();
        if(quarantined)return false;
        if(epoch){
            if(!route()){fail(4);return false;}
            const bool passed=stamp(0)>te[0] && stamp(1)>te[1] &&
                !(retiring && (reg(flush) || reg(0x40a4)!=0xb8000000 || reg(0x60a4)!=0xb8000000));
            if(!passed && now-teSince>=50000 && !fault){++timeouts;++teTimeouts;fail(1);}
            if(passed){
                bus.sync();++teCount;epoch=false;
                prior=0;hw.busy.retirePrior();
                if(retiring){
                    retiring=false;shown=armed=dirty=count=0;hw.busy.clearAll();
                    hw.usedPipeMask=hw.initedPipeMask=3;hw.usedMrMask=hw.ubwcPipeMask=0;
                    hw.lmBlendInited=hw.hasAppliedBg=false;hw.cscPipeMask=hw.cpPipeMask=0;
                    ++restores;drain=false;return true;
                }
            }
        }
        if(hw.pendingFlushMask){
            if(reg(flush)){
                if(now-since>=50000 && !fault){++timeouts;fail(1);}
                return false;
            }
            if(epoch)return false;
            if(!route()){fail(4);return false;}
            if(!retiring && !fetching(now))return false;
            bus.sync();
            te[0]=stamp(0);te[1]=stamp(1);teSince=now;epoch=true;
            hw.pendingFlushMask=0;
            if(retiring)return false;
            prior=shown;shown=armed;armed=0;
            hw.busy.promoteArmedToShown();++hw.latches;
            if(submittedLayers && submittedLayers<=4)++layers[submittedLayers-1];
            if(hw.ubwcPipeMask)++hw.ubwcFlips;
        }
        if(drain && dirty){
            if(!epoch && !reg(flush) && route())restore(now);
            return false;
        }
        drain=false;
        return true;
    }
};
}
