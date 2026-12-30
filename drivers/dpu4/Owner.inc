// Included only by the top-level C49 Native069.cpp. The two OLED copies stay immutable.
#include "Interface.hpp"
#include "Backend.hpp"
extern "C" {unsigned pdx4_video[8],pdx4_color[4],pdx4_skip[5];}
extern "C" unsigned pdx4_capacity();
extern "C" unsigned pdx4_install(unsigned,IOMemoryDescriptor*,unsigned,uint64_t*);
extern "C" unsigned pdx4_existing(unsigned,IOMemoryDescriptor*,unsigned,uint64_t*);
extern "C" bool pdx4_remove(unsigned);
extern "C" { int pdx4_ubwc_mode=0; }
extern "C" {extern unsigned r127Stats[5];}
namespace pdx4 {
static Engine eng;
static Backend backend{};
static Table tags;
static IOLock *tagLock;
// Only boot policy knob. Zero selects the untouched R127 contract.
static constexpr unsigned bootStage=0; // 2 = ABI v2, four linear RGB
static_assert(bootStage==0 || bootStage==2);
#ifndef PDX_DPU4_DEFAULT_UBWC
#define PDX_DPU4_DEFAULT_UBWC 1
#endif
#if PDX_DPU4_DEFAULT_UBWC!=0 && PDX_DPU4_DEFAULT_UBWC!=1
#error PDX_DPU4_DEFAULT_UBWC must be 0 or 1
#endif
static unsigned published=bootStage,slotMask,hadTags;
static uint64_t anchors[maxSlots];
static unsigned fenceMiss,mapMiss,badFormat,tagReject;
static bool requestedStop;
static unsigned switchTarget;
// Operator's choice, kept across recoverable faults. All of this is owned by
// the display workloop; other contexts only read "published" and "expected".
static unsigned want=bootStage,expected=bootStage,tries,retries;
static uint64_t retryAt,urgentAt,armedAt;
static bool deferOff,blanking,tagging,hardOff;
static unsigned liveTags,plainRun; // registered compressed buffers, plain frames in a row
static constexpr unsigned maxTries=8;
#if PDX_DPU4_DEFAULT_UBWC
// Compression by default, reached in steps. R127 shows the first frames, then
// DPU4 takes over with linear buffers (stage 2), then compression is allowed
// (stage 4). Until the engine really runs, "expected" stays 0 and nothing is
// promised to the compositor or the GPU driver, so a failed entry is R127.
enum Climb:unsigned {climbDone,climbEnter,climbLinear};
static unsigned climb=climbEnter;    // written by the display workloop only
static unsigned steady,decoderMiss,packedFaults,replans,replanRun;
static constexpr unsigned enterFrames=30,steadyFrames=60,maxDecoderMiss=8;
static bool entering(){return __atomic_load_n(&climb,__ATOMIC_ACQUIRE)==climbEnter;}
static void setClimb(unsigned v){__atomic_store_n(&climb,v,__ATOMIC_RELEASE);}
#endif
struct Shot {IOMemoryDescriptor *m;unsigned stride;bool plain;};
static Shot shots[2];        // armed, shown. The CB5 slot owns the wire.
static volatile uint32_t *gopPixels;
static unsigned gopCopies,gopBlack,keepUs,foreign,wrote[3];
static void publish(){
    __atomic_store_n(&published,eng.stage,__ATOMIC_RELEASE);
    const unsigned e=eng.stage?eng.stage:tries<maxTries?want:0;
    __atomic_store_n(&expected,e,__ATOMIC_RELEASE);
    // Compression always happens inside the compositor (driver mode 2). Whether
    // the system also hears about it is a property, see pdxPublish(). It stays
    // on while DPU4 is only away for a retry: a buffer bound meanwhile would
    // otherwise be linear for the rest of its life.
    __atomic_store_n(&pdx4_ubwc_mode,e>2?2:0,__ATOMIC_RELEASE);
}
// The boot frame buffer never follows DPU4. Before it returns to the glass,
// give it the picture that is there now, or black if one CPU copy cannot
// reproduce it (layers, compression) or the panel is going dark.
static uint64_t keepPicture(){
    const uint64_t from=nowUs();
    if(!gopPixels)return from;
    const Shot s=shots[1];
    bool ok=!blanking && powered() && s.plain && s.m;
    auto *row=reinterpret_cast<unsigned char*>(const_cast<uint32_t*>(gopPixels));
    for(unsigned y=0;ok && y<2560;++y)
        ok=s.m->readBytes(uint64_t(y)*s.stride,row+y*visualGopStride,visualGopStride)==visualGopStride;
    if(ok)++gopCopies;
    else{
        static uint32_t black[1096];
        for(auto &p:black)p=0xff000000u;
        for(unsigned y=0;y<2560;++y)memcpy(row+y*visualGopStride,black,sizeof(black));
        ++gopBlack;
    }
    pdx4_barrier();
    const uint64_t to=nowUs();
    keepUs=unsigned(to-from);
    return to;
}
// Lateness, a stuck latch or a decoder error heal by leaving and coming back.
// Route loss, underrun, CB5 and programming faults stay off until asked again.
static void backoff(){
    const uint64_t now=nowUs();
    retryAt=now+(tries<5?250000ull<<tries:8000000ull);
    urgentAt=now+(10000ull<<tries);  // nothing else can show this picture
    if(tries<maxTries)++tries;
#if PDX_DPU4_DEFAULT_UBWC
    // Out of attempts. Whatever comes back later (a buffer only DPU4 can show,
    // the operator) starts from linear buffers.
    if(tries>=maxTries){if(want>2)want=2;setClimb(climbDone);}
#endif
    publish();
}
static void faulted(){
    const unsigned why=eng.lastError;
#if PDX_DPU4_DEFAULT_UBWC
    steady=replanRun=0;
    // "tries" forgets after ten good seconds. A fault that keeps returning
    // while compression is on must not blink for the rest of the day.
    if(want>2 && ++packedFaults>=maxTries)want=2;
#endif
    if(why!=1 && why!=3 && why!=5 && why!=9 && why!=10){
        want=0;deferOff=false;__atomic_store_n(&hardOff,true,__ATOMIC_RELEASE);
    }else if(why==3 && want>2)want=2;
    backoff();pdx4_properties(0);
}
static bool lookup(uint64_t pa,Entry &e){
    if(!__atomic_load_n(&tagLock,__ATOMIC_ACQUIRE))return false;
    IOLockLock(tagLock);
    Entry *r=tags.find(pa);
    if(r){e=*r;if(e.comp)static_cast<IOMemoryDescriptor*>(e.comp)->retain();}
    IOLockUnlock(tagLock);
    return r!=nullptr;
}
static void drop(Entry &e){
    if(e.comp)static_cast<IOMemoryDescriptor*>(e.comp)->release();
    if(e.owner){
        auto *anchor=static_cast<IOMemoryDescriptor*>(e.owner);
        if(e.comp)anchor->complete(kIODirectionOut);
        anchor->release();
    }
}
static void erase(void *desc,uint64_t key){
    if(!__atomic_load_n(&tagLock,__ATOMIC_ACQUIRE))return;
    IOLockLock(tagLock);
    for(auto &r:tags.rows)if(r.pa && ((key && r.pa==key) || (desc && ((!r.comp && r.owner==desc) || r.comp==desc)))){
        Entry old=r;r={};__atomic_sub_fetch(&liveTags,1u,__ATOMIC_RELEASE);IOLockUnlock(tagLock);drop(old);IOLockLock(tagLock);
    }
    IOLockUnlock(tagLock);
}
}
// Validation must not read mutable MMIO state from the display family workloop.
// The commit path checks the live decoder and re-resolves every prepared anchor.
extern "C" bool pdx4_check_plan(PdxFrame *f){
    using namespace pdx4;
    static constexpr PlanState dry=[]()constexpr{
        PlanState s{};s.started=true;s.ubwcReady=true;return s;
    }();
    sm8550_dpu9::rm::Plan plan{};
    for(unsigned i=0;i<f->count;++i){
        auto &l=f->layers[i];
        l.iova=4096; // planner only; never used to program hardware
        if(!__atomic_load_n(&hadTags,__ATOMIC_ACQUIRE))continue;
        auto *m=f->memory[i];m->retain();
        if(m->prepare(kIODirectionOut)!=kIOReturnSuccess){m->release();return false;}
        IOByteCount n=0;
        auto pa=m->getPhysicalSegment(0,&n,kIOMemoryMapperNone);
        l.surface.anchorPa=pa;
        Entry t{};
        bool tagged=pa && lookup(pa,t);
        auto *back=t.comp?static_cast<IOMemoryDescriptor*>(t.comp):m;
        bool ok=pa && n>=4096 && (!tagged || (!l.video.enabled() &&
            t.u.totalBytes<=back->getLength() &&
            validLayout(t.u,uint64_t(l.geom.sx)+l.geom.sw,uint64_t(l.geom.sy)+l.geom.sh)));
        if(tagged)l.ubwc=t.u;
        if(t.comp)back->release();
        m->complete(kIODirectionOut);m->release();
        if(!ok)return false;
    }
    return validateAndPlan(dry,f->layers,f->count,plan);
}
extern "C" unsigned pdx4_stage(){return __atomic_load_n(&pdx4::published,__ATOMIC_ACQUIRE);}
extern "C" bool pdx4_legacy_safe(IOMemoryDescriptor *m){
    if(!__atomic_load_n(&pdx4::hadTags,__ATOMIC_ACQUIRE))return true;
    if(!m)return false;
    m->retain();
    if(m->prepare(kIODirectionOut)!=kIOReturnSuccess){m->release();return false;}
    IOByteCount len=0;
    auto pa=m->getPhysicalSegment(0,&len,kIOMemoryMapperNone);
    pdx4::Entry tag{};
    bool safe=pa && len && !pdx4::lookup(pa,tag);
    if(tag.comp)static_cast<IOMemoryDescriptor*>(tag.comp)->release();
    m->complete(kIODirectionOut);m->release();
    return safe;
}
extern "C" unsigned pdx4_mode(){return unsigned(__atomic_load_n(&pdx4_ubwc_mode,__ATOMIC_ACQUIRE));}
extern "C" bool pdx4_tagging(){return __atomic_load_n(&pdx4::tagging,__ATOMIC_ACQUIRE);}
// Only DPU4 can show a compressed buffer, whatever the operator chose. While
// some are alive such a frame is admitted, and brings plain stage 2 back.
extern "C" unsigned pdx4_expected(){
    const unsigned e=__atomic_load_n(&pdx4::expected,__ATOMIC_ACQUIRE);
    return e?e:__atomic_load_n(&pdx4::liveTags,__ATOMIC_ACQUIRE) && !__atomic_load_n(&pdx4::hardOff,__ATOMIC_ACQUIRE)?2:0;
}
extern "C" bool pdx4_write_busy(uint64_t pa){return pdx4::eng.hw.busy.isBusy(pa);}
// Count only. Refusing a submission drops a whole command buffer and leaves
// last frame's pixels in the drawable; C49 never refuses one either.
extern "C" void pdx4_write_note(uint64_t pa){
    const unsigned s=pdx4::eng.hw.busy.writeState(pa);
    if(s)__atomic_add_fetch(&pdx4::wrote[s-1],1u,__ATOMIC_RELAXED);
}
extern "C" bool pdx4_anchor(uint64_t pa){
    if(pa)for(auto &k:pdx4::anchors)if(__atomic_load_n(&k,__ATOMIC_ACQUIRE)==pa)return true;
    return false;
}
extern "C" bool pdx4_note(uint64_t pa,void *owner,void *comp,unsigned bytes,unsigned off,unsigned pitch,unsigned flag){
    using namespace pdx4;
    // The driver samples the mode every 1.5 s. A buffer it still compresses
    // after a downgrade must be known, or it would be scanned as linear.
    if(!__atomic_load_n(&tagging,__ATOMIC_ACQUIRE) || !__atomic_load_n(&tagLock,__ATOMIC_ACQUIRE))return false;
    Entry e{pa,comp,{true,off,pitch,flag,bytes},owner},old{};
    // link_scanout_address frees its temporary 1-page BO immediately.
    // Keep an independent wire until the companion (not the BO) goes away.
    if(owner){
        auto *a=static_cast<IOMemoryDescriptor*>(owner);
        a->retain();
        if(comp && a->prepare(kIODirectionOut)!=kIOReturnSuccess){a->release();return false;}
    }
    if(comp)static_cast<IOMemoryDescriptor*>(comp)->retain();
    IOLockLock(tagLock);
    bool ok=tags.put(e,old);
    if(ok){
        __atomic_store_n(&hadTags,1u,__ATOMIC_RELEASE);
        if(!old.pa)__atomic_add_fetch(&liveTags,1u,__ATOMIC_RELEASE);
    }
    if(!ok)__atomic_add_fetch(&tagReject,1u,__ATOMIC_RELAXED);
    IOLockUnlock(tagLock);
    drop(ok?old:e);return ok;
}
extern "C" bool native_adreno_note_ubwc_surface(uint64_t pa,unsigned n,unsigned o,unsigned p,unsigned f){
    return pdx4_note(pa,nullptr,nullptr,n,o,p,f);
}
extern "C" bool native_adreno_note_ubwc_companion(uint64_t pa,void *c,unsigned n,unsigned o,unsigned p,unsigned f){
    return c && pdx4_note(pa,nullptr,c,n,o,p,f);
}
extern "C" void pdx4_forget(void *d){pdx4::erase(d,0);}
extern "C" void native_adreno_clear_ubwc_by_anchor(uint64_t pa){if(pa)pdx4::erase(nullptr,pa);}
extern "C" void native_adreno_clear_ubwc_surface(uint64_t pa){pdx4::erase(nullptr,pa);}
extern "C" bool native_dpu_query_ubwc_surface(uint64_t pa,unsigned *n,unsigned *o,unsigned *p,unsigned *f){
    pdx4::Entry r{};if(!pdx4::lookup(pa,r))return false;
    if(n)*n=r.u.totalBytes;
    if(o)*o=r.u.pixelOffset;
    if(p)*p=r.u.pixelPitch;
    if(f)*f=r.u.flagPitch;
    if(r.comp)static_cast<IOMemoryDescriptor*>(r.comp)->release();
    return true;
}
namespace pdx4 {
static void init(){
    if(!eng.hw.started){eng.start({vr,vw,pdx4_barrier});eng.stage=pdx4_stage();eng.keep=keepPicture;
        eng.hw.ubwcReady=decoderReady(eng.hw);backend.bind(eng,[]()->uint64_t{return nowUs();});}
}
static bool locked(){
    if(!tagLock){auto *p=IOLockAlloc();__atomic_store_n(&tagLock,p,__ATOMIC_RELEASE);}
    return tagLock;
}
static bool transition(unsigned target){
    if(!locked() || live.pendingAsync || !restoreLive() || !visualGeometry(visualGop,visualGopStride))return false;
    init();
    auto &s=eng;
    s.hw.ubwcReady=decoderReady(s.hw);backend.bind(s,[]()->uint64_t{return nowUs();});
    if(!nativeDpuBackendHasV2(&backend.ops) || s.quarantined ||
       (target && (!s.route() || s.reg(flush) || (s.reg(0x14)&underrunBits))) ||
       (target>=3 && !s.hw.ubwcReady) || !pdx4_properties(target))return false;
    s.stage=target;s.fault=false;armedAt=nowUs();
    if(target>=3)__atomic_store_n(&tagging,true,__ATOMIC_RELEASE);
    publish();return true;
}
// Between two running stages only admission changes. Never leave the glass.
static bool retarget(unsigned target){
    auto &s=eng;
    s.hw.ubwcReady=decoderReady(s.hw);
    if(!locked() || !target || s.drain || s.quarantined || !s.route() ||
       (target>=3 && !s.hw.ubwcReady) || !pdx4_properties(target))return false;
    if(target>=3)__atomic_store_n(&tagging,true,__ATOMIC_RELEASE);
    s.stage=target;publish();return true;
}
#if PDX_DPU4_DEFAULT_UBWC
// First entry. Only once R127 has proven the GPU fence, CB5 and both VIG pipes.
static unsigned enter(bool go){
    if(eng.stage || eng.quarantined || eng.dirty || eng.drain || requestedStop || !powered() || !visualDisplayReady() ||
       live.failed || live.disabled || live.latches<enterFrames ||
       __atomic_load_n(&brightnessRequest,__ATOMIC_ACQUIRE) || nowUs()<retryAt)return 0;
    if(!go)return 1;
    want=2;steady=0;
    if(transition(2)){++retries;plainRun=0;setClimb(climbLinear);return 1;}
    want=0;backoff();return 0;
}
// A frame has just reached the glass. Only admission changes, never the glass.
static void ascend(){
    if(climb!=climbLinear || eng.stage!=2 || want!=2 || tries || deferOff || requestedStop || ++steady<steadyFrames)return;
    steady=0;
    if(retarget(4)){want=4;setClimb(climbDone);}
    else if(++decoderMiss>=maxDecoderMiss)setClimb(climbDone); // linear for good
}
// The compositor retags and frees buffers on its own threads, also while the
// frame that shows them waits for the GPU. A plan made before that is out of
// date, which is no display fault: plan once more with the tags of this moment.
static bool replan(PdxFrame &f){
    if(replanRun>=3){replanRun=0;return false;}
    ++replanRun;++replans;
    for(unsigned i=0;i<f.count;++i){
        f.layers[i].ubwc={};f.layers[i].surface.anchorPa=0;f.wm[i]=f.epoch[i]=0;
    }
    return pdx4_check_plan(&f);
}
#endif
static unsigned rearm(bool must,bool go){
#if PDX_DPU4_DEFAULT_UBWC
    if(entering())return enter(go);
#endif
    const bool wanted=want && tries<maxTries;
    if(eng.stage || eng.quarantined || !(wanted || (must && pdx4_expected())))return 0;
    if(eng.dirty || eng.drain || requestedStop || !powered() || !visualDisplayReady() ||
       __atomic_load_n(&brightnessRequest,__ATOMIC_ACQUIRE) || nowUs()<(must?urgentAt:retryAt))return must?2:0;
    if(!go)return 1;
    if(transition(wanted?want:2)){
        ++retries;plainRun=0;
        if(!want)deferOff=true;
        return 1;
    }
    backoff();return must?2:0;
}
static bool service(bool stop,bool releaseSlots=false){
    if(!eng.hw.started){
        if(eng.fault && published)faulted();
        return true;
    }
    if(eng.dirty && !r125_cb5_healthy()){eng.fail(6);eng.quarantined=true;}
    if(stop)backend.ops.stop(&backend);
    const unsigned was=eng.hw.latches;
    const bool ok=backend.ops.pollLatched(&backend,nullptr);
    if(eng.hw.latches!=was)shots[1]=shots[0];
    if(!eng.dirty)shots[1]={};
    if(eng.fault && published)faulted();
    if(eng.fault)requestedStop=false;
    if(!ok){if(timer)timer->setTimeoutUS(500);return false;}
    if(!eng.dirty && (stop || eng.fault)){
        if(releaseSlots || !powered())for(unsigned i=0;i<maxSlots;i++)if(slotMask&(1u<<i)){
            if(!pdx4_remove(i)){eng.fail(6);if(published)faulted();return false;}
            __atomic_store_n(&anchors[i],0ull,__ATOMIC_RELEASE);slotMask&=~(1u<<i);
        }
    }
    return true;
}
// One clock per reason. A dark panel, a slow GPU and a stuck latch are three
// different things; only the last one is a display fault after 50 ms. Two
// looks at the same reason are needed, so a starved CPU alone cannot time out.
enum {waitPanel=1,waitHardware,waitGpu,waitStop,waitImport};
static int hold(PdxFrame &f,unsigned why){
    const uint64_t now=nowUs();
    if(!f.born)f.born=now;
    if(f.why!=why){f.why=why;f.start=now;return 0;}
    const uint64_t limit=why==waitGpu?2000000:why==waitHardware?50000:500000;
    if(now-f.start<limit && now-f.born<4000000)return 0;
    ++eng.timeouts;eng.fail(why==waitPanel?9:why==waitGpu?10:5);return -1;
}
static int flip(PdxFrame &f){
    if(f.gop)gopPixels=static_cast<volatile uint32_t*>(f.gop);
    if(f.sent){
        if(!service(false))return 0;
        if(eng.fault)return -1;
        if(tries && nowUs()-armedAt>=10000000){tries=0;publish();}
        plainRun=shots[1].plain?plainRun+1:0;
        // Drawables rotate: one plain frame does not mean the next one is.
        if(deferOff && !requestedStop && plainRun>=60){
            deferOff=false;want=switchTarget=0;requestedStop=true;service(true);
        }
#if PDX_DPU4_DEFAULT_UBWC
        ascend();
#endif
        return 1;
    }
#if PDX_DPU4_DEFAULT_UBWC
    if(blanking)steady=0; // count again after the panel was dark
#endif
    blanking=false;
    if(!powered() || !visualDisplayReady() || __atomic_load_n(&brightnessRequest,__ATOMIC_ACQUIRE))
        return hold(f,waitPanel); // No new programming while resume / refresh / BL owns the panel.
    if(!eng.hw.started){
        if(!activeRoute() || !visualGeometry(visualGop,visualGopStride))return hold(f,waitHardware);
        init();
    }
    if(requestedStop || eng.drain)return hold(f,waitStop);
    if(!eng.stage)return -2;
    if(!(eng.dirty?eng.route():activeRoute())){eng.fail(4);return -1;}
    if(!service(false) || !eng.stage || live.pendingAsync || (!eng.dirty && !restoreLive()))return hold(f,waitHardware);
    if(eng.reg(flush))return hold(f,waitHardware);
    if(!eng.dirty && (!visualGeometry(visualGop,visualGopStride) ||
       !nativeDpuBackendHasV2(&backend.ops) || !eng.route() || (eng.reg(0x14)&underrunBits)))return -1;
    if(!pdx119_cb5_start(visualGop,bytes126) || !r125_cb5_healthy()){eng.fail(6);return -1;}
    // Three disjoint sets fit even if all four surfaces change every TE.
    // On a constrained root, keep the exact same bounded eight-slot path.
    const unsigned capacity=pdx4_capacity();
    if((capacity!=baseSlots && capacity!=maxSlots) ||
       (slotMask && capacity!=eng.capacity)){eng.fail(6);return -1;}
    eng.capacity=capacity;
    backend.ops.internalSlotMask=eng.allowedSlots();
    unsigned mask=0,shared=0,compressed=0;
    Key keys[4]{};
    IOMemoryDescriptor *back[4]{};
    for(unsigned i=0;i<f.count;i++){
        auto &l=f.layers[i];auto *m=f.memory[i];
        m->retain();
        if(m->prepare(kIODirectionOut)!=kIOReturnSuccess){m->release();++mapMiss;return -1;}
        IOByteCount length=0;
        const uint64_t pa=m->getPhysicalSegment(0,&length,kIOMemoryMapperNone);
        Entry tag{};bool tagged=pa && lookup(pa,tag);
        const bool consistent=(!l.surface.anchorPa || pa==l.surface.anchorPa) &&
            tagged==l.ubwc.active && (!tagged || (!l.video.enabled() &&
            tag.u.pixelOffset==l.ubwc.pixelOffset && tag.u.pixelPitch==l.ubwc.pixelPitch &&
            tag.u.flagPitch==l.ubwc.flagPitch && tag.u.totalBytes==l.ubwc.totalBytes));
        auto *desc=tag.comp?static_cast<IOMemoryDescriptor*>(tag.comp):m;
        const auto &g=l.geom;
        l.ubwc=tagged?tag.u:Layout{};compressed+=tagged;
        const uint64_t need=tagged?tag.u.totalBytes:l.video.enabled()?l.video.bytes:uint64_t(l.stride)*(g.sy+g.sh);
#if PDX_DPU4_DEFAULT_UBWC
        if(!consistent){
            m->complete(kIODirectionOut);m->release();
            if(tag.comp)desc->release();
            if(replan(f))return 0;
            ++mapMiss;return -1;
        }
#endif
        unsigned slot=0;
        const bool legal=consistent && pa && length>=4096 && need && need<=slotBytes &&
            (!tagged || validLayout(tag.u,uint64_t(g.sx)+g.sw,uint64_t(g.sy)+g.sh));
        l.iova=0;
        if(legal){
            const auto size=unsigned((need+4095)&~4095ull);
            const unsigned busy=eng.occupied();
            // Preserve both the anchor and the exact prepared descriptor.
            // Reusing unchanged layers costs no new CB5 slot or TLB shootdown.
            for(;slot<capacity;slot++){
                if(!(busy&~mask&(1u<<slot)) || __atomic_load_n(&anchors[slot],__ATOMIC_ACQUIRE)!=pa)continue;
                l.iova=pdx4_existing(slot,desc,size,&l.surface.first);
                if(l.iova){shared|=1u<<slot;break;}
            }
            if(!l.iova){
                slot=0;
                while(slot<capacity && ((busy|mask)&(1u<<slot)))++slot;
                if(slot<capacity){
                    slotMask|=1u<<slot;
                    __atomic_store_n(&anchors[slot],0ull,__ATOMIC_RELEASE);
                    l.iova=pdx4_install(slot,desc,size,&l.surface.first);
                }
            }
        }
        m->complete(kIODirectionOut);m->release();
        if(tag.comp)desc->release(); // installed CB5 slot owns its own retain + prepare
        if(slot==capacity){++eng.slotWaits;return hold(f,waitHardware);}
        if(!l.iova){++mapMiss;return -1;}
        back[i]=desc;
        l.surface.anchorPa=pa;l.surface.iova=l.iova;l.surface.pages=unsigned((need+4095)/4096);
        keys[i]=l.surface;mask|=1u<<slot;slotMask|=mask;
        __atomic_store_n(&anchors[slot],pa,__ATOMIC_RELEASE);
    }
    // Compressed buffers outlive a downgrade, so the decoder matters per frame.
    if((compressed || eng.stage>=3) && !decoderReady(eng.hw)){eng.fail(8);return -1;}
    backend.ops.reserveScanout(&backend,keys,f.count);
    for(unsigned i=0;i<f.count;i++){
        const auto &l=f.layers[i];unsigned reason=0;
        const uint64_t bytes=l.ubwc.active?l.ubwc.totalBytes:l.video.enabled()?l.video.bytes:uint64_t(l.stride)*(l.geom.sh+l.geom.sy);
        if(!r127_gpu_ready(back[i],bytes,&f.wm[i],&f.epoch[i],&reason)){
            // 1 fence pending, 2 surface unknown to the GPU although all earlier work
            // is done, 3 GPU fault, 4 lock busy. C49 gives reason 2 25 ms and then
            // copies the surface as it is; show it as it is.
            // Camera and decoder pictures are finished before they are queued and most
            // never pass through the GPU: waiting for it would only delay each frame.
            if(reason==2 && l.video.enabled())continue;
            if(reason==2 && f.why==waitImport && nowUs()-f.start>=25000){++foreign;continue;}
            ++fenceMiss;eng.hw.busy.setPreparing(nullptr,0);
            if(reason==3)return -1;
            if(reason==4 && (f.why==waitGpu || f.why==waitImport))return 0;
            return hold(f,reason==2?waitImport:waitGpu);
        }
    }
    backend.reserved=mask;backend.shared=shared;
    if(!backend.ops.presentWithBackground(&backend,f.layers,f.count,f.bg,false,nullptr)){
        ++badFormat;eng.hw.busy.setPreparing(nullptr,0);return -1;
    }
    const auto &g=f.layers[0].geom;
    shots[0]={back[0],f.layers[0].stride,f.count==1 && !compressed && !f.layers[0].video.enabled() && !g.sx && !g.sy && !g.dx && !g.dy &&
        g.sw==1096 && g.sh==2560 && g.dw==1096 && g.dh==2560 && f.layers[0].stride>=visualGopStride};
#if PDX_DPU4_DEFAULT_UBWC
    replanRun=0;
#endif
    f.sent=true;if(timer)timer->setTimeoutUS(500);return 0;
}
}
extern "C" int pdx4_flip(PdxFrame *frame){
    if(!workloop || !frame || frame->count>4)return -1;
    struct Call {PdxFrame *f;int rc;} c{frame,0};
    workloop->runAction([](OSObject*,void *a,void*,void*,void*)->IOReturn{
        auto &v=*static_cast<Call*>(a);v.rc=pdx4::flip(*v.f);
        if(v.rc==-2)v.rc=-1;     // off already: nothing failed
        else if(v.rc<0){
            pdx4::eng.fail(5);
            if(!pdx4::service(true)){v.f->sent=true;v.rc=0;}
        }
        return kIOReturnSuccess;
    },IOService::getPlatform(),&c);
    return c.rc;
}
extern "C" unsigned pdx4_rearm(bool must,bool go){
#if PDX_DPU4_DEFAULT_UBWC
    if(!workloop || pdx4_stage() || !(pdx4_expected() || pdx4::entering()))return 0;
#else
    if(!workloop || pdx4_stage() || !pdx4_expected())return 0;
#endif
    struct Call {bool must,go;unsigned rc;} c{must,go,0};
    workloop->runAction([](OSObject*,void *a,void*,void*,void*)->IOReturn{
        auto &v=*static_cast<Call*>(a);v.rc=pdx4::rearm(v.must,v.go);return kIOReturnSuccess;
    },IOService::getPlatform(),&c);
    return c.rc;
}
extern "C" void pdx4_gop_gone(){
    if(workloop)workloop->runAction([](OSObject*,void*,void*,void*,void*)->IOReturn{
        pdx4::gopPixels=nullptr;return kIOReturnSuccess;
    },IOService::getPlatform(),nullptr);
}
extern "C" unsigned pdx4_control(unsigned target,char *buf,unsigned cap){
    if(!workloop || !buf || !cap)return 0;
    struct Cmd{unsigned target;char *out;unsigned size,n;} cmd{target,buf,cap,0};
    workloop->runAction([](OSObject*,void *a,void*,void*,void*)->IOReturn{
        using namespace pdx4;
        auto &c=*static_cast<Cmd*>(a);auto &s=eng;auto &h=s.hw;
        bool ok=c.target==99;
        if(!ok && !requestedStop && step(pdx4_stage()?pdx4_stage():want,c.target) && powered() && visualDisplayReady() &&
           (s.dirty?s.route():activeRoute()) && !live.pendingAsync && !d69_producer_enter(&display)){
            const unsigned old=want;
#if PDX_DPU4_DEFAULT_UBWC
            const unsigned oldClimb=climb; // the operator's choice ends the default one
            setClimb(climbDone);
#endif
            want=c.target;tries=0;retryAt=urgentAt=0;deferOff=false;plainRun=0;
            if(want)__atomic_store_n(&hardOff,false,__ATOMIC_RELEASE);
            if(s.dirty && c.target)ok=retarget(c.target);
            else if(s.dirty && s.stage && (!shots[1].plain || liveTags)){
                // R127 and the boot frame buffer cannot show this picture.
                // Stop making more of them and leave after 60 plain frames in a row.
                ok=deferOff=retarget(s.stage>2?2:s.stage);
            }else if(s.dirty){
                switchTarget=0;requestedStop=true;
                service(true);
                ok=requestedStop;
            }else if(!s.drain && !s.hw.pendingFlushMask){
                // A live R127 frame first has to reach the boot frame buffer;
                // the next kick does that and then enters.
                if(live.addr==visualGop)ok=transition(c.target);
                else{s.stage=0;ok=true;}
            }
            if(!ok)want=old;
#if PDX_DPU4_DEFAULT_UBWC
            if(!ok)setClimb(oldClimb);else packedFaults=0;
#endif
            publish();
            d69_producer_leave(&display);
        }
        Decoder d{0,0,0,0,15};
        if(powered() && visualDisplayReady()){
            if(!h.started && activeRoute())init();
            if(h.started)d=readDecoder(h);
        }
        auto statMap=[](unsigned i){return __atomic_load_n(r127Stats+i,__ATOMIC_RELAXED);};
        int n=snprintf(c.out,c.size,"%s DPU4 abi=%u layers=%u ubwc=%u pending=%x last=%x pipes=%x shown=%x armed=%x te=%u flips=%u restores=%u fault=%u reason=%u errors=%u timeouts=%u teTimeout=%u underrun=%u irq=%x data=%u meta=%u map=%u fence=%u invalid=%u tags=%u ready=%u blocked=%u switching=%u latched=%u/%u/%u/%u ubwcFrames=%u ubwcPipes=%x scaledPipes=%u prior=%x slots=%u slotWaits=%u stage=%u want=%u auto=%u/%u defer=%u writes=%u/%u/%u addr=%u/%u gop=%u/%u/%uus foreign=%u video=%u/%x/%u rej=%u/%u/%x/%x/%x colorTagDefaultBadFull=%u/%u/%u/%u skip=%u/%u/%x/%x/%u mapHitEvictSpillFailLive=%u/%u/%u/%u/%u ubwcReg=ver:%08x,st:%08x,c2:%08x,pm:%08x,bad=0x%x\n",
            ok?"OK":"ERR",pdx4_stage()?2u:1u,pdx4_stage()>=2?4u:1u,pdx4_mode(),h.pendingFlushMask,s.lastMask,h.usedPipeMask,s.shown,s.armed,s.teCount,h.latches,s.restores,unsigned(s.fault),s.lastError,s.errors,s.timeouts,s.teTimeouts,s.underruns,s.lastStatus,h.ubwcDataErrors,h.ubwcMetaErrors,mapMiss,fenceMiss,badFormat,__atomic_load_n(&tagReject,__ATOMIC_RELAXED),unsigned(!d.bad),unsigned(s.drain||s.quarantined),unsigned(requestedStop),s.layers[0],s.layers[1],s.layers[2],s.layers[3],h.ubwcFlips,h.ubwcPipeMask,h.scaledFlips,s.prior,s.capacity,s.slotWaits,s.stage,want,retries,tries,unsigned(deferOff),__atomic_load_n(&wrote[0],__ATOMIC_RELAXED),__atomic_load_n(&wrote[1],__ATOMIC_RELAXED),__atomic_load_n(&wrote[2],__ATOMIC_RELAXED),s.addrWaits,s.addrMiss,gopCopies,gopBlack,keepUs,foreign,pdx4_video[0],pdx4_video[1],pdx4_video[2],pdx4_video[3],pdx4_video[4],pdx4_video[5],pdx4_video[6],pdx4_video[7],__atomic_load_n(&pdx4_color[0],__ATOMIC_RELAXED),__atomic_load_n(&pdx4_color[1],__ATOMIC_RELAXED),__atomic_load_n(&pdx4_color[2],__ATOMIC_RELAXED),__atomic_load_n(&pdx4_color[3],__ATOMIC_RELAXED),pdx4_skip[0],pdx4_skip[1],pdx4_skip[2],pdx4_skip[3],pdx4_skip[4],statMap(0),statMap(1),statMap(2),statMap(3),statMap(4),d.ver,d.st,d.c2,d.pm,d.bad);
#if PDX_DPU4_DEFAULT_UBWC
        if(n>1 && unsigned(n)<c.size){ // replaces the newline
            const int m=snprintf(c.out+n-1,c.size-unsigned(n)+1," default=1 climb=%u steady=%u decoderMiss=%u packedFaults=%u replans=%u\n",climb,steady,decoderMiss,packedFaults,replans);
            if(m>0)n+=m-1;
        }
#endif
        if(n>0)c.n=unsigned(n)<c.size?unsigned(n):c.size-1;
        return kIOReturnSuccess;
    },IOService::getPlatform(),&cmd);
    return cmd.n;
}
