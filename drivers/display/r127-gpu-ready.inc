extern "C" uint32_t r122_gpu_epoch();
extern "C" void r127_gpu_history(uint32_t out[5]);
/* NM-DAILY-G G3: after one recovered GPU hang or fault the direct flip used to stay off until reboot.
 * Pure logic, host-tested; callers hold g.lock. The flip is allowed while the error history equals the accepted
 * one. A change closes it until every restart since then succeeded and 120 further jobs completed with no new
 * change; that history then becomes the accepted one. At most 8 times per boot. */
struct R127History {uint64_t server;uint32_t hangs,faults,guilty,discarded,epoch,resetOk,completed;};
struct R127Rearm {
    static constexpr uint32_t kClean=120,kGrants=8;
    R127History base,seen;
    bool waiting;
    uint32_t grants,changes;
    static bool same(const R127History &a,const R127History &b) {
        return a.server==b.server && a.hangs==b.hangs && a.faults==b.faults && a.guilty==b.guilty &&
               a.discarded==b.discarded && a.epoch==b.epoch;
    }
    bool allow(const R127History &now) {
        // A new compositor VM starts with its own clean counters; only the global ones carry over.
        if(now.server!=base.server && !now.hangs && !now.faults) {base.server=now.server;base.hangs=base.faults=0;}
        if(same(now,base)) {waiting=false;return true;}
        if(!waiting || !same(now,seen)) {seen=now;waiting=true;++changes;return false;}
        if(grants>=kGrants) return false;
        if(now.epoch-base.epoch!=now.resetOk-base.resetOk || now.completed-seen.completed<kClean) return false;
        base=now;waiting=false;++grants;return true;
    }
};
/* [0] accepted again, [1] waiting, [2] changes seen, [3] clean jobs so far; inject (USB "HEAL gpu") fakes one guilty job each. */
extern "C" {volatile uint32_t native_r127_rearm[4],native_r127_rearm_inject;}
static R127Rearm r127Rearm;
static bool r127HistoryAllowed() {   // under g.lock
    uint32_t h[5];r127_gpu_history(h);
    const R127History now={(uint64_t)(uintptr_t)g.r127Server,uint32_t(g.r127Server->hangs()),uint32_t(g.r127Server->faults()),
        h[1]+native_r127_rearm_inject,h[2],h[3],h[4],h[0]};
    const bool ok=r127Rearm.allow(now);
    native_r127_rearm[0]=r127Rearm.grants;native_r127_rearm[1]=r127Rearm.waiting;native_r127_rearm[2]=r127Rearm.changes;
    native_r127_rearm[3]=r127Rearm.waiting?now.completed-r127Rearm.seen.completed:0;
    return ok;
}
extern "C" bool r127ImportVisible(NativeAdrenoVm *,IOMemoryDescriptor *,uint64_t,uint32_t,bool *);
/* One gate evaluation under the published lock. nm-r9d split this out of r127_gpu_ready so the caller
 * can re-evaluate a surface that is still pending without paying a workloop round trip. */
static bool r127GpuReadyOnce(IOMemoryDescriptor *memory,uint64_t scanBytes,uint32_t *watermark,uint32_t *epoch,unsigned *reason) {
    if(reason)*reason=0;
    if(!memory || !scanBytes || !watermark || !epoch || !reason || !g.published || !g.lock){
        if(reason)*reason=3;
        return false;
    }
    if(!IOLockTryLock(g.lock)){*reason=4;return false;}
    bool ready=false;
    if(!g.submit || !g.r127Server || g.r127Server->poisoned() || g.r127Server->unusable() ||
       !r127HistoryAllowed()){
        *reason=3;
    }else{
        uint32_t submitted=0,retired=0;
        if(!g.submit->fenceProgress(&submitted,&retired,nullptr) || !submitted){
            *reason=1;
        }else{
            if(!*watermark){*watermark=submitted;*epoch=r122_gpu_epoch();}
            const bool epochMatches=*epoch==r122_gpu_epoch();
            const bool retiredNormally=g.submit->retireCompleted()==kIOReturnSuccess &&
                g.submit->fenceProgress(&submitted,&retired,nullptr);
            if(!epochMatches || !retiredNormally || !r127HistoryAllowed()){
                *reason=3;
            }else{
                bool surfacePending=false;
                if(r127ImportVisible(g.r127Server,memory,scanBytes,*watermark,&surfacePending)){
                    __asm__ volatile("dsb sy" ::: "memory");
                    ready=true;
                }else if(surfacePending || int32_t(retired-*watermark)<0){
                    *reason=1;
                }else{
                    *reason=2;
                }
            }
        }
    }
    IOLockUnlock(g.lock);
    return ready;
}
extern "C" bool r127ImportRetiredFast(IOMemoryDescriptor *,uint64_t);
/* nm-r10: one evaluation per call. nm-r9d Candidate 2 re-evaluated a still-pending surface up to four
 * times inside r127_display_flip, 15 us apart; measured on the r9d C2 image that doubled the gate
 * evaluations per frame (8.75 -> 11.15) and cost 2,285 us of gate and 2,728 us of fence per frame while
 * the surface retired exactly one timer tick later anyway. The inline retry is gone; the two things that
 * actually helped stay: the lock-free release of an already retired surface, and the display-side retry
 * (ownerRetryTimer at 100 us, woken directly by r127NoteManifestRetire). The 25 ms deadline and every
 * other rule of the gate are untouched. */
extern "C" bool r127_gpu_ready(IOMemoryDescriptor *memory,uint64_t scanBytes,uint32_t *watermark,uint32_t *epoch,unsigned *reason) {
    if(reason)*reason=0;
    // No g.lock, no descriptor walk: this exact surface already retired the fence that wrote it.
    if(r127ImportRetiredFast(memory,scanBytes))return true;
    unsigned why=0;
    const bool ready=r127GpuReadyOnce(memory,scanBytes,watermark,epoch,&why);
    if(reason)*reason=why;
    return ready;
}
