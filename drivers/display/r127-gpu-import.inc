#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/thread_call.h>
// Called under the published GPU lock. Tracks per-surface manifest producer/retire fences.
// nm-r10: every fence below is published with atomics so the display side can answer "has this exact
// surface retired past the fence that wrote it" without taking g.lock (nm-r9a Candidate 1 semantics:
// a matched, already retired surface is released directly and never reaches reject_gpu).
struct R127Import {
    NativeAdrenoVm *vm;
    NativeAdrenoMemory *memory;
    uint64_t vmHandle;
    unsigned references;
    uint32_t producerFence;
    uint32_t retiredFence;
    uint32_t normalFence;
    uint64_t bytes;
};
static R127Import r127Imports[64];
/* The last confirmed (descriptor -> slot) match, written only under g.lock, read lock-free by the fast
 * path below. `producer` is a global job fence, so a reused slot can never present the same pair, and
 * `epoch` invalidates the entry the moment any map or unmap touches the table: a descriptor address
 * that came back from the allocator can never be mistaken for the surface it used to be. */
static struct {IOMemoryDescriptor *descriptor;uint64_t bytes;int slot;uint32_t producer;uint32_t epoch;} r127Fast{nullptr,0,-1,0,0};
static struct {IOMemoryDescriptor *descriptor;uint64_t bytes;int slot;uint32_t epoch;} r127Pending{nullptr,0,-1,0};
static uint32_t r127SlotEpoch=1;
static void r127RememberProducer(IOMemoryDescriptor *descriptor,uint64_t bytes,int index,uint32_t producer) {
    __atomic_store_n(&r127Fast.bytes,bytes,__ATOMIC_RELAXED);
    __atomic_store_n(&r127Fast.slot,index,__ATOMIC_RELAXED);
    __atomic_store_n(&r127Fast.producer,producer,__ATOMIC_RELAXED);
    __atomic_store_n(&r127Fast.epoch,r127SlotEpoch,__ATOMIC_RELAXED);
    __atomic_store_n(&r127Fast.descriptor,descriptor,__ATOMIC_RELEASE);
}
/* nm-r10: asynchronous retire wake. The GPU publishes the fence above and asks the display side to
 * re-run its owner retry timer; the trampoline only queues work on the display workloop, so nothing
 * re-enters it while g.lock is held. */
extern "C" void (*r127_display_wake)(void) = nullptr;
static thread_call_t r127WakeCall=nullptr;
static void r127WakeCallout(thread_call_param_t,thread_call_param_t) {
    void (*wake)(void)=__atomic_load_n(&r127_display_wake,__ATOMIC_ACQUIRE);
    if(wake)wake();
}
static void r127WakeDisplay() {
    if(!__atomic_load_n(&r127_display_wake,__ATOMIC_ACQUIRE))return;
    if(!r127WakeCall)r127WakeCall=thread_call_allocate(&r127WakeCallout,nullptr);
    if(r127WakeCall)(void)thread_call_enter(r127WakeCall);
}
/* Monotonic publish of a 32-bit fence. Fences only move forward, so a max keeps a late writer from
 * lowering a newer value. */
static void r127Publish(uint32_t *field,uint32_t fence) {
    uint32_t old=__atomic_load_n(field,__ATOMIC_RELAXED);
    while((int32_t)(fence-old)>0) {
        if(__atomic_compare_exchange_n(field,&old,fence,false,__ATOMIC_RELEASE,__ATOMIC_RELAXED))return;
    }
}
static bool r127Candidate(NativeAdrenoMemory *memory,unsigned permissions,unsigned writeback) {
    // CB5 is a separate non-coherent master reading DRAM. Accept any writable imported BO
    // mapped uncached in the GPU SMMU (writeback == 0), whether k5 (ImportWritten, cleaned by
    // acquireImportedScoped) or k6 (ImportUncached).
    return memory && memory->imported() && !memory->readOnly() &&
           (permissions & ArmSmmu4KWrite) && !writeback;
}
// The published GPU lock serializes reservation through commit. Live entries
// never move: only the permanent 64 slots can be indexed by the lockless reader.
struct R127Extra { R127Import value; R127Extra *next; };
static R127Extra *r127Extra;
static uint64_t r127Idle[64],r127Clock;
extern "C" {unsigned r127Stats[5];} // hit, idle eviction, spill, allocation failure, live
static void r127Count(unsigned i,int delta=1){
    __atomic_fetch_add(&r127Stats[i],unsigned(delta),__ATOMIC_RELAXED);
}
struct R127Range {
    struct It {
        int i;R127Extra *node;
        bool operator!=(int)const{return i<64 || node;}
        R127Import &operator*()const{return i<64?r127Imports[i]:node->value;}
        void operator++(){if(i<64){if(++i==64)node=r127Extra;}else node=node->next;}
    };
    It begin()const{return {0,nullptr};}
    int end()const{return 0;}
};
static constexpr R127Range r127All{};
struct R127Reservation {
    int slot=-1;
    R127Extra *extra=nullptr;
    ~R127Reservation(){if(extra)IOFree(extra,sizeof(*extra));}
    bool reserve(NativeAdrenoMemory *m,unsigned permissions,unsigned wb){
        if(!r127Candidate(m,permissions,wb))return true;
        for(int i=0;i<64;++i)if(!r127Imports[i].vm && (slot<0 || r127Idle[i]<r127Idle[slot]))slot=i;
        if(slot>=0)return true;
        extra=static_cast<R127Extra*>(IOMallocZero(sizeof(*extra)));
        if(!extra)r127Count(3);
        return extra!=nullptr;
    }
};
static void r127NoteMap(NativeAdrenoVm *vm,NativeAdrenoMemory *memory,uint64_t h,R127Reservation &r){
    if(r.slot<0 && !r.extra)return;
    R127Import *target;
    if(r.extra){
        target=&r.extra->value;r.extra->next=r127Extra;r127Extra=r.extra;r.extra=nullptr;
        r127Count(2);
    }else{
        if(r127Idle[r.slot])r127Count(1);
        target=&r127Imports[r.slot];
    }
    __atomic_add_fetch(&r127SlotEpoch,1u,__ATOMIC_ACQ_REL);
    target->vm=vm;target->memory=memory;target->vmHandle=h;target->references=1;
    target->bytes=memory->bytes();target->normalFence=0;
    __atomic_store_n(&target->producerFence,0u,__ATOMIC_RELEASE);
    __atomic_store_n(&target->retiredFence,0u,__ATOMIC_RELEASE);
    r127Count(4);
}
static void r127ForgetMap(NativeAdrenoVm *vm,NativeAdrenoMemory *m,uint64_t h,unsigned,unsigned){
    for(int i=0;i<64;++i){
        auto &a=r127Imports[i];
        if(a.vm!=vm || a.vmHandle!=h || a.memory!=m)continue;
        __atomic_add_fetch(&r127SlotEpoch,1u,__ATOMIC_ACQ_REL);
        a.vm=nullptr;a.memory=nullptr;a.references=0;r127Idle[i]=++r127Clock;r127Count(4,-1);return;
    }
    for(auto **p=&r127Extra;*p;p=&(*p)->next){
        auto *e=*p;auto &a=e->value;
        if(a.vm!=vm || a.vmHandle!=h || a.memory!=m)continue;
        *p=e->next;IOFree(e,sizeof(*e));r127Count(4,-1);return;
    }
}
extern "C" void r127NoteManifestSubmit(NativeAdrenoVm *vm,const NativeAdrenoSubmitManifest *manifest,uint32_t fence) {
    if(!vm || !manifest || !manifest->complete || !fence)return;
    for(uint32_t ei=0;ei<manifest->count;++ei) {
        if(!(manifest->entries[ei].access & 2u))continue;
        const uint64_t h=manifest->entries[ei].vm_handle;
        for(auto &slot:r127All) {
            if(slot.vm==vm && slot.vmHandle==h) r127Publish(&slot.producerFence,fence);
        }
    }
}
extern "C" void r127NoteManifestRetire(NativeAdrenoVm *vm,const NativeAdrenoSubmitManifest *manifest,uint32_t fence) {
    if(!vm || !manifest || !manifest->complete || !fence)return;
    for(uint32_t ei=0;ei<manifest->count;++ei) {
        if(!(manifest->entries[ei].access & 2u))continue;
        const uint64_t h=manifest->entries[ei].vm_handle;
        for(auto &slot:r127All) {
            if(slot.vm==vm && slot.vmHandle==h) r127Publish(&slot.retiredFence,fence);
        }
    }
    // nm-r10: the surface is retired; let the display owner retry timer look again immediately instead
    // of waiting for its next 100 us tick. Never re-enters the display workloop from here.
    r127WakeDisplay();
}
extern "C" void r127NoteNormalRetire(NativeAdrenoVm *vm,uint32_t fence) {
    for(auto &slot:r127All)if(slot.vm==vm)r127Publish(&slot.normalFence,fence);
}
extern "C" bool r127ImportVisible(NativeAdrenoVm *vm,IOMemoryDescriptor *descriptor,uint64_t bytes,uint32_t requiredFence,bool *surfacePending) {
    if(surfacePending)*surfacePending=false;
    if(!descriptor || !bytes || bytes>descriptor->getLength())return false;
    const int cachedSlot=__atomic_load_n(&r127Pending.slot,__ATOMIC_RELAXED);
    if(__atomic_load_n(&r127Pending.descriptor,__ATOMIC_ACQUIRE)==descriptor &&
       __atomic_load_n(&r127Pending.bytes,__ATOMIC_RELAXED)==bytes &&
       __atomic_load_n(&r127Pending.epoch,__ATOMIC_RELAXED)==__atomic_load_n(&r127SlotEpoch,__ATOMIC_RELAXED) &&
       cachedSlot>=0 && cachedSlot<64 && r127Imports[cachedSlot].vm==vm && r127Imports[cachedSlot].memory) {
        auto &slot=r127Imports[cachedSlot];r127Count(0);
        const uint32_t producer=__atomic_load_n(&slot.producerFence,__ATOMIC_ACQUIRE);
        const uint32_t retired=__atomic_load_n(&slot.retiredFence,__ATOMIC_ACQUIRE);
        if(producer && retired && int32_t(retired-producer)>=0) {
            r127RememberProducer(descriptor,bytes,cachedSlot,producer);
            return true;
        }
        if(!producer) {
            const uint32_t normal=__atomic_load_n(&slot.normalFence,__ATOMIC_ACQUIRE);
            if(normal && int32_t(normal-requiredFence)>=0) {
                // A normal retire proves only this watermark. The next frame must check its own.
                __atomic_store_n(&r127Fast.descriptor,nullptr,__ATOMIC_RELEASE);
                return true;
            }
        }
        if(surfacePending)*surfacePending=true;
        return false;
    }
    for(auto &slot:r127All) {
        if(slot.vm!=vm || !slot.memory || slot.memory->bytes()<bytes)continue;
        const auto *spans=slot.memory->spans();
        uint64_t offset=0;
        for(size_t i=0;i<slot.memory->spanCount() && offset<bytes;++i) {
            const auto &span=spans[i];
            if(span.offset!=offset)break;
            const uint64_t end=span.offset+span.bytes;
            while(offset<end && offset<bytes) {
                IOByteCount length=0;
                const addr64_t physical=descriptor->getPhysicalSegment(offset,&length,kIOMemoryMapperNone);
                if(!length || !physical || physical!=span.physical+(offset-span.offset))break;
                uint64_t step=end-offset;
                if(step>length)step=length;
                if(step>bytes-offset)step=bytes-offset;
                offset+=step;
            }
            if(offset<end && offset<bytes)break;
        }
        if(offset!=bytes)continue;
        // Physical spans matched this exact IOSurface!
        r127Count(0);
        int index=-1;
        for(int i=0;i<64;++i)if(&slot==&r127Imports[i]){index=i;break;}
        __atomic_store_n(&r127Pending.bytes,bytes,__ATOMIC_RELAXED);
        __atomic_store_n(&r127Pending.slot,index,__ATOMIC_RELAXED);
        __atomic_store_n(&r127Pending.epoch,r127SlotEpoch,__ATOMIC_RELAXED);
        __atomic_store_n(&r127Pending.descriptor,descriptor,__ATOMIC_RELEASE);
        if(slot.producerFence) {
            const uint32_t producer=__atomic_load_n(&slot.producerFence,__ATOMIC_ACQUIRE);
            if(slot.retiredFence && int32_t(__atomic_load_n(&slot.retiredFence,__ATOMIC_ACQUIRE)-producer)>=0) {
                // Remember the confirmed match so the next frame on this surface skips the lock.
                r127RememberProducer(descriptor,bytes,index,producer);
                return true;
            }
            if(surfacePending)*surfacePending=true;
            return false;
        }
        if(slot.normalFence && int32_t(__atomic_load_n(&slot.normalFence,__ATOMIC_ACQUIRE)-requiredFence)>=0) {
            __atomic_store_n(&r127Fast.descriptor,nullptr,__ATOMIC_RELEASE);
            return true;
        }
        if(surfacePending)*surfacePending=true;
        return false;
    }
    return false;
}
/* nm-r10 lock-free fast path: no g.lock, no descriptor walk, no VM-wide queue drain. Returns true only
 * for the exact descriptor/byte-length pair whose slot already retired the fence that wrote it. */
extern "C" bool r127ImportRetiredFast(IOMemoryDescriptor *descriptor,uint64_t bytes) {
    if(!descriptor || !bytes)return false;
    const auto startEpoch=__atomic_load_n(&r127SlotEpoch,__ATOMIC_ACQUIRE);
    if(__atomic_load_n(&r127Fast.descriptor,__ATOMIC_ACQUIRE)!=descriptor)return false;
    if(__atomic_load_n(&r127Fast.bytes,__ATOMIC_RELAXED)!=bytes)return false;
    if(__atomic_load_n(&r127Fast.epoch,__ATOMIC_RELAXED)!=__atomic_load_n(&r127SlotEpoch,__ATOMIC_RELAXED))return false;
    const int index=__atomic_load_n(&r127Fast.slot,__ATOMIC_RELAXED);
    const uint32_t producer=__atomic_load_n(&r127Fast.producer,__ATOMIC_RELAXED);
    if(index<0 || index>=64 || !producer)return false;
    if(__atomic_load_n(&r127Imports[index].producerFence,__ATOMIC_ACQUIRE)!=producer)return false;
    const uint32_t retired=__atomic_load_n(&r127Imports[index].retiredFence,__ATOMIC_ACQUIRE);
    return retired && int32_t(retired-producer)>=0 && startEpoch==__atomic_load_n(&r127SlotEpoch,__ATOMIC_ACQUIRE);
}
