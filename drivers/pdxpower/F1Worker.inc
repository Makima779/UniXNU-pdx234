// SPDX-License-Identifier: BSD-2-Clause-Patent
// One delayed attempt. Never wait for mount readiness with the sensor lock held.
extern "C" int pdx_f1_mount_ready(void);
extern "C" int pdx_f1_read(unsigned,uint8_t *,unsigned);
extern "C" int pdx_fp_bridge_publish_service(void);
struct F1KernelIO {
    bool ready() const { return pdx_f3_available()==1 && pdx_f1_mount_ready()==1; }
    int read(unsigned image,uint8_t *dst,unsigned n) { return pdx_f1_read(image,dst,n); }
    uint8_t *alloc(unsigned n) { return static_cast<uint8_t *>(IOMallocData(n)); }
    void release(uint8_t *p,unsigned n) { IOFreeData(p,n); }
    void wipe(uint8_t *p,unsigned n) { f15SecureZero(p,n); }
    int submit(const uint8_t *ta,const uint8_t *handle) {
        if(!IOLockTryLock(gFpLock)) return F1Busy;
        int rc=locked(ta,handle);
        IOLockUnlock(gFpLock);
        if(rc!=F1Ok) return rc;
        // No FP lock during OSMetaClass registration. Block manual mutation
        // across this gap without holding a lock across service callbacks.
        int pub=pdx_fp_bridge_publish_service();
        IOLockLock(gFpLock);
        __atomic_store_n(&gFpBridgePublishPending,0U,__ATOMIC_RELEASE);
        if(pub && gF2) (void)gF2->disarm(true);
        f1Publishing=false;
        IOLockUnlock(gFpLock);
        return pub?F1Error:F1Ok;
    }
    int locked(const uint8_t *ta,const uint8_t *handle) {
        static_assert(kGkHandleBytes==F1HandleBytes,"F1 metadata ABI");
        if(!ready()) return F1Wait;
#if PDX_DEV_DIAG
        const bool touch=gF175Touch.armed;
#else
        const bool touch=false; // the F175 diagnostic session is not compiled in
#endif
        if(!f1Gate.permit(gTaBytes||gTaShaOk||touch||
           (gF2 && (gF2->initialized||gF2->hasGkHandle||gF2->vfs.stats().fileCount)) ||
           __atomic_load_n(&gFpBridgePublishPending,__ATOMIC_ACQUIRE))) return F1Busy;
        F15DmaBuf &slot=gPreallocSlots[kSlotTaStage];
        if(!slot.prepared || !slot.va || !slot.pa ||
           slot.allocBytes<kTaStagePayloadOff+kStockEgisapBytes) return F1Error;
        F2Session *s=fpEnsureF2Session();
        if(!s) return F1Error;
        memset(slot.va,0,slot.allocBytes);
        memcpy(slot.va+kTaStagePayloadOff,ta,kStockEgisapBytes);
        cacheCleanInvToPoc(slot.va,slot.allocBytes);
        gTaBytes=kStockEgisapBytes;
        gTaShaOk=true;
        // F2 validates DMA, transfers ownership and restores F3 under gFpLock.
        // No enrollment or verify command is issued by the worker.
        char ignored[32]={};
        F2ParsedCmd cmd={};
        cmd.sub=F2SubCmd::Init;
        (void)fpHandleF2(cmd,ignored,sizeof(ignored));
        if(!s->initialized || !ready() ||
           !__atomic_load_n(&gFpBridgePublishPending,__ATOMIC_ACQUIRE) ||
           (s->hasGkHandle && memcmp(s->gkHandle,handle,kGkHandleBytes)) ||
           s->setGkHandle(handle,kGkHandleBytes)) {
            __atomic_store_n(&gFpBridgePublishPending,0U,__ATOMIC_RELEASE);
            if(s->initialized) (void)s->disarm(true);
            if(gTaBytes) fpTaFreeLocked();
            return F1Error;
        }
        f1Publishing=true;
        return F1Ok;
    }
};
static void f1Worker(void *,wait_result_t) {
    F1KernelIO io;
    // Stay clear of early ADSP/RPMh/mount startup (15 s autostart); poll only while F3 persist mode is active.
    IOSleep(25000);
    for(unsigned i=0;i<60 && pdx_f3_available()==1 && !io.ready();++i) IOSleep(2000);
    f1Gate.set(f1load::run(io,f1Gate,kStockEgisapSha256));
    (void)thread_terminate(current_thread());
}
static void f1Schedule() {
    if(!f1Gate.start()) return;
    thread_t thread=nullptr;
    if(kernel_thread_start(f1Worker,nullptr,&thread)==KERN_SUCCESS) thread_deallocate(thread);
    else f1Gate.set(F1Error);
}
