#include <IOKit/IOLib.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include "../QcomGlink.h"
#include "Router.h"
#include <sys/sysctl.h>
#ifndef PDX_SNS_MODE
#define PDX_SNS_MODE 0
#endif
namespace pdx { namespace see {
static constexpr AxisMap orientations[4]={
    {{0,1,2},{false,false,false}}, {{1,0,2},{true,false,false}},
    {{0,1,2},{true,true,false}}, {{1,0,2},{false,true,false}}
};
static Router route;
static Queue<16,Intent> rx;
static uint8_t store[4*Intent];
static QcomGlinkChannel *channel;
static uint32_t epoch,lost,expired,port;
static void (*signalTx)();
static Publish hid;
static Snapshot published;
static IOLock *snapshotLock;
static uint64_t timeMS() {
    uint64_t ns;
    absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
    return ns/1000000;
}
static void change(void *,QcomGlinkChannel *,int up) {
    uint32_t old=__atomic_load_n(&epoch,__ATOMIC_RELAXED);
    if((old&1)!=(unsigned)(up!=0)) __atomic_store_n(&epoch,old+1,__ATOMIC_RELEASE);
}
static void input(void *,QcomGlinkChannel *,const uint8_t *p,uint32_t n) {
    uint32_t e=__atomic_load_n(&epoch,__ATOMIC_RELAXED);
    if(!(e&1) || !rx.push(e,p,n)) __atomic_fetch_add(&lost,1u,__ATOMIC_RELAXED);
}
// Runs after battery and GPR. One bounded attempt, no loops, no DSP reset.
void drain(QcomGlink *g) {
    if(!channel) return;
    auto m=route.tx.front();
    if(!m) return;
    int rc=QcomGlinkNotOpen;
    if(m->epoch==__atomic_load_n(&epoch,__ATOMIC_RELAXED) && timeMS()<m->deadline &&
       (rd32(m->bytes+4)==2 || rd32(m->bytes+28)==__atomic_load_n(&port,__ATOMIC_ACQUIRE))) {
        // Leave at least 2 KiB for existing ADSP traffic even after our frame.
        if(qcom_glink_tx_avail(&g->tx)<2048+16+m->size) return;
        rc=qcom_glink_send(g,channel,m->bytes,m->size);
    }
    if(rc==QcomGlinkAgain) return;
    if(rc!=QcomGlinkOk) __atomic_fetch_add(&expired,1u,__ATOMIC_RELAXED);
    route.tx.pop();
}
static void worker(void *,wait_result_t) {
    uint64_t next=0;
    for(;;) {
        route.now=timeMS();
        route.publish=__atomic_load_n(&hid,__ATOMIC_ACQUIRE);
        uint32_t e=__atomic_load_n(&epoch,__ATOMIC_ACQUIRE);
        if(e!=route.diag.epoch) route.link(e);
        for(unsigned i=0;i<16;i++) {
            auto m=rx.front();
            if(!m) break;
            if(m->epoch!=e && (int32_t)(m->epoch-e)>0) break;
            if(m->epoch==e && e==__atomic_load_n(&epoch,__ATOMIC_ACQUIRE))
                route.receive(m->bytes,m->size);
            rx.pop();
        }
        __atomic_store_n(&port,route.diag.server,__ATOMIC_RELEASE);
        bool waiting=route.tx.pending();
        if(e==__atomic_load_n(&epoch,__ATOMIC_ACQUIRE)) route.step();
        if(route.tx.pending() && (!waiting || route.now>=next)) {
            next=route.now+100;
            signalTx();
        }
        IOLockLock(snapshotLock);
        published=route.diag;
        published.rxLost=__atomic_load_n(&lost,__ATOMIC_RELAXED);
        published.txLost+=__atomic_load_n(&expired,__ATOMIC_RELAXED);
        IOLockUnlock(snapshotLock);
        IOSleep((e&1) && route.diag.mode>=2 ? 10 : 200);
    }
}
void startEndpoint(QcomGlink *g,void (*notify)()) {
    unsigned mode=PDX_SNS_MODE;
    PE_parse_boot_argn("pdx-sns",&mode,sizeof(mode));
    if(!mode || mode>3) return;
    unsigned hz=50,mask=15;
    PE_parse_boot_argn("pdx-sns-hz",&hz,sizeof(hz));
    PE_parse_boot_argn("pdx-sns-mask",&mask,sizeof(mask));
    if(!hz || hz>100 || mask>15) return;
    unsigned accel=0,gyro=0;
    PE_parse_boot_argn("pdx-sns-acc",&accel,sizeof(accel));
    PE_parse_boot_argn("pdx-sns-gyr",&gyro,sizeof(gyro));
    if(accel>3 || gyro>3) return;
    route.axes[0]=orientations[accel]; route.axes[1]=orientations[gyro];
    route.diag.mode=mode; route.hz=hz; route.mask=mask;
    unsigned freeSlots=0;
    for(const auto &c:g->channel) if(!c.used) ++freeSlots;
    if(!freeSlots) return;
    IOLock *lock=IOLockAlloc();
    if(!lock) return;
    signalTx=notify;
    __atomic_store_n(&snapshotLock,lock,__ATOMIC_RELEASE);
    thread_t t=THREAD_NULL;
    if(kernel_thread_start(worker,nullptr,&t)!=KERN_SUCCESS) {
        IOLockLock(lock);
        published.mode=mode;
        published.invalid=1;
        IOLockUnlock(lock);
        return;
    }
    thread_deallocate(t);
    const QcomGlinkClient client={change,input};
    channel=qcom_glink_channel(g,"IPCRTR",Intent,4,store,&client,nullptr,1);
    if(channel) channel->strict_fragments=1;
}
}} // namespace pdx::see
extern "C" void pdx_see_register(pdx::see::Publish fn) {
    __atomic_store_n(&pdx::see::hid,fn,__ATOMIC_RELEASE);
}
SYSCTL_DECL(_kern);
static int pdx_see_read SYSCTL_HANDLER_ARGS {
    using namespace pdx::see;
    Snapshot v{};
    IOLock *lock=__atomic_load_n(&snapshotLock,__ATOMIC_ACQUIRE);
    if(lock) { IOLockLock(lock); v=published; IOLockUnlock(lock); }
    return SYSCTL_OUT(req,&v,sizeof(v));
}
SYSCTL_PROC(_kern,OID_AUTO,pdx_see,CTLTYPE_OPAQUE|CTLFLAG_RD|CTLFLAG_LOCKED,
            0,0,pdx_see_read,"S,pdx_see","PDX234 SEE v1");
