// Same v7 observer transaction as PdxFpF1Probe.cpp:261-302. No channel writes.
// Runs once after inittodr, before user tasks. Different APID from GPIO9.
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <kern/clock.h>
#include <sys/errno.h>
#include <sys/sysctl.h>
#include "Clock.h"
#ifndef PDX_RTC_APPLY
#define PDX_RTC_APPLY 0
#endif
#ifndef PDX_RTC_UTC_OFFSET
#define PDX_RTC_UTC_OFFSET 0LL
#endif
extern "C" void armdt_platform_clock_register(int (*)(uint64_t *),void (*)(uint64_t));
namespace {
using namespace pdxrtc;
static char rtcReport[256]="pending";
struct Window {
    IOMemoryMap *map=nullptr;
    volatile uint32_t *p=nullptr;
    bool open(uint64_t addr, unsigned size) {
        IODeviceMemory *m=IODeviceMemory::withRange(addr,size);
        if (!m) return false;
        map=m->map(kIOMapAnywhere|kIOMapInhibitCache);
        m->release();
        if (!map) return false;
        p=reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
        return p!=nullptr;
    }
    ~Window(){ if(map) map->release(); }
};
struct Observer {
    Window core,obs;
    uint32_t apid=1024;
    Result init(){
        if (!core.open(0x0c400000,0x3000) || !obs.open(0x0c440000,0x80000)) return Map;
        if ((core.p[0]>>28)!=7) return Channel;
        unsigned n=core.p[1]&0x7ffU;
        if (!n || n>1024) return Channel;
        for (unsigned i=0;i<n;++i)
            if (((core.p[0x800+i]>>8)&0xfff)==0x061) {
                if (apid!=1024) return Channel;
                apid=i;
            }
        return apid<n ? Applied : Channel;
    }
    bool get(unsigned reg,unsigned bytes,uint32_t &v){
        if (apid>=1024 || !((reg==0x46 && bytes==1)||(reg==0x48 && bytes==4))) return false;
        volatile uint32_t *ch=obs.p+8*apid;
        ch[0]=(1U<<27)|(reg<<4)|(bytes-1);
        __asm__ volatile("dsb sy" ::: "memory");
        for(unsigned i=0;i<100000;++i){
            unsigned st=ch[2];
            if(st&14) return false;
            if(st&1){ v=ch[6]; return true; }
        }
        return false;
    }
};
// Keep only the observer mapping for subsequent platform reads. Serialize the
// observer command/data pair and never publish a write callback.
static volatile uint32_t *channel;
static unsigned channelId;
static unsigned busy;
static int platformRead(uint64_t *seconds){
    if(!seconds || __atomic_exchange_n(&busy,1u,__ATOMIC_ACQUIRE)) return -1;
    Observer port;
    port.obs.p=channel;
    port.apid=channelId;
    Sample sample={};
    bool good=pdxrtc::read(port,sample)==Applied &&
              resolve(sample,0,PDX_RTC_UTC_OFFSET)==Applied;
    if(good) *seconds=sample.utc;
    __atomic_store_n(&busy,0u,__ATOMIC_RELEASE);
    return good ? 0 : -1;
}
}
// Boot sample plus one fresh observer read, so the counter can be seen advancing.
static int rtcStatus SYSCTL_HANDLER_ARGS {
#pragma unused(oidp,arg1,arg2)
    if(req->newptr) return EPERM;
    Sample now={};
    Result r=Disabled;
    if(channel && !__atomic_exchange_n(&busy,1u,__ATOMIC_ACQUIRE)){
        Observer port;
        port.obs.p=channel;
        port.apid=channelId;
        r=pdxrtc::read(port,now);
        __atomic_store_n(&busy,0u,__ATOMIC_RELEASE);
    }
    char text[320];
    snprintf(text,sizeof(text),"%s now_rc=%u now_s=%u",rtcReport,(unsigned)r,now.raw);
    return SYSCTL_OUT(req,text,strlen(text)+1);
}
SYSCTL_PROC(_kern,OID_AUTO,pdx_rtc,CTLTYPE_STRING|CTLFLAG_RD|CTLFLAG_LOCKED,
            nullptr,0,rtcStatus,"A","PDX PMK8550 boot UTC sample and live counter");
extern "C" void pdx_rtc_boot(void) {
    static_assert(sizeof(clock_sec_t)>=4,"unsigned RTC seconds");
    Observer port;
    Sample s={};
    Result r=port.init();
    if(r==Applied) r=pdxrtc::read(port,s);
    unsigned valid=r==Applied;
    clock_sec_t wall=0;
    clock_usec_t us=0;
    clock_get_calendar_microtime(&wall,&us);
    unsigned long long before=wall;
    if(r==Applied) r=resolve(s,before,PDX_RTC_UTC_OFFSET);
    if(valid){
        channelId=port.apid;
        channel=port.obs.p;
        port.obs.map=nullptr; // lifetime pinned for rtcStatus and platformRead
    }
    if(PDX_RTC_APPLY && (r==Applied || r==Ahead))
        armdt_platform_clock_register(platformRead,nullptr);
    if(PDX_RTC_APPLY && r==Applied){
        clock_set_calendar_microtime((clock_sec_t)s.utc,0);
        clock_get_calendar_microtime(&wall,&us);
        if(wall<s.utc || wall-s.utc>1) r=Verify;
    }
    snprintf(rtcReport,sizeof(rtcReport),
        "rc=%u apid=%u tries=%u raw_s=%u delta_2024_s=%lld valid=%u apply=%u offset=%lld utc=%llu before=%llu after=%llu writes=0",
        (unsigned)r,port.apid,s.attempts,s.raw,(long long)s.raw-1704067200LL,valid,unsigned(PDX_RTC_APPLY),(long long)PDX_RTC_UTC_OFFSET,
        (unsigned long long)s.utc,before,(unsigned long long)wall);
}
