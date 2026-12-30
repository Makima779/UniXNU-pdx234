// SPDX-License-Identifier: BSD-2-Clause-Patent
// OS contract adapted from UniXNU-sheng6c42e105 AppleARMBacklight.cpp; transport
// is Sony dual DSI, never GENI/KTZ. Physical completion requires matching 0x52
// responses from both hosts. No backlight-control is published on a failed read.
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOTimerEventSource.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSSymbol.h>
#include <pexpert/pexpert.h>
#include "SonyOledBacklight.h"
#include "SonyOledPolicy.h"
#include "PdxAutoSleepCore.h"
extern "C" void pdx_idle_wake(void);
extern "C" void pdx_vpu_on_display_sleep(void) __attribute__((weak_import));
extern "C" void pdx_vpu_on_display_wake(void) __attribute__((weak_import));

#if !__has_feature(ptrauth_calls) || !__has_feature(ptrauth_signed_block_descriptors)
#error Sony OLED native wrapper requires D27 native PAC and signed Block descriptors
#endif

namespace {
SonyDsi gDsi;
volatile uint32_t gBinding;
volatile uint64_t gRequest;
const OSMetaClass *gAppleClass;
volatile bool gAppleIdentity;
uint64_t nowUs() {
    uint64_t ns=0; absolutetime_to_nanoseconds(mach_absolute_time(),&ns); return ns/1000;
}
void bump(unsigned i) { __atomic_fetch_add(&native_sony_oled_stats[i],1,__ATOMIC_RELAXED); }
uint32_t levelForDbv(uint16_t dbv) {
    uint32_t low=0,high=SONY_OLED_MAX_LEVEL;
    while(low<high) {
        const uint32_t mid=low+(high-low)/2;
        if(sony_oled_sdr_dbv(mid)<dbv)low=mid+1;else high=mid;
    }
    return low;
}
void snapshot() {
    native_sony_oled_stats[3]=gDsi.observed[0]; native_sony_oled_stats[4]=gDsi.observed[1];
    native_sony_oled_stats[5]=(int32_t)gDsi.failures;
    native_sony_oled_stats[6]=(int32_t)gDsi.interrupt[0]; native_sony_oled_stats[7]=(int32_t)gDsi.interrupt[1];
    native_sony_oled_stats[8]=gDsi.last_error; native_sony_oled_stats[9]=(int32_t)gDsi.timeouts;
    native_sony_oled_stats[10]=(int32_t)gDsi.completed; native_sony_oled_stats[11]=gDsi.poisoned;
    native_sony_oled_stats[12]=(int32_t)gDsi.errors[0]; native_sony_oled_stats[13]=(int32_t)gDsi.errors[1];
}
}

extern "C" { volatile int32_t native_sony_oled_request[6]; extern volatile uint32_t native_sony_dsi_diag[8]; }
// NM-DAILY-G B1: [0] values put off after 3 resends or 100 ms of a busy host, [1] values dropped after 8 of those.
extern "C" { volatile uint32_t native_sony_oled_defer[2]; void sony_dsi_allow_clear(void); }

// NM-R35: after a cold boot CoreBrightness drives the panel through two keys at
// once ("brightness" and "brightness-nits", two different curves, <16 ms apart),
// so the panel DBV alternates and the first slider drag flickers. After a display
// sleep/wake only "brightness" remains. While "brightness" was seen within 500 ms,
// "brightness-nits" is accepted but not applied; a nits request that arrives first
// is delayed 30 ms (see setProperties). USB "BLPOL 0" disables both.
// src: [0] policy [1] requests [2] nits [3] brightness [4] dropped nits.
extern "C" { volatile uint32_t native_sony_oled_src[5]; volatile uint32_t native_sony_oled_policy=1; }
extern "C" { volatile uint32_t native_pdx_autolock_en = 1; extern volatile uint32_t native_legacy_display_sleeping __attribute__((weak_import)); }
// timeline: {t_us, kind<<24|key<<8|admit, a, b}
// kind 1 request (a=goal<<16|fade_ms, b=raw value), 2 panel write start, 3 panel write verified (a=level, b=DBV),
// 4 write lost and recovered (a=level, b=host0 interrupt)
extern "C" { volatile uint32_t native_sony_oled_trace[1024][4]; volatile uint32_t native_sony_oled_trace_n; }
namespace {
void blTrace(uint32_t info,uint32_t a,uint32_t b) {
    const uint32_t n=__atomic_fetch_add(&native_sony_oled_trace_n,1,__ATOMIC_RELAXED);
    volatile uint32_t *const e=native_sony_oled_trace[n&1023];
    e[0]=(uint32_t)nowUs(); e[1]=info; e[2]=a; e[3]=b;
}
volatile uint64_t gBrightnessKeyAt;
bool keyAdmit(unsigned key,uint32_t goal,uint32_t ms,uint32_t raw) {
    const uint64_t now=nowUs();
    const uint32_t policy=__atomic_load_n(&native_sony_oled_policy,__ATOMIC_RELAXED);
    bool admit=true;
    if(key==1)__atomic_store_n(&gBrightnessKeyAt,now,__ATOMIC_RELAXED);
    else {
        const uint64_t at=__atomic_load_n(&gBrightnessKeyAt,__ATOMIC_RELAXED);
        admit=!(policy && at && now<at+500000);
    }
    native_sony_oled_src[0]=policy;
    __atomic_fetch_add(&native_sony_oled_src[1],1,__ATOMIC_RELAXED);
    __atomic_fetch_add(&native_sony_oled_src[2+key],1,__ATOMIC_RELAXED);
    if(!admit)__atomic_fetch_add(&native_sony_oled_src[4],1,__ATOMIC_RELAXED);
    blTrace(1u<<24 | key<<8 | (admit?1u:0u), goal<<16|(ms&0xffff), raw);
    return admit;
}
}
namespace { IOTimerEventSource *volatile gRequestTimer; volatile uint32_t gLastNonZeroLevel = 0; volatile uint32_t gSleptOnce = 0; volatile uint32_t gSleepRequested = 0; }

extern "C" int native_sony_oled_set_level(uint32_t level) {
    IOTimerEventSource *timer = __atomic_load_n(&gRequestTimer, __ATOMIC_ACQUIRE);
    if (!timer || native_sony_oled_stats[0] < 3) return -1;
    if (level > SONY_OLED_MAX_LEVEL) level = SONY_OLED_MAX_LEVEL;
    if (level > 0) {
        __atomic_store_n(&gLastNonZeroLevel, level, __ATOMIC_RELEASE);
        __atomic_store_n(&gSleepRequested, 0u, __ATOMIC_RELEASE);
    }
    bump(1);
    native_sony_oled_request[0] = (int32_t)level;
    native_sony_oled_request[1] = 0;
    __atomic_store_n(&gRequest, UINT64_C(1) << 63 | (uint64_t)level << 16, __ATOMIC_RELEASE);
    timer->setTimeoutUS(1);
    return 0;
}

extern "C" void native_sony_oled_on_display_sleep(void) {
    if (&pdx_vpu_on_display_sleep) pdx_vpu_on_display_sleep();
    __atomic_store_n(&gSleptOnce, 1u, __ATOMIC_RELEASE);
    const uint32_t en = __atomic_load_n(&native_pdx_autolock_en, __ATOMIC_ACQUIRE);
    if (!pdx_bl_should_sleep_off(en, native_sony_oled_stats[0])) return;
    IOTimerEventSource *timer = __atomic_load_n(&gRequestTimer, __ATOMIC_ACQUIRE);
    if (!timer) return;
    __atomic_store_n(&gSleepRequested, 1u, __ATOMIC_RELEASE);
    __atomic_fetch_add(&native_sony_oled_request[4], 1, __ATOMIC_RELAXED);
    bump(1);
    native_sony_oled_request[0] = 0;
    native_sony_oled_request[1] = 0;
    blTrace(6u << 24, 0u, 0u);
    __atomic_store_n(&gRequest, UINT64_C(1) << 63, __ATOMIC_RELEASE);
    timer->setTimeoutUS(1);
}

extern "C" void native_sony_oled_on_display_wake(void) {
    if (&pdx_vpu_on_display_wake) pdx_vpu_on_display_wake();
    pdx_idle_wake();
    __atomic_store_n(&gSleptOnce, 1u, __ATOMIC_RELEASE);
    const uint32_t wasSleep = __atomic_exchange_n(&gSleepRequested, 0u, __ATOMIC_ACQ_REL);
    uint32_t restore = 0;
    if (!pdx_bl_decide_wake_restore(
            native_sony_oled_stats[0], native_sony_oled_stats[2], wasSleep,
            __atomic_load_n(&gLastNonZeroLevel, __ATOMIC_ACQUIRE),
            levelForDbv(1597), SONY_OLED_MAX_LEVEL, &restore)) {
        return;
    }
    __atomic_fetch_add(&native_sony_oled_request[3], 1, __ATOMIC_RELAXED);
    (void)native_sony_oled_set_level(restore);
}

extern "C" int native_sony_oled_bind_transport(const SonyDsiIo *io,const SonyDsiQualification *qualification) {
    uint32_t expected=0;
    if(!__atomic_compare_exchange_n(&gBinding,&expected,1u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return SonyDsiBusy;
    const int result=sony_dsi_init(&gDsi,io,qualification);
    __atomic_store_n(&gBinding,result?0u:2u,__ATOMIC_RELEASE);
    return result;
}

class SonyOledBacklight : public IOService {
    OSDeclareDefaultStructors(SonyOledBacklight)
    IOWorkLoop *loop=nullptr;
    IOTimerEventSource *request=nullptr,*fade=nullptr,*tick=nullptr;
    uint32_t level=0,target=0,from=0,to=0,period=0,sending=0;
    uint64_t fadeAt=0,acquireUntil=0;
    uint32_t addedTimers=0;
    bool published=false,pending=false,initial=true,sleptPublished=false;
    uint32_t failed=0,retries=0,stalls=0;

    // The value is not on the panel yet. Losing it can leave a dark panel after a wake, so try again every
    // 250 ms, 8 times. A new request takes over at once.
    void defer() {
        sony_dsi_allow_clear();
        if(stalls>=8) {stalls=0; pending=false; native_sony_oled_defer[1]=native_sony_oled_defer[1]+1; return;}
        ++stalls; pending=true; native_sony_oled_defer[0]=native_sony_oled_defer[0]+1;
        acquireUntil=nowUs()+350000; tick->setTimeoutMS(250);
    }

    void fault(int result) {
        __atomic_store_n(&failed,1u,__ATOMIC_RELEASE); snapshot(); native_sony_oled_stats[8]=result; native_sony_oled_stats[0]=-4;
        tick->cancelTimeout(); fade->cancelTimeout(); request->cancelTimeout();
        setProperty("SonyTransportReady",false);
        removeProperty("backlight-control");
        setProperty("SonyTransportError",(uint64_t)(uint32_t)result,32);
        IOLog("sony-oled: service stopped error=%d poisoned=%u completed=%u; no further physical updates\n",
              result,gDsi.poisoned,gDsi.completed);
    }
    bool publishParameters(uint32_t currentLevel) {
        OSDictionary *brightness=OSDictionary::withCapacity(3),*milli=OSDictionary::withCapacity(3);
        OSDictionary *parameters=OSDictionary::withCapacity(2);
        const struct {const char *key; uint32_t level; uint32_t milli;} values[]={
            {"min",0,SONY_OLED_NOMINAL_MIN*1000},{"max",SONY_OLED_MAX_LEVEL,SONY_OLED_NOMINAL_MAX*1000},
            {"value",currentLevel,(uint32_t)((uint64_t)currentLevel*SONY_OLED_NOMINAL_MAX*1000/SONY_OLED_MAX_LEVEL)}};
        bool ok=brightness&&milli&&parameters;
        for(const auto &value:values) {
            OSNumber *a=OSNumber::withNumber(value.level,32),*b=OSNumber::withNumber(value.milli,32);
            if(!a || !b)ok=false;
            if(ok)ok=brightness->setObject(value.key,a)&&milli->setObject(value.key,b);
            OSSafeReleaseNULL(a); OSSafeReleaseNULL(b);
        }
        if(ok)ok=parameters->setObject("brightness",brightness)&&parameters->setObject("BrightnessMilliNits",milli);
        if(ok)ok=setProperty("IODisplayParameters",parameters);
        OSSafeReleaseNULL(brightness); OSSafeReleaseNULL(milli); OSSafeReleaseNULL(parameters);
        return ok;
    }
    bool calibration() {
        // These compatibility coordinates are explicit nominal values. They do
        // not assert measured nits, EDR/HBM capability or an OLED current curve.
        const int32_t table[]={SONY_OLED_NOMINAL_MIN<<16,SONY_OLED_NOMINAL_MID<<16,SONY_OLED_NOMINAL_MAX<<16};
        OSData *marketing=OSData::withBytes(table,sizeof table);
        OSData *max=OSData::withBytes(&table[2],sizeof table[2]);
        OSNumber *min=OSNumber::withNumber(SONY_OLED_NOMINAL_MIN,32),*mid=OSNumber::withNumber(SONY_OLED_NOMINAL_MID,32);
        OSDictionary *parameters=OSDictionary::withCapacity(6);
        bool ok=marketing&&max&&min&&mid&&parameters;
        if(ok)ok=setProperty("backlight-marketing-table",marketing)&&setProperty("LmaxProduct",max)&&
                 setProperty("LminProduct",min)&&setProperty("LmidProduct",mid);
        const char *keys[]={"lMinProduct","lMidProduct","lMaxProduct","lMinPanel","lMidPanel","lMaxPanel"};
        for(unsigned i=0;i<6;++i) {
            OSNumber *number=OSNumber::withNumber((uint32_t)table[i%3],32);
            if(!number)ok=false;
            if(ok)ok=parameters->setObject(keys[i],number);
            OSSafeReleaseNULL(number);
        }
        if(ok)ok=setProperty("backlight-calibration-parameters",parameters);
        OSSafeReleaseNULL(marketing); OSSafeReleaseNULL(max); OSSafeReleaseNULL(min); OSSafeReleaseNULL(mid); OSSafeReleaseNULL(parameters);
        setProperty("SonyLuminanceMeasured",false); setProperty("SonyHBMEnabled",false);
        setProperty("SonyBrightnessScale","nominal CoreBrightness coordinates; not measured nits");
        return ok;
    }
    bool publishFirst() {
        if(gDsi.observed[0]>SONY_OLED_SDR_MAX_DBV)return false;
        level=target=from=to=levelForDbv(gDsi.observed[0]);
        if (level > 0) __atomic_store_n(&gLastNonZeroLevel, level, __ATOMIC_RELEASE);
        if(!calibration() || !publishParameters(level))return false;
        uint32_t control=1; PE_parse_boot_argn("backlight-control",&control,sizeof control);
        if(control==1) {
            const OSSymbol *name=OSSymbol::withCString("AppleARMBacklight");
            gAppleClass=name?OSMetaClass::getMetaClassWithName(name):nullptr;
            OSSafeReleaseNULL(name);
            if(!gAppleClass)return false;
            __atomic_store_n(&gAppleIdentity,true,__ATOMIC_RELEASE);
            // Same scoped grant property as the official service. No sandbox
            // executable, vtable or original Apple object is patched here.
            if(!setProperty("NativeSandboxGrantProcess","backboardd") || !setProperty("backlight-control",true))return false;
        }
        setProperty("SonyTransportReady",true); setProperty("SonyTransport","DCS0x51/write + DCS0x52/dual-host verification");
        __atomic_store_n(&published,true,__ATOMIC_RELEASE); registerService(); native_sony_oled_stats[0]=control==1?4:3;
        return true;
    }
    void kick() {
        if(__atomic_load_n(&failed,__ATOMIC_ACQUIRE) || sony_dsi_busy(&gDsi))return;
        int result;
        if(initial)result=sony_dsi_start_read(&gDsi,nowUs());
        else if(pending) {
            sending=target;
            result=sony_dsi_start_write(&gDsi,sony_oled_sdr_dbv(sending),nowUs());
        } else return;
        // NM-R45: acquire() touched nothing on InheritedState; retry like busy.
        if(result==SonyDsiBusy || (result==SonyDsiInheritedState && !initial)) {
            if(nowUs()>=acquireUntil){
                if(initial){fault(SonyDsiTimeout);return;}
                // Non-fatal busy timeout during rapid fade: keep service alive for next request
                bump(9); defer(); return;
            }
            bump(14); tick->setTimeoutMS(1); return;
        }
        if(result!=SonyDsiPending){fault(result);return;}
        if(!initial)blTrace(2u<<24,sending,sony_oled_sdr_dbv(sending));
        tick->setTimeoutMS(1);
    }
    void service() {
        if(__atomic_load_n(&failed,__ATOMIC_ACQUIRE))return;
        if(!sony_dsi_busy(&gDsi)){kick();return;}
        const int result=sony_dsi_step(&gDsi,nowUs()); snapshot();
        if(result==SonyDsiPending){tick->setTimeoutMS(1);return;}
        if((result==SonyDsiTimeout || result==SonyDsiControllerError) && !initial && !gDsi.poisoned) {
            // NM-R45: transport already restored. Resend up to 3 times, then wait (defer).
            blTrace(4u<<24,sending,native_sony_dsi_diag[4]);
            if(++retries>3){retries=0;defer();return;}
            acquireUntil=nowUs()+100000; kick(); return;
        }
        if(result!=SonyDsiOK){fault(result);return;}
        retries=0; stalls=0;
        if(initial) {
            initial=false;
            if(!publishFirst()){fault(SonyDsiUnqualified);return;}
        } else {
            // The OS-visible current value changes ONLY after the complete
            // write AND matching physical readback, not after enqueue/DMA done.
            level=sending; native_sony_oled_stats[2]=(int32_t)level;
            native_sony_oled_stats[15]=(int32_t)gDsi.requested;
            blTrace(3u<<24,level,gDsi.requested);
            if(!publishParameters(level)){fault(kIOReturnNoMemory);return;}
            pending=target!=sending;
        }
        acquireUntil=nowUs()+100000; kick();
    }
    void applyTarget(uint32_t value) {
        target=value; pending=true; acquireUntil=nowUs()+100000; kick();
    }
    static void tickFired(OSObject *owner,IOTimerEventSource *) { static_cast<SonyOledBacklight *>(owner)->service(); }
    static void fadeFired(OSObject *owner,IOTimerEventSource *sender) {
        auto self=static_cast<SonyOledBacklight *>(owner); if(__atomic_load_n(&self->failed,__ATOMIC_ACQUIRE))return;
        const uint64_t elapsed=(nowUs()-self->fadeAt)/1000;
        const uint32_t value=sony_oled_fade_level(self->from,self->to,elapsed,self->period);
        if(value!=self->target)self->applyTarget(value);
        if(elapsed<self->period)sender->setTimeoutMS(16);
    }
    static void requestFired(OSObject *owner,IOTimerEventSource *) {
        auto self=static_cast<SonyOledBacklight *>(owner); if(__atomic_load_n(&self->failed,__ATOMIC_ACQUIRE))return;
        if(!self->sleptPublished && __atomic_load_n(&gSleptOnce,__ATOMIC_ACQUIRE)) { self->sleptPublished=true; self->setProperty("unixnu-slept",true); }
        const uint64_t request=__atomic_exchange_n(&gRequest,0ull,__ATOMIC_ACQUIRE);
        if(!(request>>63))return;
        self->fade->cancelTimeout(); self->from=self->level;
        self->to=(uint32_t)(request>>16)&0xffff; self->period=(uint32_t)request&0xffff;
        self->fadeAt=nowUs(); __atomic_fetch_add(&native_sony_oled_request[2],1,__ATOMIC_RELAXED);
        if(!self->period || self->to==self->from)self->applyTarget(self->to);else fadeFired(self,self->fade);
    }
    static IOReturn begin(OSObject *owner,void *,void *,void *,void *) {
        auto self=static_cast<SonyOledBacklight *>(owner);
        self->acquireUntil=nowUs()+100000; self->kick(); return kIOReturnSuccess;
    }
public:
    bool start(IOService *provider) override {
        if(!IOService::start(provider))return false;
        loop=IOWorkLoop::workLoop();
        request=IOTimerEventSource::timerEventSource(this,&SonyOledBacklight::requestFired);
        fade=IOTimerEventSource::timerEventSource(this,&SonyOledBacklight::fadeFired);
        tick=IOTimerEventSource::timerEventSource(this,&SonyOledBacklight::tickFired);
        if(!loop || !request || !fade || !tick)return false;
        IOTimerEventSource *timers[]={request,fade,tick};
        for(unsigned i=0;i<3;++i) {
            if(loop->addEventSource(timers[i]))return false;
            addedTimers|=1u<<i;
        }
        __atomic_store_n(&gRequestTimer,request,__ATOMIC_RELEASE);
        native_sony_oled_stats[0]=2; loop->runAction(&SonyOledBacklight::begin,this); return true;
    }
    void free() override {
        IOTimerEventSource *timers[]={request,fade,tick};
        for(unsigned i=0;i<3;++i)if(auto timer=timers[i]) {
            timer->cancelTimeout();if(loop && (addedTimers&(1u<<i)))loop->removeEventSource(timer);timer->release();
        }
        OSSafeReleaseNULL(loop); IOService::free();
    }
    IOReturn setProperties(OSObject *properties) override {
        if(!sleptPublished && __atomic_load_n(&gSleptOnce,__ATOMIC_ACQUIRE)) { sleptPublished=true; setProperty("unixnu-slept",true); }
        auto dictionary=OSDynamicCast(OSDictionary,properties); if(!dictionary)return kIOReturnBadArgument;
        if(__atomic_load_n(&failed,__ATOMIC_ACQUIRE) || !__atomic_load_n(&published,__ATOMIC_ACQUIRE))return kIOReturnNotReady;
        uint32_t goal,ms=0; unsigned key;
        auto nits=OSDynamicCast(OSNumber,dictionary->getObject("brightness-nits"));
        auto brightness=OSDynamicCast(OSNumber,dictionary->getObject("brightness"));
        if(nits){goal=sony_oled_level_for_nits((int32_t)nits->unsigned32BitValue()); key=0;}
        else if(brightness) {
            const int32_t value=(int32_t)brightness->unsigned32BitValue();
            goal=value<0?0:(uint32_t)value>SONY_OLED_MAX_LEVEL?SONY_OLED_MAX_LEVEL:(uint32_t)value;
            if(auto period=OSDynamicCast(OSNumber,dictionary->getObject("FadePeriod")))ms=sony_oled_fade_ms(period->unsigned32BitValue());
            key=1;
        } else return kIOReturnSuccess;
        const uint32_t alEn = __atomic_load_n(&native_pdx_autolock_en, __ATOMIC_ACQUIRE);
        const bool dispSleep = (&native_legacy_display_sleeping &&
            __atomic_load_n(&native_legacy_display_sleeping, __ATOMIC_ACQUIRE) != 0u);
        const uint32_t polEn = __atomic_load_n(&native_sony_oled_policy, __ATOMIC_RELAXED);
        const PdxBacklightDecision dec = pdx_bl_decide_property(alEn, dispSleep, polEn, key, goal, SONY_OLED_MAX_LEVEL);
        if (!dec.apply) {
            if (dec.suppress_sleeping) __atomic_fetch_add(&native_sony_oled_request[5], 1, __ATOMIC_RELAXED);
            blTrace(5u << 24 | key << 8, goal << 16 | (ms & 0xffff), (nits ? nits : brightness)->unsigned32BitValue());
            return kIOReturnSuccess;
        }
        if(!keyAdmit(key,goal,ms,(nits?nits:brightness)->unsigned32BitValue()))return kIOReturnSuccess; // competing curve; accepted, not applied
        if (dec.save_last_nonzero) {
            __atomic_store_n(&gLastNonZeroLevel, goal, __ATOMIC_RELEASE);
            __atomic_store_n(&gSleepRequested, 0u, __ATOMIC_RELEASE);
        }
        bump(1); native_sony_oled_request[0]=(int32_t)goal; native_sony_oled_request[1]=(int32_t)ms;
        __atomic_store_n(&gRequest,UINT64_C(1)<<63 | (uint64_t)goal<<16 | ms,__ATOMIC_RELEASE);
        request->setTimeoutUS(dec.delay_us);
        return kIOReturnSuccess;
    }
};

SonyOledBacklight::MetaClass SonyOledBacklight::gMetaClass;
const OSMetaClass *const SonyOledBacklight::metaClass=&SonyOledBacklight::gMetaClass;
const OSMetaClass *const SonyOledBacklight::superClass=&IOService::gMetaClass;
SonyOledBacklight::SonyOledBacklight(const OSMetaClass *meta):IOService(meta) {}
SonyOledBacklight::~SonyOledBacklight() {}
const OSMetaClass *SonyOledBacklight::getMetaClass() const {
    return __atomic_load_n(&gAppleIdentity,__ATOMIC_ACQUIRE)&&gAppleClass?gAppleClass:&gMetaClass;
}
OSMetaClassConstructorInit(SonyOledBacklight,IOService,)
OSDefineDefaultStructors(SonyOledBacklight,IOService)

extern "C" void native_sony_oled_backlight_start(void) {
    if(__atomic_load_n(&gBinding,__ATOMIC_ACQUIRE)!=2) {
        native_sony_oled_stats[0]=-2; native_sony_oled_stats[8]=SonyDsiUnqualified;
        IOLog("sony-oled: no qualified display-owner DSI handoff; no MMIO or backlight-control publication\n");return;
    }
    auto service=OSTypeAlloc(SonyOledBacklight);
    IOService *provider=IOService::getPlatform();
    bool attached=false;
    if(!service || !service->init() || !(attached=service->attach(provider)) || !service->start(provider)) {
        if(service){if(attached)service->detach(provider);service->release();}
        native_sony_oled_stats[0]=-3; native_sony_oled_stats[8]=kIOReturnNoMemory;return;
    }
    // Permanent native service, as the display-owner callback context is boot-long.
    // Keep its creation reference; failure after start does not drop a live lease.
}
