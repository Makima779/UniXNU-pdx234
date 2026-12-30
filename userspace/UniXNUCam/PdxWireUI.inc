// A Darwin notification only wakes us. Accept a fresh, one-shot kernel timestamp
// published on the live camera service. Do not open the service from Camera.
#include <IOKit/IOKitLib.h>
#include <mach/mach_time.h>
static __weak id wireView;
static long long wireMode=-1;
static void wireTap(CFNotificationCenterRef,void *,CFStringRef,const void *,CFDictionaryRef){
    dispatch_async(dispatch_get_main_queue(), ^{
        static uint64_t consumed;
        io_service_t svc=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceMatching("PdxCamLive"));
        if(!svc)return;
        CFTypeRef prop=IORegistryEntryCreateCFProperty(svc,CFSTR("PDXShutterTicks"),kCFAllocatorDefault,0);
        IOObjectRelease(svc);
        if(!prop)return;
        int64_t ticks=0;
        if(CFGetTypeID(prop)==CFNumberGetTypeID())CFNumberGetValue((CFNumberRef)prop,kCFNumberSInt64Type,&ticks);
        CFRelease(prop);
        uint64_t now=mach_absolute_time();
        if(ticks<=0||(uint64_t)ticks<=consumed||(uint64_t)ticks>now)return;
        consumed=(uint64_t)ticks;
        mach_timebase_info_data_t tb;
        if(mach_timebase_info(&tb)||!tb.numer||!tb.denom||now-consumed>250000000ull*tb.denom/tb.numer)return;
        id view=wireView;
        if(!view||wireMode!=0)return;
        SEL control=sel_registerName("_dynamicShutterControl"),fire=sel_registerName("dynamicShutterControlDidShortPress:");
        if(![view respondsToSelector:control]||![view respondsToSelector:fire])return;
        id key=((id(*)(id,SEL))objc_msgSend)(view,control);
        SEL attached=sel_registerName("window"),enabled=sel_registerName("isEnabled");
        if(![key respondsToSelector:attached]||!((id(*)(id,SEL))objc_msgSend)(key,attached)||
           ![key respondsToSelector:enabled]||!((BOOL(*)(id,SEL))objc_msgSend)(key,enabled))return;
        ((void(*)(id,SEL,id))objc_msgSend)(view,fire,key);
    });
}
