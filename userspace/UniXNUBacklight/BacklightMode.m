// SPDX-License-Identifier: GPL-3.0-or-later
// Run 86: Physical brightness control + kernel unixnu-slept hardware gate (0 pre-sleep flicker, 1st-wake takeover + Commit=1 stickiness).
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <stdlib.h>
#import <string.h>
#import <math.h>
#import <stdint.h>

typedef uint32_t io_object_t;
typedef io_object_t io_service_t;
typedef io_object_t io_registry_entry_t;
typedef uint32_t mach_port_t;
typedef int kern_return_t;

static CFMutableDictionaryRef (*fnIOServiceMatching)(const char *);
static io_service_t (*fnIOServiceGetMatchingService)(mach_port_t, CFDictionaryRef);
static kern_return_t (*fnIORegistryEntrySetCFProperty)(io_registry_entry_t, CFStringRef, CFTypeRef);
static CFTypeRef (*fnIORegistryEntryCreateCFProperty)(io_registry_entry_t, CFStringRef, CFAllocatorRef, uint32_t);
static kern_return_t (*fnIOObjectRelease)(io_object_t);

static BOOL (*originalInit)(id, SEL, long long);
static BOOL (*origBS_setProp)(id, SEL, id, id);
static BOOL (*origBSI_setProp)(id, SEL, id, id);
static BOOL (*origBSI_setPropClient)(id, SEL, id, id, id);
static void (*origBS_regNotify)(id, SEL, id);

static volatile double gUserBrightness = -1.0;
static volatile uint64_t gSliderGen = 0;
static volatile int gDisplaySleeping = 0;
static volatile int gHasSleptOnce = 0;

static void initIOKitFns(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
        if (!h) return;
        fnIOServiceMatching = dlsym(h, "IOServiceMatching");
        fnIOServiceGetMatchingService = dlsym(h, "IOServiceGetMatchingService");
        fnIORegistryEntrySetCFProperty = dlsym(h, "IORegistryEntrySetCFProperty");
        fnIORegistryEntryCreateCFProperty = dlsym(h, "IORegistryEntryCreateCFProperty");
        fnIOObjectRelease = dlsym(h, "IOObjectRelease");
    });
}

static int checkKernelSleptOnce(void) {
    if (gHasSleptOnce) return 1;
    initIOKitFns();
    if (!fnIOServiceMatching || !fnIOServiceGetMatchingService || !fnIORegistryEntryCreateCFProperty || !fnIOObjectRelease) return 0;
    CFMutableDictionaryRef match = fnIOServiceMatching("AppleARMBacklight");
    if (!match) return 0;
    io_service_t svc = fnIOServiceGetMatchingService(0, match);
    if (!svc) return 0;
    CFTypeRef prop = fnIORegistryEntryCreateCFProperty(svc, CFSTR("unixnu-slept"), kCFAllocatorDefault, 0);
    fnIOObjectRelease(svc);
    if (prop) {
        BOOL yes = (prop == kCFBooleanTrue);
        if (!yes && CFGetTypeID(prop) == CFNumberGetTypeID()) {
            int v = 0;
            if (CFNumberGetValue((CFNumberRef)prop, kCFNumberIntType, &v) && v != 0) yes = YES;
        }
        CFRelease(prop);
        if (yes) {
            gHasSleptOnce = 1;
            return 1;
        }
    }
    return 0;
}

static void writePhysicalBacklight(double norm01) {
    initIOKitFns();
    if (!fnIOServiceMatching || !fnIOServiceGetMatchingService || !fnIORegistryEntrySetCFProperty || !fnIOObjectRelease) return;
    if (norm01 < 0.0) norm01 = 0.0;
    if (norm01 > 1.0) norm01 = 1.0;
    int32_t level = (int32_t)llround(norm01 * 3199.0);
    if (level < 1 && norm01 > 0.0001) level = 1;
    CFMutableDictionaryRef match = fnIOServiceMatching("AppleARMBacklight");
    if (!match) return;
    io_service_t svc = fnIOServiceGetMatchingService(0, match);
    if (!svc) return;
    CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &level);
    if (num) {
        (void)fnIORegistryEntrySetCFProperty(svc, CFSTR("brightness"), num);
        CFRelease(num);
    }
    fnIOObjectRelease(svc);
}

static BOOL initBLControl(id self, SEL command, long long mode) {
    return originalInit(self, command, mode == 3 ? 1 : mode);
}

static double extractNormalizedBrightness(id value, BOOL *valid) {
    *valid = NO;
    if (!value || value == (id)kCFNull) return 0.0;
    if ([value isKindOfClass:[NSNumber class]]) {
        double v = [(NSNumber *)value doubleValue];
        if (v >= 0.0 && v <= 1.0) { *valid = YES; return v; }
        if (v > 1.0 && v <= 3199.0) { *valid = YES; return v / 3199.0; }
        return 0.0;
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)value;
        id b = d[@"Brightness"] ?: d[@"DisplayBrightness"] ?: d[@"DisplayBrightness2"] ?: d[@"Nits"];
        if (b && [b isKindOfClass:[NSNumber class]]) {
            double v = [(NSNumber *)b doubleValue];
            if (v >= 0.0 && v <= 1.0) { *valid = YES; return v; }
            if (v > 1.0 && v <= 3199.0) { *valid = YES; return v / 3199.0; }
        }
    }
    return 0.0;
}

static BOOL isCommitDict(id value) {
    if (!value || ![value isKindOfClass:[NSDictionary class]]) return NO;
    NSDictionary *d = (NSDictionary *)value;
    id c = d[@"Commit"];
    if (c && [c isKindOfClass:[NSNumber class]] && [(NSNumber *)c intValue] != 0) return YES;
    id ct = d[@"CommitType"];
    if (ct && [ct isKindOfClass:[NSNumber class]] && [(NSNumber *)ct intValue] != 0) return YES;
    return NO;
}

static BOOL isSliderBrightnessKey(NSString *key) {
    if (!key) return NO;
    return [key isEqualToString:@"DisplayBrightness"] ||
           [key isEqualToString:@"DisplayBrightness2"] ||
           [key isEqualToString:@"DisplayBrightnessWithKey"] ||
           [key isEqualToString:@"DisplayNitsKey"] ||
           [key isEqualToString:@"Brightness"];
}

static void scheduleStickyReassert(double v, uint64_t gen) {
    static const int64_t delays_ms[4] = { 50, 150, 350, 700 };
    dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0);
    for (int i = 0; i < 4; i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delays_ms[i] * NSEC_PER_MSEC), q, ^{
            if (__sync_fetch_and_add(&gSliderGen, 0) == gen && !gDisplaySleeping && gHasSleptOnce) {
                writePhysicalBacklight(v);
            }
        });
    }
}

static void maybeFallbackSlider(id property, id key) {
    if (!key || ![key isKindOfClass:[NSString class]]) return;
    NSString *ks = (NSString *)key;

    if ([ks isEqualToString:@"DisplayPower"] || [ks isEqualToString:@"DisplayState"]) {
        if ([property isKindOfClass:[NSNumber class]]) {
            int p = [(NSNumber *)property intValue];
            gDisplaySleeping = (p == 0) ? 1 : 0;
        }
        return;
    }
    if ([ks isEqualToString:@"UserInteractedWithUI"]) {
        gDisplaySleeping = 0;
        return;
    }

    if (isSliderBrightnessKey(ks)) {
        BOOL ok = NO;
        double v = extractNormalizedBrightness(property, &ok);
        if (ok && v > 0.0001) {
            gDisplaySleeping = 0;
            gUserBrightness = v;
            if (checkKernelSleptOnce()) {
                uint64_t gen = __sync_add_and_fetch(&gSliderGen, 1);
                writePhysicalBacklight(v);
                if (isCommitDict(property)) {
                    scheduleStickyReassert(v, gen);
                }
            }
        } else if (ok && v <= 0.0001 && !gDisplaySleeping && checkKernelSleptOnce() && gUserBrightness > 0.0001) {
            writePhysicalBacklight(gUserBrightness);
        }
    }
}

// NM-R46: once this library drives the panel (kernel unixnu-slept), CoreBrightness
// does not need the samples inside a drag; forwarding them made it echo them back to
// the slider (jump-back) and drive a second "brightness-nits" curve. A lone sample
// must still reach it: the boot-time initial value is a non-commit one, and without
// it CoreBrightness dims the panel to 2 nits a minute after boot (c2 regression).
static __thread int gForwarding;              // inner hooks of a forwarded call pass through
static volatile uint64_t gSampleAt = 0;

static BOOL dragSample(id property, id key) {
    if (gForwarding) return NO;
    if (![key isKindOfClass:[NSString class]] || !isSliderBrightnessKey((NSString *)key)) return NO;
    if (![property isKindOfClass:[NSDictionary class]] || isCommitDict(property)) return NO;
    BOOL ok = NO;
    double v = extractNormalizedBrightness(property, &ok);
    if (!ok || v <= 0.0001 || !checkKernelSleptOnce()) return NO;
    uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW), last = gSampleAt;
    gSampleAt = now;
    return last && now - last < 300000000ull;
}

static BOOL hookedBS_setProp(id self, SEL cmd, id property, id key) {
    BOOL ret = YES;
    if (!dragSample(property, key)) {
        gForwarding++;
        ret = origBS_setProp(self, cmd, property, key);
        gForwarding--;
    }
    maybeFallbackSlider(property, key);
    return ret;
}

static BOOL hookedBSI_setProp(id self, SEL cmd, id property, id key) {
    BOOL ret = YES;
    if (!dragSample(property, key)) {
        gForwarding++;
        ret = origBSI_setProp(self, cmd, property, key);
        gForwarding--;
    }
    maybeFallbackSlider(property, key);
    return ret;
}

static BOOL hookedBSI_setPropClient(id self, SEL cmd, id property, id key, id client) {
    BOOL ret = YES;
    if (!dragSample(property, key)) {
        gForwarding++;
        ret = origBSI_setPropClient(self, cmd, property, key, client);
        gForwarding--;
    }
    maybeFallbackSlider(property, key);
    return ret;
}

typedef void (^CBNotifyBlock)(id key, id value);

static id wrapNotifyBlock(id blockObj) {
    if (!blockObj) return nil;
    CBNotifyBlock orig = [blockObj copy];
    CBNotifyBlock wrapped = ^(id key, id value) {
        if (key && [key isKindOfClass:[NSString class]] && isSliderBrightnessKey((NSString *)key)) {
            BOOL ok = NO;
            double v = extractNormalizedBrightness(value, &ok);
            if (ok && v <= 0.0001 && !gDisplaySleeping && checkKernelSleptOnce() && gUserBrightness > 0.0001) {
                writePhysicalBacklight(gUserBrightness);
                return;
            }
        }
        orig(key, value);
    };
    return [wrapped copy];
}

static void hookedBS_regNotify(id self, SEL cmd, id block) {
    origBS_regNotify(self, cmd, wrapNotifyBlock(block));
}

__attribute__((constructor)) static void start(void) {
    if (strcmp(getprogname(), "backboardd")) return;
    @autoreleasepool {
        dlopen("/System/Library/PrivateFrameworks/CoreBrightness.framework/CoreBrightness", RTLD_NOW);
        Class bs  = objc_getClass("BrightnessSystem");
        Class bsi = objc_getClass("BrightnessSystemInternal");
        Method method = class_getInstanceMethod(bsi, sel_registerName("initBLControl:"));
        char type[16] = "";
        if (method) method_getArgumentType(method, 2, type, sizeof(type));
        if (!method || method_getNumberOfArguments(method) != 3 || !strchr("qQlL", type[0]) || !type[0]) {
            NSLog(@"[UniXNU backlight] initBLControl: ABI mismatch; inactive");
            return;
        }
        originalInit = (void *)method_setImplementation(method, (IMP)initBLControl);

        int hooked = 0;
        Method m1 = bs ? class_getInstanceMethod(bs, sel_registerName("setProperty:forKey:")) : NULL;
        if (m1 && method_getNumberOfArguments(m1) == 4) {
            origBS_setProp = (void *)method_setImplementation(m1, (IMP)hookedBS_setProp);
            hooked |= 1;
        }
        Method m2 = bsi ? class_getInstanceMethod(bsi, sel_registerName("setProperty:forKey:")) : NULL;
        if (m2 && method_getNumberOfArguments(m2) == 4) {
            origBSI_setProp = (void *)method_setImplementation(m2, (IMP)hookedBSI_setProp);
            hooked |= 2;
        }
        Method m3 = bsi ? class_getInstanceMethod(bsi, sel_registerName("setProperty:forKey:client:")) : NULL;
        if (m3 && method_getNumberOfArguments(m3) == 5) {
            origBSI_setPropClient = (void *)method_setImplementation(m3, (IMP)hookedBSI_setPropClient);
            hooked |= 4;
        }
        Method m4 = bs ? class_getInstanceMethod(bs, sel_registerName("registerNotificationBlock:")) : NULL;
        if (m4 && method_getNumberOfArguments(m4) == 3) {
            origBS_regNotify = (void *)method_setImplementation(m4, (IMP)hookedBS_regNotify);
            hooked |= 8;
        }
        NSLog(@"[UniXNU backlight] Run 86 active (hooked_mask=0x%x)", hooked);
    }
}
