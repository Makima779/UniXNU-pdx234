/*
 * UniXNUFP.dylib — PDX234 (Sony Xperia 1 V, EgisTec ET603 Side Touch ID)
 * iOS 27.0.1 (24A446) Userland Touch ID / Poseidon Side-Button & Lockscreen Bridge
 *
 * Strictly zero external assets (reuses native SBUIPoseidonIconView, LAUIPhysicalButtonView,
 * LAUITouchIDGlyph, LAUICheckmarkLayer); zero UIKit/QuartzCore hard-link so headless daemons
 * (coreauthd, biometrickitd) load cleanly; zero PII in logs.
 *
 * Architecture (Master/Slave separation — zero dual-unlock / zero event stealing):
 *   - libBKDM1.dylib (biometrickitd) is the EXCLUSIVE hardware/XPC writer master.
 *   - UniXNUFP.dylib provides MG interposition, LACMobileGestalt/Poseidon/ProudLock UI adaptation,
 *     enableBackgroundFingerDetection crash-guard, and a STRICTLY READ-ONLY SpringBoard observer
 *     connected via IOServiceAddMatchingNotification (per-client non-destructive event cursor).
 *
 * Emergency rollback switches (mirroring NM-R79 pdx-autolock):
 *   1. Boot-arg: `pdx-fp-ui=0` (checked via sysctl kern.bootargs)
 *   2. Runtime file: `/var/tmp/pdx_fp_ui_state` starting with `'0'` (TTL-cached 1 s)
 * Hot-tunable side button rect (TTL-cached 1 s):
 *   `/var/tmp/pdx_fp_btn_rect` ("x y w h" normalized 0..1)
 */

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <IOKit/IOKitLib.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <notify.h>
#import <os/lock.h>
#import <os/log.h>
#import <sys/sysctl.h>
#import <time.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

#import <mach/mach_time.h>
#include "PdxFpBridgeCore.h"

/* ---- arm64e CGRect ABI struct (no CoreGraphics hard-link needed) ---- */
typedef struct {
    double x;
    double y;
} PdxFpPoint;

typedef struct {
    double width;
    double height;
} PdxFpSize;

typedef struct {
    PdxFpPoint origin;
    PdxFpSize  size;
} PdxFpRect;

/* ---- Verified SBUIBiometricEvent constants (SpringBoardUIServices @ 0x1e0fbeff8) ---- */
enum {
    kSBUIBioEvtFingerOff        = 0,
    kSBUIBioEvtFingerOn         = 1,
    kSBUIBioEvtRequestFingerOff = 2,
    kSBUIBioEvtIdentityMatch    = 3,
    kSBUIBioEvtBioUnlocked      = 4,
    kSBUIBioEvtMatchFailed      = 10,
    kSBUIBioEvtMatchStarted     = 12,
};

/* ---- Structured zero-PII diagnostic logger (P2-21) ---- */
static os_log_t pdx_fp_log(void) {
    static os_log_t logObj = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        logObj = os_log_create("org.unixnu.fp", "ui");
    });
    return logObj;
}

#define PDX_FP_LOG_INFO(fmt, ...) do { \
    _Pragma("clang diagnostic push") \
    _Pragma("clang diagnostic ignored \"-Wunknown-attributes\"") \
    os_log_info(pdx_fp_log(), fmt, ##__VA_ARGS__); \
    _Pragma("clang diagnostic pop") \
} while (0)

#define PDX_FP_LOG_ERROR(fmt, ...) do { \
    _Pragma("clang diagnostic push") \
    _Pragma("clang diagnostic ignored \"-Wunknown-attributes\"") \
    os_log_error(pdx_fp_log(), fmt, ##__VA_ARGS__); \
    _Pragma("clang diagnostic pop") \
} while (0)

/* ---- Process whitelist & TTL-cached emergency rollback master switch ---- */
static const uint64_t kPdxFileCacheTtlNs = 1000000000ULL; /* 1 s TTL to avoid open/read storms */

static bool           gBootArgDisabled = false;
static bool           gProcWhitelisted = false;
static bool           gIsSpringBoard   = false;
static bool           gIsPreferences   = false;
static char           gProcNameBuf[64] = {0};

static os_unfair_lock gCacheLock       = OS_UNFAIR_LOCK_INIT;
static uint64_t       gStateCheckedNs  = 0ULL;
static bool           gStateEnabled    = true;
static uint64_t       gRectCheckedNs   = 0ULL;
static PdxFpRect      gCachedBtnRect   = { { 1.0, 0.44 }, { 0.0, 0.095 } };

static inline uint64_t pdx_mono_ns(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC);
}

static bool pdx_bootarg_is_disabled(void) {
    char buf[1024];
    size_t len = sizeof(buf) - 1;
    memset(buf, 0, sizeof(buf));
    if (sysctlbyname("kern.bootargs", buf, &len, NULL, 0) != 0) {
        return false;
    }
    buf[sizeof(buf) - 1] = '\0';
    const char *needle = "pdx-fp-ui=0";
    const size_t nlen = strlen(needle);
    const char *p = buf;
    while ((p = strstr(p, needle)) != NULL) {
        const bool leftOk  = (p == buf) || (p[-1] == ' ') || (p[-1] == '\t');
        const char rc      = p[nlen];
        const bool rightOk = (rc == '\0') || (rc == ' ') || (rc == '\t');
        if (leftOk && rightOk) {
            return true;
        }
        p += nlen;
    }
    return false;
}

static PdxFpRect pdx_side_button_normalized_frame(void);
static void      pdx_sync_mg_global_cache(bool enable);

static bool pdx_runtime_state_enabled(void) {
    const uint64_t now = pdx_mono_ns();
    os_unfair_lock_lock(&gCacheLock);
    if (gStateCheckedNs != 0ULL && now >= gStateCheckedNs && (now - gStateCheckedNs) < kPdxFileCacheTtlNs) {
        bool cached = gStateEnabled;
        os_unfair_lock_unlock(&gCacheLock);
        return cached;
    }
    bool prevEnabled = gStateEnabled;
    bool hadPrev     = (gStateCheckedNs != 0ULL);
    os_unfair_lock_unlock(&gCacheLock);

    bool enabled = true;
    int fd = open("/var/tmp/pdx_fp_ui_state", O_RDONLY);
    if (fd >= 0) {
        char c = '1';
        ssize_t n = read(fd, &c, 1);
        close(fd);
        if (n > 0 && c == '0') enabled = false;
    }

    os_unfair_lock_lock(&gCacheLock);
    gStateEnabled   = enabled;
    gStateCheckedNs = now ? now : 1ULL;
    os_unfair_lock_unlock(&gCacheLock);

    if (hadPrev && prevEnabled != enabled && gProcWhitelisted && !gBootArgDisabled) {
        pdx_sync_mg_global_cache(enabled);
    }
    return enabled;
}

static void pdx_init_proc_flags(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *pn = getprogname();
        if (pn && pn[0]) {
            strlcpy(gProcNameBuf, pn, sizeof(gProcNameBuf));
        } else {
            strlcpy(gProcNameBuf, "unknown", sizeof(gProcNameBuf));
        }
        gBootArgDisabled = pdx_bootarg_is_disabled();
        gIsSpringBoard   = (strcmp(gProcNameBuf, "SpringBoard") == 0);
        gIsPreferences   = (strcmp(gProcNameBuf, "Preferences") == 0);
        gProcWhitelisted =
            gIsSpringBoard ||
            gIsPreferences ||
            (strcmp(gProcNameBuf, "coreauthd") == 0) ||
            (strcmp(gProcNameBuf, "LocalAuthenticationUIService") == 0) ||
            (strcmp(gProcNameBuf, "biometrickitd") == 0);
    });
}

static inline bool pdx_fp_ui_active(void) {
    pdx_init_proc_flags();
    if (!gProcWhitelisted || gBootArgDisabled) return false;
    return pdx_runtime_state_enabled();
}

/* ---- PDX234 Side Button Normalized Frame (TTL-cached 1 s, hot-tunable) ---- */
static PdxFpRect pdx_side_button_normalized_frame(void) {
    const uint64_t now = pdx_mono_ns();
    os_unfair_lock_lock(&gCacheLock);
    if (gRectCheckedNs != 0ULL && now >= gRectCheckedNs && (now - gRectCheckedNs) < kPdxFileCacheTtlNs) {
        PdxFpRect cached = gCachedBtnRect;
        os_unfair_lock_unlock(&gCacheLock);
        return cached;
    }
    os_unfair_lock_unlock(&gCacheLock);

    /* Sony Xperia 1 V right-edge power/fingerprint key (~48.75% down right edge) */
    PdxFpRect r = { { 1.0, 0.44 }, { 0.0, 0.095 } };
    int fd = open("/var/tmp/pdx_fp_btn_rect", O_RDONLY);
    if (fd >= 0) {
        char buf[128];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n > 0) {
            buf[n] = '\0';
            double x = 0.0, y = 0.0, w = 0.0, h = 0.0;
            if (sscanf(buf, "%lf %lf %lf %lf", &x, &y, &w, &h) == 4) {
                if (x >= 0.0 && x <= 1.0 && y >= 0.0 && y <= 1.0 &&
                    w >= 0.0 && w <= 1.0 && h >= 0.01 && h <= 0.5) {
                    r.origin.x    = x;
                    r.origin.y    = y;
                    r.size.width  = w;
                    r.size.height = h;
                }
            }
        }
    }

    os_unfair_lock_lock(&gCacheLock);
    gCachedBtnRect = r;
    gRectCheckedNs = now ? now : 1ULL;
    os_unfair_lock_unlock(&gCacheLock);
    return r;
}

/* ---- MobileGestalt __DATA,__interpose (TouchID + Poseidon + Side-Button Rect, Pearl OFF) ---- */
extern bool      MGGetBoolAnswer(CFStringRef question);
extern int32_t   MGGetSInt32Answer(CFStringRef question, int32_t defaultValue);
extern CFTypeRef MGCopyAnswer(CFStringRef question, CFDictionaryRef options);
extern bool      MGIsQuestionValid(CFStringRef question);

enum {
    kMgKindNone = 0,
    kMgKindBool,
    kMgKindSInt32,
    kMgKindRectData,
};

@interface NSObject (PdxBkXpcConnStub)
- (id)initWithDeviceType:(long long)deviceType;
- (id)initWithDeviceType:(long long)deviceType clientType:(long long)clientType;
@end

/* ---- Intra-DSC libMobileGestalt Global Cache Seeder (c3/c4) ----
 * In iOS 27 (24A446) dyld_shared_cache_arm64e, Swift/C callers inside DSC
 * (e.g. PasscodeAndBiometricsSettings BiometricType.current -> _MobileGestalt_get_touchIDCapability
 *  and Preferences _PSSupportsMesa -> _MGGetBoolAnswer("HasMesa")) branch directly within DSC,
 * bypassing __DATA,__interpose, and consult libMobileGestalt's 719-slot MGGetGlobalCache() first:
 *    - "touch-id"                                 -> slot 665 (vtype 11, Bool)
 *    - "HasMesa"                                  -> slot 416 (vtype 11, Bool)
 *    - "PearlIDCapability"                        -> slot 521 (vtype 11, Bool)
 *    - "DeviceSupportsSecureDoubleClick"          -> slot 280 (vtype 11, Bool)
 *    - "HardwareSupportsSecureDoubleClick"        -> slot 407 (vtype 11, Bool)
 *    - "UserIntentPhysicalButtonNormalizedCGRect" -> slot 680 (vtype 10, CFData)
 * Seeding these 6 slots via libMobileGestalt's own thread-safe _MGCacheSetValueForKey SPI makes
 * every intra-DSC C/Swift/ObjC caller see Touch ID = true, HasMesa = true & Pearl = false while
 * preserving 1 s runtime rollback unseeding via _MGClearInProcessCache(). */
typedef void     *(*PdxMGGetGlobalCacheFn)(void);
typedef CFTypeRef (*PdxMGCacheCopyValFn)(void *cache, CFStringRef key);
typedef void      (*PdxMGCacheSetValFn)(void *cache, CFStringRef key, CFTypeRef val);
typedef void      (*PdxMGClearCacheFn)(void);

static void pdx_sync_mg_global_cache(bool enable) {
    static PdxMGGetGlobalCacheFn fnGetCache = NULL;
    static PdxMGCacheCopyValFn   fnCopyVal  = NULL;
    static PdxMGCacheSetValFn    fnSetVal   = NULL;
    static PdxMGClearCacheFn     fnClear    = NULL;
    static dispatch_once_t       once;
    dispatch_once(&once, ^{
        fnGetCache = (PdxMGGetGlobalCacheFn)dlsym(RTLD_DEFAULT, "MGGetGlobalCache");
        fnCopyVal  = (PdxMGCacheCopyValFn)dlsym(RTLD_DEFAULT, "_MGCacheCopyValueForKey");
        fnSetVal   = (PdxMGCacheSetValFn)dlsym(RTLD_DEFAULT, "_MGCacheSetValueForKey");
        fnClear    = (PdxMGClearCacheFn)dlsym(RTLD_DEFAULT, "_MGClearInProcessCache");
    });
    if (!fnGetCache || !fnCopyVal || !fnSetVal) {
        return;
    }
    void *cache = fnGetCache();
    if (!cache) {
        return;
    }
    /* Ensure libMobileGestalt's internal dispatch_once has allocated [cache + 0x18] before clear/set. */
    CFTypeRef warm = fnCopyVal(cache, CFSTR("ProductType"));
    if (warm) {
        CFRelease(warm);
    }
    if (!enable) {
        if (fnClear) {
            fnClear();
            PDX_FP_LOG_INFO("MGGlobalCache cleared via runtime rollback switch");
        }
        return;
    }
    /* Clear once if an earlier image constructor pre-populated touch-id, HasMesa, or PearlIDCapability. */
    CFTypeRef preTid     = fnCopyVal(cache, CFSTR("touch-id"));
    CFTypeRef preHasMesa = fnCopyVal(cache, CFSTR("HasMesa"));
    CFTypeRef prePearl   = fnCopyVal(cache, CFSTR("PearlIDCapability"));
    bool needClear = (preTid != NULL) || (preHasMesa != NULL) || (prePearl != NULL);
    if (preTid)     CFRelease(preTid);
    if (preHasMesa) CFRelease(preHasMesa);
    if (prePearl)   CFRelease(prePearl);
    if (needClear && fnClear) {
        fnClear();
    }

    fnSetVal(cache, CFSTR("touch-id"), kCFBooleanTrue);
    fnSetVal(cache, CFSTR("HasMesa"), kCFBooleanTrue);
    fnSetVal(cache, CFSTR("PearlIDCapability"), kCFBooleanFalse);
    fnSetVal(cache, CFSTR("DeviceSupportsSecureDoubleClick"), kCFBooleanTrue);
    fnSetVal(cache, CFSTR("HardwareSupportsSecureDoubleClick"), kCFBooleanTrue);

    PdxFpRect r = pdx_side_button_normalized_frame();
    CFDataRef rectData = CFDataCreate(kCFAllocatorDefault, (const UInt8 *)&r, (CFIndex)sizeof(r));
    if (rectData) {
        fnSetVal(cache, CFSTR("UserIntentPhysicalButtonNormalizedCGRect"), rectData);
        CFRelease(rectData);
    }

    CFTypeRef checkTid  = fnCopyVal(cache, CFSTR("touch-id"));
    CFTypeRef checkMesa = fnCopyVal(cache, CFSTR("HasMesa"));
    bool seededOk = (checkTid == kCFBooleanTrue) && (checkMesa == kCFBooleanTrue);
    if (checkTid)  CFRelease(checkTid);
    if (checkMesa) CFRelease(checkMesa);
    PDX_FP_LOG_INFO("MGGlobalCache seeded (ok=%d)", seededOk ? 1 : 0);
}

static int pdx_mg_lookup(CFStringRef key, int32_t *outInt) {
    if (!key) return kMgKindNone;
    if (CFEqual(key, CFSTR("touch-id")) ||
        CFEqual(key, CFSTR("HasMesa")) ||
        CFEqual(key, CFSTR("DeviceSupportsSecureDoubleClick")) ||
        CFEqual(key, CFSTR("HardwareSupportsSecureDoubleClick"))) {
        if (outInt) *outInt = 1;
        return kMgKindBool;
    }
    if (CFEqual(key, CFSTR("PearlIDCapability")) ||
        CFEqual(key, CFSTR("8olRm6C1xqr7AJGpLRnpSw"))) {
        if (outInt) *outInt = 0;
        return kMgKindBool;
    }
    /* SBUIBiometricResource @ 0x1a7e10278 checks DeviceMesaType == 2 for _hasPoseidonMesaTypeHardware;
     * BiometricKitUI BKUIDevice::isNonHomeButtonTouchIDDevice checks iTvGxmtSOnHv548XON379A == 2. */
    if (CFEqual(key, CFSTR("DeviceMesaType")) ||
        CFEqual(key, CFSTR("iTvGxmtSOnHv548XON379A"))) {
        if (outInt) *outInt = 2;
        return kMgKindSInt32;
    }
    /* _LAUIPhysicalButtonNormalizedFrame / SBUIPoseidonIconView read raw 32-byte CGRect CFDataRef. */
    if (CFEqual(key, CFSTR("UserIntentPhysicalButtonNormalizedCGRect"))) {
        return kMgKindRectData;
    }
    return kMgKindNone;
}

static bool pdx_MGGetBoolAnswer(CFStringRef question) {
    if (pdx_fp_ui_active()) {
        int32_t v = 0;
        if (pdx_mg_lookup(question, &v) == kMgKindBool) {
            return v != 0;
        }
    }
    return MGGetBoolAnswer(question);
}

static int32_t pdx_MGGetSInt32Answer(CFStringRef question, int32_t defaultValue) {
    if (pdx_fp_ui_active()) {
        int32_t v = 0;
        if (pdx_mg_lookup(question, &v) == kMgKindSInt32) {
            return v;
        }
    }
    return MGGetSInt32Answer(question, defaultValue);
}

static CFTypeRef pdx_MGCopyAnswer(CFStringRef question, CFDictionaryRef options) {
    if (pdx_fp_ui_active()) {
        int32_t v = 0;
        int kind = pdx_mg_lookup(question, &v);
        if (kind == kMgKindBool) {
            return v ? CFRetain(kCFBooleanTrue) : CFRetain(kCFBooleanFalse);
        }
        if (kind == kMgKindSInt32) {
            return CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &v);
        }
        if (kind == kMgKindRectData) {
            PdxFpRect r = pdx_side_button_normalized_frame();
            return CFDataCreate(kCFAllocatorDefault, (const UInt8 *)&r, (CFIndex)sizeof(r));
        }
    }
    return MGCopyAnswer(question, options);
}

static bool pdx_MGIsQuestionValid(CFStringRef question) {
    if (pdx_fp_ui_active()) {
        if (pdx_mg_lookup(question, NULL) != kMgKindNone) {
            return true;
        }
    }
    return MGIsQuestionValid(question);
}

typedef struct {
    const void *replacement;
    const void *replacee;
} pdx_fp_interpose_t;

__attribute__((used, section("__DATA,__interpose")))
static const pdx_fp_interpose_t kPdxFpMgInterpose[] = {
    { (const void *)pdx_MGGetBoolAnswer,   (const void *)MGGetBoolAnswer   },
    { (const void *)pdx_MGGetSInt32Answer, (const void *)MGGetSInt32Answer },
    { (const void *)pdx_MGCopyAnswer,      (const void *)MGCopyAnswer      },
    { (const void *)pdx_MGIsQuestionValid, (const void *)MGIsQuestionValid },
};

/* ---- Safe deduplicated ObjC swizzle engine (exact return-ABI check) ---- */
static os_unfair_lock gHookLock = OS_UNFAIR_LOCK_INIT;
enum { kMaxSwizzled = 96 };
static Method gSwizzledMethods[kMaxSwizzled];
static int    gSwizzledCount = 0;

static bool already_swizzled(Method m) {
    for (int i = 0; i < gSwizzledCount; i++) {
        if (gSwizzledMethods[i] == m) return true;
    }
    return false;
}

static bool verify_return_abi(const char *enc, char expectedKind, NSUInteger expectedSize) {
    if (!enc || enc[0] == '\0') return false;
    if (expectedKind != '\0' && enc[0] != expectedKind) return false;
    if (expectedSize > 0) {
        NSUInteger sz = 0, align = 0;
        @try {
            NSGetSizeAndAlignment(enc, &sz, &align);
        } @catch (NSException *ex) {
            (void)ex;
            return false;
        }
        if (sz != expectedSize) return false;
    }
    return true;
}

static bool swizzle_exact(const char *clsName, const char *selName,
                          IMP newImp, IMP *outOrig, bool isClass,
                          char expectedRetKind, NSUInteger expectedRetSize) {
    Class cls = objc_getClass(clsName);
    if (!cls) return false;
    SEL sel = sel_registerName(selName);
    Method m = isClass ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) return false;
    if (already_swizzled(m)) return false;

    const char *enc = method_getTypeEncoding(m);
    if (!verify_return_abi(enc, expectedRetKind, expectedRetSize)) {
        return false;
    }
    IMP cur = method_getImplementation(m);
    if (cur == newImp) return false;
    if (outOrig && *outOrig == NULL) {
        *outOrig = cur;
    }
    method_setImplementation(m, newImp);
    if (gSwizzledCount < kMaxSwizzled) {
        gSwizzledMethods[gSwizzledCount++] = m;
    }
    return true;
}

static id pdx_get_obj_ivar(id obj, const char *ivarName) {
    if (!obj || !ivarName) return nil;
    Ivar iv = class_getInstanceVariable(object_getClass(obj), ivarName);
    if (!iv) return nil;
    return object_getIvar(obj, iv);
}

static void pdx_set_obj_ivar(id obj, const char *ivarName, id val) {
    if (!obj || !ivarName) return;
    Ivar iv = class_getInstanceVariable(object_getClass(obj), ivarName);
    if (!iv) return;
    object_setIvar(obj, iv, val);
}

static void pdx_set_bool_ivar(id obj, const char *ivarName, BOOL val) {
    if (!obj || !ivarName) return;
    Ivar iv = class_getInstanceVariable(object_getClass(obj), ivarName);
    if (!iv) return;
    const char *enc = ivar_getTypeEncoding(iv);
    if (!enc || (enc[0] != 'B' && enc[0] != 'c')) return;
    ptrdiff_t off = ivar_getOffset(iv);
    *((uint8_t *)((__bridge void *)obj) + off) = val ? 1U : 0U;
}

/* ---- Live SpringBoard object registry (weak pointers, zero retain cycles) ---- */
static __weak id gLiveBioKitInterface = nil;
static __weak id gLiveBioResource     = nil;
static __weak id gLivePoseidonVC      = nil;
static __weak id gLiveCoverSheetVC    = nil;
static __weak id gLiveGlyphProxy      = nil;
static volatile uint32_t gCachedEnrolledCount = 0;

/* ---- Runtime non-Metal TouchID/Checkmark proxy view (exact LAUIPearlGlyphView API) ---- */
static Class gProxyViewClass = Nil;
static const char kAssocGlyphKey     = 0;
static const char kAssocCheckKey     = 0;
static const char kAssocDelegateKey  = 0;
static const char kAssocIdleColorKey = 0;
static const char kAssocFinColorKey  = 0;
static const char kAssocStateKey     = 0;
static const char kAssocStyleKey     = 0;
static const char kAssocPausedKey    = 0;
static const char kAssocFaceVisKey   = 0;
static const char kAssocFeedbackKey  = 0;
static const char kAssocShakeKey     = 0;
static const char kAssocInAppKey     = 0;
static const char kAssocHideFaceKey  = 0;

@interface PdxWeakBox : NSObject
@property (nonatomic, weak) id value;
@end
@implementation PdxWeakBox
@end

static void proxy_layout_subviews(id self, SEL _cmd) {
    struct objc_super sup = { self, class_getSuperclass(object_getClass(self)) };
    ((void (*)(struct objc_super *, SEL))objc_msgSendSuper)(&sup, _cmd);
    if (![self respondsToSelector:sel_registerName("bounds")]) return;
    PdxFpRect bounds = ((PdxFpRect (*)(id, SEL))objc_msgSend)(self, sel_registerName("bounds"));
    if (bounds.size.width <= 0.0 || bounds.size.height <= 0.0) return;

    id glyph = objc_getAssociatedObject(self, &kAssocGlyphKey);
    if (glyph && [glyph respondsToSelector:sel_registerName("view")]) {
        id gv = ((id (*)(id, SEL))objc_msgSend)(glyph, sel_registerName("view"));
        if (gv && [gv respondsToSelector:sel_registerName("setFrame:")]) {
            ((void (*)(id, SEL, PdxFpRect))objc_msgSend)(gv, sel_registerName("setFrame:"), bounds);
        }
    }
    id chk = objc_getAssociatedObject(self, &kAssocCheckKey);
    if (chk && [chk respondsToSelector:sel_registerName("setFrame:")]) {
        ((void (*)(id, SEL, PdxFpRect))objc_msgSend)(chk, sel_registerName("setFrame:"), bounds);
    }
}

static void proxy_set_state_3(id self, SEL _cmd, long long state, BOOL animated, id completion) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kAssocStateKey, @(state), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    id glyph = objc_getAssociatedObject(self, &kAssocGlyphKey);
    id check = objc_getAssociatedObject(self, &kAssocCheckKey);
    if (glyph && [glyph respondsToSelector:sel_registerName("setState:")]) {
        /* Map Pearl states conservatively to LAUITouchIDGlyph: 0=idle, 1=scanning, 2=success */
        long long mapped = (state == 4 || state == 5) ? 2 : (state == 0 || state == 6 ? 0 : 1);
        ((void (*)(id, SEL, long long))objc_msgSend)(glyph, sel_registerName("setState:"), mapped);
    }
    if (check && [check respondsToSelector:sel_registerName("setRevealed:animated:")]) {
        BOOL reveal = (state == 4 || state == 5);
        ((void (*)(id, SEL, BOOL, BOOL))objc_msgSend)(
            check, sel_registerName("setRevealed:animated:"), reveal, animated);
    }
    if (completion) {
        void (^blk)(BOOL) = completion;
        blk(YES);
    }
}

static void proxy_set_state_2(id self, SEL _cmd, long long state, BOOL animated) {
    proxy_set_state_3(self, _cmd, state, animated, nil);
}

static long long proxy_get_state(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocStateKey);
    return n ? [n longLongValue] : 0LL;
}

static void proxy_set_style_2(id self, SEL _cmd, long long style, BOOL animated) {
    (void)_cmd; (void)animated;
    objc_setAssociatedObject(self, &kAssocStyleKey, @(style), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static long long proxy_get_style(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocStyleKey);
    return n ? [n longLongValue] : 0LL;
}

static void proxy_set_paused(id self, SEL _cmd, BOOL v) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kAssocPausedKey, @(v), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL proxy_is_paused(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocPausedKey);
    return n ? [n boolValue] : NO;
}

static void proxy_set_face_visibility(id self, SEL _cmd, unsigned long long vis, BOOL animated) {
    (void)_cmd; (void)animated;
    objc_setAssociatedObject(self, &kAssocFaceVisKey, @(vis), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static unsigned long long proxy_get_face_visibility(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocFaceVisKey);
    return n ? [n unsignedLongLongValue] : 0ULL;
}

static void proxy_set_feedback(id self, SEL _cmd, BOOL v) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kAssocFeedbackKey, @(v), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL proxy_get_feedback(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocFeedbackKey);
    return n ? [n boolValue] : NO;
}

static void proxy_set_shake(id self, SEL _cmd, BOOL v) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kAssocShakeKey, @(v), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL proxy_get_shake(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocShakeKey);
    return n ? [n boolValue] : NO;
}

static void proxy_set_in_app(id self, SEL _cmd, BOOL v) {
    (void)_cmd;
    objc_setAssociatedObject(self, &kAssocInAppKey, @(v), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL proxy_get_in_app(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocInAppKey);
    return n ? [n boolValue] : NO;
}

static void proxy_set_hide_face_2(id self, SEL _cmd, BOOL hide, BOOL animated) {
    (void)_cmd; (void)animated;
    objc_setAssociatedObject(self, &kAssocHideFaceKey, @(hide), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static BOOL proxy_get_hide_face(id self, SEL _cmd) {
    (void)_cmd;
    NSNumber *n = objc_getAssociatedObject(self, &kAssocHideFaceKey);
    return n ? [n boolValue] : NO;
}

static void proxy_set_finished_color(id self, SEL _cmd, id color, BOOL animated) {
    (void)_cmd; (void)animated;
    objc_setAssociatedObject(self, &kAssocFinColorKey, color, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static id proxy_get_finished_color(id self, SEL _cmd) {
    (void)_cmd;
    return objc_getAssociatedObject(self, &kAssocFinColorKey);
}

static void proxy_set_idle_color(id self, SEL _cmd, id color, BOOL animated) {
    (void)_cmd; (void)animated;
    objc_setAssociatedObject(self, &kAssocIdleColorKey, color, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static id proxy_get_idle_color(id self, SEL _cmd) {
    (void)_cmd;
    return objc_getAssociatedObject(self, &kAssocIdleColorKey);
}

static void proxy_set_delegate(id self, SEL _cmd, id delegate) {
    (void)_cmd;
    if (!delegate) {
        objc_setAssociatedObject(self, &kAssocDelegateKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        return;
    }
    PdxWeakBox *box = [[PdxWeakBox alloc] init];
    box.value = delegate;
    objc_setAssociatedObject(self, &kAssocDelegateKey, box, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

static id proxy_get_delegate(id self, SEL _cmd) {
    (void)_cmd;
    PdxWeakBox *box = objc_getAssociatedObject(self, &kAssocDelegateKey);
    return box ? box.value : nil;
}

static id proxy_content_layer(id self, SEL _cmd) {
    (void)_cmd;
    if ([self respondsToSelector:sel_registerName("layer")]) {
        return ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("layer"));
    }
    return nil;
}

static id proxy_ret_nil(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return nil;
}

static void proxy_noop_void(id self, SEL _cmd) {
    (void)self; (void)_cmd;
}

static void proxy_shake(id self, SEL _cmd) {
    (void)_cmd;
    id glyph = objc_getAssociatedObject(self, &kAssocGlyphKey);
    if (glyph && [glyph respondsToSelector:sel_registerName("shake")]) {
        ((void (*)(id, SEL))objc_msgSend)(glyph, sel_registerName("shake"));
    }
}

static Class pdx_ensure_proxy_view_class(void) {
    if (gProxyViewClass) return gProxyViewClass;
    Class uiViewCls = objc_getClass("UIView");
    if (!uiViewCls) return Nil;
    Class existing = objc_getClass("PdxTouchIDGlyphProxyView");
    if (existing) {
        gProxyViewClass = existing;
        return gProxyViewClass;
    }
    Class cls = objc_allocateClassPair(uiViewCls, "PdxTouchIDGlyphProxyView", 0);
    if (!cls) return Nil;

    /* Exact LAUIPearlGlyphView signatures verified from LocalAuthenticationPrivateUI/classdump.h:930-1083 */
    class_addMethod(cls, sel_registerName("layoutSubviews"), (IMP)proxy_layout_subviews, "v@:");
    class_addMethod(cls, sel_registerName("setState:animated:withCompletion:"), (IMP)proxy_set_state_3, "v@:qB@?");
    class_addMethod(cls, sel_registerName("setState:animated:"), (IMP)proxy_set_state_2, "v@:qB");
    class_addMethod(cls, sel_registerName("state"), (IMP)proxy_get_state, "q@:");
    class_addMethod(cls, sel_registerName("setStyle:animated:"), (IMP)proxy_set_style_2, "v@:qB");
    class_addMethod(cls, sel_registerName("style"), (IMP)proxy_get_style, "q@:");
    class_addMethod(cls, sel_registerName("setPaused:"), (IMP)proxy_set_paused, "v@:B");
    class_addMethod(cls, sel_registerName("isPaused"), (IMP)proxy_is_paused, "B@:");
    class_addMethod(cls, sel_registerName("setFaceVisibility:animated:"), (IMP)proxy_set_face_visibility, "v@:QB");
    class_addMethod(cls, sel_registerName("faceVisibility"), (IMP)proxy_get_face_visibility, "Q@:");
    class_addMethod(cls, sel_registerName("setFeedbackEnabled:"), (IMP)proxy_set_feedback, "v@:B");
    class_addMethod(cls, sel_registerName("feedbackEnabled"), (IMP)proxy_get_feedback, "B@:");
    class_addMethod(cls, sel_registerName("setShakeEnabled:"), (IMP)proxy_set_shake, "v@:B");
    class_addMethod(cls, sel_registerName("shakeEnabled"), (IMP)proxy_get_shake, "B@:");
    class_addMethod(cls, sel_registerName("setInApplicationContext:"), (IMP)proxy_set_in_app, "v@:B");
    class_addMethod(cls, sel_registerName("inApplicationContext"), (IMP)proxy_get_in_app, "B@:");
    class_addMethod(cls, sel_registerName("setHideFace:animated:"), (IMP)proxy_set_hide_face_2, "v@:BB");
    class_addMethod(cls, sel_registerName("hideFace"), (IMP)proxy_get_hide_face, "B@:");
    class_addMethod(cls, sel_registerName("setFinishedColor:animated:"), (IMP)proxy_set_finished_color, "v@:@B");
    class_addMethod(cls, sel_registerName("finishedColor"), (IMP)proxy_get_finished_color, "@@:");
    class_addMethod(cls, sel_registerName("setIdleColor:animated:"), (IMP)proxy_set_idle_color, "v@:@B");
    class_addMethod(cls, sel_registerName("idleColor"), (IMP)proxy_get_idle_color, "@@:");
    class_addMethod(cls, sel_registerName("setDelegate:"), (IMP)proxy_set_delegate, "v@:@");
    class_addMethod(cls, sel_registerName("delegate"), (IMP)proxy_get_delegate, "@@:");
    class_addMethod(cls, sel_registerName("contentLayer"), (IMP)proxy_content_layer, "@@:");
    class_addMethod(cls, sel_registerName("remainingMinDisplayTimeInterval"), (IMP)proxy_ret_nil, "@@:");
    class_addMethod(cls, sel_registerName("invalidate"), (IMP)proxy_noop_void, "v@:");
    class_addMethod(cls, sel_registerName("purgeBuffers"), (IMP)proxy_noop_void, "v@:");
    class_addMethod(cls, sel_registerName("pdxShake"), (IMP)proxy_shake, "v@:");

    objc_registerClassPair(cls);
    gProxyViewClass = cls;
    return gProxyViewClass;
}

static id pdx_create_nonmetal_glyph_proxy(void) {
    Class proxyCls = pdx_ensure_proxy_view_class();
    if (!proxyCls) return nil;
    @try {
        id v = ((id (*)(id, SEL))objc_msgSend)((id)proxyCls, sel_registerName("alloc"));
        PdxFpRect frame = { { 0.0, 0.0 }, { 40.0, 40.0 } };
        v = ((id (*)(id, SEL, PdxFpRect))objc_msgSend)(v, sel_registerName("initWithFrame:"), frame);
        if (!v) return nil;
        ((void (*)(id, SEL, BOOL))objc_msgSend)(v, sel_registerName("setUserInteractionEnabled:"), NO);

        /* Lazily attach native LAUITouchIDGlyph if LocalAuthenticationPrivateUI is loaded */
        Class glyphCls = objc_getClass("LAUITouchIDGlyph");
        if (glyphCls) {
            id g = ((id (*)(id, SEL))objc_msgSend)((id)glyphCls, sel_registerName("alloc"));
            if ([g respondsToSelector:sel_registerName("initWithStyle:")]) {
                g = ((id (*)(id, SEL, long long))objc_msgSend)(g, sel_registerName("initWithStyle:"), 0);
                if (g) {
                    objc_setAssociatedObject(v, &kAssocGlyphKey, g, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                    if ([g respondsToSelector:sel_registerName("view")]) {
                        id gv = ((id (*)(id, SEL))objc_msgSend)(g, sel_registerName("view"));
                        if (gv) {
                            ((void (*)(id, SEL, PdxFpRect))objc_msgSend)(gv, sel_registerName("setFrame:"), frame);
                            ((void (*)(id, SEL, id))objc_msgSend)(v, sel_registerName("addSubview:"), gv);
                        }
                    }
                }
            }
        }
        /* Attach native CAShapeLayer-based LAUICheckmarkLayer (zero Metal) */
        Class chkCls = objc_getClass("LAUICheckmarkLayer");
        if (chkCls && [v respondsToSelector:sel_registerName("layer")]) {
            id chk = ((id (*)(id, SEL))objc_msgSend)((id)chkCls, sel_registerName("alloc"));
            chk = ((id (*)(id, SEL))objc_msgSend)(chk, sel_registerName("init"));
            id rootLayer = ((id (*)(id, SEL))objc_msgSend)(v, sel_registerName("layer"));
            if (chk && rootLayer) {
                objc_setAssociatedObject(v, &kAssocCheckKey, chk, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                ((void (*)(id, SEL, PdxFpRect))objc_msgSend)(chk, sel_registerName("setFrame:"), frame);
                ((void (*)(id, SEL, id))objc_msgSend)(rootLayer, sel_registerName("addSublayer:"), chk);
            }
        }
        gLiveGlyphProxy = v;
        return v;
    } @catch (NSException *ex) {
        (void)ex;
        return nil;
    }
}

/* ============================================================================
 * 1. LACMobileGestalt + SpringBoardUIServices Poseidon / TouchID Hooks
 * ============================================================================ */

static IMP orig_lac_deviceIsPoseidon = NULL;
static BOOL hk_lac_deviceIsPoseidon(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_lac_deviceIsPoseidon ? ((BOOL (*)(id, SEL))orig_lac_deviceIsPoseidon)(self, _cmd) : NO;
}

static IMP orig_lac_deviceHasTouchID = NULL;
static BOOL hk_lac_deviceHasTouchID(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_lac_deviceHasTouchID ? ((BOOL (*)(id, SEL))orig_lac_deviceHasTouchID)(self, _cmd) : NO;
}

static IMP orig_lac_deviceHasFaceID = NULL;
static BOOL hk_lac_deviceHasFaceID(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_lac_deviceHasFaceID ? ((BOOL (*)(id, SEL))orig_lac_deviceHasFaceID)(self, _cmd) : NO;
}

static IMP orig_lac_deviceHasOpticID = NULL;
static BOOL hk_lac_deviceHasOpticID(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_lac_deviceHasOpticID ? ((BOOL (*)(id, SEL))orig_lac_deviceHasOpticID)(self, _cmd) : NO;
}

static IMP orig_lac_deviceHasSpecialTouchID = NULL;
static BOOL hk_lac_deviceHasSpecialTouchID(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_lac_deviceHasSpecialTouchID ? ((BOOL (*)(id, SEL))orig_lac_deviceHasSpecialTouchID)(self, _cmd) : NO;
}

static IMP orig_lac_supportsDoubleClick = NULL;
static BOOL hk_lac_supportsDoubleClick(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_lac_supportsDoubleClick ? ((BOOL (*)(id, SEL))orig_lac_supportsDoubleClick)(self, _cmd) : NO;
}

static IMP orig_lac_hasDoublePressHW = NULL;
static BOOL hk_lac_hasDoublePressHW(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_lac_hasDoublePressHW ? ((BOOL (*)(id, SEL))orig_lac_hasDoublePressHW)(self, _cmd) : NO;
}

static IMP orig_lac_touchIdAndDoublePress = NULL;
static BOOL hk_lac_touchIdAndDoublePress(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_lac_touchIdAndDoublePress ? ((BOOL (*)(id, SEL))orig_lac_touchIdAndDoublePress)(self, _cmd) : NO;
}

static IMP orig_lac_builtinBiometryType = NULL;
static long long hk_lac_builtinBiometryType(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return 1; /* LABiometryTypeTouchID */
    return orig_lac_builtinBiometryType ? ((long long (*)(id, SEL))orig_lac_builtinBiometryType)(self, _cmd) : 0;
}

static IMP orig_sbui_iface_init = NULL;
static id hk_sbui_iface_init(id self, SEL _cmd) {
    id obj = orig_sbui_iface_init ? ((id (*)(id, SEL))orig_sbui_iface_init)(self, _cmd) : self;
    if (obj && pdx_fp_ui_active()) {
        gLiveBioKitInterface = obj;
    }
    return obj;
}

static IMP orig_sbui_iface_isTouchID = NULL;
static BOOL hk_sbui_iface_isTouchID(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        gLiveBioKitInterface = self;
        return YES;
    }
    return orig_sbui_iface_isTouchID ? ((BOOL (*)(id, SEL))orig_sbui_iface_isTouchID)(self, _cmd) : NO;
}

static IMP orig_sbui_iface_isPearlID = NULL;
static BOOL hk_sbui_iface_isPearlID(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_sbui_iface_isPearlID ? ((BOOL (*)(id, SEL))orig_sbui_iface_isPearlID)(self, _cmd) : NO;
}

static IMP orig_sbui_iface_hasEnrolled = NULL;
static BOOL hk_sbui_iface_hasEnrolled(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        gLiveBioKitInterface = self;
        if (__atomic_load_n(&gCachedEnrolledCount, __ATOMIC_ACQUIRE) > 0) {
            return YES;
        }
    }
    return orig_sbui_iface_hasEnrolled ? ((BOOL (*)(id, SEL))orig_sbui_iface_hasEnrolled)(self, _cmd) : NO;
}

/* CRITICAL CRASH GUARD (SpringBoardUIServices @ 0x1a7db5c8c):
 * If biometrickitd isn't ready yet, _mesaDevice is nil; calling original
 * enableBackgroundFingerDetection:YES error: throws NSInternalInconsistencyException! */
static IMP orig_sbui_iface_enableBgFdet = NULL;
static BOOL hk_sbui_iface_enableBgFdet(id self, SEL _cmd, BOOL enable, id *error) {
    if (pdx_fp_ui_active() && enable && !pdx_get_obj_ivar(self, "_mesaDevice")) {
        if (error) *error = nil;
        return NO;
    }
    return orig_sbui_iface_enableBgFdet
               ? ((BOOL (*)(id, SEL, BOOL, id *))orig_sbui_iface_enableBgFdet)(self, _cmd, enable, error)
               : NO;
}

static IMP orig_sbui_res_init = NULL;
static id hk_sbui_res_init(id self, SEL _cmd, id iface) {
    id obj = orig_sbui_res_init ? ((id (*)(id, SEL, id))orig_sbui_res_init)(self, _cmd, iface) : self;
    if (obj && pdx_fp_ui_active()) {
        gLiveBioResource = obj;
        if (iface) gLiveBioKitInterface = iface;
        pdx_set_bool_ivar(obj, "_hasMesaHardware", YES);
        pdx_set_bool_ivar(obj, "_hasPoseidonMesaTypeHardware", YES);
        pdx_set_bool_ivar(obj, "_hasPearlHardware", NO);
    }
    return obj;
}

/* ---- Intra-DSC BiometricKit / BiometricKitUI / DaemonUtils / PSCapabilityManager Hooks ----
 * On iOS 27 arm64e dyld4 shared cache, direct intra-DSC calls to MGGetBoolAnswer / MGCopyAnswer
 * (e.g. BiometricKit _isTouchIDPlatformWithFailure -> libMobileGestalt) bypass __DATA,__interpose.
 * Swizzling the ObjC capability/connection entry points bridges all DSC callers cleanly under PAC. */

static IMP orig_bk_touchid_avail = NULL;
static BOOL hk_bk_touchid_avail(id self, SEL _cmd, BOOL *failure) {
    if (pdx_fp_ui_active()) {
        if (failure) *failure = NO;
        return YES;
    }
    return orig_bk_touchid_avail ? ((BOOL (*)(id, SEL, BOOL *))orig_bk_touchid_avail)(self, _cmd, failure) : NO;
}

static IMP orig_bk_pearl_avail = NULL;
static BOOL hk_bk_pearl_avail(id self, SEL _cmd, BOOL *failure) {
    if (pdx_fp_ui_active()) {
        if (failure) *failure = NO;
        return NO;
    }
    return orig_bk_pearl_avail ? ((BOOL (*)(id, SEL, BOOL *))orig_bk_pearl_avail)(self, _cmd, failure) : NO;
}

static IMP orig_bk_dev_with_desc = NULL;
static id hk_bk_dev_with_desc(id self, SEL _cmd, id descriptor, id __autoreleasing *error) {
    if (pdx_fp_ui_active() && descriptor) {
        SEL typeSel = sel_registerName("type");
        if ([descriptor respondsToSelector:typeSel] &&
            ((long long (*)(id, SEL))objc_msgSend)(descriptor, typeSel) == 2LL) {
            if (error) {
                *error = [NSError errorWithDomain:@"com.apple.BiometricKit" code:1 userInfo:nil];
            }
            return nil;
        }
    }
    return orig_bk_dev_with_desc
               ? ((id (*)(id, SEL, id, id __autoreleasing *))orig_bk_dev_with_desc)(self, _cmd, descriptor, error)
               : nil;
}

static IMP orig_pabs_lock_init = NULL;
__attribute__((ns_returns_retained))
static id hk_pabs_lock_init(__attribute__((ns_consumed)) id self, SEL _cmd) {
    if (pdx_fp_ui_active() && self) {
        Class baseCls = objc_getClass("PABSPasscodeLockController");
        Class tidCls  = objc_getClass("PABSTouchIDPasscodeController");
        if (baseCls && tidCls && object_getClass(self) == baseCls) {
            return [[tidCls alloc] init];
        }
    }
    if (orig_pabs_lock_init) {
        typedef id (*PdxInitFn)(__attribute__((ns_consumed)) id, SEL) __attribute__((ns_returns_retained));
        return ((PdxInitFn)orig_pabs_lock_init)(self, _cmd);
    }
    return nil;
}

static IMP orig_bk_conn_for_type = NULL;
static id gPdxTouchIdXpcConn = nil;
static os_unfair_lock gPdxXpcConnLock = OS_UNFAIR_LOCK_INIT;
static id hk_bk_conn_for_type(id self, SEL _cmd, long long deviceType) {
    if (pdx_fp_ui_active()) {
        if (deviceType == 2LL) {
            return nil;
        }
        if (deviceType == 1LL) {
            os_unfair_lock_lock(&gPdxXpcConnLock);
            id conn = gPdxTouchIdXpcConn;
            if (!conn) {
                Class cls = (Class)self;
                id raw = [cls alloc];
                if (raw && [raw respondsToSelector:@selector(initWithDeviceType:)]) {
                    conn = [raw initWithDeviceType:1LL];
                    gPdxTouchIdXpcConn = conn;
                }
            }
            os_unfair_lock_unlock(&gPdxXpcConnLock);
            return conn;
        }
    }
    return orig_bk_conn_for_type ? ((id (*)(id, SEL, long long))orig_bk_conn_for_type)(self, _cmd, deviceType) : nil;
}

static IMP orig_bk_xpc_client_init = NULL;
__attribute__((ns_returns_retained))
static id hk_bk_xpc_client_init(__attribute__((ns_consumed)) id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        if ([self respondsToSelector:@selector(initWithDeviceType:clientType:)]) {
            return [self initWithDeviceType:1LL clientType:1LL];
        }
    }
    if (orig_bk_xpc_client_init) {
        typedef id (*PdxInitFn)(__attribute__((ns_consumed)) id, SEL) __attribute__((ns_returns_retained));
        return ((PdxInitFn)orig_bk_xpc_client_init)(self, _cmd);
    }
    return nil;
}

static IMP orig_bk_is_tid_capable = NULL;
static BOOL hk_bk_is_tid_capable(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_bk_is_tid_capable ? ((BOOL (*)(id, SEL))orig_bk_is_tid_capable)(self, _cmd) : NO;
}

static IMP orig_du_has_touchid = NULL;
static BOOL hk_du_has_touchid(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_du_has_touchid ? ((BOOL (*)(id, SEL))orig_du_has_touchid)(self, _cmd) : NO;
}

static IMP orig_du_has_pearl = NULL;
static BOOL hk_du_has_pearl(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_du_has_pearl ? ((BOOL (*)(id, SEL))orig_du_has_pearl)(self, _cmd) : NO;
}

static IMP orig_bkui_non_home_btn = NULL;
static BOOL hk_bkui_non_home_btn(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_bkui_non_home_btn ? ((BOOL (*)(id, SEL))orig_bkui_non_home_btn)(self, _cmd) : NO;
}

static IMP orig_bkui_enrolled_faceid = NULL;
static BOOL hk_bkui_enrolled_faceid(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_bkui_enrolled_faceid ? ((BOOL (*)(id, SEL))orig_bkui_enrolled_faceid)(self, _cmd) : NO;
}

static IMP orig_bkui_pearl_avail = NULL;
static BOOL hk_bkui_pearl_avail(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_bkui_pearl_avail ? ((BOOL (*)(id, SEL))orig_bkui_pearl_avail)(self, _cmd) : NO;
}

static IMP orig_ps_cap_answer = NULL;
static id hk_ps_cap_answer(id self, SEL _cmd, id key) {
    if (pdx_fp_ui_active() && key && [key isKindOfClass:[NSString class]]) {
        int32_t v = 0;
        int kind = pdx_mg_lookup((__bridge CFStringRef)key, &v);
        if (kind == kMgKindBool) return v ? @YES : @NO;
        if (kind == kMgKindSInt32) return @(v);
    }
    return orig_ps_cap_answer ? ((id (*)(id, SEL, id))orig_ps_cap_answer)(self, _cmd, key) : nil;
}

/* ---- Preferences-only passwordless Touch ID enrollment & unlock-switch hooks (c4) ----
 * In data_persist=0 (no system passcode set, sls=0):
 *   1. PABSBiometricController::pushPasscodePane is called at enrollment completion (enrollResult:4)
 *      when isPasscodeSet == NO. Completing the modal flow directly runs modalFlowSuccessCompletion
 *      and pops the enrollment controller without forcing Create Passcode.
 *   2. PABSPasscodeAndBiometrics_Common::isUnlockEnabled checks isPasscodeSet alongside
 *      isFingerprintUnlockAllowed && identities.count > 0 && !isTouchIDUnlockRestricted; bypassing
 *      ONLY isPasscodeSet reflects real enrolled/unlock-allowed state in the Settings switch. */
static IMP orig_pabs_pushPasscodePane = NULL;
static void hk_pabs_pushPasscodePane(id self, SEL _cmd) {
    if (gIsPreferences && pdx_fp_ui_active()) {
        @try {
            SEL isSetSel = sel_registerName("isPasscodeSet");
            BOOL hasPasscode = [self respondsToSelector:isSetSel]
                                   ? ((BOOL (*)(id, SEL))objc_msgSend)(self, isSetSel)
                                   : NO;
            if (!hasPasscode) {
                SEL completeSel = sel_registerName("completeModalFlow");
                if ([self respondsToSelector:completeSel]) {
                    PDX_FP_LOG_INFO("Preferences passwordless mode: completing enrollment modal flow");
                    ((void (*)(id, SEL))objc_msgSend)(self, completeSel);
                    return;
                }
            }
        } @catch (NSException *ex) {
            (void)ex;
        }
    }
    if (orig_pabs_pushPasscodePane) {
        ((void (*)(id, SEL))orig_pabs_pushPasscodePane)(self, _cmd);
    }
}

static IMP orig_pabs_common_isUnlockEnabled = NULL;
static BOOL hk_pabs_common_isUnlockEnabled(id self, SEL _cmd) {
    BOOL origVal = orig_pabs_common_isUnlockEnabled
                       ? ((BOOL (*)(id, SEL))orig_pabs_common_isUnlockEnabled)(self, _cmd)
                       : NO;
    if (origVal || !gIsPreferences || !pdx_fp_ui_active()) {
        return origVal;
    }
    @try {
        Class passcodeCls = objc_getClass("PABSPasscode");
        Class bioCls      = objc_getClass("PABSBiometrics");
        if (!passcodeCls || !bioCls) return NO;
        SEL sharedSel = sel_registerName("sharedInstance");
        if (![passcodeCls respondsToSelector:sharedSel] || ![bioCls respondsToSelector:sharedSel]) {
            return NO;
        }
        id passcode = ((id (*)(id, SEL))objc_msgSend)((id)passcodeCls, sharedSel);
        BOOL hasPasscode = (passcode && [passcode respondsToSelector:sel_registerName("isPasscodeSet")])
                               ? ((BOOL (*)(id, SEL))objc_msgSend)(passcode, sel_registerName("isPasscodeSet"))
                               : NO;
        if (hasPasscode) return NO;
        id bio = ((id (*)(id, SEL))objc_msgSend)((id)bioCls, sharedSel);
        if (!bio) return NO;
        BOOL allowed = [bio respondsToSelector:sel_registerName("isFingerprintUnlockAllowed")]
                           ? ((BOOL (*)(id, SEL))objc_msgSend)(bio, sel_registerName("isFingerprintUnlockAllowed"))
                           : NO;
        if (!allowed) return NO;
        id idents = [bioCls respondsToSelector:sel_registerName("identities")]
                        ? ((id (*)(id, SEL))objc_msgSend)((id)bioCls, sel_registerName("identities"))
                        : nil;
        if (![idents isKindOfClass:[NSArray class]] || [(NSArray *)idents count] == 0U) return NO;
        BOOL restricted = [bio respondsToSelector:sel_registerName("isTouchIDUnlockRestricted")]
                              ? ((BOOL (*)(id, SEL))objc_msgSend)(bio, sel_registerName("isTouchIDUnlockRestricted"))
                              : NO;
        return !restricted;
    } @catch (NSException *ex) {
        (void)ex;
        return NO;
    }
}

/* ---- SpringBoard-only passwordless lockscreen capability & screen-off one-touch wake+unlock (c4) ----
 * 1. SBUIBiometricResource::hasBiometricAuthenticationCapabilityEnabled normally returns NO when
 *    [_keybag hasPasscodeSet] == NO, blocking CoverSheet matching in data_persist=0 mode.
 * 2. When the display turns off while locked, SpringBoard cancels foreground matching; arming one
 *    native BKMatchOperation (purpose=2 Unlock -> libBKDM1 -> kFpMatchModeLockscreen) after the
 *    800 ms power-key lock suppression window lets a single side-sensor touch wake OLED & unlock
 *    while preserving libBKDM1 as the exclusive hardware writer. */
static void sbTrace6(uint32_t code,uint32_t seq,uint32_t state,uint32_t detail);
static void sbDrainOnWake6(void);
static uint64_t gLastSleep6;
static uint64_t gWakeUnlockGen = 0;
static uint64_t gScreenOffStandbyGen     = 0ULL;
static id       gScreenOffStandbyMatchOp = nil;
static BOOL     gScreenOffState          = NO;

static id pdx_get_bio_resource(void);

static void pdx_cancel_screen_off_standby_on_main(void) {
    gScreenOffStandbyGen++;
    id op = gScreenOffStandbyMatchOp;
    gScreenOffStandbyMatchOp = nil;
    if (op) {
        @try {
            SEL cancelSel = sel_registerName("cancel");
            if ([op respondsToSelector:cancelSel]) {
                ((void (*)(id, SEL))objc_msgSend)(op, cancelSel);
            }
        } @catch (NSException *ex) {
            (void)ex;
        }
    }
}

static BOOL pdx_sb_is_ui_locked_on_main(void) {
    @try {
        Class lsmCls = objc_getClass("SBLockScreenManager");
        if (!lsmCls || ![lsmCls respondsToSelector:sel_registerName("sharedInstanceIfExists")]) {
            return NO;
        }
        id lsm = ((id (*)(id, SEL))objc_msgSend)((id)lsmCls, sel_registerName("sharedInstanceIfExists"));
        if (!lsm || ![lsm respondsToSelector:sel_registerName("isUILocked")]) {
            return NO;
        }
        return ((BOOL (*)(id, SEL))objc_msgSend)(lsm, sel_registerName("isUILocked"));
    } @catch (NSException *ex) {
        (void)ex;
        return NO;
    }
}

static void pdx_arm_screen_off_standby_on_main(uint64_t expectedGen, int attempt) {
    if (!gIsSpringBoard || !pdx_fp_ui_active() || !gScreenOffState || expectedGen != gScreenOffStandbyGen) {
        return;
    }
    if (gScreenOffStandbyMatchOp != nil) {
        return;
    }
    if (__atomic_load_n(&gCachedEnrolledCount, __ATOMIC_ACQUIRE) == 0U) {
        return;
    }
    if (!pdx_sb_is_ui_locked_on_main()) {
        return;
    }
    @try {
        id res = pdx_get_bio_resource();
        if (res) {
            id prof = pdx_get_obj_ivar(res, "_profileConnection");
            if (prof && [prof respondsToSelector:sel_registerName("isFingerprintUnlockAllowed")]) {
                if (!((BOOL (*)(id, SEL))objc_msgSend)(prof, sel_registerName("isFingerprintUnlockAllowed"))) {
                    return;
                }
            }
        }
        id iface = gLiveBioKitInterface;
        id mesaDev = iface ? pdx_get_obj_ivar(iface, "_mesaDevice") : nil;
        if (!mesaDev) {
            Class descCls = objc_getClass("BKDeviceDescriptor");
            Class devCls  = objc_getClass("BKDevice");
            if (descCls && devCls &&
                [descCls respondsToSelector:sel_registerName("deviceDescriptorForType:")] &&
                [devCls respondsToSelector:sel_registerName("deviceWithDescriptor:error:")]) {
                id desc = ((id (*)(id, SEL, long long))objc_msgSend)(
                    (id)descCls, sel_registerName("deviceDescriptorForType:"), 1LL);
                NSError *devErr = nil;
                if (desc) {
                    mesaDev = ((id (*)(id, SEL, id, NSError *__autoreleasing *))objc_msgSend)(
                        (id)devCls, sel_registerName("deviceWithDescriptor:error:"), desc, &devErr);
                }
            }
        }
        if (!mesaDev || ![mesaDev respondsToSelector:sel_registerName("createMatchOperationWithError:")]) {
            return;
        }
        NSError *opErr = nil;
        id op = ((id (*)(id, SEL, NSError *__autoreleasing *))objc_msgSend)(
            mesaDev, sel_registerName("createMatchOperationWithError:"), &opErr);
        if (!op) {
            return;
        }
        if ([op respondsToSelector:sel_registerName("setPurpose:")]) {
            ((void (*)(id, SEL, long long))objc_msgSend)(op, sel_registerName("setPurpose:"), 2LL); /* Unlock */
        }
        if ([op respondsToSelector:sel_registerName("setStopOnSuccess:")]) {
            ((void (*)(id, SEL, BOOL))objc_msgSend)(op, sel_registerName("setStopOnSuccess:"), YES);
        }
        NSError *startErr = nil;
        BOOL ok = [op respondsToSelector:sel_registerName("startWithError:")]
                      ? ((BOOL (*)(id, SEL, NSError *__autoreleasing *))objc_msgSend)(
                            op, sel_registerName("startWithError:"), &startErr)
                      : NO;
        if (ok) {
            sbTrace6(3,0,1,attempt);
            gScreenOffStandbyMatchOp = op;
            PDX_FP_LOG_INFO("SpringBoard armed screen-off Touch ID unlock standby");
        } else if (attempt < 2) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 600 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
                pdx_arm_screen_off_standby_on_main(expectedGen, attempt + 1);
            });
        }
    } @catch (NSException *ex) {
        (void)ex;
    }
}

static IMP orig_sbui_res_hasBioCap = NULL;
static BOOL hk_sbui_res_hasBioCap(id self, SEL _cmd) {
    BOOL origVal = orig_sbui_res_hasBioCap
                       ? ((BOOL (*)(id, SEL))orig_sbui_res_hasBioCap)(self, _cmd)
                       : NO;
    if (origVal || !gIsSpringBoard || !pdx_fp_ui_active()) {
        return origVal;
    }
    gLiveBioResource = self;
    @try {
        id keybag = pdx_get_obj_ivar(self, "_keybag");
        BOOL hasPasscode = (keybag && [keybag respondsToSelector:sel_registerName("hasPasscodeSet")])
                               ? ((BOOL (*)(id, SEL))objc_msgSend)(keybag, sel_registerName("hasPasscodeSet"))
                               : NO;
        if (hasPasscode) return NO;
        BOOL enrolled = [self respondsToSelector:sel_registerName("hasEnrolledIdentities")]
                            ? ((BOOL (*)(id, SEL))objc_msgSend)(self, sel_registerName("hasEnrolledIdentities"))
                            : (__atomic_load_n(&gCachedEnrolledCount, __ATOMIC_ACQUIRE) > 0U);
        if (!enrolled) return NO;
        id prof = pdx_get_obj_ivar(self, "_profileConnection");
        if (prof && [prof respondsToSelector:sel_registerName("isFingerprintUnlockAllowed")]) {
            if (!((BOOL (*)(id, SEL))objc_msgSend)(prof, sel_registerName("isFingerprintUnlockAllowed"))) {
                return NO;
            }
        }
        return YES;
    } @catch (NSException *ex) {
        (void)ex;
        return NO;
    }
}

static IMP orig_sbui_res_screenWillTurnOn = NULL;
static void hk_sbui_res_screenWillTurnOn(id self, SEL _cmd) {
    if (gIsSpringBoard && pdx_fp_ui_active()) {
        gLiveBioResource = self;
        gScreenOffState = NO;
        sbTrace6(1,0,gScreenOffStandbyMatchOp!=nil,0);
        sbDrainOnWake6();
        // Keep the BK owner alive through the matched callback, bounded to this screen epoch.
        const uint64_t standby = gScreenOffStandbyGen;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 480*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
            if (standby == gScreenOffStandbyGen && !gScreenOffState)
                pdx_cancel_screen_off_standby_on_main();
        });
    }
    if (orig_sbui_res_screenWillTurnOn) {
        ((void (*)(id, SEL))orig_sbui_res_screenWillTurnOn)(self, _cmd);
    }
}

static IMP orig_sbui_res_screenDidTurnOff = NULL;
static void hk_sbui_res_screenDidTurnOff(id self, SEL _cmd) {
    __atomic_store_n(&gLastSleep6, mach_absolute_time(), __ATOMIC_RELEASE);
    sbTrace6(2,0,0,0);
    __atomic_add_fetch(&gWakeUnlockGen, 1ULL, __ATOMIC_ACQ_REL);
    if (orig_sbui_res_screenDidTurnOff) {
        ((void (*)(id, SEL))orig_sbui_res_screenDidTurnOff)(self, _cmd);
    }
    if (gIsSpringBoard && pdx_fp_ui_active()) {
        gLiveBioResource = self;
        pdx_cancel_screen_off_standby_on_main();
        gScreenOffState = YES;
        const uint64_t myGen = gScreenOffStandbyGen;
        /* Arm after PDX_FP_PWR_SUPPRESS_WINDOW_NS (800 ms) lock-key cooldown clears. */
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 950 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            pdx_arm_screen_off_standby_on_main(myGen, 0);
        });
    }
}

static IMP orig_sbui_res_hasPoseidon = NULL;
static BOOL hk_sbui_res_hasPoseidon(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        gLiveBioResource = self;
        return YES;
    }
    return orig_sbui_res_hasPoseidon ? ((BOOL (*)(id, SEL))orig_sbui_res_hasPoseidon)(self, _cmd) : NO;
}

static IMP orig_sbui_res_hasPearl = NULL;
static BOOL hk_sbui_res_hasPearl(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return NO;
    return orig_sbui_res_hasPearl ? ((BOOL (*)(id, SEL))orig_sbui_res_hasPearl)(self, _cmd) : NO;
}

static IMP orig_sbui_passcodeRes_hasPoseidon = NULL;
static BOOL hk_sbui_passcodeRes_hasPoseidon(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_sbui_passcodeRes_hasPoseidon ? ((BOOL (*)(id, SEL))orig_sbui_passcodeRes_hasPoseidon)(self, _cmd) : NO;
}

static IMP orig_sbui_passcodeLock_poseidonCoaching = NULL;
static BOOL hk_sbui_passcodeLock_poseidonCoaching(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) return YES;
    return orig_sbui_passcodeLock_poseidonCoaching ? ((BOOL (*)(id, SEL))orig_sbui_passcodeLock_poseidonCoaching)(self, _cmd) : NO;
}

static IMP orig_poseidon_vc_viewDidLoad = NULL;
static void hk_poseidon_vc_viewDidLoad(id self, SEL _cmd) {
    if (orig_poseidon_vc_viewDidLoad) {
        ((void (*)(id, SEL))orig_poseidon_vc_viewDidLoad)(self, _cmd);
    }
    if (pdx_fp_ui_active()) {
        gLivePoseidonVC = self;
    }
}

static IMP orig_coversheet_vc_viewDidLoad = NULL;
static void hk_coversheet_vc_viewDidLoad(id self, SEL _cmd) {
    if (orig_coversheet_vc_viewDidLoad) {
        ((void (*)(id, SEL))orig_coversheet_vc_viewDidLoad)(self, _cmd);
    }
    if (pdx_fp_ui_active()) {
        gLiveCoverSheetVC = self;
    }
}

/* ---- Side-button normalized frame calibration hooks ---- */
static IMP orig_laui_physBtn_frame = NULL;
static PdxFpRect hk_laui_physBtn_frame(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        return pdx_side_button_normalized_frame();
    }
    if (orig_laui_physBtn_frame) {
        return ((PdxFpRect (*)(id, SEL))orig_laui_physBtn_frame)(self, _cmd);
    }
    PdxFpRect zero = { { 0.0, 0.0 }, { 0.0, 0.0 } };
    return zero;
}

static IMP orig_poseidon_icon_frame = NULL;
static PdxFpRect hk_poseidon_icon_frame(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        return pdx_side_button_normalized_frame();
    }
    if (orig_poseidon_icon_frame) {
        return ((PdxFpRect (*)(id, SEL))orig_poseidon_icon_frame)(self, _cmd);
    }
    PdxFpRect zero = { { 0.0, 0.0 }, { 0.0, 0.0 } };
    return zero;
}

/* ---- Eliminate Metal Face ID LAUIPearlGlyphView in SBUIProudLockIconView ---- */
static const char kAssocProudProxyKey = 0;

static IMP orig_proudLock_pearlGlyph = NULL;
static id hk_proudLock_pearlGlyph(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        id cached = objc_getAssociatedObject(self, &kAssocProudProxyKey);
        if (!cached) {
            cached = pdx_create_nonmetal_glyph_proxy();
            if (cached) {
                objc_setAssociatedObject(self, &kAssocProudProxyKey, cached, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
                /* Mirror original _pearlGlyphView lifecycle: populate _lazy_pearlGlyphView & mount into _iconContainerView */
                pdx_set_obj_ivar(self, "_lazy_pearlGlyphView", cached);
                id container = pdx_get_obj_ivar(self, "_iconContainerView");
                if (container && [container respondsToSelector:sel_registerName("addSubview:")]) {
                    ((void (*)(id, SEL, id))objc_msgSend)(container, sel_registerName("addSubview:"), cached);
                }
                if ([cached respondsToSelector:sel_registerName("setAlpha:")]) {
                    ((void (*)(id, SEL, double))objc_msgSend)(cached, sel_registerName("setAlpha:"), 0.0);
                }
            }
        }
        return cached;
    }
    return orig_proudLock_pearlGlyph ? ((id (*)(id, SEL))orig_proudLock_pearlGlyph)(self, _cmd) : nil;
}

static IMP orig_proudLock_pearlGlyphIfExists = NULL;
static id hk_proudLock_pearlGlyphIfExists(id self, SEL _cmd) {
    if (pdx_fp_ui_active()) {
        return objc_getAssociatedObject(self, &kAssocProudProxyKey);
    }
    return orig_proudLock_pearlGlyphIfExists ? ((id (*)(id, SEL))orig_proudLock_pearlGlyphIfExists)(self, _cmd) : nil;
}

static IMP orig_proudLock_resetPearlGlyph = NULL;
static void hk_proudLock_resetPearlGlyph(id self, SEL _cmd) {
    id cached = objc_getAssociatedObject(self, &kAssocProudProxyKey);
    if (cached) {
        if (gLiveGlyphProxy == cached) {
            gLiveGlyphProxy = nil;
        }
        objc_setAssociatedObject(self, &kAssocProudProxyKey, nil, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
    if (orig_proudLock_resetPearlGlyph) {
        ((void (*)(id, SEL))orig_proudLock_resetPearlGlyph)(self, _cmd);
    }
}

/* ============================================================================
 * 2. Read-Only SpringBoard Observer (IOServiceAddMatchingNotification + Per-Client Cursor)
 *    NEVER acquires activeWriteClient; skips duplicate SBUIBiometricEvent when bkdm active.
 * ============================================================================ */

static dispatch_queue_t   gBridgeQueue     = nil;
static IONotificationPortRef gMatchPortRef = NULL;
static io_iterator_t      gMatchIter       = IO_OBJECT_NULL;
static dispatch_source_t  gMachSource      = nil;
static io_connect_t       gFpConn          = IO_OBJECT_NULL;
static mach_port_t        gNotifyPort      = MACH_PORT_NULL;
static bool               gBridgeActive    = false;
static bool               gOpenRetryQueued = false;
static uint32_t           gOpenRetryAttempt = 0U; /* P1-27 (R6): bounded open retries, shared schedule */
static int                gEnrollNotifyTok = NOTIFY_TOKEN_INVALID;

static id pdx_get_bio_resource(void) {
    id res = gLiveBioResource;
    if (!res) {
        Class cls = objc_getClass("SBUIBiometricResource");
        if (cls && [cls respondsToSelector:sel_registerName("sharedInstance")]) {
            res = ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("sharedInstance"));
            if (res) gLiveBioResource = res;
        }
    }
    return res;
}

static void pdx_dispatch_sb_bio_event(unsigned long long sbEvent, bool bkdmActive) {
    if (bkdmActive) return; /* libBKDM1.dylib XPC callbacks already drive BiometricKit/SBUI */
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!pdx_fp_ui_active()) return;
        @try {
            id iface = gLiveBioKitInterface;
            SEL sendSel = sel_registerName("_sendDelegateEvent:");
            if (iface && [iface respondsToSelector:sendSel]) {
                ((void (*)(id, SEL, unsigned long long))objc_msgSend)(iface, sendSel, sbEvent);
            } else {
                id res = pdx_get_bio_resource();
                SEL notifySel = sel_registerName("_notifyObserversOfEvent:");
                if (res && [res respondsToSelector:notifySel]) {
                    ((void (*)(id, SEL, unsigned long long))objc_msgSend)(res, notifySel, sbEvent);
                }
            }

            id cs = gLiveCoverSheetVC;
            SEL csSel = sel_registerName("handleBiometricEvent:");
            if (cs && [cs respondsToSelector:csSel]) {
                ((void (*)(id, SEL, unsigned long long))objc_msgSend)(cs, csSel, sbEvent);
            }
        } @catch (NSException *ex) {
            (void)ex;
        }
    });
}

static void pdx_drain_kernel_events_locked(void);
static void sbDrainOnWake6(void) {
    if (!gBridgeQueue) return;
    dispatch_async(gBridgeQueue, ^{ pdx_drain_kernel_events_locked(); });
}
static void sbTrace6(uint32_t code,uint32_t seq,uint32_t state,uint32_t detail) {
    if (!gBridgeQueue || !gIsSpringBoard) return;
    dispatch_async(gBridgeQueue, ^{
        if (!gFpConn) return;
        FpUiTrace6 v={code,seq,state,detail};
        (void)IOConnectCallStructMethod(gFpConn,kFpSelUiTrace,&v,sizeof(v),NULL,NULL);
    });
}
static bool sbFresh6(uint64_t stampNs) {
    mach_timebase_info_data_t tb={0};
    if (mach_timebase_info(&tb)!=KERN_SUCCESS || !tb.denom || !stampNs) return false;
    const uint64_t now=mach_absolute_time();
    const uint64_t edge=__atomic_load_n(&gLastSleep6,__ATOMIC_ACQUIRE);
    const uint64_t ns=(now/tb.denom)*tb.numer+(now%tb.denom)*tb.numer/tb.denom;
    const uint64_t sleepNs=(edge/tb.denom)*tb.numer+(edge%tb.denom)*tb.numer/tb.denom;
    return ns>=stampNs && ns-stampNs<2000000000ULL && stampNs>=sleepNs;
}

static void pdx_dismiss_lockscreen_if_still_locked(bool turnOnFirst,uint32_t seq,uint32_t attempt) {
    if (!pdx_fp_ui_active()) return;
    @try {
        Class lsmCls = objc_getClass("SBLockScreenManager");
        if (lsmCls && [lsmCls respondsToSelector:sel_registerName("sharedInstanceIfExists")]) {
            id lsm = ((id (*)(id, SEL))objc_msgSend)((id)lsmCls, sel_registerName("sharedInstanceIfExists"));
            SEL isLockedSel = sel_registerName("isUILocked");
            BOOL locked = (lsm && [lsm respondsToSelector:isLockedSel])
                              ? ((BOOL (*)(id, SEL))objc_msgSend)(lsm, isLockedSel)
                              : NO;
            sbTrace6(6,seq,locked,attempt);
            if (locked) {
                id res=pdx_get_bio_resource();
                id kb=res ? pdx_get_obj_ivar(res,"_keybag") : nil;
                id policy=res ? pdx_get_obj_ivar(res,"_profileConnection") : nil;
                SEL pc=sel_registerName("hasPasscodeSet");
                SEL allow=sel_registerName("isFingerprintUnlockAllowed");
                if (!kb || ![kb respondsToSelector:pc] || ((BOOL(*)(id,SEL))objc_msgSend)(kb,pc) ||
                    ![policy respondsToSelector:allow] || !((BOOL(*)(id,SEL))objc_msgSend)(policy,allow)) {
                    sbTrace6(9,seq,1,attempt);
                    return;
                }
                SEL unlockSel = sel_registerName("unlockUIFromSource:withOptions:");
                if ([lsm respondsToSelector:unlockSel]) {
                    /* 24A446 SpringBoardUI NSStringFromUnlockSource: 12 is Siri.
                     * Mesa goes through CoverSheet's native Touch ID policy checks. */
                    const int mesaSource = 1023;
                    NSDictionary *opts = turnOnFirst ? @{@"SBUIUnlockOptionsTurnOnScreenFirstKey": @YES} : nil;
                    const BOOL result=((BOOL (*)(id, SEL, int, id))objc_msgSend)(lsm,unlockSel,mesaSource,opts);
                    sbTrace6(7,seq,result?1:0,attempt);
                } else {
                    sbTrace6(9,seq,2,attempt);
                }
            }
        }
    } @catch (NSException *ex) {
        (void)ex;
    }
}

static void pdx_trigger_passwordless_unlock(bool bkdmActive, bool wake,uint32_t seq,uint64_t stampNs) {
    const uint64_t generation = __atomic_add_fetch(&gWakeUnlockGen, 1ULL, __ATOMIC_ACQ_REL);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (generation != __atomic_load_n(&gWakeUnlockGen, __ATOMIC_ACQUIRE)) return;
        if (!pdx_fp_ui_active()) return;
        @try {
            if (!sbFresh6(stampNs)) {sbTrace6(9,seq,3,0);return;}
            sbTrace6(5,seq,wake,gScreenOffState);
            if (!bkdmActive) {
                /* Fallback F3a-1 mode: deliver IdentityMatch (3) only; do NOT call _sendDelegateEvent:4
                 * (SBUIBiometricResource::handleEvent: drops case 4; _updateHandlersForEvent:4 relocks
                 * when _isMatchingEnabled == 0!). */
                id iface = gLiveBioKitInterface;
                SEL sendSel = sel_registerName("_sendDelegateEvent:");
                if (iface && [iface respondsToSelector:sendSel]) {
                    ((void (*)(id, SEL, unsigned long long))objc_msgSend)(iface, sendSel, kSBUIBioEvtIdentityMatch);
                } else {
                    id res = pdx_get_bio_resource();
                    SEL notifySel = sel_registerName("_notifyObserversOfEvent:");
                    if (res && [res respondsToSelector:notifySel]) {
                        ((void (*)(id, SEL, unsigned long long))objc_msgSend)(res, notifySel, kSBUIBioEvtIdentityMatch);
                    }
                }
            }

            /* Complete Poseidon side-button coaching animation if visible */
            id pvc = gLivePoseidonVC;
            if (pvc) {
                SEL fillSel = sel_registerName("fillRestToOpenWithDuration:");
                if ([pvc respondsToSelector:fillSel]) {
                    ((void (*)(id, SEL, double))objc_msgSend)(pvc, fillSel, 0.18);
                }
                SEL coachSel = sel_registerName("showCoaching:");
                if ([pvc respondsToSelector:coachSel]) {
                    ((void (*)(id, SEL, BOOL))objc_msgSend)(pvc, coachSel, NO);
                }
            }

            /* Show non-Metal LAUICheckmarkLayer confirmation on proxy glyph if active */
            id proxy = gLiveGlyphProxy;
            if (proxy && [proxy respondsToSelector:sel_registerName("setState:animated:")]) {
                ((void (*)(id, SEL, long long, BOOL))objc_msgSend)(
                    proxy, sel_registerName("setState:animated:"), 4, YES);
            }

            const int delays[]={120,320,650,1050,1450};
            for (int i=0;i<5;i++) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,delays[i]*NSEC_PER_MSEC),
                               dispatch_get_main_queue(), ^{
                    if (generation!=__atomic_load_n(&gWakeUnlockGen,__ATOMIC_ACQUIRE) ||
                        !sbFresh6(stampNs) || !pdx_fp_ui_active()) return;
                    if (i==4) {
                        sbTrace6(8,seq,pdx_sb_is_ui_locked_on_main(),gScreenOffState);
                        return;
                    }
                    if (gScreenOffState) { sbTrace6(9,seq,4,i);return; }
                    pdx_dismiss_lockscreen_if_still_locked(wake && gScreenOffState,seq,i);
                });
            }
        } @catch (NSException *ex) {
            (void)ex;
        }
    });
}

static void pdx_trigger_nomatch_feedback(bool bkdmActive) {
    pdx_dispatch_sb_bio_event(kSBUIBioEvtMatchFailed, bkdmActive);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!pdx_fp_ui_active()) return;
        @try {
            id proxy = gLiveGlyphProxy;
            if (proxy && [proxy respondsToSelector:sel_registerName("pdxShake")]) {
                ((void (*)(id, SEL))objc_msgSend)(proxy, sel_registerName("pdxShake"));
            }
        } @catch (NSException *ex) {
            (void)ex;
        }
    });
}

static void pdx_refresh_cached_state_locked(void) {
    if (gFpConn == IO_OBJECT_NULL) return;
    FpStateOut st;
    memset(&st, 0, sizeof(st));
    size_t outSz = sizeof(st);
    kern_return_t kr = IOConnectCallStructMethod(gFpConn, kFpSelGetState, NULL, 0, &st, &outSz);
    if (kr == KERN_SUCCESS && outSz == sizeof(st) && st.magic == PDX_FP_BRIDGE_MAGIC) {
        if (st.ver != PDX_FP_BRIDGE_ABI_VERSION) {
            PDX_FP_LOG_ERROR("PdxFpService ABI mismatch kernel=%u expected=%u",
                         (unsigned)st.ver, (unsigned)PDX_FP_BRIDGE_ABI_VERSION);
            return;
        }
        uint32_t prev = __atomic_exchange_n(&gCachedEnrolledCount, st.enrolledCount, __ATOMIC_ACQ_REL);
        if (gIsSpringBoard && prev != st.enrolledCount) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!pdx_fp_ui_active()) return;
                @try {
                    id res = pdx_get_bio_resource();
                    SEL reevalSel = sel_registerName("_matchingAllowedStateMayHaveChangedForReason:");
                    if (res && [res respondsToSelector:reevalSel]) {
                        ((void (*)(id, SEL, id))objc_msgSend)(res, reevalSel, @"PdxEnrollmentChanged");
                    }
                } @catch (NSException *ex) {
                    (void)ex;
                }
            });
        }
    } else if (kr != KERN_SUCCESS) {
        PDX_FP_LOG_ERROR("kFpSelGetState failed kr=0x%x sz=%zu", (unsigned)kr, outSz);
    }
}

static void pdx_drain_kernel_events_locked(void) {
    if (gFpConn == IO_OBJECT_NULL) return;
    if (gNotifyPort != MACH_PORT_NULL) {
        struct {
            mach_msg_header_t  hdr;
            uint8_t            body[128];
            mach_msg_trailer_t trailer;
        } msg;
        while (mach_msg(&msg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                        (mach_msg_size_t)sizeof(msg), gNotifyPort, 0, MACH_PORT_NULL) == KERN_SUCCESS) {
            /* drained */
        }
    }
    bool sawOverflow = false;
    bool morePending = false;
    /* P1-24: Drain up to 128 events per turn and re-schedule on MORE_PENDING so backlog never stalls! */
    for (int i = 0; i < 128; i++) {
        FpEvent evt;
        memset(&evt, 0, sizeof(evt));
        size_t outSz = sizeof(evt);
        kern_return_t kr = IOConnectCallStructMethod(gFpConn, kFpSelPollEvent, NULL, 0, &evt, &outSz);
        if (kr != KERN_SUCCESS || outSz != sizeof(evt) || evt.type == kFpEvtNone) {
            morePending = false;
            break;
        }
        if ((evt.evtFlags & PDX_FP_EVT_FLAG_RING_DROPPED) != 0U) {
            sawOverflow = true;
        }
        morePending = ((evt.evtFlags & PDX_FP_EVT_FLAG_MORE_PENDING) != 0U);
        const bool bkdmActive = ((evt.evtFlags & PDX_FP_EVT_FLAG_BKDM_ACTIVE) != 0U);
        switch (evt.type) {
            case kFpEvtWotTouch:
                pdx_dispatch_sb_bio_event(kSBUIBioEvtFingerOn, bkdmActive);
                break;
            case kFpEvtFingerOff:
                pdx_dispatch_sb_bio_event(kSBUIBioEvtFingerOff, bkdmActive);
                break;
            case kFpEvtMatch:
                sbTrace6(4,(uint32_t)evt.seq,evt.evtFlags & 255U,evt.fid!=0);
                if (evt.wcDelta == 0U && evt.fid && sbFresh6(evt.timestampNs) &&
                    (evt.evtFlags & PDX_FP_EVT_FLAG_LOCK_REQUEST) &&
                    ((evt.evtFlags & PDX_FP_EVT_FLAG_UNLOCK_ALLOWED) != 0U) &&
                    ((evt.evtFlags & PDX_FP_EVT_FLAG_PRESENCE_ONLY) == 0U)) {
                    pdx_trigger_passwordless_unlock(bkdmActive, (evt.evtFlags & PDX_FP_EVT_FLAG_WAKE_DISPLAY) != 0U,(uint32_t)evt.seq,evt.timestampNs);
                }
                break;
            case kFpEvtNoMatch:
                pdx_trigger_nomatch_feedback(bkdmActive);
                break;
            case kFpEvtEnrollComplete:
                pdx_refresh_cached_state_locked();
                break;
            default:
                break;
        }
    }
    if (sawOverflow) {
        /* P2-28: Resync state after ring overflow */
        PDX_FP_LOG_ERROR("SpringBoard event ring overflow detected; resyncing state");
        pdx_refresh_cached_state_locked();
    }
    if (morePending && gBridgeQueue) {
        dispatch_async(gBridgeQueue, ^{
            pdx_drain_kernel_events_locked();
        });
    }
}

static void pdx_open_fp_service_locked(io_service_t svc);

static void pdx_schedule_open_retry_locked(void) {
    if (gOpenRetryQueued || !gBridgeQueue) return;
    /* P1-27 (R6): same bounded 1..30 s schedule as observer registration (was fixed 5 s, unbounded).
     * After PDX_FP_RETRY_MAX_ATTEMPTS we stop; a fresh kIOMatchedNotification (service re-publish)
     * resets the budget in pdx_service_matched_cb. */
    const uint32_t delayMs = pdx_fp_retry_delay_ms(gOpenRetryAttempt);
    if (delayMs == 0U) {
        PDX_FP_LOG_ERROR("SpringBoard PdxFpService open retries exhausted (%u attempts)",
                         (unsigned)gOpenRetryAttempt);
        return;
    }
    ++gOpenRetryAttempt;
    gOpenRetryQueued = true;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delayMs * (int64_t)NSEC_PER_MSEC), gBridgeQueue, ^{
        gOpenRetryQueued = false;
        if (!pdx_fp_ui_active() || gFpConn != IO_OBJECT_NULL) return;
        CFMutableDictionaryRef m = IOServiceMatching(PDX_FP_SERVICE_NAME);
        if (!m) return;
        io_service_t s2 = IOServiceGetMatchingService(kIOMainPortDefault, m);
        if (s2 != IO_OBJECT_NULL) {
            pdx_open_fp_service_locked(s2);
            IOObjectRelease(s2);
        }
    });
}

static void pdx_open_fp_service_locked(io_service_t svc) {
    if (gFpConn != IO_OBJECT_NULL || svc == IO_OBJECT_NULL) return;

    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) {
        PDX_FP_LOG_ERROR("SpringBoard IOServiceOpen PdxFpService failed kr=0x%x", (unsigned)kr);
        pdx_schedule_open_retry_locked();
        return;
    }

    mach_port_t port = MACH_PORT_NULL;
    kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        PDX_FP_LOG_ERROR("SpringBoard mach_port_allocate failed kr=0x%x", (unsigned)kr);
        IOServiceClose(conn);
        pdx_schedule_open_retry_locked();
        return;
    }
    kr = IOConnectSetNotificationPort(conn, 0, port, 0);
    if (kr != KERN_SUCCESS) {
        PDX_FP_LOG_ERROR("SpringBoard IOConnectSetNotificationPort failed kr=0x%x", (unsigned)kr);
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
        IOServiceClose(conn);
        pdx_schedule_open_retry_locked();
        return;
    }

    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, (uintptr_t)port, 0, gBridgeQueue);
    if (!src) {
        PDX_FP_LOG_ERROR("SpringBoard dispatch_source_create MACH_RECV failed");
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
        IOServiceClose(conn);
        pdx_schedule_open_retry_locked();
        return;
    }

    gFpConn       = conn;
    gNotifyPort   = port;
    gMachSource   = src;
    sbTrace6(0,0,1,0);
    gBridgeActive = true;
    gOpenRetryAttempt = 0U;
    PDX_FP_LOG_INFO("SpringBoard read-only observer connected to PdxFpService (ABI v%u)",
                (unsigned)PDX_FP_BRIDGE_ABI_VERSION);
    pdx_refresh_cached_state_locked();

    dispatch_source_set_event_handler(src, ^{
        pdx_drain_kernel_events_locked();
    });
    dispatch_source_set_cancel_handler(src, ^{
        mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
        IOServiceClose(conn);
        if (gNotifyPort == port) gNotifyPort = MACH_PORT_NULL;
        if (gFpConn == conn) gFpConn = IO_OBJECT_NULL;
        gBridgeActive = false;
    });
    dispatch_resume(src);
}

static void pdx_service_matched_cb(void *refCon, io_iterator_t iterator) {
    (void)refCon;
    io_service_t svc;
    while ((svc = IOIteratorNext(iterator)) != IO_OBJECT_NULL) {
        if (pdx_fp_ui_active() && gFpConn == IO_OBJECT_NULL) {
            gOpenRetryAttempt = 0U; /* fresh publish => fresh retry budget */
            pdx_open_fp_service_locked(svc);
        }
        IOObjectRelease(svc);
    }
}

/* P1-27: Bounded exponential-backoff retry if observer registration fails transiently on cold boot! */
static void pdx_register_service_observer_locked(uint32_t attempt) {
    if (gMatchPortRef != NULL || !gBridgeQueue) return;

    IONotificationPortRef portRef = IONotificationPortCreate(kIOMainPortDefault);
    io_iterator_t iter = IO_OBJECT_NULL;
    kern_return_t kr = KERN_FAILURE;
    if (portRef) {
        IONotificationPortSetDispatchQueue(portRef, gBridgeQueue);
        CFMutableDictionaryRef match = IOServiceMatching(PDX_FP_SERVICE_NAME);
        if (match) {
            kr = IOServiceAddMatchingNotification(
                portRef, kIOMatchedNotification, match,
                pdx_service_matched_cb, NULL, &iter);
        }
    }
    if (portRef && kr == KERN_SUCCESS && iter != IO_OBJECT_NULL) {
        gMatchPortRef = portRef;
        gMatchIter    = iter;
        pdx_service_matched_cb(NULL, gMatchIter);
        return;
    }

    if (iter != IO_OBJECT_NULL) IOObjectRelease(iter);
    if (portRef != NULL) IONotificationPortDestroy(portRef);

    PDX_FP_LOG_ERROR("SpringBoard observer registration failed attempt=%u kr=0x%x",
                 (unsigned)attempt, (unsigned)kr);
    const uint32_t delayMs = pdx_fp_retry_delay_ms(attempt); /* P1-27 (R6): shared, unit-tested schedule */
    if (delayMs != 0U) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delayMs * (int64_t)NSEC_PER_MSEC),
                       gBridgeQueue, ^{
            pdx_register_service_observer_locked(attempt + 1U);
        });
    }
}

static void pdx_start_springboard_bridge(void) {
    if (!gIsSpringBoard || !pdx_fp_ui_active()) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gBridgeQueue = dispatch_queue_create("org.unixnu.fp.sb-bridge", DISPATCH_QUEUE_SERIAL);
        if (!gBridgeQueue) {
            PDX_FP_LOG_ERROR("SpringBoard bridge dispatch_queue_create failed");
            return;
        }

        /* Refresh cached enrolled count whenever libBKDM1 enrolls/deletes templates */
        uint32_t ns = notify_register_dispatch("com.apple.BiometricKit.enrollmentChanged",
                                               &gEnrollNotifyTok, gBridgeQueue, ^(int token) {
            (void)token;
            pdx_refresh_cached_state_locked();
        });
        if (ns != NOTIFY_STATUS_OK) {
            PDX_FP_LOG_ERROR("notify_register_dispatch enrollmentChanged failed status=%u", (unsigned)ns);
        }

        /* Auto-attach seamlessly even if PdxFpService publishes minutes after boot via 27027 FP_PUT */
        dispatch_async(gBridgeQueue, ^{
            pdx_register_service_observer_locked(0U);
        });
    });
}

/* ============================================================================
 * 3. Hook Installation & Dynamic Image Load Callback
 * ============================================================================ */

static void pdx_install_fp_hooks(void) {
    if (!pdx_fp_ui_active()) return;
    os_unfair_lock_lock(&gHookLock);

    /* LACMobileGestalt (LocalAuthenticationCore) */
    swizzle_exact("LACMobileGestalt", "deviceIsPoseidon",
                  (IMP)hk_lac_deviceIsPoseidon, &orig_lac_deviceIsPoseidon, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "deviceHasTouchID",
                  (IMP)hk_lac_deviceHasTouchID, &orig_lac_deviceHasTouchID, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "deviceHasFaceID",
                  (IMP)hk_lac_deviceHasFaceID, &orig_lac_deviceHasFaceID, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "deviceHasOpticID",
                  (IMP)hk_lac_deviceHasOpticID, &orig_lac_deviceHasOpticID, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "deviceHasSpecialTouchID",
                  (IMP)hk_lac_deviceHasSpecialTouchID, &orig_lac_deviceHasSpecialTouchID, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "deviceSupportsSecureDoubleClick",
                  (IMP)hk_lac_supportsDoubleClick, &orig_lac_supportsDoubleClick, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "deviceHasSecureDoublePressHW",
                  (IMP)hk_lac_hasDoublePressHW, &orig_lac_hasDoublePressHW, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "deviceHasTouchIDAndSecureDoublePress",
                  (IMP)hk_lac_touchIdAndDoublePress, &orig_lac_touchIdAndDoublePress, true, 'B', sizeof(BOOL));
    swizzle_exact("LACMobileGestalt", "builtinBiometryType",
                  (IMP)hk_lac_builtinBiometryType, &orig_lac_builtinBiometryType, true, 'q', sizeof(long long));

    /* SpringBoardUIServices: _SBUIBiometricKitInterface & SBUIBiometricResource */
    swizzle_exact("_SBUIBiometricKitInterface", "init",
                  (IMP)hk_sbui_iface_init, &orig_sbui_iface_init, false, '@', 0);
    swizzle_exact("_SBUIBiometricKitInterface", "isTouchIDCapable",
                  (IMP)hk_sbui_iface_isTouchID, &orig_sbui_iface_isTouchID, false, 'B', sizeof(BOOL));
    swizzle_exact("_SBUIBiometricKitInterface", "isPearlIDCapable",
                  (IMP)hk_sbui_iface_isPearlID, &orig_sbui_iface_isPearlID, false, 'B', sizeof(BOOL));
    swizzle_exact("_SBUIBiometricKitInterface", "hasEnrolledIdentities",
                  (IMP)hk_sbui_iface_hasEnrolled, &orig_sbui_iface_hasEnrolled, false, 'B', sizeof(BOOL));
    swizzle_exact("_SBUIBiometricKitInterface", "enableBackgroundFingerDetection:error:",
                  (IMP)hk_sbui_iface_enableBgFdet, &orig_sbui_iface_enableBgFdet, false, 'B', sizeof(BOOL));

    swizzle_exact("SBUIBiometricResource", "initWithBiometricKitInterface:",
                  (IMP)hk_sbui_res_init, &orig_sbui_res_init, false, '@', 0);
    if (gIsSpringBoard) {
        swizzle_exact("SBUIBiometricResource", "hasBiometricAuthenticationCapabilityEnabled",
                      (IMP)hk_sbui_res_hasBioCap, &orig_sbui_res_hasBioCap, false, 'B', sizeof(BOOL));
        swizzle_exact("SBUIBiometricResource", "noteScreenWillTurnOn",
                      (IMP)hk_sbui_res_screenWillTurnOn, &orig_sbui_res_screenWillTurnOn, false, 'v', 0);
        swizzle_exact("SBUIBiometricResource", "noteScreenDidTurnOff",
                      (IMP)hk_sbui_res_screenDidTurnOff, &orig_sbui_res_screenDidTurnOff, false, 'v', 0);
    }
    swizzle_exact("SBUIBiometricResource", "hasPoseidonSupport",
                  (IMP)hk_sbui_res_hasPoseidon, &orig_sbui_res_hasPoseidon, false, 'B', sizeof(BOOL));
    swizzle_exact("SBUIBiometricResource", "hasPearlSupport",
                  (IMP)hk_sbui_res_hasPearl, &orig_sbui_res_hasPearl, false, 'B', sizeof(BOOL));
    swizzle_exact("SBUIPasscodeBiometricResource", "hasPoseidonSupport",
                  (IMP)hk_sbui_passcodeRes_hasPoseidon, &orig_sbui_passcodeRes_hasPoseidon, false, 'B', sizeof(BOOL));
    swizzle_exact("SBUIPasscodeLockViewBase", "supportsPoseidonCoaching",
                  (IMP)hk_sbui_passcodeLock_poseidonCoaching, &orig_sbui_passcodeLock_poseidonCoaching, false, 'B', sizeof(BOOL));

    /* Poseidon / CoverSheet lifecycle observers */
    swizzle_exact("SBUIPoseidonContainerViewController", "viewDidLoad",
                  (IMP)hk_poseidon_vc_viewDidLoad, &orig_poseidon_vc_viewDidLoad, false, 'v', 0);
    swizzle_exact("CSCoverSheetViewController", "viewDidLoad",
                  (IMP)hk_coversheet_vc_viewDidLoad, &orig_coversheet_vc_viewDidLoad, false, 'v', 0);

    /* Side-button normalized coordinates (PDX234 right edge) */
    swizzle_exact("LAUIPhysicalButtonView", "_physicalButtonNormalizedFrame",
                  (IMP)hk_laui_physBtn_frame, &orig_laui_physBtn_frame, false, '{', sizeof(PdxFpRect));
    swizzle_exact("SBUIPoseidonIconView", "_physicalButtonNormalizedFrame",
                  (IMP)hk_poseidon_icon_frame, &orig_poseidon_icon_frame, false, '{', sizeof(PdxFpRect));

    /* Eliminate Metal Face ID sphere in SBUIProudLockIconView */
    swizzle_exact("SBUIProudLockIconView", "_pearlGlyphView",
                  (IMP)hk_proudLock_pearlGlyph, &orig_proudLock_pearlGlyph, false, '@', 0);
    swizzle_exact("SBUIProudLockIconView", "_pearlGlyphViewIfExists",
                  (IMP)hk_proudLock_pearlGlyphIfExists, &orig_proudLock_pearlGlyphIfExists, false, '@', 0);
    swizzle_exact("SBUIProudLockIconView", "_resetPearlGlyphView",
                  (IMP)hk_proudLock_resetPearlGlyph, &orig_proudLock_resetPearlGlyph, false, 'v', 0);

    /* Intra-DSC BiometricKit / BiometricKitUI / DaemonUtils / PSCapabilityManager hooks */
    swizzle_exact("BKDeviceTouchID", "deviceAvailableWithFailure:",
                  (IMP)hk_bk_touchid_avail, &orig_bk_touchid_avail, true, 'B', sizeof(BOOL));
    swizzle_exact("BKDevicePearl", "deviceAvailableWithFailure:",
                  (IMP)hk_bk_pearl_avail, &orig_bk_pearl_avail, true, 'B', sizeof(BOOL));
    swizzle_exact("BKDevice", "deviceWithDescriptor:error:",
                  (IMP)hk_bk_dev_with_desc, &orig_bk_dev_with_desc, true, '@', 0);
    swizzle_exact("PABSPasscodeLockController", "init",
                  (IMP)hk_pabs_lock_init, &orig_pabs_lock_init, false, '@', 0);
    if (gIsPreferences) {
        swizzle_exact("PABSBiometricController", "pushPasscodePane",
                      (IMP)hk_pabs_pushPasscodePane, &orig_pabs_pushPasscodePane, false, 'v', 0);
        swizzle_exact("PABSPasscodeAndBiometrics_Common", "isUnlockEnabled",
                      (IMP)hk_pabs_common_isUnlockEnabled, &orig_pabs_common_isUnlockEnabled, false, 'B', sizeof(BOOL));
    }
    swizzle_exact("BiometricKitXPCClientConnection", "connectionWithDeviceType:",
                  (IMP)hk_bk_conn_for_type, &orig_bk_conn_for_type, true, '@', 0);
    swizzle_exact("BiometricKitXPCClient", "init",
                  (IMP)hk_bk_xpc_client_init, &orig_bk_xpc_client_init, false, '@', 0);
    swizzle_exact("BiometricKit", "isTouchIDCapable",
                  (IMP)hk_bk_is_tid_capable, &orig_bk_is_tid_capable, false, 'B', sizeof(BOOL));
    swizzle_exact("DaemonUtils", "deviceHasTouchID",
                  (IMP)hk_du_has_touchid, &orig_du_has_touchid, true, 'B', sizeof(BOOL));
    swizzle_exact("DaemonUtils", "deviceHasPearl",
                  (IMP)hk_du_has_pearl, &orig_du_has_pearl, true, 'B', sizeof(BOOL));
    swizzle_exact("BKUIDevice", "isNonHomeButtonTouchIDDevice",
                  (IMP)hk_bkui_non_home_btn, &orig_bkui_non_home_btn, false, 'B', sizeof(BOOL));
    swizzle_exact("BKUIDevice", "isEnrolledInFaceID",
                  (IMP)hk_bkui_enrolled_faceid, &orig_bkui_enrolled_faceid, false, 'B', sizeof(BOOL));
    swizzle_exact("BKUIPearlEnrollController", "isPearlAvailable",
                  (IMP)hk_bkui_pearl_avail, &orig_bkui_pearl_avail, true, 'B', sizeof(BOOL));
    swizzle_exact("PSCapabilityManager", "capabilityAnswer:",
                  (IMP)hk_ps_cap_answer, &orig_ps_cap_answer, false, '@', 0);

    os_unfair_lock_unlock(&gHookLock);
}

static void pdx_dyld_image_added(const struct mach_header *mh, intptr_t slide) {
    (void)mh;
    (void)slide;
    pdx_install_fp_hooks();
}

__attribute__((constructor))
static void pdx_fp_dylib_ctor(void) {
    @autoreleasepool {
        pdx_init_proc_flags();
        if (!pdx_fp_ui_active()) {
            if (gProcWhitelisted && gBootArgDisabled) {
                PDX_FP_LOG_INFO("UniXNUFP disabled via pdx-fp-ui=0 boot-arg");
            }
            return;
        }
        pdx_sync_mg_global_cache(true);
        pdx_install_fp_hooks();
        _dyld_register_func_for_add_image(pdx_dyld_image_added);
        pdx_start_springboard_bridge();
        PDX_FP_LOG_INFO("UniXNUFP initialized (hooks=%d, ABI v%u)",
                    gSwizzledCount, (unsigned)PDX_FP_BRIDGE_ABI_VERSION);
    }
}
