/*
 * UniXNULayout.dylib — PDX234 (Sony Xperia 1 V, 1096x2560 @ 120Hz, 21:9, 0pt corners, no notch)
 * Userland layout adaptation for iOS 27.0.1 (24A446):
 *   1. True 0 pt display corner radius (MobileGestalt + UISDeviceContext + UIScreen + UITraitCollection)
 *   2. Slim top/bottom safe area & zero landscape side insets (UISApplicationSupportDisplayEdgeInfo)
 *   3. Edge-hugging compact status bar without fake notch/island indentation
 *      (STUIStatusBarVisualProvider_DynamicSplit + _UIStatusBarVisualProvider_DynamicSplit
 *       + SquishyLayout leading/trailing edge anchoring + Control Center expanded insets/scale)
 *
 * Strictly zero PII in logs; all ObjC swizzles verify class, method, and type encoding.
 */

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach-o/dyld.h>
#import <os/lock.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <math.h>

/* ---- Layout constants (points; runtime screen is @2x 548x1280 pt, dynamically reads W) ---- */
static const double kPdxStatusBarHeight          = 32.0;
static const double kPdxStatusBarEdgeH           = 12.0;   /* 10-14 pt target */
static const double kPdxSensorTopY               = 0.0; /* non-aperture split */
static const double kPdxSensorHeight             = 28.5;
static const double kPdxSensorWidth              = 40.0;
static const double kPdxExpandedEdgeH            = 10.0;

static const double kPdxSafeTopPortrait          = 32.0;   /* clears y=[8..21] status bar with 11 pt breathing room */
static const double kPdxSafeBottomPortrait       = 16.0;   /* slim home bar, preserves swipe */
static const double kPdxSafeBottomLandscape      = 14.0;   /* zero left/right side notch */
static const double kPdxHomeAffordanceAllowance  = 16.0;   /* keeps keyboard globe/emoji dock intact */

/* ---- Geometry structs matching arm64e UIKit ABI ---- */
typedef struct {
    double x;
    double y;
} PdxPoint;

typedef struct {
    double width;
    double height;
} PdxSize;

typedef struct {
    PdxPoint origin;
    PdxSize size;
} PdxRect;

typedef struct {
    double top;
    double left;
    double bottom;
    double right;
} PdxEdgeInsets;

/* NSLayoutAttribute / NSLayoutRelation constants */
enum {
    kAttrLeft     = 1,
    kAttrRight    = 2,
    kAttrTop      = 3,
    kAttrBottom   = 4,
    kAttrLeading  = 5,
    kAttrTrailing = 6,
    kAttrCenterX  = 9,
};

/* ---- MobileGestalt __DATA,__interpose ---- */
extern CFTypeRef MGCopyAnswer(CFStringRef question, CFDictionaryRef options);
extern float MGGetFloat32Answer(CFStringRef question, float defaultValue);

static bool is_corner_radius_key(CFStringRef key) {
    if (!key) return false;
    if (CFEqual(key, CFSTR("DeviceCornerRadius")) ||
        CFEqual(key, CFSTR("display-corner-radius")) ||
        CFEqual(key, CFSTR("oPeik/9e8lQWMszEjbPzng"))) {
        return true;
    }
    return false;
}

static CFTypeRef pdx_MGCopyAnswer(CFStringRef question, CFDictionaryRef options) {
    if (is_corner_radius_key(question)) {
        float zero = 0.0f;
        return CFNumberCreate(kCFAllocatorDefault, kCFNumberFloat32Type, &zero);
    }
    return MGCopyAnswer(question, options);
}

static float pdx_MGGetFloat32Answer(CFStringRef question, float defaultValue) {
    if (is_corner_radius_key(question)) {
        return 0.0f;
    }
    return MGGetFloat32Answer(question, defaultValue);
}

typedef struct {
    const void *replacement;
    const void *replacee;
} pdx_interpose_t;

__attribute__((used, section("__DATA,__interpose")))
static const pdx_interpose_t kPdxMgInterpose[] = {
    { (const void *)pdx_MGCopyAnswer,       (const void *)MGCopyAnswer       },
    { (const void *)pdx_MGGetFloat32Answer, (const void *)MGGetFloat32Answer },
};

/* ---- Safe swizzle infrastructure (deduplicated per Method, ABI-size verified) ---- */
static os_unfair_lock gHookLock = OS_UNFAIR_LOCK_INIT;
static int gInstalledHooks = 0;

enum { kMaxSwizzled = 128 };
static Method gSwizzledMethods[kMaxSwizzled];
static int gSwizzledCount = 0;

static bool already_swizzled(Method m) {
    for (int i = 0; i < gSwizzledCount; i++) {
        if (gSwizzledMethods[i] == m) return true;
    }
    return false;
}

static bool class_declares_method(Class cls, SEL sel, bool isClass) {
    Class target = isClass ? object_getClass((id)cls) : cls;
    if (!target) return false;
    unsigned int count = 0;
    Method *list = class_copyMethodList(target, &count);
    bool found = false;
    if (list) {
        for (unsigned int i = 0; i < count; i++) {
            if (method_getName(list[i]) == sel) {
                found = true;
                break;
            }
        }
        free(list);
    }
    return found;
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
                          char expectedRetKind, NSUInteger expectedRetSize,
                          bool requireOwnMethod) {
    Class cls = objc_getClass(clsName);
    if (!cls) return false;
    SEL sel = sel_registerName(selName);
    if (requireOwnMethod && !class_declares_method(cls, sel, isClass)) {
        return false;
    }
    Method m = isClass ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m || (isClass && !class_isMetaClass(object_getClass((id)cls)))) return false;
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
    gInstalledHooks++;
    return true;
}

/* ---- Helper: process name ---- */
static const char *pdx_proc_name(void) {
    static char buf[64] = {0};
    if (buf[0] == '\0') {
        const char *pn = getprogname();
        if (pn && pn[0]) {
            strlcpy(buf, pn, sizeof(buf));
        } else {
            strlcpy(buf, "unknown", sizeof(buf));
        }
    }
    return buf;
}

static void pdx_append_file(const char *path, const char *line) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) {
        size_t len = strlen(line);
        ssize_t wr = write(fd, line, len);
        (void)wr;
        close(fd);
    }
}

/* ============================================================================
 * 1. Zero corner radius hooks (UIScreen, UITraitCollection, UISDeviceContext)
 * ============================================================================ */

static double hk_return_zero_double(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 0.0;
}

static IMP orig_uisDeviceContext_floatForKey = NULL;
static double hk_uisDeviceContext_floatForKey(id self, SEL _cmd, id key) {
    if (key && [key isKindOfClass:[NSString class]] &&
        [(NSString *)key isEqualToString:@"UISDeviceContextDeviceCornerRadiusKey"]) {
        return 0.0;
    }
    return ((double (*)(id, SEL, id))orig_uisDeviceContext_floatForKey)(self, _cmd, key);
}

static IMP orig_uisDeviceContext_initWithValues = NULL;
static id hk_uisDeviceContext_initWithValues(id self, SEL _cmd, id dict) {
    id useDict = dict;
    if (dict && [dict isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)dict;
        if ([d objectForKey:@"UISDeviceContextDeviceCornerRadiusKey"] != nil) {
            NSMutableDictionary *md = [d mutableCopy];
            [md setObject:@(0.0) forKey:@"UISDeviceContextDeviceCornerRadiusKey"];
            useDict = md;
        }
    }
    return ((id (*)(id, SEL, id))orig_uisDeviceContext_initWithValues)(self, _cmd, useDict);
}

/* ============================================================================
 * 2. Safe area slimming (UISApplicationSupportDisplayEdgeInfo)
 * ============================================================================ */

static id make_insets_wrapper(double top, double left, double bottom, double right) {
    Class cls = objc_getClass("UISApplicationSupportDisplayEdgeInsetsWrapper");
    if (!cls) return nil;
    id obj = ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("alloc"));
    if (!obj) return nil;
    return ((id (*)(id, SEL, double, double, double, double))objc_msgSend)(
        obj, sel_registerName("initWithTop:left:bottom:right:"), top, left, bottom, right);
}

static id pdx_portrait_wrapper(void) {
    static id w = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        w = make_insets_wrapper(kPdxSafeTopPortrait, 0.0, kPdxSafeBottomPortrait, 0.0);
    });
    return w;
}

static id pdx_landscape_wrapper(void) {
    static id w = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        w = make_insets_wrapper(0.0, 0.0, kPdxSafeBottomLandscape, 0.0);
    });
    return w;
}

static id pdx_zero_wrapper(void) {
    static id w = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        w = make_insets_wrapper(0.0, 0.0, 0.0, 0.0);
    });
    return w;
}

static double wrapper_top(id w) {
    if (!w) return 0.0;
    return ((double (*)(id, SEL))objc_msgSend)(w, sel_registerName("topInset"));
}

static double wrapper_bottom(id w) {
    if (!w) return 0.0;
    return ((double (*)(id, SEL))objc_msgSend)(w, sel_registerName("bottomInset"));
}

static IMP orig_edgeInfo_portrait = NULL;
static IMP orig_edgeInfo_portraitUD = NULL;
static IMP orig_edgeInfo_landL = NULL;
static IMP orig_edgeInfo_landR = NULL;
static IMP orig_edgeInfo_periphery = NULL;
static IMP orig_edgeInfo_homeAllowance = NULL;

static bool edge_info_is_real_screen(id edgeInfo) {
    if (!edgeInfo || !orig_edgeInfo_portrait) return false;
    id origP = ((id (*)(id, SEL))orig_edgeInfo_portrait)(edgeInfo, sel_registerName("safeAreaInsetsPortrait"));
    if (!origP) return false;
    return (wrapper_top(origP) > 1.0 || wrapper_bottom(origP) > 1.0);
}

static id hk_edgeInfo_portrait(id self, SEL _cmd) {
    id orig = ((id (*)(id, SEL))orig_edgeInfo_portrait)(self, _cmd);
    if (orig && (wrapper_top(orig) > 1.0 || wrapper_bottom(orig) > 1.0)) {
        id w = pdx_portrait_wrapper();
        if (w) return w;
    }
    return orig;
}

static id hk_edgeInfo_portraitUD(id self, SEL _cmd) {
    id orig = ((id (*)(id, SEL))orig_edgeInfo_portraitUD)(self, _cmd);
    if (orig && (wrapper_top(orig) > 1.0 || wrapper_bottom(orig) > 1.0)) {
        id w = pdx_portrait_wrapper();
        if (w) return w;
    }
    return orig;
}

static id hk_edgeInfo_landL(id self, SEL _cmd) {
    id orig = ((id (*)(id, SEL))orig_edgeInfo_landL)(self, _cmd);
    if (edge_info_is_real_screen(self)) {
        id w = pdx_landscape_wrapper();
        if (w) return w;
    }
    return orig;
}

static id hk_edgeInfo_landR(id self, SEL _cmd) {
    id orig = ((id (*)(id, SEL))orig_edgeInfo_landR)(self, _cmd);
    if (edge_info_is_real_screen(self)) {
        id w = pdx_landscape_wrapper();
        if (w) return w;
    }
    return orig;
}

static id hk_edgeInfo_periphery(id self, SEL _cmd) {
    id orig = ((id (*)(id, SEL))orig_edgeInfo_periphery)(self, _cmd);
    if (edge_info_is_real_screen(self)) {
        id w = pdx_zero_wrapper();
        if (w) return w;
    }
    return orig;
}

static id hk_edgeInfo_homeAllowance(id self, SEL _cmd) {
    id orig = ((id (*)(id, SEL))orig_edgeInfo_homeAllowance)(self, _cmd);
    if (edge_info_is_real_screen(self)) {
        return @(kPdxHomeAffordanceAllowance);
    }
    return orig;
}

/* Also produce a clean mutable-initialized edgeInfo on factory/XPC paths so XPC encoding carries our slim insets */
static id pdx_rebuild_edge_info(id orig) {
    if (!orig) return nil;
    if (!edge_info_is_real_screen(orig)) return orig;

    Class cls = objc_getClass("UISApplicationSupportDisplayEdgeInfo");
    if (!cls) return orig;
    id fresh = ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("alloc"));
    fresh = ((id (*)(id, SEL))objc_msgSend)(fresh, sel_registerName("init"));
    if (!fresh) return orig;

    @try {
        id sysMargin = ((id (*)(id, SEL))objc_msgSend)(orig, sel_registerName("systemMinimumMargin"));
        if (sysMargin) {
            ((void (*)(id, SEL, id))objc_msgSend)(fresh, sel_registerName("setSystemMinimumMargin:"), sysMargin);
        }
        id pw = pdx_portrait_wrapper();
        id lw = pdx_landscape_wrapper();
        id zw = pdx_zero_wrapper();
        if (pw) {
            ((void (*)(id, SEL, id))objc_msgSend)(fresh, sel_registerName("setSafeAreaInsetsPortrait:"), pw);
            ((void (*)(id, SEL, id))objc_msgSend)(fresh, sel_registerName("setSafeAreaInsetsPortraitUpsideDown:"), pw);
        }
        if (lw) {
            ((void (*)(id, SEL, id))objc_msgSend)(fresh, sel_registerName("setSafeAreaInsetsLandscapeLeft:"), lw);
            ((void (*)(id, SEL, id))objc_msgSend)(fresh, sel_registerName("setSafeAreaInsetsLandscapeRight:"), lw);
        }
        if (zw) {
            ((void (*)(id, SEL, id))objc_msgSend)(fresh, sel_registerName("setPeripheryInsets:"), zw);
        }
        ((void (*)(id, SEL, id))objc_msgSend)(
            fresh, sel_registerName("setHomeAffordanceOverlayAllowance:"), @(kPdxHomeAffordanceAllowance));
        return fresh;
    } @catch (NSException *ex) {
        (void)ex;
        return orig;
    }
}

static IMP orig_sbh_edgeInfoForScreenType = NULL;
static id hk_sbh_edgeInfoForScreenType(id self, SEL _cmd, unsigned long screenType) {
    id orig = ((id (*)(id, SEL, unsigned long))orig_sbh_edgeInfoForScreenType)(self, _cmd, screenType);
    return pdx_rebuild_edge_info(orig);
}

static IMP orig_sb_thisDeviceEdgeInfo = NULL;
static id hk_sb_thisDeviceEdgeInfo(id self, SEL _cmd) {
    id orig = ((id (*)(id, SEL))orig_sb_thisDeviceEdgeInfo)(self, _cmd);
    return pdx_rebuild_edge_info(orig);
}

static IMP orig_uis_defaultEdgeInfoForce = NULL;
static id hk_uis_defaultEdgeInfoForce(id self, SEL _cmd, BOOL force) {
    id orig = ((id (*)(id, SEL, BOOL))orig_uis_defaultEdgeInfoForce)(self, _cmd, force);
    return pdx_rebuild_edge_info(orig);
}

static IMP orig_uis_initWithXPC = NULL;
static id hk_uis_initWithXPC(id self, SEL _cmd, id xpc) {
    id obj = ((id (*)(id, SEL, id))orig_uis_initWithXPC)(self, _cmd, xpc);
    return pdx_rebuild_edge_info(obj);
}

/* ============================================================================
 * 3. Status Bar visual providers (SystemStatusUI + UIKitCore)
 * ============================================================================ */

static double pdx_display_width_for_provider(id provider) {
    double w = 0.0;
    SEL effW = sel_registerName("effectiveTargetDisplayWidth");
    if (provider && [provider respondsToSelector:effW]) {
        w = ((double (*)(id, SEL))objc_msgSend)(provider, effW);
    }
    if (!(w >= 200.0 && w <= 2400.0)) {
        w = 548.0;
    }
    return w;
}

static double hk_statusBar_height(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return kPdxStatusBarHeight;
}

static PdxRect hk_dynamicSplit_sensorAreaRect(id self, SEL _cmd) {
    (void)_cmd;
    double w = pdx_display_width_for_provider(self);
    PdxRect r;
    r.origin.x = floor((w - kPdxSensorWidth) * 0.5);
    r.origin.y = kPdxSensorTopY;
    r.size.width = kPdxSensorWidth;
    r.size.height = kPdxSensorHeight;
    return r;
}

static PdxEdgeInsets hk_statusBar_edgeInsets(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    PdxEdgeInsets e = { 0.0, kPdxStatusBarEdgeH, 0.0, kPdxStatusBarEdgeH };
    return e;
}

static PdxEdgeInsets hk_statusBar_zeroEdgeInsets(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    PdxEdgeInsets e = { 0.0, 0.0, 0.0, 0.0 };
    return e;
}

static PdxEdgeInsets hk_statusBar_expandedEdgeInsets(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    PdxEdgeInsets e = { 0.0, kPdxExpandedEdgeH, 0.0, kPdxExpandedEdgeH };
    return e;
}

/* 24A446: keep class selection and inset IMPs separate for the two stacks. */
typedef struct {
    IMP select, insets;
    const char *selected, *instance;
    unsigned hits[8];
} PdxSplit;
static PdxSplit split[2];
static const char *const fixedNames[] = {
    "STUIStatusBarVisualProvider_FixedSplit", "_UIStatusBarVisualProvider_FixedSplit"
};
static void recordSplit(int i, int slot, id receiver) {
    __atomic_fetch_add(&split[i].hits[slot], 1, __ATOMIC_RELAXED);
    if (slot >= 2)
        __atomic_store_n(&split[i].instance, object_getClassName(receiver), __ATOMIC_RELAXED);
}
static Class selectSplit(int i, id cls, SEL cmd, id screen, id info) {
    Class c = ((Class (*)(id, SEL, id, id))split[i].select)(cls, cmd, screen, info);
    if (!c) c = objc_getClass(fixedNames[i]);
    __atomic_store_n(&split[i].selected, class_getName(c), __ATOMIC_RELAXED);
    recordSplit(i, 0, cls);
    return c;
}
static PdxEdgeInsets splitInsets(int i, id obj, SEL cmd, double center, BOOL trailing) {
    PdxEdgeInsets e = ((PdxEdgeInsets (*)(id, SEL, double, BOOL))split[i].insets)(
        obj, cmd, center, trailing);
    recordSplit(i, 6, obj);
    e.top = 6.5;
    return e;
}
/* Exclusion shape override (UISDisplaySingleRectShape) — feeds STUI/UIKit DynamicSplit sensorAreaRect
 * even when setupInContainerView: calls sensorAreaRect via direct branch (bl).
 * NEVER call +[UIScreen mainScreen] here: UISDisplaySingleRectShape is built inside +[UIScreen mainScreen]'s
 * dispatch_once, so calling mainScreen would self-deadlock SpringBoard! */
static PdxRect pdx_normalize_exclusion_rect(PdxRect orig) {
    if (orig.origin.y > 0.5 && orig.size.width > 50.0 && orig.size.height > 20.0) {
        PdxRect out;
        /* Keep centered in portrait (548 pt @2x -> x=254); safe margin on both sides */
        out.origin.x = 254.0;
        out.origin.y = kPdxSensorTopY;
        out.size.width = kPdxSensorWidth;
        out.size.height = kPdxSensorHeight;
        return out;
    }
    return orig;
}

static IMP orig_singleRect_rect = NULL;
static PdxRect hk_singleRect_rect(id self, SEL _cmd) {
    PdxRect orig = ((PdxRect (*)(id, SEL))orig_singleRect_rect)(self, _cmd);
    return pdx_normalize_exclusion_rect(orig);
}

static IMP orig_singleRect_initWithRect = NULL;
static id hk_singleRect_initWithRect(id self, SEL _cmd, PdxRect r) {
    PdxRect nr = pdx_normalize_exclusion_rect(r);
    return ((id (*)(id, SEL, PdxRect))orig_singleRect_initWithRect)(self, _cmd, nr);
}

/* SquishyLayout horizontal edge anchoring:
 * Replace groupGuide.centerX == containerItem.centerX with leading/trailing edge anchoring
 * so time hugs left corner (x = edgeInsets.left) and signal/5G/battery hugs right corner (x = W - edgeInsets.right).
 */
static NSArray *pdx_reanchor_squishy_constraints(id self, NSArray *origConstraints, id containerItem, NSInteger axis) {
    if (!origConstraints || axis != 0 || !containerItem) {
        return origConstraints;
    }
    SEL alignSel = sel_registerName("alignment");
    if (![self respondsToSelector:alignSel]) {
        return origConstraints;
    }
    NSInteger align = ((NSInteger (*)(id, SEL))objc_msgSend)(self, alignSel);
    NSInteger targetAttr = 0;
    if (align == 3) {
        targetAttr = kAttrLeading;
    } else if (align == 4) {
        targetAttr = kAttrTrailing;
    } else if (align == 5) {
        targetAttr = kAttrLeft;
    } else if (align == 6) {
        targetAttr = kAttrRight;
    } else {
        return origConstraints;
    }

    Class cCls = objc_getClass("NSLayoutConstraint");
    if (!cCls) return origConstraints;

    SEL selFirstItem  = sel_registerName("firstItem");
    SEL selSecondItem = sel_registerName("secondItem");
    SEL selFirstAttr  = sel_registerName("firstAttribute");
    SEL selSecondAttr = sel_registerName("secondAttribute");
    SEL selMake       = sel_registerName("constraintWithItem:attribute:relatedBy:toItem:attribute:multiplier:constant:");

    NSMutableArray *updated = nil;
    NSUInteger count = [origConstraints count];
    for (NSUInteger i = 0; i < count; i++) {
        id c = [origConstraints objectAtIndex:i];
        NSInteger a1 = ((NSInteger (*)(id, SEL))objc_msgSend)(c, selFirstAttr);
        NSInteger a2 = ((NSInteger (*)(id, SEL))objc_msgSend)(c, selSecondAttr);
        if (a1 == kAttrCenterX && a2 == kAttrCenterX) {
            id sItem = ((id (*)(id, SEL))objc_msgSend)(c, selSecondItem);
            id fItem = ((id (*)(id, SEL))objc_msgSend)(c, selFirstItem);
            if (sItem == containerItem && fItem != nil) {
                id replacement = ((id (*)(id, SEL, id, NSInteger, NSInteger, id, NSInteger, double, double))objc_msgSend)(
                    (id)cCls, selMake, fItem, targetAttr, 0, containerItem, targetAttr, 1.0, 0.0);
                if (replacement) {
                    if (!updated) {
                        updated = [origConstraints mutableCopy];
                    }
                    [updated replaceObjectAtIndex:i withObject:replacement];
                }
            }
        }
    }
    return updated ? updated : origConstraints;
}

static IMP orig_stui_squishy_constraints = NULL;
static id hk_stui_squishy_constraints(id self, SEL _cmd, id items, id guides, id containerItem, NSInteger axis) {
    id orig = ((id (*)(id, SEL, id, id, id, NSInteger))orig_stui_squishy_constraints)(
        self, _cmd, items, guides, containerItem, axis);
    return pdx_reanchor_squishy_constraints(self, (NSArray *)orig, containerItem, axis);
}

static IMP orig_uikit_squishy_constraints = NULL;
static id hk_uikit_squishy_constraints(id self, SEL _cmd, id items, id guides, id containerItem, NSInteger axis) {
    id orig = ((id (*)(id, SEL, id, id, id, NSInteger))orig_uikit_squishy_constraints)(
        self, _cmd, items, guides, containerItem, axis);
    return pdx_reanchor_squishy_constraints(self, (NSArray *)orig, containerItem, axis);
}

/* ============================================================================
 * Hook registration (called at constructor + every dyld image load)
 * ============================================================================ */

static Class pdxSTUI_visualProviderSubclassForScreen(id obj, SEL cmd, id screen, id info) {
    return selectSplit(0, obj, cmd, screen, info);
}
static double pdxSTUI_height(id obj, SEL cmd) {
    (void)cmd; recordSplit(0, 1, obj);
    return kPdxStatusBarHeight;
}
static PdxSize pdxSTUI_notchSize(id obj, SEL cmd) {
    (void)cmd; recordSplit(0, 2, obj);
    return (PdxSize){kPdxSensorWidth, kPdxSensorHeight};
}
static double pdxSTUI_leadingCenteringEdgeInset(id obj, SEL cmd) {
    (void)cmd; recordSplit(0, 3, obj);
    return 44.0;
}
static double pdxSTUI_trailingCenteringEdgeInset(id obj, SEL cmd) {
    (void)cmd; recordSplit(0, 4, obj);
    return 50.0;
}
static PdxSize pdxSTUI_pillSize(id obj, SEL cmd) {
    (void)cmd; recordSplit(0, 5, obj);
    return (PdxSize){64.0, 22.0};
}
static PdxEdgeInsets pdxSTUI__edgeInsetsFromCenteringEdgeInset(id obj, SEL cmd, double center, BOOL trailing) {
    return splitInsets(0, obj, cmd, center, trailing);
}
static PdxEdgeInsets pdxSTUI_expandedEdgeInsets(id obj, SEL cmd) {
    (void)cmd; recordSplit(0, 7, obj);
    return hk_statusBar_expandedEdgeInsets(obj, cmd);
}
static Class pdx_UI_visualProviderSubclassForScreen(id obj, SEL cmd, id screen, id info) {
    return selectSplit(1, obj, cmd, screen, info);
}
static double pdx_UI_height(id obj, SEL cmd) {
    (void)cmd; recordSplit(1, 1, obj);
    return kPdxStatusBarHeight;
}
static PdxSize pdx_UI_notchSize(id obj, SEL cmd) {
    (void)cmd; recordSplit(1, 2, obj);
    return (PdxSize){kPdxSensorWidth, kPdxSensorHeight};
}
static double pdx_UI_leadingCenteringEdgeInset(id obj, SEL cmd) {
    (void)cmd; recordSplit(1, 3, obj);
    return 44.0;
}
static double pdx_UI_trailingCenteringEdgeInset(id obj, SEL cmd) {
    (void)cmd; recordSplit(1, 4, obj);
    return 50.0;
}
static PdxSize pdx_UI_pillSize(id obj, SEL cmd) {
    (void)cmd; recordSplit(1, 5, obj);
    return (PdxSize){64.0, 22.0};
}
static PdxEdgeInsets pdx_UI__edgeInsetsFromCenteringEdgeInset(id obj, SEL cmd, double center, BOOL trailing) {
    return splitInsets(1, obj, cmd, center, trailing);
}
static PdxEdgeInsets pdx_UI_expandedEdgeInsets(id obj, SEL cmd) {
    (void)cmd; recordSplit(1, 7, obj);
    return hk_statusBar_expandedEdgeInsets(obj, cmd);
}

static void installSplitMethod(const char *name, const char *selector, IMP imp,
                               IMP *orig, bool meta, const char *abi, NSUInteger size) {
    Class cls = objc_getClass(name);
    if (!cls) return;
    SEL sel = sel_registerName(selector);
    Method m = meta ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (m && already_swizzled(m)) return;
    if (!m || !method_getTypeEncoding(m) || strcmp(method_getTypeEncoding(m), abi) ||
        !swizzle_exact(name, selector, imp, orig, meta, abi[0], size, true))
        fprintf(stderr, "[UniXNULayout] hook failed %s %s\n", name, selector);
}
static void installSplit(void) {
    installSplitMethod("STUIStatusBarVisualProvider_FixedSplit", "visualProviderSubclassForScreen:visualProviderInfo:",
        (IMP)pdxSTUI_visualProviderSubclassForScreen, &split[0].select, true, "#32@0:8@16@24", sizeof(Class));
    installSplitMethod("STUIStatusBarVisualProvider_Split", "height",
        (IMP)pdxSTUI_height, NULL, true, "d16@0:8", sizeof(double));
    installSplitMethod("STUIStatusBarVisualProvider_FixedSplit", "notchSize",
        (IMP)pdxSTUI_notchSize, NULL, false, "{CGSize=dd}16@0:8", sizeof(PdxSize));
    installSplitMethod("STUIStatusBarVisualProvider_FixedSplit", "leadingCenteringEdgeInset",
        (IMP)pdxSTUI_leadingCenteringEdgeInset, NULL, false, "d16@0:8", sizeof(double));
    installSplitMethod("STUIStatusBarVisualProvider_FixedSplit", "trailingCenteringEdgeInset",
        (IMP)pdxSTUI_trailingCenteringEdgeInset, NULL, false, "d16@0:8", sizeof(double));
    installSplitMethod("STUIStatusBarVisualProvider_FixedSplit", "pillSize",
        (IMP)pdxSTUI_pillSize, NULL, false, "{CGSize=dd}16@0:8", sizeof(PdxSize));
    installSplitMethod("STUIStatusBarVisualProvider_FixedSplit", "_edgeInsetsFromCenteringEdgeInset:trailing:",
        (IMP)pdxSTUI__edgeInsetsFromCenteringEdgeInset, &split[0].insets, false, "{NSDirectionalEdgeInsets=dddd}28@0:8d16B24", sizeof(PdxEdgeInsets));
    installSplitMethod("STUIStatusBarVisualProvider_FixedSplit", "expandedEdgeInsets",
        (IMP)pdxSTUI_expandedEdgeInsets, NULL, false, "{NSDirectionalEdgeInsets=dddd}16@0:8", sizeof(PdxEdgeInsets));
    installSplitMethod("_UIStatusBarVisualProvider_Split", "visualProviderSubclassForScreen:visualProviderInfo:",
        (IMP)pdx_UI_visualProviderSubclassForScreen, &split[1].select, true, "#32@0:8@16@24", sizeof(Class));
    installSplitMethod("_UIStatusBarVisualProvider_Split", "height",
        (IMP)pdx_UI_height, NULL, true, "d16@0:8", sizeof(double));
    installSplitMethod("_UIStatusBarVisualProvider_FixedSplit", "notchSize",
        (IMP)pdx_UI_notchSize, NULL, false, "{CGSize=dd}16@0:8", sizeof(PdxSize));
    installSplitMethod("_UIStatusBarVisualProvider_FixedSplit", "leadingCenteringEdgeInset",
        (IMP)pdx_UI_leadingCenteringEdgeInset, NULL, false, "d16@0:8", sizeof(double));
    installSplitMethod("_UIStatusBarVisualProvider_FixedSplit", "trailingCenteringEdgeInset",
        (IMP)pdx_UI_trailingCenteringEdgeInset, NULL, false, "d16@0:8", sizeof(double));
    installSplitMethod("_UIStatusBarVisualProvider_FixedSplit", "pillSize",
        (IMP)pdx_UI_pillSize, NULL, false, "{CGSize=dd}16@0:8", sizeof(PdxSize));
    installSplitMethod("_UIStatusBarVisualProvider_FixedSplit", "_edgeInsetsFromCenteringEdgeInset:trailing:",
        (IMP)pdx_UI__edgeInsetsFromCenteringEdgeInset, &split[1].insets, false, "{NSDirectionalEdgeInsets=dddd}28@0:8d16B24", sizeof(PdxEdgeInsets));
    installSplitMethod("_UIStatusBarVisualProvider_FixedSplit", "expandedEdgeInsets",
        (IMP)pdx_UI_expandedEdgeInsets, NULL, false, "{NSDirectionalEdgeInsets=dddd}16@0:8", sizeof(PdxEdgeInsets));
}

static void pdx_install_hooks(void) {
    os_unfair_lock_lock(&gHookLock);

    /* 1. Zero display corner radius */
    swizzle_exact("UIScreen", "_displayCornerRadius",
                  (IMP)hk_return_zero_double, NULL, false, 'd', sizeof(double), false);
    swizzle_exact("UIScreen", "_displayCornerRadiusIgnoringZoom",
                  (IMP)hk_return_zero_double, NULL, false, 'd', sizeof(double), false);
    swizzle_exact("UITraitCollection", "displayCornerRadius",
                  (IMP)hk_return_zero_double, NULL, false, 'd', sizeof(double), false);
    swizzle_exact("UISDeviceContext", "deviceInfoFloatValueForKey:",
                  (IMP)hk_uisDeviceContext_floatForKey, &orig_uisDeviceContext_floatForKey, false, 'd', sizeof(double), false);
    swizzle_exact("UISDeviceContext", "initWithDeviceInfoValues:",
                  (IMP)hk_uisDeviceContext_initWithValues, &orig_uisDeviceContext_initWithValues, false, '@', 0, false);

    /* 2. Safe area slimming */
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "safeAreaInsetsPortrait",
                  (IMP)hk_edgeInfo_portrait, &orig_edgeInfo_portrait, false, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "safeAreaInsetsPortraitUpsideDown",
                  (IMP)hk_edgeInfo_portraitUD, &orig_edgeInfo_portraitUD, false, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "safeAreaInsetsLandscapeLeft",
                  (IMP)hk_edgeInfo_landL, &orig_edgeInfo_landL, false, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "safeAreaInsetsLandscapeRight",
                  (IMP)hk_edgeInfo_landR, &orig_edgeInfo_landR, false, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "peripheryInsets",
                  (IMP)hk_edgeInfo_periphery, &orig_edgeInfo_periphery, false, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "homeAffordanceOverlayAllowance",
                  (IMP)hk_edgeInfo_homeAllowance, &orig_edgeInfo_homeAllowance, false, '@', 0, false);

    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "sbh_displayEdgeInfoForScreenType:",
                  (IMP)hk_sbh_edgeInfoForScreenType, &orig_sbh_edgeInfoForScreenType, true, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "sb_thisDeviceDisplayEdgeInfo",
                  (IMP)hk_sb_thisDeviceEdgeInfo, &orig_sb_thisDeviceEdgeInfo, true, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "defaultDisplayEdgeInfoForceInsets:",
                  (IMP)hk_uis_defaultEdgeInfoForce, &orig_uis_defaultEdgeInfoForce, true, '@', 0, false);
    swizzle_exact("UISApplicationSupportDisplayEdgeInfo", "initWithXPCDictionary:",
                  (IMP)hk_uis_initWithXPC, &orig_uis_initWithXPC, false, '@', 0, false);

    /* 2b. Display exclusion shape (breaks direct-bl sensorAreaRect bypass) */
    swizzle_exact("UISDisplaySingleRectShape", "rect",
                  (IMP)hk_singleRect_rect, &orig_singleRect_rect, false, '{', sizeof(PdxRect), false);
    swizzle_exact("UISDisplaySingleRectShape", "initWithRect:",
                  (IMP)hk_singleRect_initWithRect, &orig_singleRect_initWithRect, false, '@', 0, false);

    /* 3. Status bar — SystemStatusUI (SpringBoard / LockScreen / ControlCenter) */
    const char *stuiDynamicClasses[] = {
        "STUIStatusBarVisualProvider_DynamicSplit",
        "STUIStatusBarVisualProvider_DynamicSplitSmallIsland",
        "STUIStatusBarVisualProvider_DynamicSplitMedium",
        "STUIStatusBarVisualProvider_DynamicSplitMediumSmallIsland",
    };
    for (size_t i = 0; i < sizeof(stuiDynamicClasses) / sizeof(stuiDynamicClasses[0]); i++) {
        bool ownOnly = (i > 0);
        swizzle_exact(stuiDynamicClasses[i], "height",
                      (IMP)hk_statusBar_height, NULL, true, 'd', sizeof(double), ownOnly);
        swizzle_exact(stuiDynamicClasses[i], "sensorAreaRect",
                      (IMP)hk_dynamicSplit_sensorAreaRect, NULL, false, '{', sizeof(PdxRect), ownOnly);
        swizzle_exact(stuiDynamicClasses[i], "edgeInsets",
                      (IMP)hk_statusBar_edgeInsets, NULL, false, '{', sizeof(PdxEdgeInsets), ownOnly);
        swizzle_exact(stuiDynamicClasses[i], "additionalEdgeInsetAdjustments",
                      (IMP)hk_statusBar_zeroEdgeInsets, NULL, false, '{', sizeof(PdxEdgeInsets), ownOnly);
        swizzle_exact(stuiDynamicClasses[i], "expandedEdgeInsets",
                      (IMP)hk_statusBar_expandedEdgeInsets, NULL, false, '{', sizeof(PdxEdgeInsets), ownOnly);
    }

    /* 4. Status bar — UIKitCore (Apps) */
    const char *uikitDynamicClasses[] = {
        "_UIStatusBarVisualProvider_DynamicSplit",
        "_UIStatusBarVisualProvider_DynamicSplitMedium",
    };
    for (size_t i = 0; i < sizeof(uikitDynamicClasses) / sizeof(uikitDynamicClasses[0]); i++) {
        bool ownOnly = (i > 0);
        swizzle_exact(uikitDynamicClasses[i], "height",
                      (IMP)hk_statusBar_height, NULL, true, 'd', sizeof(double), ownOnly);
        swizzle_exact(uikitDynamicClasses[i], "sensorAreaRect",
                      (IMP)hk_dynamicSplit_sensorAreaRect, NULL, false, '{', sizeof(PdxRect), ownOnly);
        swizzle_exact(uikitDynamicClasses[i], "edgeInsets",
                      (IMP)hk_statusBar_edgeInsets, NULL, false, '{', sizeof(PdxEdgeInsets), ownOnly);
        swizzle_exact(uikitDynamicClasses[i], "expandedEdgeInsets",
                      (IMP)hk_statusBar_expandedEdgeInsets, NULL, false, '{', sizeof(PdxEdgeInsets), ownOnly);
    }

    installSplit();

    /* 6. SquishyLayout horizontal edge anchoring (both stacks) */
    swizzle_exact("STUIStatusBarRegionAxisSquishyLayout",
                  "constraintsForDisplayItems:layoutGuides:inContainerItem:axis:",
                  (IMP)hk_stui_squishy_constraints, &orig_stui_squishy_constraints, false, '@', 0, false);
    swizzle_exact("_UIStatusBarRegionAxisSquishyLayout",
                  "constraintsForDisplayItems:layoutGuides:inContainerItem:axis:",
                  (IMP)hk_uikit_squishy_constraints, &orig_uikit_squishy_constraints, false, '@', 0, false);

    os_unfair_lock_unlock(&gHookLock);
}

/* ---- NM-R79: SpringBoard native Auto-Lock / Idle Timer restoration (runtime reversible) ---- */
static bool gAutolockClearedAtBoot = false;
static int gAutolockHooks = 0;

static bool pdx_autolock_enabled(void) {
    int fd = open("/var/tmp/pdx_autolock_state", O_RDONLY);
    if (fd < 0) return true;
    char c = '1';
    ssize_t n = read(fd, &c, 1);
    close(fd);
    if (n <= 0) return true;
    return c != '0';
}

static BOOL pdx_autolock_bool_override(id self, SEL _cmd, IMP orig) {
    if (pdx_autolock_enabled()) return NO;
    if (gAutolockClearedAtBoot) return YES;
    return orig ? ((BOOL (*)(id, SEL))orig)(self, _cmd) : NO;
}

static IMP orig_itd_disableAutoDim = NULL;
static BOOL hk_itd_disableAutoDim(id self, SEL _cmd) {
    return pdx_autolock_bool_override(self, _cmd, orig_itd_disableAutoDim);
}

static IMP orig_itd_disableAutoDimExists = NULL;
static BOOL hk_itd_disableAutoDimExists(id self, SEL _cmd) {
    return pdx_autolock_bool_override(self, _cmd, orig_itd_disableAutoDimExists);
}

static IMP orig_itd_dontDimOnAC = NULL;
static BOOL hk_itd_dontDimOnAC(id self, SEL _cmd) {
    return pdx_autolock_bool_override(self, _cmd, orig_itd_dontDimOnAC);
}

static IMP orig_gsm_isAutoDimDisabled = NULL;
static BOOL hk_gsm_isAutoDimDisabled(id self, SEL _cmd) {
    return pdx_autolock_bool_override(self, _cmd, orig_gsm_isAutoDimDisabled);
}

static IMP orig_gsm_dontDimOrLockOnAC = NULL;
static BOOL hk_gsm_dontDimOrLockOnAC(id self, SEL _cmd) {
    return pdx_autolock_bool_override(self, _cmd, orig_gsm_dontDimOrLockOnAC);
}

static IMP orig_pwr_disableIdleSleep = NULL;
static BOOL hk_pwr_disableIdleSleep(id self, SEL _cmd) {
    return pdx_autolock_bool_override(self, _cmd, orig_pwr_disableIdleSleep);
}

static void pdx_clear_autolock_seed_prefs(void) {
    if (!pdx_autolock_enabled()) return;
    CFStringRef domain = CFSTR("com.apple.springboard");
    CFPreferencesSetAppValue(CFSTR("SBDisableAutoDim"), NULL, domain);
    CFPreferencesSetAppValue(CFSTR("SBDontDimOrLockOnAC"), NULL, domain);
    CFPreferencesSetAppValue(CFSTR("SBDisableIdleSleep"), NULL, domain);
    CFPreferencesAppSynchronize(domain);
    gAutolockClearedAtBoot = true;
}

static void pdx_install_autolock_hooks(void) {
    if (strcmp(pdx_proc_name(), "SpringBoard") != 0) return;
    os_unfair_lock_lock(&gHookLock);
    int before = gInstalledHooks;
    swizzle_exact("SBIdleTimerDefaults", "disableAutoDim",
                  (IMP)hk_itd_disableAutoDim, &orig_itd_disableAutoDim, false, 'B', sizeof(BOOL), false);
    swizzle_exact("SBIdleTimerDefaults", "disableAutoDimExists",
                  (IMP)hk_itd_disableAutoDimExists, &orig_itd_disableAutoDimExists, false, 'B', sizeof(BOOL), false);
    swizzle_exact("SBIdleTimerDefaults", "dontDimOrLockWhileConnectedToPower",
                  (IMP)hk_itd_dontDimOnAC, &orig_itd_dontDimOnAC, false, 'B', sizeof(BOOL), false);
    swizzle_exact("SBIdleTimerGlobalStateMonitor", "isAutoDimDisabled",
                  (IMP)hk_gsm_isAutoDimDisabled, &orig_gsm_isAutoDimDisabled, false, 'B', sizeof(BOOL), false);
    swizzle_exact("SBIdleTimerGlobalStateMonitor", "dontDimOrLockOnAC",
                  (IMP)hk_gsm_dontDimOrLockOnAC, &orig_gsm_dontDimOrLockOnAC, false, 'B', sizeof(BOOL), false);
    swizzle_exact("SBPowerDefaults", "disableIdleSleep",
                  (IMP)hk_pwr_disableIdleSleep, &orig_pwr_disableIdleSleep, false, 'B', sizeof(BOOL), false);
    gAutolockHooks += (gInstalledHooks - before);
    os_unfair_lock_unlock(&gHookLock);
}

static void logSplit(void) {
    for (int i = 0; i < 2; i++) {
        unsigned h[8];
        for (int j = 0; j < 8; j++)
            h[j] = __atomic_load_n(&split[i].hits[j], __ATOMIC_RELAXED);
        const char *c = __atomic_load_n(&split[i].selected, __ATOMIC_RELAXED);
        const char *obj = __atomic_load_n(&split[i].instance, __ATOMIC_RELAXED);
        if (!c && !obj && !h[1]) continue;
        char line[384];
        snprintf(line, sizeof(line), "[UniXNULayout] pid=%d stack=%d selected=%s instance=%s select/height/notch/left/right/pill/insets/expanded=%u/%u/%u/%u/%u/%u/%u/%u\n",
                 getpid(), i, c ? c : "-", obj ? obj : "-",
                 h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        pdx_append_file("/var/tmp/pdx_layout_loaded", line);
    }
}
static void pdx_log_runtime_metrics(void) {
    logSplit();
    Class scrCls = objc_getClass("UIScreen");
    if (!scrCls) return;
    id scr = ((id (*)(id, SEL))objc_msgSend)((id)scrCls, sel_registerName("mainScreen"));
    if (!scr) return;

    PdxRect bounds = ((PdxRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("bounds"));
    PdxRect nbounds = ((PdxRect (*)(id, SEL))objc_msgSend)(scr, sel_registerName("nativeBounds"));
    double scale = ((double (*)(id, SEL))objc_msgSend)(scr, sel_registerName("scale"));
    double nscale = ((double (*)(id, SEL))objc_msgSend)(scr, sel_registerName("nativeScale"));
    double cr = ((double (*)(id, SEL))objc_msgSend)(scr, sel_registerName("_displayCornerRadius"));
    float mgCr = MGGetFloat32Answer(CFSTR("DeviceCornerRadius"), -1.0f);

    double sbH = -1.0, uiH = -1.0;
    Class stuiCls = objc_getClass("STUIStatusBarVisualProvider_FixedSplit");
    if (stuiCls) sbH = ((double (*)(id, SEL))objc_msgSend)((id)stuiCls, sel_registerName("height"));
    Class uiSbCls = objc_getClass("_UIStatusBarVisualProvider_FixedSplit");
    if (uiSbCls) uiH = ((double (*)(id, SEL))objc_msgSend)((id)uiSbCls, sel_registerName("height"));

    double saTop = -1.0, saBot = -1.0, saL = -1.0, saR = -1.0;
    Class edgeCls = objc_getClass("UISApplicationSupportDisplayEdgeInfo");
    if (edgeCls && [(id)edgeCls respondsToSelector:sel_registerName("sb_thisDeviceDisplayEdgeInfo")]) {
        id ei = ((id (*)(id, SEL))objc_msgSend)((id)edgeCls, sel_registerName("sb_thisDeviceDisplayEdgeInfo"));
        if (ei) {
            id pw = ((id (*)(id, SEL))objc_msgSend)(ei, sel_registerName("safeAreaInsetsPortrait"));
            if (pw) {
                saTop = wrapper_top(pw);
                saBot = wrapper_bottom(pw);
                saL = ((double (*)(id, SEL))objc_msgSend)(pw, sel_registerName("leftInset"));
                saR = ((double (*)(id, SEL))objc_msgSend)(pw, sel_registerName("rightInset"));
            }
        }
    }

    PdxRect exR = { {0, 0}, {0, 0} };
    if ([scr respondsToSelector:sel_registerName("_exclusionArea")]) {
        id ex = ((id (*)(id, SEL))objc_msgSend)(scr, sel_registerName("_exclusionArea"));
        if (ex && [ex respondsToSelector:sel_registerName("rect")]) {
            exR = ((PdxRect (*)(id, SEL))objc_msgSend)(ex, sel_registerName("rect"));
        }
    }

    char line[512];
    snprintf(line, sizeof(line),
             "[UniXNULayout] metrics proc=%s pid=%d hooks=%d bounds=%.1fx%.1f scale=%.2f native=%.0fx%.0f nscale=%.2f cr=%.2f mgCr=%.2f sbH=%.1f uiH=%.1f saP=(%.1f,%.1f,%.1f,%.1f) excl=(%.1f,%.1f,%.1f,%.1f)\n",
             pdx_proc_name(), (int)getpid(), gInstalledHooks,
             bounds.size.width, bounds.size.height, scale,
             nbounds.size.width, nbounds.size.height, nscale,
             cr, (double)mgCr, sbH, uiH, saTop, saL, saBot, saR,
             exR.origin.x, exR.origin.y, exR.size.width, exR.size.height);
    fprintf(stderr, "%s", line);
    pdx_append_file("/tmp/pdx_layout_loaded", line);
    pdx_append_file("/var/tmp/pdx_layout_loaded", line);
}

__attribute__((constructor))
static void pdx_layout_ctor(void) {
    bool isSB = (strcmp(pdx_proc_name(), "SpringBoard") == 0);
    @autoreleasepool {
        if (isSB) {
            pdx_clear_autolock_seed_prefs();
        }
        pdx_install_hooks();
        if (isSB) {
            pdx_install_autolock_hooks();
        }
        [[NSNotificationCenter defaultCenter] addObserverForName:NSBundleDidLoadNotification
                                                          object:nil
                                                           queue:nil
                                                      usingBlock:^(NSNotification *note) {
            (void)note;
            pdx_install_hooks();
            if (isSB) {
                pdx_install_autolock_hooks();
            }
        }];
    }

    char line[256];
    snprintf(line, sizeof(line),
             "[UniXNULayout] loaded proc=%s pid=%d hooks=%d autolock_en=%d autolock_clr=%d autolock_hooks=%d\n",
             pdx_proc_name(), (int)getpid(), gInstalledHooks,
             pdx_autolock_enabled() ? 1 : 0, gAutolockClearedAtBoot ? 1 : 0, gAutolockHooks);
    fprintf(stderr, "%s", line);
    pdx_append_file("/tmp/pdx_layout_loaded", line);
    pdx_append_file("/var/tmp/pdx_layout_loaded", line);

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 12 * NSEC_PER_SEC),
                   dispatch_get_main_queue(), ^{ logSplit(); });

    if (isSB) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            pdx_install_hooks();
            pdx_install_autolock_hooks();
            pdx_log_runtime_metrics();
            char aline[192];
            snprintf(aline, sizeof(aline),
                     "[UniXNULayout] autolock_r79 proc=SpringBoard en=%d clr=%d hooks=%d\n",
                     pdx_autolock_enabled() ? 1 : 0, gAutolockClearedAtBoot ? 1 : 0, gAutolockHooks);
            pdx_append_file("/var/tmp/pdx_layout_loaded", aline);
        });
    }
}
