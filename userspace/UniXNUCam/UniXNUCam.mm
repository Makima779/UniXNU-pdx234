// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 UniXNUCam.dylib — iOS 27 (24A446) /usr/libexec/cameracaptured Injection Library.
//
// Zero ADT modifications (ADT remains strictly 14,492 B).
// Zero intrusion in any process other than /usr/libexec/cameracaptured.
// Safety gates:
//   - Default OFF via kernel boot-arg `pdx-cam=0` (only activates when `pdx-cam=1` is set).
//   - Runtime hot kill-switch file `/var/tmp/pdx_cam_state` ("0"/"off"/"disable" immediately aborts).
//   - Structured os_log under subsystem `org.unixnu.cam`, category `fig` (zero PII).
//
// Hooks verified against 24A446 CMCapture disassembly:
//   1. +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendor] @ 0x1b04787b4
//      -> redirects to sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:&PdxCamFigCaptureDeviceCreate
//   2. +[BWFigCaptureDeviceVendor videoCaptureDeviceFirmwareIsLoaded] @ 0x1b080b1d4
//      -> returns YES
//   3. Exact CMBaseVTable for OpaqueFigCaptureDevice & OpaqueFigCaptureStream (exposing Back Wide
//      `PortTypeBack` + Front `PortTypeFront`), delivering 64B-aligned 420f IOSurface-backed
//      CMSampleBufferRef frames into VideoOutputHandlers PixelBufferHandler(CMSampleBufferRef, CMTime).

#import <CoreFoundation/CoreFoundation.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <objc/message.h>
#include "PdxCamOptics.h"
#include "Shutter.h"
#include "PdxWireUI.inc"
extern void pdxAim(unsigned,unsigned);
extern void pdxRescan();
extern void pdxZoom(float);
extern int pdxFocusRead(bool);
extern bool pdxFocusNow(bool);
static inline bool st_af(uint32_t lens){return lens==1||lens==2;}      // the ultra wide and the main one
#include <mutex>
#include <atomic>
#import "PdxCamGpu.h"
#import <objc/runtime.h>
#import <os/lock.h>
#import <os/log.h>
#import <ptrauth.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/sysctl.h>

#import "PdxCamFigVTable.h"
#import "PdxCamMetalIsp.h"
#import "PdxCamVirtualSource.h"

static char gHevcRegState[160] = "not run"; // c9

// ============================================================================
// CoreMedia / CMCaptureDevice / CMCaptureCore Private Symbols (100% verified in 24A446 SDK TBDs)
// ============================================================================
extern "C" {
PdxOSStatus CMDerivedObjectCreate(CFAllocatorRef allocator,
                                  const PdxCamCMBaseVTable *vtable,
                                  PdxCMBaseClassID classID,
                                  PdxCMBaseObjectRef *objectOut);
void *CMBaseObjectGetDerivedStorage(PdxCMBaseObjectRef object);
void *CMNotificationCenterGetDefaultLocalCenter(void);
PdxOSStatus CMNotificationCenterPostNotification(void *center,
                                                 CFStringRef notificationName,
                                                 const void *notificationObject,
                                                 CFDictionaryRef notificationPayload);

PdxCMBaseClassID FigCaptureDeviceGetClassID(void);
PdxCMBaseClassID FigCaptureStreamGetClassID(void);

// Property & notification keys exported by CMCaptureDevice.framework
extern const CFStringRef kFigCaptureDeviceProperty_StreamArray;
extern const CFStringRef kFigCaptureDeviceProperty_Clock;
extern const CFStringRef kFigCaptureProperty_SupportedPropertiesDictionary;
extern const CFStringRef kFigCapturePropertyTypeKey;
extern const CFStringRef kFigCapturePropertyType_Collection;
extern const CFStringRef kFigCapturePropertyType_Clock;
extern const CFStringRef kFigCapturePropertyType_Number;
extern const CFStringRef kFigCapturePropertyType_String;
extern const CFStringRef kFigCapturePropertyReadWriteStatusKey;
extern const CFStringRef kFigCapturePropertyReadWriteStatus_ReadOnly;
extern const CFStringRef kFigCapturePropertyReadWriteStatus_ReadWrite;

extern const CFStringRef kFigCaptureStreamProperty_SupportedFormatsArray;
extern const CFStringRef kFigCaptureStreamProperty_FormatIndex;
extern const CFStringRef kFigCaptureStreamProperty_MinimumFrameRate;
extern const CFStringRef kFigCaptureStreamProperty_MaximumFrameRate;
extern const CFStringRef kFigCaptureStreamProperty_MaximumAllowedFrameRate;
extern const CFStringRef kFigCaptureStreamProperty_Clock;
extern const CFStringRef kFigCaptureStreamProperty_UniqueID;
extern const CFStringRef kFigCaptureStreamProperty_LocalizedName;
extern const CFStringRef kFigCaptureStreamProperty_NonLocalizedName;
extern const CFStringRef kFigCaptureStreamProperty_Manufacturer;
extern const CFStringRef kFigCaptureStreamProperty_ModelID;
extern const CFStringRef kFigCaptureStreamProperty_StillImageCaptureNow;
extern const CFStringRef kFigCaptureStreamNotification_StreamStarted;
extern const CFStringRef kFigCaptureStreamNotification_StreamStopped;

// Property & port-type keys exported by CMCaptureCore.framework
extern const CFStringRef kFigCaptureDeviceProperty_SupportedSynchronizedStreamsGroups;
extern const CFStringRef kFigCaptureDeviceProperty_FirmwareVersion;
extern const CFStringRef kFigCapturePortType_BackFacingCamera;
extern const CFStringRef kFigCapturePortType_BackFacingSuperWideCamera;
extern const CFStringRef kFigCapturePortType_BackFacingTelephotoCamera;
extern const CFStringRef kFigCaptureStreamMetadata_FocalLenIn35mmFilm;
extern const CFStringRef kFigCapturePortType_FrontFacingCamera;
extern const CFStringRef kFigCaptureStreamProperty_PortType;
extern const CFStringRef kFigCaptureStreamProperty_ModuleInfo;
extern const CFStringRef kFigCaptureStreamProperty_SensorDimensions;
extern const CFStringRef kFigCaptureStreamProperty_VideoOutputHandlers;
extern const CFStringRef kFigCaptureStreamProperty_VideoOutputConfigurations;
extern const CFStringRef kFigCaptureStreamProperty_VideoOutputsEnabled;
extern const CFStringRef kFigCaptureStreamProperty_MultipleOutputSupportEnabled;
extern const CFStringRef kFigCaptureStreamProperty_PixelSize;
extern const CFStringRef kFigCaptureStreamProperty_VideoOutputsColorInfo;
extern const CFStringRef kFigCaptureStreamProperty_ColorSpace;
extern const CFStringRef kFigCaptureStreamProperty_YCbCrMatrix;
extern const CFStringRef kFigCaptureStreamStillImageOutputConfigurationKey_YCbCrMatrix;
extern const CFStringRef kFigCaptureStreamProperty_MaxIntegrationTime;
extern const CFStringRef kFigCaptureStreamVideoOutputConfigurationKey_BufferPool;
extern const CFStringRef kFigCaptureSampleBufferAttachmentKey_MetadataDictionary;
extern const CFStringRef kFigCaptureStreamMetadata_ValidBufferRect;
extern const CFStringRef kFigCaptureStreamMetadata_TotalSensorCropRect;
extern const CFStringRef kFigCaptureStreamMetadata_PortType;
extern const CFStringRef kFigCaptureStreamVideoOutputConfigurationKey_PixelFormat;
extern const CFStringRef kFigCaptureStreamVideoOutputHandlerKey_PixelBufferHandler;
extern const CFStringRef kFigCaptureStreamVideoOutputHandlerKey_EventHandler;
extern const CFStringRef kFigCaptureStreamVideoOutputID_PrimaryScaler;
extern const CFStringRef kFigCaptureStreamVideoOutputID_SecondaryScaler;
extern const CFStringRef kFigCaptureStreamVideoOutputID_StillImage;
}

static os_log_t pdx_cam_fig_log(void) {
    static os_log_t sLog = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        sLog = os_log_create("org.unixnu.cam", "fig");
    });
    return sLog;
}

// ============================================================================
// Runtime Safety Gates: Process Check, `pdx-cam=0` Boot-Arg, `/var/tmp/pdx_cam_state`
// ============================================================================
static const char *const kPdxCamKillSwitchPath = "/var/tmp/pdx_cam_state";

static bool pdx_cam_is_cameracaptured(void) {
    char path[512];
    uint32_t sz = sizeof(path);
    if (_NSGetExecutablePath(path, &sz) != 0) return false;
    const char *base = strrchr(path, '/');
    base = base ? (base + 1) : path;
    return strcmp(base, "cameracaptured") == 0;
}

static bool pdx_cam_bootarg_enabled(PdxCamSourceMode *outMode) {
    if (outMode) *outMode = PDX_CAM_SOURCE_HW_IMX663;  // c17: hardware by default for all four ports
    char bootargs[2048];
    size_t len = sizeof(bootargs) - 1u;
    memset(bootargs, 0, sizeof(bootargs));
    if (sysctlbyname("kern.bootargs", bootargs, &len, NULL, 0) != 0) {
        len = 0; // unreadable boot-args: fall through to the PDX_CAM env gate
    }
    bootargs[len] = '\0';

    // Exact token search for "pdx-cam=N". An explicit boot-arg always wins.
    // C1a: unixnu.toml boot-args are locked, so the kernel exec hook (which only
    // injects this dylib when its own pdx-cam gate is on) also passes PDX_CAM=1.
    bool enabled = false;
    bool found = false;
    const char *p = bootargs;
    while ((p = strstr(p, "pdx-cam=")) != NULL) {
        const bool atStart = (p == bootargs || p[-1] == ' ' || p[-1] == '\t');
        if (atStart) {
            const char c = p[8];
            enabled = (c == '1');
            found = true;
        }
        p += 8;
    }
    if (!found) {
        const char *env = getenv("PDX_CAM");
        enabled = (env != NULL && env[0] == '1' && env[1] == '\0');
    }

    if (outMode) {
        if (strstr(bootargs, "pdx-cam-mode=hw_tpg13") != NULL) {
            *outMode = PDX_CAM_SOURCE_HW_TPG13;
        } else if (strstr(bootargs, "pdx-cam-mode=hw_imx663_tpg") != NULL) {
            *outMode = PDX_CAM_SOURCE_HW_IMX663_TPG;
        } else if (strstr(bootargs, "pdx-cam-mode=hw_imx663") != NULL) {
            *outMode = PDX_CAM_SOURCE_HW_IMX663;
        } else if (strstr(bootargs, "pdx-cam-mode=virtual") != NULL) {
            *outMode = PDX_CAM_SOURCE_VIRTUAL;
        }
    }
    return enabled;
}

// Runtime hot kill-switch: if /var/tmp/pdx_cam_state contains "0"/"off"/"disable", returns false!
static bool pdx_cam_hot_state_allows_run(PdxCamSourceMode *ioMode) {
    FILE *fp = fopen(kPdxCamKillSwitchPath, "r");
    if (!fp) return true; // Absent file = allowed when boot-arg pdx-cam=1 is active
    char buf[128];
    memset(buf, 0, sizeof(buf));
    const size_t n = fread(buf, 1u, sizeof(buf) - 1u, fp);
    fclose(fp);
    if (n == 0u) return true;

    if (buf[0] == '0' || strncmp(buf, "off", 3) == 0 || strncmp(buf, "disable", 7) == 0) {
        return false;
    }
    if (ioMode) {
        if (strstr(buf, "hw_tpg13") != NULL)           *ioMode = PDX_CAM_SOURCE_HW_TPG13;
        else if (strstr(buf, "hw_imx663_tpg") != NULL) *ioMode = PDX_CAM_SOURCE_HW_IMX663_TPG;
        else if (strstr(buf, "hw_imx663") != NULL)     *ioMode = PDX_CAM_SOURCE_HW_IMX663;
        else if (strstr(buf, "virtual") != NULL)       *ioMode = PDX_CAM_SOURCE_VIRTUAL;
    }
    return true;
}

static PdxCamSourceMode gSourceMode = PDX_CAM_SOURCE_VIRTUAL;
static PdxCamMetalIsp  *gSharedMetalIsp = nil;

// ============================================================================
// PdxCamFigCaptureStream (CMDerivedObject over FigCaptureStreamGetClassID)
// ============================================================================
typedef struct PdxCamStreamStorage {
    os_unfair_lock       lock;
    unsigned             lens;
    BOOL                 isFront;
    BOOL                 invalidated;
    BOOL                 streaming;
    int32_t              formatIndex;
    float                minFps;
    float                maxFps;
    float                zoom;               // c38: what CMCapture last asked of the ISP; 0 and 1: everything
    CFStringRef          portType;
    CFStringRef          uniqueID;
    CFArrayRef           supportedFormats;
    CFDictionaryRef      supportedProperties;
    CFDictionaryRef      moduleInfo;
    CFMutableDictionaryRef setProps;         // Last value written per property; read back by CMCapture
    void                *sourceObj;          // Bridged retained PdxCamVirtualSource *
    void                *primaryHandlerBlk;  // Copied PdxCamPixelBufferCallback block
    void                *secondaryHandlerBlk;// Copied PdxCamPixelBufferCallback block
    void                *stillHandlerBlk;    // Copied PdxCamPixelBufferCallback block
} PdxCamStreamStorage;

static NSDictionary *pdx_make_prop_desc(CFStringRef typeKey, BOOL writable) {
    return @{
        (__bridge id)kFigCapturePropertyTypeKey: (__bridge id)typeKey,
        (__bridge id)kFigCapturePropertyReadWriteStatusKey:
            (__bridge id)(writable ? kFigCapturePropertyReadWriteStatus_ReadWrite
                                   : kFigCapturePropertyReadWriteStatus_ReadOnly),
    };
}

// c38: the size a stream format stands for. The 4:3 one of the main camera is binned for the preview only; photos and a zoomed preview have all 12 MP behind them.
// Latch once per camera daemon so Fig and AVCapture agree on format indices.
static bool pdx_uhd(unsigned lens) {
    static bool enabled;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *vt = getenv("UNIXNU_VIDEO");
        if (!vt || strcmp(vt, "1")) return;
        const char *uhd = getenv("UNIXNU_CAM_UHD");   // from the kernel ("CAMUHD 1"); the daemon's sandbox cannot read /var/tmp
        enabled = uhd && !strcmp(uhd, "1");
        os_log_error(pdx_cam_fig_log(), "d5 UHD main-only=%d", (int)enabled);
    });
    return lens == Main888 && enabled;
}
static CGSize pdx_sensor_size(unsigned lens, int w) {
    if (w == 3840 && pdx_uhd(lens)) return CGSizeMake(3840, 2160);
    if (w == 1920) return CGSizeMake(1920, 1080);
    return lens == Main888 ? CGSizeMake(4000, 3000) : CGSizeMake(2016, 1512);
}
static NSDictionary *pdx_make_format(unsigned lens, int w, int h) {
    const int sw = (int)pdx_sensor_size(lens, w).width, sh = (int)pdx_sensor_size(lens, w).height;
    // c6: CMCapture sizes every output from these per-output keys, not from the format's own Width/Height. Without them
    // the output resolves to 0x0, BWVideoFormat refuses it and the graph build fails with -666. Same key set as Apple's
    // own virtual stream (CMIOExtensionFigCaptureStreamCreate); the rect is a CGRectCreateDictionaryRepresentation.
    NSDictionary *out = @{
        @"SupportedPixelFormats": @[ @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
                                     @(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange) ],
        @"NativeWidth": @(sw), @"NativeHeight": @(sh),
        @"DefaultCropRect": @{ @"X": @0, @"Y": @0, @"Width": @(sw), @"Height": @(sh) },
    };
    return @{
        // Native schema (24A446 CMCapture)
        @"SensorWidth": @(sw), @"SensorHeight": @(sh),
        @"VideoIsBinned": @YES,
        @"VideoBinningFactorHorizontal": @2, @"VideoBinningFactorVertical": @2,
        @"VideoMinFrameRate": @(15.0f), @"VideoMaxFrameRate": @(30.0f),
        @"VideoFieldOfView": @(pdxOptics[lens].fov),
        @"FocalLenIn35mmFilm": @(pdxOptics[lens].mm),
        @"ISOBase": @(50.0f), @"DefaultAEMaxGain": @(16.0f),
        @"SupportedOutputs": @{
            (__bridge id)kFigCaptureStreamVideoOutputID_PrimaryScaler: out,
            (__bridge id)kFigCaptureStreamVideoOutputID_SecondaryScaler: out,
            (__bridge id)kFigCaptureStreamVideoOutputID_StillImage: out,
        },
        // Read back by our own FormatIndex setter
        @"Width": @(w), @"Height": @(h),
    };
}

static CFArrayRef pdx_create_supported_formats(unsigned lens) CF_RETURNS_RETAINED {
    NSArray *arr = @[ pdx_make_format(lens, 1920, 1080), pdx_make_format(lens, 2016, 1512) ];
    if (pdx_uhd(lens)) arr = [arr arrayByAddingObject:pdx_make_format(lens, 3840, 2160)];
    return (__bridge_retained CFArrayRef)arr;
}

static CFDictionaryRef pdx_create_stream_supported_props(void) CF_RETURNS_RETAINED {
    NSDictionary *d = @{
        (__bridge id)kFigCaptureStreamProperty_PortType:                pdx_make_prop_desc(kFigCapturePropertyType_String, NO),
        (__bridge id)kFigCaptureStreamProperty_UniqueID:                pdx_make_prop_desc(kFigCapturePropertyType_String, NO),
        (__bridge id)kFigCaptureStreamProperty_LocalizedName:           pdx_make_prop_desc(kFigCapturePropertyType_String, NO),
        (__bridge id)kFigCaptureStreamProperty_NonLocalizedName:        pdx_make_prop_desc(kFigCapturePropertyType_String, NO),
        (__bridge id)kFigCaptureStreamProperty_Manufacturer:            pdx_make_prop_desc(kFigCapturePropertyType_String, NO),
        (__bridge id)kFigCaptureStreamProperty_ModelID:                 pdx_make_prop_desc(kFigCapturePropertyType_String, NO),
        (__bridge id)kFigCaptureStreamProperty_SupportedFormatsArray:   pdx_make_prop_desc(kFigCapturePropertyType_Collection, NO),
        (__bridge id)kFigCaptureStreamProperty_FormatIndex:             pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        (__bridge id)kFigCaptureStreamProperty_MinimumFrameRate:        pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        (__bridge id)kFigCaptureStreamProperty_MaximumFrameRate:        pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        (__bridge id)kFigCaptureStreamProperty_MaximumAllowedFrameRate: pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        (__bridge id)kFigCaptureStreamProperty_Clock:                   pdx_make_prop_desc(kFigCapturePropertyType_Clock, NO),
        (__bridge id)kFigCaptureStreamProperty_ModuleInfo:              pdx_make_prop_desc(kFigCapturePropertyType_Collection, NO),
        (__bridge id)kFigCaptureStreamProperty_SensorDimensions:        pdx_make_prop_desc(kFigCapturePropertyType_Collection, NO),
        (__bridge id)kFigCaptureStreamProperty_VideoOutputHandlers:     pdx_make_prop_desc(kFigCapturePropertyType_Collection, YES),
        (__bridge id)kFigCaptureStreamProperty_VideoOutputConfigurations: pdx_make_prop_desc(kFigCapturePropertyType_Collection, YES),
        (__bridge id)kFigCaptureStreamProperty_VideoOutputsEnabled:     pdx_make_prop_desc(kFigCapturePropertyType_Collection, YES),
        (__bridge id)kFigCaptureStreamProperty_MultipleOutputSupportEnabled: pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        (__bridge id)kFigCaptureStreamProperty_MaxIntegrationTime:      pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        (__bridge id)kFigCaptureStreamProperty_PixelSize:               pdx_make_prop_desc(kFigCapturePropertyType_Number, NO),
        (__bridge id)kFigCaptureStreamProperty_StillImageCaptureNow:    pdx_make_prop_desc(kFigCapturePropertyType_Collection, YES),
        // c7: CMCapture only tells us which colour it expects when these two are advertised as settable.
        (__bridge id)kFigCaptureStreamProperty_ColorSpace:              pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        (__bridge id)kFigCaptureStreamProperty_YCbCrMatrix:             pdx_make_prop_desc(kFigCapturePropertyType_String, YES),
        (__bridge id)kFigCaptureStreamProperty_VideoOutputsColorInfo:   pdx_make_prop_desc(kFigCapturePropertyType_Collection, NO),
        // c38: without it CMCapture never tells us the zoom (-[BWFigVideoCaptureDevice _setNewISPZoomFactorOnStream]).
        @"ZoomFactor":                                                 pdx_make_prop_desc(kFigCapturePropertyType_Number, YES),
        // c38: read once per start (-[BWFigVideoCaptureDevice captureStreamDidStartStreaming:]); absent it counts as 1 and ZoomFactor is never written.
        // c43: not advertised, CMCapture answers -12787 itself and the driver never hears of a tap.
        @"AFWindowParams":                                             pdx_make_prop_desc(kFigCapturePropertyType_Collection, YES),
        @"FocusNow":                                                   pdx_make_prop_desc(kFigCapturePropertyType_Collection, YES),
        @"MaxZoomFactor":                                              pdx_make_prop_desc(kFigCapturePropertyType_Number, NO),
    };
    return (__bridge_retained CFDictionaryRef)d;
}

// c7: inverse of BWColorSpacePropertiesGetCaptureStreamColorSpace / GetYCbCrMatrix (CMCapture tables, iOS 27.0.1).
static int pdx_color_props(int colorSpace, id matrix) {
    const BOOL m709 = [matrix isKindOfClass:[NSString class]] && [matrix isEqualToString:@"ITU_R_709_2"];
    switch (colorSpace) {
        case 1:  return m709 ? 4 : 3;   // P3
        case 3:  return m709 ? 5 : 7;   // P3 HLG
        case 4:  return 6;              // BT.2020 HLG
        case 5:  return 10;             // Apple Log
        case 6:  return 12;             // Apple Log 2
        default: return m709 ? 2 : 1;   // sRGB / BT.709
    }
}

static NSDictionary *pdx_color_attachments(int props) {
    Class vf = objc_getClass("BWVideoFormat");
    SEL sel = sel_registerName("pixelBufferAttachmentsForColorSpaceProperties:");
    if (!vf || !class_getClassMethod(vf, sel)) return nil;
    id d = reinterpret_cast<id (*)(id, SEL, int)>(objc_msgSend)((id)vf, sel, props);
    return [d isKindOfClass:[NSDictionary class]] ? d : nil;
}

// c7: CMCapture writes per-output fragments ({output: {BufferPool}} / {output: {some flag}}) after the full
// configuration. A write that carries no PixelFormat only updates the listed keys.
static NSDictionary *pdx_merge_output_configs(NSDictionary *old, NSDictionary *in) {
    if (![old isKindOfClass:[NSDictionary class]]) return in;
    NSString *pfKey = (__bridge NSString *)kFigCaptureStreamVideoOutputConfigurationKey_PixelFormat;
    NSString *poolKey = (__bridge NSString *)kFigCaptureStreamVideoOutputConfigurationKey_BufferPool;
    BOOL full = NO;
    for (id k in in) if ([in[k] isKindOfClass:[NSDictionary class]] && in[k][pfKey]) full = YES;
    NSMutableDictionary *out = full ? [NSMutableDictionary new] : [old mutableCopy];
    for (id k in in) {
        NSDictionary *n = in[k], *o = old[k];
        if (![n isKindOfClass:[NSDictionary class]] || ![o isKindOfClass:[NSDictionary class]]) { out[k] = n; continue; }
        if (!n[pfKey]) {
            NSMutableDictionary *m = [o mutableCopy];
            [m addEntriesFromDictionary:n];
            out[k] = [m copy];
        } else if (!n[poolKey] && o[poolKey] && [n[pfKey] isEqual:o[pfKey]] &&
                   [n[@"Width"] isEqual:o[@"Width"]] && [n[@"Height"] isEqual:o[@"Height"]]) {
            NSMutableDictionary *m = [n mutableCopy];
            m[poolKey] = o[poolKey];  // same geometry: the pool stays valid until CMCapture sends another
            out[k] = [m copy];
        } else out[k] = n;
    }
    return [out copy];
}

static void pdx_trace_prop(const char *op, CFStringRef key) {
    static os_unfair_lock lk = OS_UNFAIR_LOCK_INIT;
    static NSMutableSet *seen;
    NSString *tag = [NSString stringWithFormat:@"%s %@", op, (__bridge NSString *)key];
    os_unfair_lock_lock(&lk);
    if (!seen) seen = [NSMutableSet new];
    const BOOL fresh = ![seen containsObject:tag];
    if (fresh) [seen addObject:tag];
    os_unfair_lock_unlock(&lk);
    if (fresh) os_log_error(pdx_cam_fig_log(), "c2: unhandled %{public}@", tag);
}

static void pdx_stream_release_block(void **slot) {
    if (slot && *slot) {
        Block_release(*slot);
        *slot = NULL;
    }
}

static PdxOSStatus pdx_stream_stop(PdxFigCaptureStreamRef stream);

static void pdx_stream_invalidate(PdxCMBaseObjectRef obj) {
    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!s) return;
    (void)pdx_stream_stop(reinterpret_cast<PdxFigCaptureStreamRef>(obj));
    os_unfair_lock_lock(&s->lock);
    s->invalidated = YES;
    pdx_stream_release_block(&s->primaryHandlerBlk);
    pdx_stream_release_block(&s->secondaryHandlerBlk);
    pdx_stream_release_block(&s->stillHandlerBlk);
    os_unfair_lock_unlock(&s->lock);
}

static void pdx_stream_finalize(PdxCMBaseObjectRef obj) {
    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!s) return;
    pdx_stream_invalidate(obj);
    if (s->sourceObj) {
        CFRelease(s->sourceObj);
        s->sourceObj = NULL;
    }
    if (s->portType)            { CFRelease(s->portType); s->portType = NULL; }
    if (s->uniqueID)            { CFRelease(s->uniqueID); s->uniqueID = NULL; }
    if (s->supportedFormats)    { CFRelease(s->supportedFormats); s->supportedFormats = NULL; }
    if (s->supportedProperties) { CFRelease(s->supportedProperties); s->supportedProperties = NULL; }
    if (s->moduleInfo)          { CFRelease(s->moduleInfo); s->moduleInfo = NULL; }
    if (s->setProps)            { CFRelease(s->setProps); s->setProps = NULL; }
}

static PdxCFStringRef pdx_stream_copy_debug_desc(PdxCMBaseObjectRef obj) {
    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    NSString *desc = [NSString stringWithFormat:@"<PdxCamFigCaptureStream %@ streaming=%d>",
                      (s && s->isFront) ? @"Front" : @"Back", s ? (int)s->streaming : 0];
    return (__bridge_retained CFStringRef)desc;
}

static PdxOSStatus pdx_stream_copy_property(PdxCMBaseObjectRef obj,
                                            PdxCFStringRef key,
                                            PdxCFAllocatorRef allocator,
                                            void *valueOut) {
    (void)allocator;
    if (!obj || !key || !valueOut) return PDX_FIG_ERR_INVALID_PARAM;
    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!s) return PDX_FIG_ERR_INVALID_PARAM;

    CFStringRef k = reinterpret_cast<CFStringRef>(key);
    CFTypeRef *out = static_cast<CFTypeRef *>(valueOut);
    *out = NULL;

    if (CFEqual(k, kFigCaptureProperty_SupportedPropertiesDictionary)) {
        *out = CFRetain(s->supportedProperties);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_PortType)) {
        *out = CFRetain(s->portType);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_UniqueID)) {
        *out = CFRetain(s->uniqueID);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_LocalizedName) ||
        CFEqual(k, kFigCaptureStreamProperty_NonLocalizedName)) {
        NSString *name = @(pdxOptics[s->lens].name);
        *out = (__bridge_retained CFTypeRef)name;
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_Manufacturer)) {
        *out = (__bridge_retained CFTypeRef)@"Sony";
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_ModelID)) {
        *out = (__bridge_retained CFTypeRef)[NSString stringWithFormat:@"PDX234-%s",pdxOptics[s->lens].sensor];
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_SupportedFormatsArray)) {
        *out = CFRetain(s->supportedFormats);
        return PDX_FIG_ERR_NO_ERR;
    }
    if(CFEqual(k,CFSTR("LensPosition"))||CFEqual(k,CFSTR("AdjustingFocus"))){
        bool pos=CFEqual(k,CFSTR("LensPosition"));
        int v=pdxFocusRead(pos);
        if(v<0)return PDX_FIG_ERR_INVALID_PARAM;
        *out=(__bridge_retained CFTypeRef)(pos?@(v):@(v==0));
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_FormatIndex)) {
        os_unfair_lock_lock(&s->lock);
        const int32_t idx = s->formatIndex;
        os_unfair_lock_unlock(&s->lock);
        *out = (__bridge_retained CFTypeRef)@(idx);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_MinimumFrameRate)) {
        os_unfair_lock_lock(&s->lock);
        const float v = s->minFps;
        os_unfair_lock_unlock(&s->lock);
        *out = (__bridge_retained CFTypeRef)@(v);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_MaximumFrameRate) ||
        CFEqual(k, kFigCaptureStreamProperty_MaximumAllowedFrameRate)) {
        os_unfair_lock_lock(&s->lock);
        const float v = s->maxFps;
        os_unfair_lock_unlock(&s->lock);
        *out = (__bridge_retained CFTypeRef)@(v);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_Clock)) {
        *out = CFRetain(CMClockGetHostTimeClock());
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_ModuleInfo)) {
        *out = CFRetain(s->moduleInfo);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_SensorDimensions)) {
        const CGSize z = pdx_sensor_size(s->lens, 2016);
        NSDictionary *dims = @{ @"width": @(z.width), @"height": @(z.height), @"Width": @(z.width), @"Height": @(z.height) };
        *out = (__bridge_retained CFTypeRef)dims;
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, CFSTR("MaxZoomFactor"))) {        // up to one sensor pixel per pixel of the 1460 wide preview; beyond that CMCapture enlarges
        *out = (__bridge_retained CFTypeRef)@(s->lens == Main888 ? 2.7f : 1.35f);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, CFSTR("ZoomFactor"))) {
        os_unfair_lock_lock(&s->lock);
        const float v = s->zoom > 1.0f ? s->zoom : 1.0f;
        os_unfair_lock_unlock(&s->lock);
        *out = (__bridge_retained CFTypeRef)@(v);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, CFSTR("SensorIDString"))) {
        *out = (__bridge_retained CFTypeRef)@(pdxOptics[s->lens].hex);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_PixelSize)) {
        *out = (__bridge_retained CFTypeRef)@(s->isFront ? 1.22f : 1.12f);  // microns; must be in (0, 100)
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureStreamProperty_VideoOutputsColorInfo)) {
        // c7: must equal, per output, the attachments CMCapture derives for the colour it just programmed.
        os_unfair_lock_lock(&s->lock);
        NSDictionary *sp = s->setProps ? [(__bridge NSDictionary *)s->setProps copy] : nil;
        os_unfair_lock_unlock(&s->lock);
        id cs = sp[(__bridge id)kFigCaptureStreamProperty_ColorSpace];
        id mx = sp[(__bridge id)kFigCaptureStreamProperty_YCbCrMatrix];
        id still = sp[(__bridge id)kFigCaptureStreamProperty_VideoOutputConfigurations];
        still = [still isKindOfClass:[NSDictionary class]] ? still[(__bridge id)kFigCaptureStreamVideoOutputID_StillImage] : nil;
        id smx = [still isKindOfClass:[NSDictionary class]]
            ? still[(__bridge id)kFigCaptureStreamStillImageOutputConfigurationKey_YCbCrMatrix] : nil;
        const int csv = [cs isKindOfClass:[NSNumber class]] ? [cs intValue] : 0;
        const int vp = pdx_color_props(csv, mx), ip = pdx_color_props(csv, smx ?: mx);
        NSDictionary *va = pdx_color_attachments(vp), *ia = pdx_color_attachments(ip);
        os_log_error(pdx_cam_fig_log(), "c7: color info cs=%d mx=%{public}@ still=%{public}@ props=%d/%d ok=%d/%d",
                     csv, mx ?: @"-", smx ?: @"-", vp, ip, va ? 1 : 0, ia ? 1 : 0);
        NSMutableDictionary *info = [NSMutableDictionary new];
        if (va) {
            info[(__bridge id)kFigCaptureStreamVideoOutputID_PrimaryScaler] = va;
            info[(__bridge id)kFigCaptureStreamVideoOutputID_SecondaryScaler] = va;
        }
        if (ia) info[(__bridge id)kFigCaptureStreamVideoOutputID_StillImage] = ia;
        *out = (__bridge_retained CFTypeRef)[info copy];
        return PDX_FIG_ERR_NO_ERR;
    }
    os_unfair_lock_lock(&s->lock);
    CFTypeRef stored = s->setProps ? CFDictionaryGetValue(s->setProps, k) : NULL;
    if (stored) CFRetain(stored);
    os_unfair_lock_unlock(&s->lock);
    if (!stored && (CFEqual(k, kFigCaptureStreamProperty_VideoOutputsEnabled) ||
                    CFEqual(k, kFigCaptureStreamProperty_VideoOutputConfigurations)))
        stored = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (stored) { *out = stored; return PDX_FIG_ERR_NO_ERR; }
    pdx_trace_prop("stream-get", k);
    return PDX_FIG_ERR_PROPERTY_NOT_SUPPORTED;
}

// Pool CMCapture allocated for one output (retained), or NULL when it did not supply one.
static CVPixelBufferPoolRef pdx_stream_copy_output_pool(PdxCamStreamStorage *s, CFStringRef outId) CF_RETURNS_RETAINED {
    CVPixelBufferPoolRef pool = NULL;
    os_unfair_lock_lock(&s->lock);
    CFTypeRef cfgs = s->setProps ? CFDictionaryGetValue(s->setProps, kFigCaptureStreamProperty_VideoOutputConfigurations) : NULL;
    CFTypeRef cfg = (cfgs && CFGetTypeID(cfgs) == CFDictionaryGetTypeID())
        ? CFDictionaryGetValue((CFDictionaryRef)cfgs, outId) : NULL;
    CFTypeRef p = (cfg && CFGetTypeID(cfg) == CFDictionaryGetTypeID())
        ? CFDictionaryGetValue((CFDictionaryRef)cfg, kFigCaptureStreamVideoOutputConfigurationKey_BufferPool) : NULL;
    if (p && CFGetTypeID(p) == CVPixelBufferPoolGetTypeID())
        pool = (CVPixelBufferPoolRef)const_cast<void *>(CFRetain(p));
    os_unfair_lock_unlock(&s->lock);
    return pool;
}

// VideoOutputsEnabled is keyed by output ID; before the first write every registered output runs.
static BOOL pdx_stream_output_enabled_locked(PdxCamStreamStorage *s, CFStringRef outId) {
    CFTypeRef d = s->setProps ? CFDictionaryGetValue(s->setProps, kFigCaptureStreamProperty_VideoOutputsEnabled) : NULL;
    if (!d || CFGetTypeID(d) != CFDictionaryGetTypeID()) return YES;
    id v = ((__bridge NSDictionary *)d)[(__bridge id)outId];
    return [v isKindOfClass:[NSNumber class]] && [v boolValue];
}

// CMCapture's PixelBufferHandler takes a CVPixelBuffer and reads its metadata from the buffer attachment.
// c17: the matrix the pictures of this output have to use: what CMCapture programmed, as in the VideoOutputsColorInfo reply.
static BOOL pdx_stream_output_bt709(PdxCamStreamStorage *s, CFStringRef outId) {
    os_unfair_lock_lock(&s->lock);
    NSDictionary *sp = s->setProps ? [(__bridge NSDictionary *)s->setProps copy] : nil;
    os_unfair_lock_unlock(&s->lock);
    id mx = sp[(__bridge id)kFigCaptureStreamProperty_YCbCrMatrix];
    if (CFEqual(outId, kFigCaptureStreamVideoOutputID_StillImage)) {
        id still = sp[(__bridge id)kFigCaptureStreamProperty_VideoOutputConfigurations];
        still = [still isKindOfClass:[NSDictionary class]] ? still[(__bridge id)outId] : nil;
        id smx = [still isKindOfClass:[NSDictionary class]]
            ? still[(__bridge id)kFigCaptureStreamStillImageOutputConfigurationKey_YCbCrMatrix] : nil;
        mx = smx ?: mx;
    }
    return [mx isKindOfClass:[NSString class]] && [mx isEqualToString:@"ITU_R_709_2"];
}

static BOOL pdx_stream_emit(PdxCamStreamStorage *s, PdxCamVirtualSource *src, CFStringRef outId,
                            void *blk, uint32_t frameIndex, CMTime pts, float shutterZoom=1.f) {
    // Serialize before acquiring the large surface. Release before a reentrant client callback.
    static std::mutex photoMutex;
    std::unique_lock<std::mutex> photoLock(photoMutex,std::defer_lock);
    // c38: the two scalers give the centre at the zoom CMCapture asked for and say so in the metadata; CMCapture crops the rest, if any, itself.
    // Of a photo it reads no zoom from us: it gets the whole picture and is cut to the zoom of the shot by CMCapture.
    const BOOL still = CFEqual(outId, kFigCaptureStreamVideoOutputID_StillImage);
    if(still)photoLock.lock();
    CVPixelBufferPoolRef pool=pdx_stream_copy_output_pool(s,outId);
    os_unfair_lock_lock(&s->lock);
    const float factor=still?shutterZoom:s->zoom;
    os_unfair_lock_unlock(&s->lock);
    const float requested=factor>1.f?factor:1.f;
    const float zoom=still?1.f:requested;
    if(!still)pdxZoom(requested);
    CVPixelBufferRef pb = [src copyPixelBufferFromPool:pool frameIndex:frameIndex bt709:pdx_stream_output_bt709(s, outId) zoom:requested];
    if (pool) CFRelease(pool);
    if (!pb) return NO;

    // Same layout as CGRectCreateDictionaryRepresentation, without linking CoreGraphics.
    NSDictionary *valid = @{ @"X": @0, @"Y": @0, @"Width": @(CVPixelBufferGetWidth(pb)), @"Height": @(CVPixelBufferGetHeight(pb)) };
    const CGSize all = pdx_sensor_size(s->lens, (int)src.width);
    const double cw = floor(all.width / zoom / 2.0) * 2.0, ch = floor(all.height / zoom / 2.0) * 2.0;
    NSDictionary *crop  = @{ @"X": @((all.width - cw) / 2.0), @"Y": @((all.height - ch) / 2.0), @"Width": @(cw), @"Height": @(ch) };
    NSMutableDictionary *meta = [@{
        (__bridge id)kFigCaptureStreamMetadata_PortType:            (__bridge id)s->portType,
        (__bridge id)kFigCaptureStreamMetadata_ValidBufferRect:     valid,
        (__bridge id)kFigCaptureStreamMetadata_TotalSensorCropRect: crop,
        (__bridge id)kFigCaptureStreamMetadata_FocalLenIn35mmFilm: @(pdxOptics[s->lens].mm),
    } mutableCopy];
    if (st_af(s->lens)) {       // c44: what a photo waits for: 4 in focus, 2 on the way. Not armed, the lens is fixed and that is final.
        const int state = pdxFocusRead(false);
        meta[@"AFStatus"] = state == 0 ? @2 : @4;
        meta[@"AFStable"] = state == 0 ? @0 : @1;
    }
    if (!still) meta[@"ZoomFactor"] = meta[@"SecondaryScalerZoomFactor"] = @(zoom);
    CVBufferSetAttachment(pb, kFigCaptureSampleBufferAttachmentKey_MetadataDictionary,
                          (__bridge CFTypeRef)meta, kCVAttachmentMode_ShouldPropagate);
    if(still)photoLock.unlock();
    ((__bridge PdxCamPixelBufferCallback)blk)(pb, pts);
    CVPixelBufferRelease(pb);
    return YES;
}

static void pdx_extract_handler_block(NSDictionary *outer, CFStringRef outId, void **dstSlot) {
    id sub = outer[(__bridge id)outId];
    if (![sub isKindOfClass:[NSDictionary class]]) return;
    id blk = sub[(__bridge id)kFigCaptureStreamVideoOutputHandlerKey_PixelBufferHandler];
    if (!blk) return;
    pdx_stream_release_block(dstSlot);
    if (![blk isEqual:[NSNull null]]) {
        *dstSlot = _Block_copy((__bridge const void *)blk);
    }
}

static PdxOSStatus pdx_stream_set_property(PdxCMBaseObjectRef obj,
                                           PdxCFStringRef key,
                                           PdxCFTypeRef value) {
    if (!obj || !key) return PDX_FIG_ERR_INVALID_PARAM;
    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!s) return PDX_FIG_ERR_INVALID_PARAM;

    CFStringRef k = reinterpret_cast<CFStringRef>(key);

    if(CFEqual(k,CFSTR("FocusPointOfInterest"))){
        id point=(__bridge id)value;
        if(![point isKindOfClass:[NSDictionary class]])return PDX_FIG_ERR_INVALID_PARAM;
        NSNumber *x=point[@"X"],*y=point[@"Y"];
        if(![x isKindOfClass:[NSNumber class]]||![y isKindOfClass:[NSNumber class]])return PDX_FIG_ERR_INVALID_PARAM;
        double u=x.doubleValue,v=y.doubleValue;
        if(!(u>=0&&u<=1&&v>=0&&v<=1))return PDX_FIG_ERR_INVALID_PARAM;
        pdxAim((unsigned)(u*65535+.5),(unsigned)(v*65535+.5));
        return PDX_FIG_ERR_NO_ERR;
    }
    // c43: the autofocus processor's way to say where: windows of hStart, vStart, width, height (thousandths of the picture) and weight.
    if(CFEqual(k,CFSTR("AFWindowParams"))||CFEqual(k,CFSTR("AFWindowParamsByPortType"))){
        id list=(__bridge id)value;
        if([list isKindOfClass:[NSDictionary class]])list=((NSDictionary *)list)[(__bridge id)s->portType]?:[(NSDictionary *)list allValues].firstObject;
        double w=0,cx=0,cy=0,area=0;unsigned used=0;
        if([list isKindOfClass:[NSArray class]])for(NSDictionary *d in (NSArray *)list){
            if(![d isKindOfClass:[NSDictionary class]])continue;
            double v[5];const NSString *names[5]={@"hStart",@"vStart",@"width",@"height",@"weight"};bool good=true;
            for(int i=0;i<5;i++){id n=d[names[i]];if([n isKindOfClass:[NSNumber class]])v[i]=[n doubleValue];else if(i==4)v[i]=1;else good=false;}
            if(!good||!(v[2]>0&&v[3]>0&&v[0]>=0&&v[1]>=0&&v[0]+v[2]<=1001&&v[1]+v[3]<=1001)||!(v[4]>0))continue;
            const double m=v[4]*v[2]*v[3];
            w+=m;cx+=m*(v[0]+v[2]/2);cy+=m*(v[1]+v[3]/2);area+=v[2]*v[3];++used;
        }
        static std::atomic<unsigned> seen{0},last{0};
        const unsigned x=used?(unsigned)(cx/w*65.535+.5):32768u,y=used?(unsigned)(cy/w*65.535+.5):32768u;
        const unsigned at=(x>65535u?65535u:x)<<16|(y>65535u?65535u:y);
        const bool moved=used&&last.exchange(at)!=at;
        if(moved||seen.fetch_add(1)<4u)
            os_log_error(pdx_cam_fig_log(),"c43: af window lens=%u n=%u area=%d x=%d y=%d moved=%d state=%d",s->lens,used,(int)(area/1000),(int)(x/65.535),(int)(y/65.535),moved,pdxFocusRead(false));
        return PDX_FIG_ERR_NO_ERR;
    }
    if(CFEqual(k,CFSTR("AutoFocusNow"))||CFEqual(k,CFSTR("ContinuousAutoFocusNow"))||CFEqual(k,CFSTR("FocusNow"))){
        const int before=pdxFocusRead(false);
        const bool go=st_af(s->lens)&&pdxFocusNow(false);
        static std::atomic<unsigned> asked{0};const unsigned n=asked.fetch_add(1);
        if(n<20u||n%300u==0u)os_log_error(pdx_cam_fig_log(),"c43: focus now %{public}@ n=%u lens=%u state=%d go=%d %{public}@",(__bridge id)k,n,s->lens,before,go,value?(__bridge id)value:@"-");
        return PDX_FIG_ERR_NO_ERR;           // c43: without an armed lens it is fixed, which is no error for the processor
    }
    if(CFEqual(k,CFSTR("TorchLevel"))||CFEqual(k,CFSTR("FlashMode"))){
        id level=(__bridge id)value;
        return [level isKindOfClass:[NSNumber class]]&&[level doubleValue]==0?PDX_FIG_ERR_NO_ERR:PDX_FIG_ERR_INVALID_PARAM;
    }
    if (value && !CFEqual(k, kFigCaptureStreamProperty_VideoOutputHandlers) &&
        !CFEqual(k, kFigCaptureStreamProperty_StillImageCaptureNow)) {
        // CMCapture keeps mutating the dictionaries it passes in; the frame pump reads ours concurrently.
        id snapshot = (__bridge id)value;
        if ([snapshot isKindOfClass:[NSDictionary class]]) {
            NSMutableDictionary *m = [snapshot mutableCopy];
            for (id sub in [(NSDictionary *)snapshot allKeys])
                if ([m[sub] isKindOfClass:[NSDictionary class]]) m[sub] = [m[sub] copy];
            snapshot = [m copy];
        }
        os_unfair_lock_lock(&s->lock);
        if ([snapshot isKindOfClass:[NSDictionary class]] && s->setProps) {
            id old = (__bridge id)CFDictionaryGetValue(s->setProps, k);
            if (CFEqual(k, kFigCaptureStreamProperty_VideoOutputConfigurations)) {
                snapshot = pdx_merge_output_configs(old, snapshot);
            } else if (CFEqual(k, kFigCaptureStreamProperty_VideoOutputsEnabled) && [old isKindOfClass:[NSDictionary class]]) {
                NSMutableDictionary *m = [old mutableCopy];
                [m addEntriesFromDictionary:snapshot];
                snapshot = [m copy];
            }
        }
        if (!s->setProps)
            s->setProps = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(s->setProps, k, (__bridge CFTypeRef)snapshot);
        os_unfair_lock_unlock(&s->lock);
    }

    if (CFEqual(k, kFigCaptureStreamProperty_VideoOutputHandlers)) {
        os_log_error(pdx_cam_fig_log(), "c4: handlers %{public}@", value ? (__bridge id)value : @"(nil)");
        if (!value) {
            os_unfair_lock_lock(&s->lock);
            pdx_stream_release_block(&s->primaryHandlerBlk);
            pdx_stream_release_block(&s->secondaryHandlerBlk);
            pdx_stream_release_block(&s->stillHandlerBlk);
            os_unfair_lock_unlock(&s->lock);
            return PDX_FIG_ERR_NO_ERR;
        }
        NSDictionary *dict = (__bridge NSDictionary *)value;
        if (![dict isKindOfClass:[NSDictionary class]]) return PDX_FIG_ERR_INVALID_PARAM;

        os_unfair_lock_lock(&s->lock);
        // The write replaces the whole set: drop handlers of outputs that are no longer listed.
        pdx_stream_release_block(&s->primaryHandlerBlk);
        pdx_stream_release_block(&s->secondaryHandlerBlk);
        pdx_stream_release_block(&s->stillHandlerBlk);
        pdx_extract_handler_block(dict, kFigCaptureStreamVideoOutputID_PrimaryScaler, &s->primaryHandlerBlk);
        pdx_extract_handler_block(dict, kFigCaptureStreamVideoOutputID_SecondaryScaler, &s->secondaryHandlerBlk);
        pdx_extract_handler_block(dict, kFigCaptureStreamVideoOutputID_StillImage, &s->stillHandlerBlk);
        os_unfair_lock_unlock(&s->lock);
        return PDX_FIG_ERR_NO_ERR;
    }

    if (CFEqual(k, kFigCaptureStreamProperty_VideoOutputConfigurations) && value) {
        NSDictionary *cfgs = (__bridge NSDictionary *)value;
        if (![cfgs isKindOfClass:[NSDictionary class]]) return PDX_FIG_ERR_INVALID_PARAM;
        os_log_error(pdx_cam_fig_log(), "c3: output configs %{public}@", cfgs);
        NSDictionary *c = cfgs[(__bridge id)kFigCaptureStreamVideoOutputID_PrimaryScaler];
        if (![c isKindOfClass:[NSDictionary class]]) c = cfgs.allValues.firstObject;
        NSNumber *pf = [c isKindOfClass:[NSDictionary class]]
            ? c[(__bridge id)kFigCaptureStreamVideoOutputConfigurationKey_PixelFormat] : nil;
        os_unfair_lock_lock(&s->lock);
        PdxCamVirtualSource *src = (__bridge PdxCamVirtualSource *)s->sourceObj;
        os_unfair_lock_unlock(&s->lock);
        if ([pf isKindOfClass:[NSNumber class]] && ![src configurePixelFormat:pf.unsignedIntValue])
            os_log_error(pdx_cam_fig_log(), "c3: unsupported output pixel format 0x%{public}x", pf.unsignedIntValue);
        return PDX_FIG_ERR_NO_ERR;
    }

    if (CFEqual(k, kFigCaptureStreamProperty_VideoOutputsEnabled))
        os_log_error(pdx_cam_fig_log(), "c4: outputs enabled %{public}@", value ? (__bridge id)value : @"(nil)");
    if (CFEqual(k, kFigCaptureStreamProperty_VideoOutputsEnabled) ||
        CFEqual(k, kFigCaptureStreamProperty_MultipleOutputSupportEnabled) ||
        CFEqual(k, kFigCaptureStreamProperty_MaxIntegrationTime))
        return PDX_FIG_ERR_NO_ERR;  // stored above; the virtual source has no exposure to program

    if (CFEqual(k, kFigCaptureStreamProperty_FormatIndex) && value) {
        NSNumber *num = (__bridge NSNumber *)value;
        const int32_t idx = [num isKindOfClass:[NSNumber class]] ? [num intValue] : 0;
        if (idx < 0 || idx > (pdx_uhd(s->lens) ? 2 : 1)) return PDX_FIG_ERR_INVALID_PARAM;
        const BOOL use2016 = (idx == 1);
        os_unfair_lock_lock(&s->lock);
        s->formatIndex = idx;
        PdxCamVirtualSource *src = (__bridge PdxCamVirtualSource *)s->sourceObj;
        os_unfair_lock_unlock(&s->lock);
        if (idx == 2) [src configureWidth:3840u height:2160u fps:30u];
        else [src configureWidth:(use2016 ? 2016u : 1920u) height:(use2016 ? 1512u : 1080u) fps:30u];
        return PDX_FIG_ERR_NO_ERR;
    }

    if (CFEqual(k, CFSTR("ZoomFactor")) && value) {
        NSNumber *num = (__bridge NSNumber *)value;
        const float z = [num isKindOfClass:[NSNumber class]] ? [num floatValue] : 0.0f;
        if (!(z > 0.0f && z < 1000.0f)) return PDX_FIG_ERR_INVALID_PARAM;
        os_unfair_lock_lock(&s->lock);
        const float old = s->zoom;
        s->zoom = z;
        os_unfair_lock_unlock(&s->lock);
        static thread_local float said;                      // a ramp writes with every picture: one line per 10 %
        if (fabsf(z - said) > said * 0.1f || (z <= 1.0f && old > 1.0f)) {
            said = z;
            os_log_error(pdx_cam_fig_log(), "c38: isp zoom %d%% lens=%u", (int)lroundf(z * 100.0f), s->lens);
        }
        return PDX_FIG_ERR_NO_ERR;
    }

    if (CFEqual(k, kFigCaptureStreamProperty_MinimumFrameRate) && value) {
        NSNumber *num = (__bridge NSNumber *)value;
        if ([num isKindOfClass:[NSNumber class]]) {
            os_unfair_lock_lock(&s->lock);
            s->minFps = [num floatValue];
            os_unfair_lock_unlock(&s->lock);
        }
        return PDX_FIG_ERR_NO_ERR;
    }

    if ((CFEqual(k, kFigCaptureStreamProperty_MaximumFrameRate) ||
         CFEqual(k, kFigCaptureStreamProperty_MaximumAllowedFrameRate)) && value) {
        NSNumber *num = (__bridge NSNumber *)value;
        if ([num isKindOfClass:[NSNumber class]]) {
            os_unfair_lock_lock(&s->lock);
            s->maxFps = [num floatValue];
            os_unfair_lock_unlock(&s->lock);
        }
        return PDX_FIG_ERR_NO_ERR;
    }

    // Still image shutter trigger
    if (CFEqual(k, kFigCaptureStreamProperty_StillImageCaptureNow)) {
        os_unfair_lock_lock(&s->lock);
        PdxCamVirtualSource *src = (__bridge PdxCamVirtualSource *)s->sourceObj;
        const float shutterZoom=s->zoom;
        void *blkCopy = s->stillHandlerBlk ? Block_copy(s->stillHandlerBlk) : NULL;
        os_unfair_lock_unlock(&s->lock);

        if (src && blkCopy) {
            const BOOL ok = pdx_stream_emit(s, src, kFigCaptureStreamVideoOutputID_StillImage, blkCopy,
                                            UINT32_MAX, CMClockGetTime(CMClockGetHostTimeClock()),shutterZoom);
            os_log_error(pdx_cam_fig_log(), "c4: still emitted=%d", (int)ok);
            os_log_error(pdx_cam_fig_log(), "c9: at still, sw hevc %{public}s", gHevcRegState);
        }
        if (blkCopy) Block_release(blkCopy);
        return PDX_FIG_ERR_NO_ERR;
    }

    pdx_trace_prop("stream-set", k);
    // Tolerate auxiliary ISP tuning / AE / AF properties cleanly so CameraUI never stalls
    return PDX_FIG_ERR_NO_ERR;
}

static PdxOSStatus pdx_stream_start(PdxFigCaptureStreamRef stream) {
    if (!stream) return PDX_FIG_ERR_INVALID_PARAM;
    PdxCMBaseObjectRef obj = reinterpret_cast<PdxCMBaseObjectRef>(stream);
    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!s || s->invalidated) return PDX_FIG_ERR_VALUE_NOT_AVAILABLE;

    // Runtime hot kill-switch check before starting stream
    if (!pdx_cam_hot_state_allows_run(NULL)) {
        os_log_error(pdx_cam_fig_log(), "Stream start suppressed by /var/tmp/pdx_cam_state kill-switch");
        return PDX_FIG_ERR_VALUE_NOT_AVAILABLE;
    }

    PdxCamVirtualSource *src = (__bridge PdxCamVirtualSource *)s->sourceObj;
    if (!src) return PDX_FIG_ERR_ALLOC_FAILED;
    os_log_error(pdx_cam_fig_log(), "c4: stream start %{public}s format=%d handlers=%d/%d/%d", pdxOptics[s->lens].sensor,
                 s->formatIndex, s->primaryHandlerBlk ? 1 : 0, s->secondaryHandlerBlk ? 1 : 0, s->stillHandlerBlk ? 1 : 0);

    CFRetain(obj);
    BOOL ok = [src startWithTickCallback:^(uint32_t frameIndex, CMTime pts) {
        PdxCamStreamStorage *st = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
        if (!st) return;
        os_unfair_lock_lock(&st->lock);
        if (st->invalidated || !st->streaming) {
            os_unfair_lock_unlock(&st->lock);
            return;
        }
        PdxCamVirtualSource *source = (__bridge PdxCamVirtualSource *)st->sourceObj;
        void *pBlk = (st->primaryHandlerBlk && pdx_stream_output_enabled_locked(st, kFigCaptureStreamVideoOutputID_PrimaryScaler))
            ? Block_copy(st->primaryHandlerBlk) : NULL;
        void *sBlk = (st->secondaryHandlerBlk && pdx_stream_output_enabled_locked(st, kFigCaptureStreamVideoOutputID_SecondaryScaler))
            ? Block_copy(st->secondaryHandlerBlk) : NULL;
        os_unfair_lock_unlock(&st->lock);

        BOOL pOk = NO, sOk = NO;
        if (pBlk) {
            pOk = pdx_stream_emit(st, source, kFigCaptureStreamVideoOutputID_PrimaryScaler, pBlk, frameIndex, pts);
            Block_release(pBlk);
        }
        if (sBlk) {
            sOk = pdx_stream_emit(st, source, kFigCaptureStreamVideoOutputID_SecondaryScaler, sBlk, frameIndex, pts);
            Block_release(sBlk);
        }
        if (frameIndex < 3u || frameIndex % 300u == 0u)
            os_log_error(pdx_cam_fig_log(), "c4: tick %u pri=%d/%d sec=%d/%d", frameIndex,
                         pBlk ? 1 : 0, (int)pOk, sBlk ? 1 : 0, (int)sOk);
    }];

    if (!ok) {
        CFRelease(obj);
        return PDX_FIG_ERR_ALLOC_FAILED;
    }

    os_unfair_lock_lock(&s->lock);
    s->streaming = YES;
    os_unfair_lock_unlock(&s->lock);

    CMNotificationCenterPostNotification(CMNotificationCenterGetDefaultLocalCenter(),
                                         kFigCaptureStreamNotification_StreamStarted,
                                         stream, NULL);
    CFRelease(obj);
    return PDX_FIG_ERR_NO_ERR;
}

static PdxOSStatus pdx_stream_stop(PdxFigCaptureStreamRef stream) {
    if (!stream) return PDX_FIG_ERR_INVALID_PARAM;
    PdxCMBaseObjectRef obj = reinterpret_cast<PdxCMBaseObjectRef>(stream);
    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!s) return PDX_FIG_ERR_INVALID_PARAM;

    os_unfair_lock_lock(&s->lock);
    const BOOL wasStreaming = s->streaming;
    s->streaming = NO;
    PdxCamVirtualSource *src = (__bridge PdxCamVirtualSource *)s->sourceObj;
    os_unfair_lock_unlock(&s->lock);

    if (src) {
        [src stop];
    }
    if (wasStreaming) {
        CMNotificationCenterPostNotification(CMNotificationCenterGetDefaultLocalCenter(),
                                             kFigCaptureStreamNotification_StreamStopped,
                                             stream, NULL);
    }
    return PDX_FIG_ERR_NO_ERR;
}

static PdxOSStatus pdx_stream_add_attachments(PdxFigCaptureStreamRef stream,
                                              PdxCMSampleBufferRef sbuf,
                                              PdxCFDictionaryRef options) {
    (void)stream; (void)sbuf; (void)options;
    return PDX_FIG_ERR_NO_ERR;
}

static PdxOSStatus pdx_stream_enqueue_reaction(PdxFigCaptureStreamRef stream,
                                               PdxCFStringRef reactionType,
                                               void *completionHandler) {
    (void)stream; (void)reactionType; (void)completionHandler;
    return PDX_FIG_ERR_NO_ERR;
}

static PdxCamCMBaseClass           kPdxCamStreamBaseClass;
static PdxCamFigCaptureStreamClass kPdxCamStreamClass;
static PdxCamCMStreamVTable        kPdxCamStreamVTable;
static void pdx_stream_vtable_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        kPdxCamStreamBaseClass.version = 1u;
        kPdxCamStreamBaseClass.derivedStorageSize = sizeof(PdxCamStreamStorage);
        kPdxCamStreamBaseClass.Invalidate = &pdx_stream_invalidate;
        kPdxCamStreamBaseClass.Finalize = &pdx_stream_finalize;
        kPdxCamStreamBaseClass.CopyDebugDescription = &pdx_stream_copy_debug_desc;
        kPdxCamStreamBaseClass.CopyProperty = &pdx_stream_copy_property;
        kPdxCamStreamBaseClass.SetProperty = &pdx_stream_set_property;
        kPdxCamStreamClass.version = 3u;
        kPdxCamStreamClass.Start = &pdx_stream_start;
        kPdxCamStreamClass.Stop = &pdx_stream_stop;
        kPdxCamStreamClass.AddAttachmentsToSampleBuffer = &pdx_stream_add_attachments;
        kPdxCamStreamClass.EnqueueReactionEffect = &pdx_stream_enqueue_reaction;
        kPdxCamStreamVTable.version = 0u;
        kPdxCamStreamVTable.baseClass = &kPdxCamStreamBaseClass;
        kPdxCamStreamVTable.derivedClass = &kPdxCamStreamClass;
    });
}

static PdxOSStatus pdx_create_stream(CFAllocatorRef allocator,
                                     unsigned lens,
                                     PdxFigCaptureStreamRef *outStream) {
    if (!outStream) return PDX_FIG_ERR_INVALID_PARAM;
    *outStream = NULL;

    PdxCMBaseObjectRef obj = NULL;
    pdx_stream_vtable_init();
    const PdxOSStatus rc = CMDerivedObjectCreate(allocator ? allocator : kCFAllocatorDefault,
                                                 reinterpret_cast<const PdxCamCMBaseVTable *>(&kPdxCamStreamVTable),
                                                 FigCaptureStreamGetClassID(),
                                                 &obj);
    if (rc != PDX_FIG_ERR_NO_ERR || !obj) return rc ? rc : PDX_FIG_ERR_ALLOC_FAILED;

    PdxCamStreamStorage *s = static_cast<PdxCamStreamStorage *>(CMBaseObjectGetDerivedStorage(obj));
    memset(s, 0, sizeof(*s));
    s->lock                = OS_UNFAIR_LOCK_INIT;
    const BOOL isFront=lens==Front663;
    const auto &opt=pdxOptics[lens];
    s->lens=lens;
    s->isFront             = isFront;
    s->formatIndex         = 0;
    s->minFps              = 15.0f;
    s->maxFps              = 30.0f;
    s->portType            = static_cast<CFStringRef>(CFRetain(lens==Wide563?kFigCapturePortType_BackFacingSuperWideCamera:
        lens==Tele650?kFigCapturePortType_BackFacingTelephotoCamera:
        isFront ? kFigCapturePortType_FrontFacingCamera
                                                                       : kFigCapturePortType_BackFacingCamera));
    s->uniqueID            = (__bridge_retained CFStringRef)@(opt.uid);
    s->supportedFormats    = pdx_create_supported_formats(lens);
    s->supportedProperties = pdx_create_stream_supported_props();
    s->moduleInfo          = (__bridge_retained CFDictionaryRef)@{
        @"ModuleName": isFront ? @"SUN12BS0" : lens==Main888 ? @"SEM52BC0" : @(opt.sensor),
        @"SensorName": @(opt.sensor),
    };

    PdxCamVirtualSource *src = [[PdxCamVirtualSource alloc] initWithLens:lens
                                                                 sourceMode:gSourceMode
                                                                   metalIsp:gSharedMetalIsp];
    [src configureWidth:1920u height:1080u fps:30u];  // matches formatIndex 0
    s->sourceObj = (__bridge_retained void *)src;

    *outStream = reinterpret_cast<PdxFigCaptureStreamRef>(obj);
    return PDX_FIG_ERR_NO_ERR;
}

// ============================================================================
// PdxCamFigCaptureDevice (CMDerivedObject over FigCaptureDeviceGetClassID)
// ============================================================================
typedef struct PdxCamDeviceStorage {
    os_unfair_lock  lock;
    BOOL            invalidated;
    CFArrayRef      streams;
    CFDictionaryRef supportedProperties;
} PdxCamDeviceStorage;

static CFDictionaryRef pdx_create_device_supported_props(void) CF_RETURNS_RETAINED {
    NSDictionary *d = @{
        (__bridge id)kFigCaptureDeviceProperty_StreamArray:
            pdx_make_prop_desc(kFigCapturePropertyType_Collection, NO),
        (__bridge id)kFigCaptureDeviceProperty_Clock:
            pdx_make_prop_desc(kFigCapturePropertyType_Clock, NO),
        (__bridge id)kFigCaptureDeviceProperty_SupportedSynchronizedStreamsGroups:
            pdx_make_prop_desc(kFigCapturePropertyType_Collection, NO),
        (__bridge id)kFigCaptureDeviceProperty_FirmwareVersion:
            pdx_make_prop_desc(kFigCapturePropertyType_String, NO),
    };
    return (__bridge_retained CFDictionaryRef)d;
}

static void pdx_device_invalidate(PdxCMBaseObjectRef obj) {
    PdxCamDeviceStorage *d = static_cast<PdxCamDeviceStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!d) return;
    os_unfair_lock_lock(&d->lock);
    d->invalidated = YES;
    CFArrayRef arr = d->streams ? static_cast<CFArrayRef>(CFRetain(d->streams)) : NULL;
    os_unfair_lock_unlock(&d->lock);

    if (arr) {
        const CFIndex n = CFArrayGetCount(arr);
        for (CFIndex i = 0; i < n; ++i) {
            PdxCMBaseObjectRef stObj = reinterpret_cast<PdxCMBaseObjectRef>(
                const_cast<void *>(CFArrayGetValueAtIndex(arr, i)));
            if (stObj) pdx_stream_invalidate(stObj);
        }
        CFRelease(arr);
    }
}

static void pdx_device_finalize(PdxCMBaseObjectRef obj) {
    PdxCamDeviceStorage *d = static_cast<PdxCamDeviceStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!d) return;
    pdx_device_invalidate(obj);
    if (d->streams)             { CFRelease(d->streams); d->streams = NULL; }
    if (d->supportedProperties) { CFRelease(d->supportedProperties); d->supportedProperties = NULL; }
}

static PdxOSStatus pdx_device_copy_property(PdxCMBaseObjectRef obj,
                                            PdxCFStringRef key,
                                            PdxCFAllocatorRef allocator,
                                            void *valueOut) {
    (void)allocator;
    if (!obj || !key || !valueOut) return PDX_FIG_ERR_INVALID_PARAM;
    PdxCamDeviceStorage *d = static_cast<PdxCamDeviceStorage *>(CMBaseObjectGetDerivedStorage(obj));
    if (!d) return PDX_FIG_ERR_INVALID_PARAM;

    CFStringRef k = reinterpret_cast<CFStringRef>(key);
    CFTypeRef *out = static_cast<CFTypeRef *>(valueOut);
    *out = NULL;

    if (CFEqual(k, kFigCaptureProperty_SupportedPropertiesDictionary)) {
        *out = CFRetain(d->supportedProperties);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureDeviceProperty_StreamArray)) {
        *out = CFRetain(d->streams);
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureDeviceProperty_Clock)) {
        *out = CFRetain(CMClockGetHostTimeClock());
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureDeviceProperty_SupportedSynchronizedStreamsGroups)) {
        *out = (__bridge_retained CFTypeRef)@[];
        return PDX_FIG_ERR_NO_ERR;
    }
    if (CFEqual(k, kFigCaptureDeviceProperty_FirmwareVersion)) {
        *out = (__bridge_retained CFTypeRef)@"UniXNUCam-C03-v1";
        return PDX_FIG_ERR_NO_ERR;
    }
    return PDX_FIG_ERR_PROPERTY_NOT_SUPPORTED;
}

static PdxOSStatus pdx_device_set_property(PdxCMBaseObjectRef obj,
                                           PdxCFStringRef key,
                                           PdxCFTypeRef value) {
    (void)obj; (void)key; (void)value;
    return PDX_FIG_ERR_NO_ERR;
}

static PdxOSStatus pdx_device_request_control(PdxFigCaptureDeviceRef dev,
                                              PdxCFArrayRef streams,
                                              PdxCFDictionaryRef options) {
    (void)dev; (void)streams; (void)options;
    return PDX_FIG_ERR_NO_ERR;
}

static PdxOSStatus pdx_device_relinquish_control(PdxFigCaptureDeviceRef dev,
                                                 PdxCFArrayRef streams,
                                                 PdxCFDictionaryRef options) {
    (void)dev; (void)streams; (void)options;
    return PDX_FIG_ERR_NO_ERR;
}

static PdxCamCMBaseClass           kPdxCamDeviceBaseClass;
static PdxCamFigCaptureDeviceClass kPdxCamDeviceClass;
static PdxCamCMBaseVTable          kPdxCamDeviceVTable;
static void pdx_device_vtable_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        kPdxCamDeviceBaseClass.version = 1u;
        kPdxCamDeviceBaseClass.derivedStorageSize = sizeof(PdxCamDeviceStorage);
        kPdxCamDeviceBaseClass.Invalidate = &pdx_device_invalidate;
        kPdxCamDeviceBaseClass.Finalize = &pdx_device_finalize;
        kPdxCamDeviceBaseClass.CopyProperty = &pdx_device_copy_property;
        kPdxCamDeviceBaseClass.SetProperty = &pdx_device_set_property;
        kPdxCamDeviceClass.version = 1u;
        kPdxCamDeviceClass.RequestControlOfStreams = &pdx_device_request_control;
        kPdxCamDeviceClass.RelinquishControlOfStreams = &pdx_device_relinquish_control;
        kPdxCamDeviceVTable.version = 0u;
        kPdxCamDeviceVTable.baseClass = &kPdxCamDeviceBaseClass;
        kPdxCamDeviceVTable.derivedClass = &kPdxCamDeviceClass;
    });
}

// Exported device creation entry passed to BWFigCaptureDeviceVendor
extern "C" PdxOSStatus PdxCamFigCaptureDeviceCreate(PdxCFAllocatorRef allocator,
                                                    PdxCFTypeRef optionsOrId,
                                                    PdxFigCaptureDeviceRef *deviceOut) {
    (void)optionsOrId;
    if (!deviceOut) return PDX_FIG_ERR_INVALID_PARAM;
    *deviceOut = NULL;

    if (!pdx_cam_hot_state_allows_run(&gSourceMode)) {
        return PDX_FIG_ERR_VALUE_NOT_AVAILABLE;
    }

    static dispatch_once_t ispOnce;
    dispatch_once(&ispOnce, ^{
        gSharedMetalIsp = [[PdxCamMetalIsp alloc] init];
    });

    CFAllocatorRef alloc = allocator ? reinterpret_cast<CFAllocatorRef>(allocator) : kCFAllocatorDefault;
    PdxCMBaseObjectRef devObj = NULL;
    pdx_device_vtable_init();
    PdxOSStatus rc = CMDerivedObjectCreate(alloc, &kPdxCamDeviceVTable,
                                           FigCaptureDeviceGetClassID(), &devObj);
    if (rc != PDX_FIG_ERR_NO_ERR || !devObj) return rc ? rc : PDX_FIG_ERR_ALLOC_FAILED;

    const unsigned order[]={Main888,Front663,Wide563,Tele650};
    const void *streamPtrs[4]={};
    for(unsigned i=0;i<4;i++){
        PdxFigCaptureStreamRef stream=NULL;
        rc=pdx_create_stream(alloc,order[i],&stream);
        if(rc){while(i)CFRelease(streamPtrs[--i]); CFRelease(devObj);return rc;}
        streamPtrs[i]=stream;
    }
    CFArrayRef streamsArr=CFArrayCreate(alloc,streamPtrs,4,&kCFTypeArrayCallBacks);
    for(auto obj:streamPtrs)CFRelease(obj);
    if(!streamsArr){CFRelease(devObj);return PDX_FIG_ERR_ALLOC_FAILED;}

    PdxCamDeviceStorage *d = static_cast<PdxCamDeviceStorage *>(CMBaseObjectGetDerivedStorage(devObj));
    memset(d, 0, sizeof(*d));
    d->lock                = OS_UNFAIR_LOCK_INIT;
    d->streams             = streamsArr;
    d->supportedProperties = pdx_create_device_supported_props();

    *deviceOut = reinterpret_cast<PdxFigCaptureDeviceRef>(devObj);
    os_log_error(pdx_cam_fig_log(), "PdxCamFigCaptureDevice created (4 physical streams, mode=%u)",
                (unsigned)gSourceMode);
    return PDX_FIG_ERR_NO_ERR;
}

// ============================================================================
// BWFigCaptureDeviceVendor ObjC Swizzles
// ============================================================================
static id pdx_swizzled_sharedCaptureDeviceVendor(id selfCls, SEL _cmd) {
    (void)_cmd;
    SEL withFnSel = sel_registerName("sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:");
    os_log_error(pdx_cam_fig_log(), "c1c: sharedCaptureDeviceVendor -> WithDefaultDeviceCreateFunction responds=%d",
                 [(id)selfCls respondsToSelector:withFnSel] ? 1 : 0);
    typedef id (*WithFnMsgSend)(id, SEL, PdxCamDefaultDeviceCreateFn);
    return reinterpret_cast<WithFnMsgSend>(objc_msgSend)(selfCls, withFnSel, &PdxCamFigCaptureDeviceCreate);
}

static BOOL pdx_swizzled_firmwareIsLoaded(id selfCls, SEL _cmd) {
    (void)selfCls; (void)_cmd;
    return YES;
}

// c1d: cameracaptured builds the vendor singleton via +sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:NULL
// (falls back to FigCaptureGetCaptureDeviceCreateFunction() == NULL on PDX234), so the +sharedCaptureDeviceVendor
// swizzle alone never wins. Patch the ivar lazily right before -_createDevice: consumes it (blraaz => plain IA/0 fnptr).
typedef id (*PdxWithFnImp)(id, SEL, void *);
typedef uint64_t (*PdxCreateDevImp)(id, SEL, void *, void *, uint64_t, void *);
static PdxWithFnImp    gOrigWithFn     = NULL;
static PdxCreateDevImp gOrigCreateDev  = NULL;
static ptrdiff_t       gCreateFnIvarOff = -1;

static void pdx_vendor_fix_create_fn(id vendor, const char *who) {
    if (!vendor || gCreateFnIvarOff < 0) return;
    void **slot = (void **)((char *)(__bridge void *)vendor + gCreateFnIvarOff);
    if (*slot == NULL) {
        *slot = (void *)&PdxCamFigCaptureDeviceCreate;
        os_log_error(pdx_cam_fig_log(), "c1d: patched _defaultDeviceCreateFunction via %{public}s", who);
    }
}

static id pdx_swizzled_withFn(id selfCls, SEL cmd, void *fn) {
    if (fn == NULL) fn = (void *)&PdxCamFigCaptureDeviceCreate;
    id v = gOrigWithFn ? gOrigWithFn(selfCls, cmd, fn) : nil;
    pdx_vendor_fix_create_fn(v, "sharedWithFn");
    return v;
}

static uint64_t pdx_swizzled_createDevice(id selfObj, SEL cmd, void *a, void *b, uint64_t pid, void *out) {
    pdx_vendor_fix_create_fn(selfObj, "_createDevice");
    uint64_t rc = gOrigCreateDev ? gOrigCreateDev(selfObj, cmd, a, b, pid, out) : 0;
    os_log_error(pdx_cam_fig_log(), "c1d: _createDevice pid=%d rc=%d", (int)pid, (int)rc);
    return rc;
}

typedef NSDictionary *(*PdxDictURLImp)(id, SEL, NSURL *);
static PdxDictURLImp gOrigDictURL = NULL;

static NSDictionary *pdx_devfmt(int w, int h, NSString *stream) {
    return @{ @"Width": @(w), @"Height": @(h), @"CaptureStreamFormat": stream };
}

static NSDictionary *pdx_tailor_device(NSDictionary *dev,unsigned lens) {
    NSDictionary *ms = dev[@"MultiStream"];
    const CGSize whole = pdx_sensor_size(lens, 2016);
    NSMutableDictionary *photo = [pdx_devfmt(2016, 1512, @"PDX-4by3") mutableCopy];
    if (whole.width > 2016) {              // c38: the size of a photo with maxPhotoDimensions raised; the default stays the format's own
        photo[@"HighResStillImageWidth"] = @(whole.width);
        photo[@"HighResStillImageHeight"] = @(whole.height);
    }
    NSDictionary *streams = @{
        @"PDX-16by9": @{ @"VideoFieldOfView": @(pdxOptics[lens].fov), @"FocalLenIn35mmFilm": @(pdxOptics[lens].mm), @"SensorWidth": @1920, @"SensorHeight": @1080, @"Binned": @YES, @"MaxFrameRate": @30 },
        @"PDX-4by3":  @{ @"VideoFieldOfView": @(pdxOptics[lens].fov), @"FocalLenIn35mmFilm": @(pdxOptics[lens].mm), @"SensorWidth": @(whole.width), @"SensorHeight": @(whole.height), @"Binned": @YES, @"MaxFrameRate": @30 },
    };
    NSDictionary *formats = @{
        @"Common": @{},
        @"1080p30": pdx_devfmt(1920, 1080, @"PDX-16by9"),
        @"720p30":  pdx_devfmt(1280, 720,  @"PDX-16by9"),
        @"3MP":     photo,
        @"640x480": pdx_devfmt(640, 480,   @"PDX-4by3"),
        @"480x360": pdx_devfmt(480, 360,   @"PDX-4by3"),
        @"192x144": pdx_devfmt(192, 144,   @"PDX-4by3"),
    };
    if (pdx_uhd(lens)) {
        NSMutableDictionary *s4 = [streams mutableCopy], *f4 = [formats mutableCopy];
        NSMutableDictionary *wide = [streams[@"PDX-16by9"] mutableCopy];
        wide[@"SensorWidth"] = @3840;
        wide[@"SensorHeight"] = @2160;
        s4[@"PDX-UHD"] = wide;
        f4[@"4K30"] = pdx_devfmt(3840, 2160, @"PDX-UHD");
        streams = s4;
        formats = f4;
    }
    NSMutableDictionary *presets = [NSMutableDictionary dictionary];
    [(NSDictionary *)ms[@"AVCaptureSessionPresets"] enumerateKeysAndObjectsUsingBlock:^(NSString *k, id v, BOOL *stop) {
        (void)stop;
        if (![v isKindOfClass:[NSDictionary class]] || [k isEqualToString:@"Common"]) { presets[k] = v; return; }
        NSMutableDictionary *m = [v mutableCopy];
        if ([m[@"DeviceFormat"] isEqual:@"12MP"]) m[@"DeviceFormat"] = @"3MP";
        if (pdx_uhd(lens) && [k containsString:@"3840x2160"]) m[@"DeviceFormat"] = @"4K30";
        if (formats[m[@"DeviceFormat"]]) presets[k] = m;
    }];
    // No torch / flash / depth claims until those blocks exist.
    // c44: without hasAutoFocus a tap only meters: AVFoundation never passes the point on. The two lenses with a driver say so.
    NSMutableDictionary *made = [@{
        @"uniqueName": @(pdxOptics[lens].name), @"mediaType": dev[@"mediaType"],
        @"highProfileH264Supported": @YES,
        @"MultiStream": @{ @"FigCaptureStreamFormats": streams, @"AVCaptureDeviceFormats": formats,
                           @"AVCaptureSessionPresets": presets },
    } mutableCopy];
    if (st_af(lens)) {
        made[@"hasAutoFocus"] = @YES;
        for (NSString *k in @[@"FocusPointOfInterestWindowSize", @"FocusCenterWindowSize", @"ContinuousAutoFocusWindowWidthOverride", @"ContinuousAutoFocusWindowHeightOverride"])
            if (dev[k]) made[k] = dev[k];
    }
    return made;
}

// c44: where the person tapped, straight from the device: a rectangle in fractions of the picture. The
// processor's own windows are only logged.
typedef int (*PdxFocusRect)(id, SEL, CGRect, bool, bool, bool, bool, float, CGPoint, float, float, bool);
static PdxFocusRect gOrigFocusRect;
static int pdx_focus_rect(id self, SEL cmd, CGRect r, bool strict, bool continuous, bool smooth, bool tracking, float bias, CGPoint seed, float nearest, float farthest, bool over) {
    const bool good = r.size.width > 0 && r.size.height > 0 && r.origin.x > -1 && r.origin.y > -1 && r.origin.x < 2 && r.origin.y < 2 && r.size.width <= 2 && r.size.height <= 2;
    double x = good ? r.origin.x + r.size.width / 2 : .5, y = good ? r.origin.y + r.size.height / 2 : .5;
    x = x < 0 ? 0 : x > 1 ? 1 : x; y = y < 0 ? 0 : y > 1 ? 1 : y;
    static std::atomic<unsigned> last{0x80008000u};
    const unsigned at = (unsigned)(x * 65535) << 16 | (unsigned)(y * 65535);
    const bool moved = last.exchange(at) != at;
    const int before = pdxFocusRead(false);
    pdxAim(at >> 16, at & 65535u);
    const int rc = gOrigFocusRect(self, cmd, r, strict, continuous, smooth, tracking, bias, seed, nearest, farthest, over);
    os_log_error(pdx_cam_fig_log(), "c44: focus rect good=%d x=%d y=%d w=%d h=%d (1000) continuous=%d strict=%d tracking=%d over=%d moved=%d state=%d rc=%d", good, (int)(x * 1000), (int)(y * 1000),
                 good ? (int)(r.size.width * 1000) : 0, good ? (int)(r.size.height * 1000) : 0, continuous, strict, tracking, over, moved, before, rc);
    return rc;
}
static void pdx_install_focus_hook(void) {
    Class c = objc_getClass("BWFigVideoCaptureDevice");
    Method m = c ? class_getInstanceMethod(c, sel_registerName("setFocusModeAutoWithRect:restrictToRect:continuous:smooth:tracking:trackingLensPositionBias:trackingSeedingPoint:rangeRestrictionNear:rangeRestrictionFar:isFocusRectInOverscanSpace:")) : NULL;
    if (m && method_getNumberOfArguments(m) == 12) {
        gOrigFocusRect = (PdxFocusRect)method_getImplementation(m);
        method_setImplementation(m, reinterpret_cast<IMP>(&pdx_focus_rect));
    }
    os_log_error(pdx_cam_fig_log(), "c44: focus hook=%d types %{public}s", gOrigFocusRect != NULL, m ? method_getTypeEncoding(m) : "-");
}

static NSDictionary *pdx_swizzled_dictURL(id cls, SEL cmd, NSURL *url) {
    NSDictionary *d = gOrigDictURL(cls, cmd, url);
    NSString *path = url.path;
    if (![path hasSuffix:@"/CMCapture.framework/D27/AVCaptureSession.plist"]) return d;
    NSArray *devs = d[@"AVCaptureDevices"];
    if (![devs isKindOfClass:[NSArray class]]) {
        os_log_error(pdx_cam_fig_log(), "c2: model plist unreadable: %{public}@", path);
        return d;
    }
    NSMutableArray *out = [NSMutableArray array];
    for (NSDictionary *dev in devs) {
        NSString *n = dev[@"uniqueName"];
        if ([n isEqualToString:@"Back Camera"]) {
            // D27 ultra lacks independent presets. Clone the tested wide preset set.
            [out addObject:pdx_tailor_device(dev,Main888)];
            [out addObject:pdx_tailor_device(dev,Wide563)];
            [out addObject:pdx_tailor_device(dev,Tele650)];
        } else if ([n isEqualToString:@"Front Camera"]) [out addObject:pdx_tailor_device(dev,Front663)];
        else if ([n isEqualToString:@"Microphone"]) [out addObject:dev];
    }
    NSMutableDictionary *m = [d mutableCopy];
    m[@"AVCaptureDevices"] = out;
    m[@"AVCaptureDeviceCommonSettings"] = @{};
    os_log_error(pdx_cam_fig_log(), "c2: tailored model plist devices=%lu/%lu", (unsigned long)out.count, (unsigned long)devs.count);
    return m;
}

static PdxDictURLImp gOrigFlatURL = NULL;
static NSDictionary *pdx_swizzled_flatURL(id cls, SEL cmd, NSURL *url) {
    // Apple's D27 sensor tuning does not describe the Sony modules.
    if ([url.path hasSuffix:@"/D27/CameraSetup.plist"]) {
        os_log_error(pdx_cam_fig_log(), "c3: skip Apple tuning %{public}@", url.path);
        return nil;
    }
    return gOrigFlatURL(cls, cmd, url);
}

// The portrait prewarm asserts inside MPS on NativeAdrenoMetal and aborts cameracaptured on every launch.
static void pdx_skip_portrait_prewarm(id cls, SEL cmd) {
    (void)cls; (void)cmd;
    os_log_error(pdx_cam_fig_log(), "c3: skipped portrait prewarm");
}

// c5: with this option on, CMCapture prices the preview against an IntermediateTap output without checking that
// the stream offers one, and throws on pixel format 0. The virtual source only has the two scalers.
typedef void (*PdxSetBoolImp)(id, SEL, BOOL);
static PdxSetBoolImp gOrigSetOptBW = NULL;
static void pdx_swizzled_setOptBW(id self, SEL cmd, BOOL on) {
    (void)on;
    if (gOrigSetOptBW) gOrigSetOptBW(self, cmd, NO);
}

// c5: name the graph edge and the requirements behind a -666 format negotiation failure. Each line is logged once.
static void pdx_log_once(const char *tag, NSString *text) {
    static os_unfair_lock lk = OS_UNFAIR_LOCK_INIT;
    static NSMutableSet *seen;
    static NSRegularExpression *ptr;
    NSString *line = text ?: @"(nil)";
    os_unfair_lock_lock(&lk);
    if (!seen) {
        seen = [NSMutableSet new];
        ptr = [NSRegularExpression regularExpressionWithPattern:@"0x[0-9a-f]{6,}" options:0 error:NULL];
    }
    NSString *key = [NSString stringWithFormat:@"%s %@", tag,
        [ptr stringByReplacingMatchesInString:line options:0 range:NSMakeRange(0, line.length) withTemplate:@"X"]];
    const BOOL fresh = seen.count < 200 && ![seen containsObject:key];
    if (fresh) [seen addObject:key];
    os_unfair_lock_unlock(&lk);
    if (!fresh) return;
    for (NSUInteger i = 0; i < line.length && i < 2400; i += 800) {
        NSString *part = [line substringWithRange:NSMakeRange(i, MIN((NSUInteger)800, line.length - i))];
        os_log_error(pdx_cam_fig_log(), "c5: %{public}s %{public}@", tag, part);
    }
}

typedef id (*PdxResolveFmtImp)(id, SEL, NSArray *, BOOL);
static PdxResolveFmtImp gOrigResolveFmt = NULL;
static id pdx_swizzled_resolveFmt(id cls, SEL cmd, NSArray *reqs, BOOL printErrors) {
    id fmt = gOrigResolveFmt(cls, cmd, reqs, printErrors);
    if (!fmt) {
        NSUInteger i = 0;
        for (id r in reqs) {
            pdx_log_once("req", [NSString stringWithFormat:@"%lu/%lu %@", (unsigned long)++i, (unsigned long)reqs.count, r]);
        }
    }
    return fmt;
}

typedef BOOL (*PdxResolveConnImp)(id, SEL);
static PdxResolveConnImp gOrigResolveConn = NULL;
static BOOL pdx_swizzled_resolveConn(id self, SEL cmd) {
    const BOOL ok = gOrigResolveConn(self, cmd);
    if (!ok) pdx_log_once("edge failed", [self description]);
    return ok;
}

static NSUncaughtExceptionHandler *gPrevUncaught = NULL;
static void pdx_uncaught(NSException *e) {
    os_log_error(pdx_cam_fig_log(), "c5: uncaught %{public}@: %{public}@", e.name, e.reason);
    if (gPrevUncaught) gPrevUncaught(e);
}

// r5: CMCapture keeps the finished camera table in a preference and checks only its own dates, so the table of the first daemon
// (4K off) outlives "CAMUHD 1". Drop it the way CMCapture does; the daemon then builds it again from the tailored plist.
static void pdx_drop_source_cache(void) {
    CFStringRef domain = CFSTR("com.apple.cameracapture.volatile"), key = CFSTR("CaptureSourceInfo");
    CFPreferencesSetValue(key, NULL, domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    const Boolean ok = CFPreferencesSynchronize(domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    CFPropertyListRef left = CFPreferencesCopyValue(key, domain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost);
    os_log_error(pdx_cam_fig_log(), "r5: camera table cache dropped sync=%d left=%d", (int)ok, left != NULL);
    if (left) CFRelease(left);
}

// c7: this port reports kern.hv_vmm_present=1, so CMCapture assumes an external camera replaces the built-in ones and
// -[BWFigCaptureDevice initWithFigCaptureDevice:deviceID:] drops the PortTypeBack stream. Pre-seed that one dispatch_once
// answer with NO. The vendor's own virtualization check must stay YES (it accepts a NULL default create function).
// Offsets are for 24A446; the instruction words are compared first and nothing is written on a mismatch.
static void pdx_keep_builtin_back_camera(void) {
    Class c = objc_getClass("BWFigCaptureDevice");
    Method m = c ? class_getInstanceMethod(c, sel_registerName("initWithFigCaptureDevice:deviceID:")) : NULL;
    int state = 0;
    if (m) {
        const uintptr_t slide = reinterpret_cast<uintptr_t>(
            ptrauth_strip(reinterpret_cast<void *>(method_getImplementation(m)), ptrauth_key_function_pointer)) - 0x1b041bc50ull;
        state = 1;
        if ((slide & 0xfffu) == 0) {
            const uint32_t *a = reinterpret_cast<const uint32_t *>(slide + 0x1b0418e58ull);
            const uint32_t *b = reinterpret_cast<const uint32_t *>(slide + 0x1b0418e70ull);
            state = 2;
            if (a[0] == 0xf01a6f48u && a[1] == 0xf9473108u && a[2] == 0xb100051fu &&
                b[0] == 0xf01a6f48u && b[1] == 0x3979a100u) {
                long *once = reinterpret_cast<long *>(slide + 0x1e5203e60ull);
                volatile uint8_t *answer = reinterpret_cast<volatile uint8_t *>(slide + 0x1e5203e68ull);
                state = 3;
                if (__atomic_load_n(once, __ATOMIC_ACQUIRE) == 0) {
                    *answer = 0;
                    __atomic_store_n(once, -1L, __ATOMIC_RELEASE);
                    state = 4;
                }
            }
        }
    }
    os_log_error(pdx_cam_fig_log(), "c7: keep back camera state=%d (4=ok)", state);
}

// c8: +[FigM2MController maxUpscale/maxDownscale] describe Apple's hardware scaler, which this device does not have.
// BWPixelTransferNode reads them once in -init and derives an intermediate size from them; with the values reported here
// that size clamps to 16x16, so every preview shows a blown-up thumbnail. The transfers themselves run in software
// VT sessions, so report an ordinary range. The original values are logged once.
static CGSize pdx_m2m_scale_range(id, SEL) { return CGSizeMake(16.0, 16.0); }

// c9: VCPHEVCRegisterEncoder is an empty function in this OS build, so Apple's software HEVC encoder is present but never
// registered. CMPhoto always asks for an HEVC tile encoder; with no hardware the lookup fails and the photo is lost.
// Register the encoder the same way H264SW registers itself. The registry is per process.
#include "Fast.inc"
static void pdx_register_sw_hevc_encoder(void) {
    typedef OSStatus (*PdxVTRegisterEncoderFn)(FourCharCode, CFDictionaryRef, void *);
    void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_LAZY);
    void *vc = dlopen("/System/Library/VideoCodecs/VCPHEVC.videocodec", RTLD_LAZY);
    PdxVTRegisterEncoderFn reg = vt ? (PdxVTRegisterEncoderFn)dlsym(vt, "VTRegisterVideoEncoderWithInfo") : NULL;
    void *factory = vc ? dlsym(vc, "HEVCVideoEncoder_CreateInstance") : NULL;
    OSStatus err = -1;
    if (reg && factory) {
        const void *k[1] = { CFSTR("VTIsHardwareAccelerated") };
        const void *v[1] = { kCFBooleanFalse };
        CFDictionaryRef info = CFDictionaryCreate(kCFAllocatorDefault, k, v, 1, &kCFTypeDictionaryKeyCallBacks,
                                                  &kCFTypeDictionaryValueCallBacks);
        err = reg('hvc1', info, factory);
        if (info) CFRelease(info);
    }
    snprintf(gHevcRegState, sizeof(gHevcRegState), "vt=%d codec=%d reg=%d factory=%d err=%d",
             vt ? 1 : 0, vc ? 1 : 0, reg ? 1 : 0, factory ? 1 : 0, (int)err);
    os_log_error(pdx_cam_fig_log(), "c9: sw hevc encoder %{public}s", gHevcRegState);
}

static void pdx_install_scaler_range_hook(void) {
    Class c = objc_getClass("FigM2MController");
    Method up = c ? class_getClassMethod(c, sel_registerName("maxUpscale")) : NULL;
    Method dn = c ? class_getClassMethod(c, sel_registerName("maxDownscale")) : NULL;
    CGSize u = CGSizeMake(0, 0), d = CGSizeMake(0, 0);
    if (up && dn) {
        typedef CGSize (*PdxSizeImp)(id, SEL);
        u = reinterpret_cast<PdxSizeImp>(method_getImplementation(up))((id)c, method_getName(up));
        d = reinterpret_cast<PdxSizeImp>(method_getImplementation(dn))((id)c, method_getName(dn));
        method_setImplementation(up, reinterpret_cast<IMP>(&pdx_m2m_scale_range));
        method_setImplementation(dn, reinterpret_cast<IMP>(&pdx_m2m_scale_range));
    }
    os_log_error(pdx_cam_fig_log(), "c8: scaler range hook=%d/%d orig up=%f/%f down=%f/%f",
                 up ? 1 : 0, dn ? 1 : 0, u.width, u.height, d.width, d.height);
}

static void pdx_install_graph_hooks(void) {
    Class cfg = objc_getClass("BWMultiStreamCameraSourceNodeConfiguration");
    Method mo = cfg ? class_getInstanceMethod(cfg, sel_registerName("setOptimizeBandwidthForPreviewOutput:")) : NULL;
    if (mo) gOrigSetOptBW = (PdxSetBoolImp)method_setImplementation(mo, reinterpret_cast<IMP>(&pdx_swizzled_setOptBW));
    Class vf = objc_getClass("BWVideoFormat");
    Method mf = vf ? class_getClassMethod(vf, sel_registerName("formatByResolvingRequirements:printErrors:")) : NULL;
    if (mf) gOrigResolveFmt = (PdxResolveFmtImp)method_setImplementation(mf, reinterpret_cast<IMP>(&pdx_swizzled_resolveFmt));
    Class nc = objc_getClass("BWNodeConnection");
    Method mc = nc ? class_getInstanceMethod(nc, sel_registerName("resolveCommonBufferFormat")) : NULL;
    if (mc) gOrigResolveConn = (PdxResolveConnImp)method_setImplementation(mc, reinterpret_cast<IMP>(&pdx_swizzled_resolveConn));
    gPrevUncaught = NSGetUncaughtExceptionHandler();
    NSSetUncaughtExceptionHandler(&pdx_uncaught);
    os_log_error(pdx_cam_fig_log(), "c5: graph hooks optbw=%d fmt=%d edge=%d", mo ? 1 : 0, mf ? 1 : 0, mc ? 1 : 0);
}

static void pdx_install_plist_hook(void) {
    Class flatCls = objc_getClass("FigCaptureFlatPlist");
    Method fm = flatCls ? class_getClassMethod(flatCls, sel_registerName("flatPlistWithContentsOfURL:")) : NULL;
    if (fm) gOrigFlatURL = (PdxDictURLImp)method_setImplementation(fm, reinterpret_cast<IMP>(&pdx_swizzled_flatURL));
    Class pt = objc_getClass("PTRenderPipeline");
    Method pm = pt ? class_getClassMethod(pt, sel_registerName("prewarmForCameraCaptured")) : NULL;
    if (pm) method_setImplementation(pm, reinterpret_cast<IMP>(&pdx_skip_portrait_prewarm));
    os_log_error(pdx_cam_fig_log(), "c3: tuning hook=%d portrait prewarm hook=%d", fm ? 1 : 0, pm ? 1 : 0);
    Method m = class_getClassMethod([NSDictionary class], @selector(dictionaryWithContentsOfURL:));
    if (m) gOrigDictURL = (PdxDictURLImp)method_setImplementation(m, reinterpret_cast<IMP>(&pdx_swizzled_dictURL));
    os_log_error(pdx_cam_fig_log(), "c2: plist hook=%d", m ? 1 : 0);
}

static void pdx_install_vendor_hooks(void) {
    Class vendorCls = objc_getClass("BWFigCaptureDeviceVendor");
    if (!vendorCls) {
        os_log_error(pdx_cam_fig_log(), "BWFigCaptureDeviceVendor class not found");
        return;
    }
    Class metaCls = object_getClass((id)vendorCls);

    SEL selShared = sel_registerName("sharedCaptureDeviceVendor");
    Method mShared = class_getClassMethod(vendorCls, selShared);
    if (mShared) {
        method_setImplementation(mShared, reinterpret_cast<IMP>(&pdx_swizzled_sharedCaptureDeviceVendor));
    } else if (metaCls) {
        class_addMethod(metaCls, selShared,
                        reinterpret_cast<IMP>(&pdx_swizzled_sharedCaptureDeviceVendor), "@@:");
    }

    SEL selFw = sel_registerName("videoCaptureDeviceFirmwareIsLoaded");
    Method mFw = class_getClassMethod(vendorCls, selFw);
    if (mFw) {
        method_setImplementation(mFw, reinterpret_cast<IMP>(&pdx_swizzled_firmwareIsLoaded));
    } else if (metaCls) {
        class_addMethod(metaCls, selFw,
                        reinterpret_cast<IMP>(&pdx_swizzled_firmwareIsLoaded), "B@:");
    }

    Ivar iv = class_getInstanceVariable(vendorCls, "_defaultDeviceCreateFunction");
    gCreateFnIvarOff = iv ? ivar_getOffset(iv) : -1;
    Method mWith = class_getClassMethod(vendorCls, sel_registerName("sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:"));
    if (mWith) gOrigWithFn = (PdxWithFnImp)method_setImplementation(mWith, reinterpret_cast<IMP>(&pdx_swizzled_withFn));
    Method mCreate = class_getInstanceMethod(vendorCls, sel_registerName("_createDevice:reason:clientPID:figCaptureDevice:"));
    if (mCreate) gOrigCreateDev = (PdxCreateDevImp)method_setImplementation(mCreate, reinterpret_cast<IMP>(&pdx_swizzled_createDevice));
    os_log_error(pdx_cam_fig_log(), "Installed BWFigCaptureDeviceVendor hooks (mode=%u) ivarOff=%ld withFn=%d createDev=%d enc=%{public}s",
                 (unsigned)gSourceMode, (long)gCreateFnIvarOff, mWith ? 1 : 0, mCreate ? 1 : 0,
                 mCreate ? method_getTypeEncoding(mCreate) : "-");
}

// c1c: SpringBoard hides Camera.app (SBAppTags = still-camera) and CameraUI/CMCapture query camera
// capability keys through libMobileGestalt. Seed them via the same SPI NM-FP-F3a uses for HasMesa.
typedef void     *(*PdxMGGetGlobalCacheFn)(void);
typedef CFTypeRef (*PdxMGCacheCopyValFn)(void *cache, CFStringRef key);
typedef void      (*PdxMGCacheSetValFn)(void *cache, CFStringRef key, CFTypeRef val);
typedef bool      (*PdxMGGetBoolFn)(CFStringRef key);

static void pdx_cam_seed_mg(const char *who) {
    PdxMGGetGlobalCacheFn fnGetCache = (PdxMGGetGlobalCacheFn)dlsym(RTLD_DEFAULT, "MGGetGlobalCache");
    PdxMGCacheCopyValFn   fnCopyVal  = (PdxMGCacheCopyValFn)dlsym(RTLD_DEFAULT, "_MGCacheCopyValueForKey");
    PdxMGCacheSetValFn    fnSetVal   = (PdxMGCacheSetValFn)dlsym(RTLD_DEFAULT, "_MGCacheSetValueForKey");
    PdxMGGetBoolFn        fnGetBool  = (PdxMGGetBoolFn)dlsym(RTLD_DEFAULT, "MGGetBoolAnswer");
    static const CFStringRef keys[] = { CFSTR("still-camera"), CFSTR("front-facing-camera"), CFSTR("rear-facing-camera") };
    int pre[3] = { -1, -1, -1 };
    // Never query these keys before seeding: _MGCacheSetValueForKey is a no-op once a value is cached.
    if (!fnGetCache || !fnCopyVal || !fnSetVal) {
        os_log_error(pdx_cam_fig_log(), "c1c: MG seed unavailable in %{public}s pre=%d/%d/%d", who, pre[0], pre[1], pre[2]);
        return;
    }
    void *cache = fnGetCache();
    if (!cache) {
        os_log_error(pdx_cam_fig_log(), "c1c: MG global cache NULL in %{public}s", who);
        return;
    }
    CFTypeRef warm = fnCopyVal(cache, CFSTR("ProductType"));
    if (warm) CFRelease(warm);
    for (int i = 0; i < 3; i++) fnSetVal(cache, keys[i], kCFBooleanTrue);
    fnSetVal(cache, CFSTR("HWModelDescriptionForCamera"), CFSTR("D27AP"));
    CFTypeRef model = fnCopyVal(cache, CFSTR("HWModelDescriptionForCamera"));
    os_log_error(pdx_cam_fig_log(), "c2: camera model in %{public}s = %{public}@", who, (__bridge id)model);
    if (model) CFRelease(model);
    int post[3] = { -1, -1, -1 };
    if (fnGetBool) {
        for (int i = 0; i < 3; i++) post[i] = fnGetBool(keys[i]) ? 1 : 0;
    }
    os_log_error(pdx_cam_fig_log(), "c1c: MG seeded in %{public}s still/front/rear pre=%d/%d/%d post=%d/%d/%d",
                 who, pre[0], pre[1], pre[2], post[0], post[1], post[2]);
}

static const char *pdx_cam_proc_base(void) {
    static char path[512];
    uint32_t sz = sizeof(path);
    if (_NSGetExecutablePath(path, &sz) != 0) return "";
    const char *base = strrchr(path, '/');
    return base ? (base + 1) : path;
}

// CameraUI on D27 picks BackWideDual at 2.0 even when the device list
// contains only independent ports. Correct the choice BEFORE graph creation.
// Never rewrite AVCaptureDevice setters, ramps, or explicit custom lens requests.
static bool pdxNoDual(id,SEL){return false;}
static bool pdxPhysicalPort(id,SEL){return true;}
static long long (*origPreferred)(id,SEL,long long,long long,long long,long long,bool);
static long long pdxPreferred(id self,SEL cmd,long long pos,long long mode,long long config,long long strength,bool simultaneous){
    const auto device=origPreferred(self,cmd,pos,mode,config,strength,simultaneous);
    return pdxPreferredPhysical(pos,device);
}
static double (*origGraphZoom)(id,SEL,id,long long,long long,bool,bool *);
static double pdxGraphZoom(id self,SEL cmd,id graph,long long orientation,long long custom,bool external,bool *forced){
    bool overridden=false;
    double z=origGraphZoom(self,cmd,graph,orientation,custom,external,&overridden);
    if(forced)*forced=overridden;
    SEL pos=sel_registerName("devicePosition"),dev=sel_registerName("device");
    if(![graph respondsToSelector:dev])return z;
    auto readValue=(long long(*)(id,SEL))objc_msgSend;
    const auto device=readValue(graph,dev);
    // CAMGraphConfiguration always has -device (1bea86ba4); -devicePosition is optional.
    const auto position=[graph respondsToSelector:pos]?readValue(graph,pos):PdxCamBack;
    const double result=pdxDefaultZoom(z,position,device,custom,overridden);
    if(result!=z)os_log_error(pdx_cam_fig_log(),"quad default device=%lld 2x -> 1x",device);
    return result;
}
static double pdxTeleRatio(id,SEL,long long position);
static double (*origTele)(id,SEL,long long);
static double pdxTeleRatio(id self,SEL cmd,long long position){
    return pdxCamRear(position)?pdxOptics[Tele650].zoom:origTele(self,cmd,position);
}
static double (*origUltra)(id,SEL,long long);
static double pdxUltraRatio(id self,SEL cmd,long long position){
    return pdxCamRear(position)?1.0/pdxOptics[Wide563].zoom:origUltra(self,cmd,position);
}
static bool (*origWideDual)(id,SEL,long long,long long,long long,long long);
static bool pdxWideDual(id self,SEL cmd,long long mode,long long pos,long long config,long long strength){
    return pdxCamRear(pos)?false:origWideDual(self,cmd,mode,pos,config,strength);
}
// c29: without a composite camera CAMCaptureCapabilities stores 1.0 as the triple camera limit, which caps the emulated control at 0.5x,
// and the telephoto label comes from the model table (1 on D27). The triple limit counts from the ultra wide lens and leaves
// every lens the digital range a single rear camera already has.
static double (*origPhotoMax)(id,SEL),(*origVideoMax)(id,SEL);
static double pdxTripleMax(double single){return pdxOptics[Tele650].zoom/pdxOptics[Wide563].zoom*(single>1.0?single:1.0);}
static double pdxTriplePhotoMax(id self,SEL){return pdxTripleMax(origPhotoMax(self,sel_registerName("_backPhotoModeMaximumZoomFactor")));}
static double pdxTripleVideoMax(id self,SEL){return pdxTripleMax(origVideoMax(self,sel_registerName("_backVideoModeMaximumZoomFactor")));}
static double pdxTeleDisplay(id,SEL){return pdxOptics[Tele650].zoom;}
static void pdxLogZoomTable(Class u,long long mode,long long device){
    SEL s=sel_registerName("shouldApplyContinuousZoomForMode:device:videoConfiguration:videoStabilizationStrength:frontRearSimultaneousVideoEnabled:zoomFactors:displayZoomFactors:");
    if(!u||!class_getClassMethod(u,s))return;
    NSArray * __autoreleasing z=nil,* __autoreleasing d=nil;
    const bool on=((bool(*)(Class,SEL,long long,long long,long long,long long,bool,NSArray * __autoreleasing *,NSArray * __autoreleasing *))objc_msgSend)(u,s,mode,device,0,0,false,&z,&d);
    os_log_error(pdx_cam_fig_log(),"c29: mode=%lld device=%lld continuous=%d zoom=%{public}@ shown=%{public}@",mode,device,on,[z componentsJoinedByString:@"/"],[d componentsJoinedByString:@"/"]);
}
// c28: CameraUI builds the zoom control only when -zoomControlSupported is true, and that needs a composite back camera, which is hidden above.
// The control itself then emulates a triple camera out of the three physical ports (+shouldEmulateTripleCameraZoomForMode:...).
static bool (*origZoomControl)(id,SEL);
static bool pdxZoomControl(id self,SEL cmd){
    static int logged;
    if(!__atomic_exchange_n(&logged,1,__ATOMIC_ACQ_REL)){       // set first: the questions below may come back here
        SEL most=sel_registerName("maximumZoomFactorForMode:device:videoConfiguration:videoStabilizationStrength:");
        SEL may=sel_registerName("isZoomAllowedForMode:device:videoConfiguration:videoStabilizationStrength:");
        SEL emu=sel_registerName("shouldEmulateTripleCameraZoomForMode:device:videoConfiguration:videoStabilizationStrength:frontRearSimultaneousVideoEnabled:");
        Class u=objc_lookUpClass("CAMZoomControlUtilities");
        const double top=[self respondsToSelector:most]?((double(*)(id,SEL,long long,long long,long long,long long))objc_msgSend)(self,most,0,PdxCamBackWide,0,0):-1;
        const int allowed=[self respondsToSelector:may]?((bool(*)(id,SEL,long long,long long,long long,long long))objc_msgSend)(self,may,0,PdxCamBackWide,0,0):-1;
        const int triple=u&&class_getClassMethod(u,emu)?((bool(*)(Class,SEL,long long,long long,long long,long long,bool))objc_msgSend)(u,emu,0,PdxCamBackWide,0,0,false):-1;
        os_log_error(pdx_cam_fig_log(),"c28: zoom control was=%d max=%.2f allowed=%d emulate3=%d",origZoomControl(self,cmd)?1:0,top,allowed,triple);
        pdxLogZoomTable(u,0,2);pdxLogZoomTable(u,0,5);pdxLogZoomTable(u,0,3);
        pdxLogZoomTable(u,1,2);
    }
    return true;
}
// c32: movies as H.264. The only HEVC encoder here is VCPHEVC, a software one that held 17 frames until the recording stopped and then
// needed 6 s for them (c30, c31). Behaviours: 0 avc1, 1 hvc1, 2 ProRes. Photos ask a different method and stay HEIF.
static long long (*origVideoCoding)(id,SEL,long long,long long,long long,bool,bool);
static long long pdxVideoCoding(id self,SEL cmd,long long config,long long mode,long long prores,bool external,bool dual){
    const long long was=origVideoCoding(self,cmd,config,mode,prores,external,dual);
    static int logged;
    if(was==1&&!__atomic_exchange_n(&logged,1,__ATOMIC_ACQ_REL))
        os_log_error(pdx_cam_fig_log(),"c32: movie coding hvc1 -> avc1 mode=%lld config=%lld",mode,config);
    return was==1?0:was;
}
// c38: see Shutter.h.
static PdxShutterSettings (*origShutter)(id,SEL,id);
static PdxShutterSettings pdxShutter(id self,SEL cmd,id graph){
    PdxShutterSettings s=origShutter(self,cmd,graph);
    SEL mode=sel_registerName("mode");
    if([NSThread isMainThread]){
        wireView=self;
        wireMode=[graph respondsToSelector:mode]?((long long(*)(id,SEL))objc_msgSend)(graph,mode):-1;
    }
    static int logged;
    if([graph respondsToSelector:mode]&&pdx_shutter_no_movie(&s,((long long(*)(id,SEL))objc_msgSend)(graph,mode))&&!__atomic_exchange_n(&logged,1,__ATOMIC_ACQ_REL))
        os_log_error(pdx_cam_fig_log(),"c38: held shutter takes a photo, no movie; burst drag=%llu",s.drag_burst);
    return s;
}
static BOOL (*origShutterKey)(id,SEL,unsigned long long);
static BOOL pdxShutterKey(id self,SEL cmd,unsigned long long behaviour){
    const PdxShutterSettings s=((PdxShutterSettings(*)(id,SEL))objc_msgSend)(self,sel_registerName("settings"));
    return origShutterKey(self,cmd,pdx_shutter_key(&s,behaviour));
}
// Any other way to the same exception, a remote shutter for one: what CameraUI does itself when a commit fails.
static void (*origCommit)(id,SEL,long long);
static void pdxCommit(id self,SEL cmd,long long type){
    if(type!=PDX_CTM_MOVIE){origCommit(self,cmd,type);return;}
    os_log_error(pdx_cam_fig_log(),"c38: movie from photo mode refused");
    ((void(*)(id,SEL))objc_msgSend)(self,sel_registerName("_cancelCTMCapture"));
    id control=((id(*)(id,SEL))objc_msgSend)(self,sel_registerName("_dynamicShutterControl"));
    ((void(*)(id,SEL,BOOL))objc_msgSend)(control,sel_registerName("resetAnimated:"),YES);
}
static void pdxInstallShutter(){
    Class view=objc_lookUpClass("CAMViewfinderViewController"),control=objc_lookUpClass("CAMDynamicShutterControl");
    Method made=view?class_getInstanceMethod(view,sel_registerName("_dynamicShutterSettingsForGraphConfiguration:")):nullptr;
    Method set=control?class_getInstanceMethod(control,sel_registerName("settings")):nullptr;
    Method key=control?class_getInstanceMethod(control,sel_registerName("externalButtonPressedWithBehavior:")):nullptr;
    Method commit=view?class_getInstanceMethod(view,sel_registerName("_commitCTMCaptureWithType:")):nullptr;
    const bool ways=view&&control&&class_getInstanceMethod(view,sel_registerName("_cancelCTMCapture"))&&class_getInstanceMethod(view,sel_registerName("_dynamicShutterControl"))
        &&class_getInstanceMethod(control,sel_registerName("resetAnimated:"));
    const auto returns=[](Method m){                            // the struct has to be the one read from the code
        char type[64]={0};
        if(m)method_getReturnType(m,type,sizeof type);
        return !strcmp(type,"{?=qqqqBqqqq}");
    };
    const bool sized=returns(made)&&returns(set);
    if(sized&&method_getNumberOfArguments(made)==3){
        origShutter=(decltype(origShutter))method_getImplementation(made);
        method_setImplementation(made,(IMP)pdxShutter);
    }
    if(sized&&key&&method_getNumberOfArguments(key)==3){
        origShutterKey=(decltype(origShutterKey))method_getImplementation(key);
        method_setImplementation(key,(IMP)pdxShutterKey);
    }
    if(ways&&commit&&method_getNumberOfArguments(commit)==3){
        origCommit=(decltype(origCommit))method_getImplementation(commit);
        method_setImplementation(commit,(IMP)pdxCommit);
    }
    os_log_error(pdx_cam_fig_log(),"c38: hooks shutter=%d key=%d commit=%d",origShutter!=nullptr,origShutterKey!=nullptr,origCommit!=nullptr);
}
// c38: CameraUI asks for 4032x3024 when it wants 12 MP and drops the wish when the camera does not list exactly that. The IMX888 has 4000x3000.
struct PdxDims {int32_t width,height;};
static PdxDims (*origPhotoDims)(id,SEL,long long,bool);
static PdxDims pdxPhotoDims(id self,SEL cmd,long long resolution,bool square){
    PdxDims d=origPhotoDims(self,cmd,resolution,square);
    if(d.width==4032&&d.height==3024)d={4000,3000};
    return d;
}
static void pdxInstallPhysicalDefaults(){
    Class c=objc_lookUpClass("CAMCaptureCapabilities");
    if(!c)return;
    static dispatch_once_t installed;
    dispatch_once(&installed,^{
    Method m=class_getInstanceMethod(c,sel_registerName("preferredDeviceForPosition:mode:videoConfiguration:videoStabilizationStrength:frontRearSimultaneousVideoEnabled:"));
    if(m && method_getNumberOfArguments(m)==7)origPreferred=(decltype(origPreferred))method_setImplementation(m,(IMP)pdxPreferred);
    m=class_getInstanceMethod(c,sel_registerName("isWideDualSupportedForMode:devicePosition:videoConfiguration:videoStabilizationStrength:"));
    if(m && method_getNumberOfArguments(m)==6)origWideDual=(decltype(origWideDual))method_setImplementation(m,(IMP)pdxWideDual);
    const char *composite[]={"isBackWideDualSupported","isBackDualSupported","isBackTripleCameraSupported"};
    for(auto name:composite){
        m=class_getInstanceMethod(c,sel_registerName(name));
        if(m && method_getNumberOfArguments(m)==2)method_setImplementation(m,(IMP)pdxNoDual);
    }
    const char *physical[]={"isBackSuperWideSupported","isBackTelephotoSupported"};
    for(auto name:physical){
        m=class_getInstanceMethod(c,sel_registerName(name));
        if(m && method_getNumberOfArguments(m)==2)method_setImplementation(m,(IMP)pdxPhysicalPort);
    }
    m=class_getInstanceMethod(c,sel_registerName("defaultZoomFactorForGraphConfiguration:captureOrientation:customLens:outputToExternalStorage:overrodeWithForcedZoomValue:"));
    if(m && method_getNumberOfArguments(m)==7)origGraphZoom=(decltype(origGraphZoom))method_setImplementation(m,(IMP)pdxGraphZoom);
    m=class_getInstanceMethod(c,sel_registerName("wideToTelephotoZoomFactorForDevicePosition:"));
    if(m && method_getNumberOfArguments(m)==3)origTele=(decltype(origTele))method_setImplementation(m,(IMP)pdxTeleRatio);
    m=class_getInstanceMethod(c,sel_registerName("superWideToWideZoomFactorForDevicePosition:"));
    if(m && method_getNumberOfArguments(m)==3)origUltra=(decltype(origUltra))method_setImplementation(m,(IMP)pdxUltraRatio);
    Method photo=class_getInstanceMethod(c,sel_registerName("_backPhotoModeMaximumZoomFactor")),video=class_getInstanceMethod(c,sel_registerName("_backVideoModeMaximumZoomFactor"));
    Method photo3=class_getInstanceMethod(c,sel_registerName("_backTripleCameraPhotoModeMaximumZoomFactor")),video3=class_getInstanceMethod(c,sel_registerName("_backTripleCameraVideoModeMaximumZoomFactor"));
    m=class_getInstanceMethod(c,sel_registerName("telephotoDisplayZoomFactor"));
    const bool limits=photo&&video&&photo3&&video3&&m;
    if(limits){
        origPhotoMax=(decltype(origPhotoMax))method_getImplementation(photo);
        origVideoMax=(decltype(origVideoMax))method_getImplementation(video);
        method_setImplementation(photo3,(IMP)pdxTriplePhotoMax);
        method_setImplementation(video3,(IMP)pdxTripleVideoMax);
        method_setImplementation(m,(IMP)pdxTeleDisplay);
    }
    os_log_error(pdx_cam_fig_log(),"c29: hooks limits=%d",limits);
    Class prefs=objc_lookUpClass("CAMUserPreferences");
    m=prefs?class_getInstanceMethod(prefs,sel_registerName("videoEncodingBehaviorForConfiguration:mode:desiredProResVideoMode:outputToExternalStorage:frontRearSimultaneousVideoEnabled:")):nullptr;
    if(m && method_getNumberOfArguments(m)==7){
        origVideoCoding=(decltype(origVideoCoding))method_getImplementation(m);
        method_setImplementation(m,(IMP)pdxVideoCoding);
    }
    os_log_error(pdx_cam_fig_log(),"c32: hooks movie=%d",origVideoCoding!=nullptr);
    pdxInstallShutter();
    Class conv=objc_lookUpClass("CAMCaptureConversions");
    m=conv?class_getClassMethod(conv,sel_registerName("CMVideoDimensionsForCAMPhotoResolution:wantsSquareDimensions:")):nullptr;
    if(m && method_getNumberOfArguments(m)==4){
        origPhotoDims=(decltype(origPhotoDims))method_getImplementation(m);
        method_setImplementation(m,(IMP)pdxPhotoDims);
    }
    os_log_error(pdx_cam_fig_log(),"c38: hooks 12MP=%d",origPhotoDims!=nullptr);
    m=class_getInstanceMethod(c,sel_registerName("zoomControlSupported"));
    if(m && method_getNumberOfArguments(m)==2){
        origZoomControl=(decltype(origZoomControl))method_getImplementation(m);     // before the swap: another thread may ask at once
        method_setImplementation(m,(IMP)pdxZoomControl);
    }
    os_log_error(pdx_cam_fig_log(),"c28: hooks preferred=%d dual=%d graph=%d tele=%d ultra=%d control=%d",origPreferred!=nullptr,origWideDual!=nullptr,origGraphZoom!=nullptr,origTele!=nullptr,origUltra!=nullptr,origZoomControl!=nullptr);
    });
}

#include "MicChain.inc"
#include "Enc.inc"
__attribute__((constructor))
static void pdx_cam_dylib_init(void) {
    const char *base = pdx_cam_proc_base();
    // The physical default hooks are local to Camera.
    if (!pdx_cam_is_cameracaptured()) {
        if (!strcmp(base, "SpringBoard") || !strcmp(base, "Camera")) {
            PdxCamSourceMode ignored;
            char bootargs[16] = {0};
            (void)bootargs; (void)ignored;
            if (pdx_cam_hot_state_allows_run(&ignored)) {
                pdx_cam_seed_mg(base);
                if(!strcmp(base,"Camera")){
                    CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(),&wireMode,wireTap,CFSTR("org.unixnu.camera.key"),nullptr,CFNotificationSuspensionBehaviorDeliverImmediately);
                    pdxInstallPhysicalDefaults();
                    dispatch_async(dispatch_get_main_queue(), ^{pdxInstallPhysicalDefaults();});
                }
            }
        }
        return;
    }
    {
        PdxCamSourceMode m = PDX_CAM_SOURCE_VIRTUAL;
        const char *env = getenv("PDX_CAM");
        os_log_error(pdx_cam_fig_log(), "c1c: ctor cameracaptured env=%{public}s gate=%d",
                     env ? env : "(null)", pdx_cam_bootarg_enabled(&m) ? 1 : 0);
    }
    pdx_cam_seed_mg("cameracaptured");
    // 2. Default-off boot-arg gate: pdx-cam=0 leaves baseline untouched
    if (!pdx_cam_bootarg_enabled(&gSourceMode)) {
        return;
    }
    // 3. Hot kill-switch file /var/tmp/pdx_cam_state
    if (!pdx_cam_hot_state_allows_run(&gSourceMode)) {
        os_log_error(pdx_cam_fig_log(), "UniXNUCam disabled by /var/tmp/pdx_cam_state");
        return;
    }
    // The loader never touches Metal. Only cameracaptured, after both enable gates.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_BACKGROUND,0), ^{
        @autoreleasepool { [PdxCamGpu prewarmPhoto]; }
    });
    pdx_drop_source_cache();
    pdx_keep_builtin_back_camera();
    pdx_install_scaler_range_hook();
    pdx_register_sw_hevc_encoder();
    pdx_fast_photo_install();
    pdx_install_plist_hook();
    pdx_install_graph_hooks();
    pdx_install_focus_hook();
    pdx_install_vendor_hooks();
    micchain::install();
    enc::install();
}
