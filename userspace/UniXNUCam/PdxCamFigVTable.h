/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Exact iOS 27 (24A446 / arm64e) CoreMedia CMBaseVTable / FigCaptureDevice / FigCaptureStream ABI.
 *
 * Verified byte-for-byte against BOTH:
 *   - CMCapture _kCMIOExtensionFigCaptureDeviceVTable @ 0x1ec32f510 (BaseClass @ 0x1ec32f528, DeviceClass @ 0x1ec32f588)
 *   - CMCapture _kCMIOExtensionFigCaptureStreamVTable @ 0x1ec32fa78 (BaseClass @ 0x1ec32fab0, StreamClass @ 0x1ec32fb10)
 *   - H13ISP.mediacapture kH13ISPCaptureDeviceVTable @ 0x275d33a80 & kH13ISPCaptureStreamVTable @ 0x275d33bf0
 *   - BWFigCaptureDeviceVendor _createDevice @ 0x1b0419e04 (3-arg defaultDeviceCreateFunction)
 *   - BWMultiStreamCameraSourceNode _addPixelBufferHandler @ 0x1b04c49b0 (PixelBufferHandler(CMSampleBufferRef, CMTime))
 */
#ifndef PDX_CAM_FIG_VTABLE_H
#define PDX_CAM_FIG_VTABLE_H

#include <stddef.h>
#include <stdint.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__cplusplus)
#define PDX_FIG_SA(cond, msg) _Static_assert((cond), msg)
#elif defined(__cplusplus)
#define PDX_FIG_SA(cond, msg) static_assert((cond), msg)
#else
#define PDX_FIG_SA(cond, msg) typedef char pdx_fig_sa_##__LINE__[(cond) ? 1 : -1]
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct OpaqueCMBaseObject      *PdxCMBaseObjectRef;
typedef struct OpaqueFigCaptureDevice  *PdxFigCaptureDeviceRef;
typedef struct OpaqueFigCaptureStream  *PdxFigCaptureStreamRef;
typedef const void                     *PdxCFTypeRef;
typedef const void                     *PdxCFStringRef;
typedef const void                     *PdxCFAllocatorRef;
typedef const void                     *PdxCFArrayRef;
typedef const void                     *PdxCFDictionaryRef;
typedef void                           *PdxCMSampleBufferRef;
typedef int32_t                         PdxOSStatus;
typedef uintptr_t                       PdxCMBaseClassID;

/* NM-CAM-C1f: arm64e ptrauth schemas read from 24A446 slide info of _kCMIOExtensionFigCapture{Device,Stream}* */
#if __has_feature(ptrauth_qualifier)
#define PDX_PA(key, disc) __ptrauth(key, 1, disc)
#else
#define PDX_PA(key, disc)
#endif
#define PDX_IA 0
#define PDX_DA 2

/* Exact CMBaseClass (96 B = 12 pointers/uint64s; version = 1) */
typedef struct PdxCamCMBaseClass {
    uintptr_t version;                                                                          /* +0x00: 1 */
    size_t    derivedStorageSize;                                                               /* +0x08 */
    void     *reserved0;                                                                        /* +0x10 */
    void      (*PDX_PA(PDX_IA, 15096) Invalidate)(PdxCMBaseObjectRef obj);                                            /* +0x18 */
    void      (*PDX_PA(PDX_IA, 22144) Finalize)(PdxCMBaseObjectRef obj);                                              /* +0x20 */
    PdxCFStringRef (*PDX_PA(PDX_IA, 61838) CopyDebugDescription)(PdxCMBaseObjectRef obj);                             /* +0x28 */
    PdxOSStatus (*PDX_PA(PDX_IA, 38693) CopyProperty)(PdxCMBaseObjectRef obj, PdxCFStringRef key,
                                PdxCFAllocatorRef alloc, void *valueOut);                       /* +0x30 */
    PdxOSStatus (*PDX_PA(PDX_IA, 10020) SetProperty)(PdxCMBaseObjectRef obj, PdxCFStringRef key, PdxCFTypeRef value); /* +0x38 */
    void     *reserved1;                                                                        /* +0x40 */
    void     *reserved2;                                                                        /* +0x48 */
    void     *reserved3;                                                                        /* +0x50 */
    void     *reserved4;                                                                        /* +0x58 */
} PdxCamCMBaseClass;

/* Exact FigCaptureDeviceClass (40 B = 5 pointers/uint64s; version = 1 matching CMIOExtension) */
typedef struct PdxCamFigCaptureDeviceClass {
    uintptr_t version;                                                                          /* +0x00: 1 */
    PdxOSStatus (*ProcessingSessionCreate)(PdxFigCaptureDeviceRef dev, PdxCFAllocatorRef alloc,
                                           PdxCFDictionaryRef opts, const void **outSession);   /* +0x08 */
    PdxOSStatus (*PDX_PA(PDX_IA, 3428) RequestControlOfStreams)(PdxFigCaptureDeviceRef dev, PdxCFArrayRef streams,
                                           PdxCFDictionaryRef options);                         /* +0x10 */
    PdxOSStatus (*PDX_PA(PDX_IA, 35519) RelinquishControlOfStreams)(PdxFigCaptureDeviceRef dev, PdxCFArrayRef streams,
                                              PdxCFDictionaryRef options);                      /* +0x18 */
    void     *reserved0;                                                                        /* +0x20 */
} PdxCamFigCaptureDeviceClass;

/* Exact FigCaptureStreamClass (40 B = 5 pointers/uint64s; version = 3 matching CMIOExtension) */
typedef struct PdxCamFigCaptureStreamClass {
    uintptr_t version;                                                                          /* +0x00: 3 */
    PdxOSStatus (*PDX_PA(PDX_IA, 3487) Start)(PdxFigCaptureStreamRef stream);                                        /* +0x08 */
    PdxOSStatus (*PDX_PA(PDX_IA, 33525) Stop)(PdxFigCaptureStreamRef stream);                                         /* +0x10 */
    PdxOSStatus (*PDX_PA(PDX_IA, 55680) AddAttachmentsToSampleBuffer)(PdxFigCaptureStreamRef stream,
                                                PdxCMSampleBufferRef sbuf,
                                                PdxCFDictionaryRef options);                    /* +0x18 */
    PdxOSStatus (*PDX_PA(PDX_IA, 7263) EnqueueReactionEffect)(PdxFigCaptureStreamRef stream,
                                         PdxCFStringRef reactionType,
                                         void *completionHandler);                              /* +0x20 */
} PdxCamFigCaptureStreamClass;

/* Exact CMBaseVTable (24 B = 3 pointers/uint64s; version = 0) */
typedef struct PdxCamCMBaseVTable {
    uintptr_t                version;      /* +0x00: 0 */
    const PdxCamCMBaseClass * PDX_PA(PDX_DA, 47377) baseClass;    /* +0x08 */
    const void              * PDX_PA(PDX_DA, 57548) derivedClass; /* +0x10: FigCaptureDevice schema */
} PdxCamCMBaseVTable;

typedef struct PdxCamCMStreamVTable {
    uintptr_t                version;
    const PdxCamCMBaseClass * PDX_PA(PDX_DA, 47377) baseClass;
    const void              * PDX_PA(PDX_DA, 18886) derivedClass; /* FigCaptureStream schema */
} PdxCamCMStreamVTable;

/* Exact defaultDeviceCreateFunction signature (verified @ CMCapture 0x1b0419dfc..0x1b0419e14) */
typedef PdxOSStatus (*PdxCamDefaultDeviceCreateFn)(PdxCFAllocatorRef allocator,
                                                   PdxCFTypeRef optionsOrId,
                                                   PdxFigCaptureDeviceRef *deviceOut);

/* Compile-time 64-bit ABI layout lock matching 24A446 CMCapture & H13ISP.mediacapture */
PDX_FIG_SA(sizeof(void *) == 8u, "ARM64/64-bit pointer model required");
PDX_FIG_SA(sizeof(PdxCamCMBaseVTable) == 24u, "CMBaseVTable must be 24 bytes");
PDX_FIG_SA(offsetof(PdxCamCMBaseVTable, baseClass) == 0x08u, "CMBaseVTable.baseClass offset");
PDX_FIG_SA(offsetof(PdxCamCMBaseVTable, derivedClass) == 0x10u, "CMBaseVTable.derivedClass offset");

PDX_FIG_SA(sizeof(PdxCamCMBaseClass) == 96u, "CMBaseClass must be 96 bytes");
PDX_FIG_SA(offsetof(PdxCamCMBaseClass, derivedStorageSize) == 0x08u, "BaseClass.derivedStorageSize");
PDX_FIG_SA(offsetof(PdxCamCMBaseClass, Invalidate) == 0x18u, "BaseClass.Invalidate");
PDX_FIG_SA(offsetof(PdxCamCMBaseClass, Finalize) == 0x20u, "BaseClass.Finalize");
PDX_FIG_SA(offsetof(PdxCamCMBaseClass, CopyDebugDescription) == 0x28u, "BaseClass.CopyDebugDescription");
PDX_FIG_SA(offsetof(PdxCamCMBaseClass, CopyProperty) == 0x30u, "BaseClass.CopyProperty");
PDX_FIG_SA(offsetof(PdxCamCMBaseClass, SetProperty) == 0x38u, "BaseClass.SetProperty");

PDX_FIG_SA(sizeof(PdxCamFigCaptureDeviceClass) == 40u, "FigCaptureDeviceClass must be 40 bytes");
PDX_FIG_SA(offsetof(PdxCamFigCaptureDeviceClass, ProcessingSessionCreate) == 0x08u, "DeviceClass.ProcessingSessionCreate");
PDX_FIG_SA(offsetof(PdxCamFigCaptureDeviceClass, RequestControlOfStreams) == 0x10u, "DeviceClass.RequestControlOfStreams");
PDX_FIG_SA(offsetof(PdxCamFigCaptureDeviceClass, RelinquishControlOfStreams) == 0x18u, "DeviceClass.RelinquishControlOfStreams");

PDX_FIG_SA(sizeof(PdxCamFigCaptureStreamClass) == 40u, "FigCaptureStreamClass must be 40 bytes");
PDX_FIG_SA(offsetof(PdxCamFigCaptureStreamClass, Start) == 0x08u, "StreamClass.Start");
PDX_FIG_SA(offsetof(PdxCamFigCaptureStreamClass, Stop) == 0x10u, "StreamClass.Stop");
PDX_FIG_SA(offsetof(PdxCamFigCaptureStreamClass, AddAttachmentsToSampleBuffer) == 0x18u, "StreamClass.AddAttachmentsToSampleBuffer");
PDX_FIG_SA(offsetof(PdxCamFigCaptureStreamClass, EnqueueReactionEffect) == 0x20u, "StreamClass.EnqueueReactionEffect");

/* CoreMedia FigBase errors */
#define PDX_FIG_ERR_NO_ERR                   0
#define PDX_FIG_ERR_INVALID_PARAM            (-12780)
#define PDX_FIG_ERR_ALLOC_FAILED             (-12781)
#define PDX_FIG_ERR_VALUE_NOT_AVAILABLE      (-12782)
#define PDX_FIG_ERR_PROPERTY_NOT_FOUND       (-12784)
#define PDX_FIG_ERR_PROPERTY_NOT_SUPPORTED   (-12787)

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_FIG_VTABLE_H */
