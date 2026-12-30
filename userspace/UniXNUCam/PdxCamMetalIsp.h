/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* PDX234 Adreno 740 Metal GPU ISP Pipeline Header (NativeMetal 24d1597).
 *
 * Shared C/C++/ObjC++ definitions + zero-copy IOSurface / Metal ISP API + bit-exact CPU fallback.
 * Guarantees 64-byte aligned BytesPerRow on both 420f planes so NativeAdrenoMetalV2 maps
 * IOSurface planes directly into GPU BOs without Shadow BO copies.
 */
#ifndef PDX_CAM_METAL_ISP_H
#define PDX_CAM_METAL_ISP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PDX_CAM_ISP_STATS_TILES_X   16u
#define PDX_CAM_ISP_STATS_TILES_Y   16u
#define PDX_CAM_ISP_STATS_TILE_CNT  (PDX_CAM_ISP_STATS_TILES_X * PDX_CAM_ISP_STATS_TILES_Y)
#define PDX_CAM_ISP_STATS_BYTES     (PDX_CAM_ISP_STATS_TILE_CNT * 4u * sizeof(uint32_t)) /* 4096 B */

#define PDX_CAM_ISP_FLAG_ENABLE_STATS (1u << 0)

#define PDX_CAM_IOSURFACE_BPR_ALIGN 64u /* Required by NativeAdrenoMetalV2 for zero-copy 420f */

/* Binary-identical layout to `struct PdxCamIspParams` in shaders/PdxCamIsp.metal */
typedef struct PdxCamIspParams {
    uint32_t width;
    uint32_t height;
    uint32_t raw_stride;
    uint32_t bayer_order;    /* 0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR */
    float    black_level;    /* Default 64.0f / 1023.0f */
    float    inv_range;      /* 1.0f / (1.0f - black_level) */
    float    wb_r;
    float    wb_g;
    float    wb_b;
    float    ccm[9];         /* 3x3 Sensor RGB -> Linear sRGB (row-major) */
    uint32_t frame_index;
    uint32_t flags;          /* bit0: accumulate 16x16 AE/AWB stats */
    uint32_t is_front;       /* 0=Back, 1=Front */
    uint32_t stats_tiles_x;  /* 16 */
    uint32_t stats_tiles_y;  /* 16 */
    uint32_t reserved0;
    uint32_t reserved1;
    uint32_t reserved2;
} PdxCamIspParams;

typedef struct PdxCamIspTileStat {
    uint32_t sum_r;
    uint32_t sum_g;
    uint32_t sum_b;
    uint32_t count;
} PdxCamIspTileStat;

#if defined(__cplusplus)
static_assert(sizeof(PdxCamIspParams) == 104u, "PdxCamIspParams MSL/C ABI size mismatch");
static_assert(sizeof(PdxCamIspTileStat) == 16u, "PdxCamIspTileStat size mismatch");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(PdxCamIspParams) == 104u, "PdxCamIspParams MSL/C ABI size mismatch");
_Static_assert(sizeof(PdxCamIspTileStat) == 16u, "PdxCamIspTileStat size mismatch");
#endif

static inline uint32_t pdx_cam_isp_align64(uint32_t v) {
    return (v + 63u) & ~63u;
}

#if !defined(__OBJC__)
#define PDX_NULLABLE
#else
#define PDX_NULLABLE _Nullable
#endif

static inline void pdx_cam_isp_default_params(PdxCamIspParams * PDX_NULLABLE p,
                                              uint32_t width,
                                              uint32_t height,
                                              uint32_t raw_stride) {
    if (!p) return;
    p->width         = width;
    p->height        = height;
    p->raw_stride    = raw_stride ? raw_stride : pdx_cam_isp_align64(((width + 3u) / 4u) * 5u);
    p->bayer_order   = 0u; /* RGGB */
    p->black_level   = 64.0f / 1023.0f;
    p->inv_range     = 1023.0f / (1023.0f - 64.0f);
    p->wb_r          = 1.0f;
    p->wb_g          = 1.0f;
    p->wb_b          = 1.0f;
    /* Identity 3x3 CCM default (C3 replaces with IMX663 calibrated matrix) */
    p->ccm[0] = 1.0f; p->ccm[1] = 0.0f; p->ccm[2] = 0.0f;
    p->ccm[3] = 0.0f; p->ccm[4] = 1.0f; p->ccm[5] = 0.0f;
    p->ccm[6] = 0.0f; p->ccm[7] = 0.0f; p->ccm[8] = 1.0f;
    p->frame_index   = 0u;
    p->flags         = 0u;
    p->is_front      = 0u;
    p->stats_tiles_x = PDX_CAM_ISP_STATS_TILES_X;
    p->stats_tiles_y = PDX_CAM_ISP_STATS_TILES_Y;
    p->reserved0     = 0u;
    p->reserved1     = 0u;
    p->reserved2     = 0u;
}

/* CPU fallback colorbar renderer (100% identical formula to isp_colorbar_nv12 in PdxCamIsp.metal).
 * Writes directly into caller-provided Plane0 (Y, R8) and Plane1 (UV, RG8) buffers.
 */
void pdx_cam_cpu_render_colorbar_nv12(uint8_t * PDX_NULLABLE plane_y,
                                      uint32_t stride_y,
                                      uint8_t * PDX_NULLABLE plane_uv,
                                      uint32_t stride_uv,
                                      uint32_t width,
                                      uint32_t height,
                                      uint32_t frame_index,
                                      uint32_t is_front);

#ifdef __cplusplus
}
#endif

#ifdef __OBJC__
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <Metal/Metal.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, PdxCamIspBackend) {
    PdxCamIspBackendCpuFallback        = 0,
    PdxCamIspBackendMetalRuntimeSource = 1,
    PdxCamIspBackendMetalPrecompiled   = 2
};

@interface PdxCamMetalIsp : NSObject

@property (nonatomic, readonly) PdxCamIspBackend backend;
@property (nonatomic, readonly) BOOL gpuAvailable;
@property (nonatomic, readonly, nullable) id<MTLDevice> device;

- (instancetype)init;
- (instancetype)initWithPrecompiledMetallibPath:(nullable NSString *)metallibPath;

/* Allocate a 64B-aligned '420f' bi-planar IOSurface guaranteed to pass NativeMetal zero-copy checks. */
+ (nullable IOSurfaceRef)createAligned420IOSurfaceWithFormat:(uint32_t)pixelFormat
                                                     width:(uint32_t)width
                                                      height:(uint32_t)height CF_RETURNS_RETAINED;

/* Zero-copy RAW10 physical/mapped DMA buffer -> Adreno 740 Compute -> 420f IOSurface. */
- (BOOL)processRaw10NoCopy:(void *)rawPtr
                    length:(size_t)rawLength
                    params:(const PdxCamIspParams *)params
             intoIOSurface:(IOSurfaceRef)surface
                  statsOut:(nullable PdxCamIspTileStat *)statsOut
                     async:(BOOL)asyncDispatch;

/* Render animated rolling colorbars into 64B-aligned 420f IOSurface (GPU preferred, automatic CPU fallback). */
- (BOOL)renderColorbarIntoIOSurface:(IOSurfaceRef)surface
                              width:(uint32_t)width
                             height:(uint32_t)height
                         frameIndex:(uint32_t)frameIndex
                            isFront:(BOOL)isFront
                              async:(BOOL)asyncDispatch;

@end

NS_ASSUME_NONNULL_END
#endif /* __OBJC__ */

#endif /* PDX_CAM_METAL_ISP_H */
