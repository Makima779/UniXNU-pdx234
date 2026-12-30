// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 Adreno 740 Metal GPU ISP Implementation (NativeMetal 24d1597) + Seamless CPU Fallback.

#import "PdxCamMetalIsp.h"

#include <CoreVideo/CoreVideo.h>
#include <IOKit/IOReturn.h>
#include <math.h>
#include <os/log.h>
#include <string.h>

static os_log_t pdx_cam_isp_log(void) {
    static os_log_t sLog = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        sLog = os_log_create("org.unixnu.cam", "isp");
    });
    return sLog;
}

static inline float pdx_clampf(float v, float lo, float hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static inline uint8_t pdx_f_to_u8(float v) {
    const float s = pdx_clampf(v, 0.0f, 1.0f) * 255.0f + 0.5f;
    return (s >= 255.0f) ? 255u : (uint8_t)s;
}

static inline void pdx_colorbar_rgb_cpu(uint32_t x, uint32_t y,
                                        uint32_t width, uint32_t height,
                                        uint32_t frame_index, uint32_t is_front,
                                        float *out_r, float *out_g, float *out_b) {
    static const float kBars[8][3] = {
        {0.92f, 0.92f, 0.92f}, {0.92f, 0.92f, 0.08f},
        {0.08f, 0.92f, 0.92f}, {0.08f, 0.85f, 0.12f},
        {0.90f, 0.12f, 0.90f}, {0.92f, 0.10f, 0.10f},
        {0.10f, 0.16f, 0.92f}, {0.10f, 0.10f, 0.12f}
    };
    const uint32_t banner_h   = height / 10u;
    const uint32_t progress_y = (height * 88u) / 100u;
    const uint32_t progress_h = height / 16u;

    if (y < banner_h) {
        const uint32_t stripe = (((x / 32u) + (frame_index / 4u)) & 1u);
        if (is_front != 0u) {
            *out_r = stripe ? 0.08f : 0.85f;
            *out_g = stripe ? 0.85f : 0.15f;
            *out_b = stripe ? 0.95f : 0.78f;
        } else {
            *out_r = stripe ? 0.95f : 0.12f;
            *out_g = stripe ? 0.72f : 0.72f;
            *out_b = stripe ? 0.10f : 0.35f;
        }
        return;
    }

    if (y >= progress_y && y < progress_y + progress_h) {
        const uint32_t fill_w = (frame_index * 16u) % width;
        if (x < fill_w) {
            *out_r = (is_front != 0u) ? 0.20f : 0.98f;
            *out_g = (is_front != 0u) ? 0.92f : 0.78f;
            *out_b = (is_front != 0u) ? 0.95f : 0.15f;
            return;
        }
        uint32_t bit_idx = (x * 16u) / width;
        if (bit_idx > 15u) bit_idx = 15u;
        if (y < progress_y + (progress_h / 2u) && (((frame_index >> (15u - bit_idx)) & 1u) != 0u)) {
            *out_r = 0.95f; *out_g = 0.95f; *out_b = 0.95f;
            return;
        }
        *out_r = 0.12f; *out_g = 0.12f; *out_b = 0.16f;
        return;
    }

    const uint32_t scroll = (frame_index * 6u) % width;
    const uint32_t sx = (x + scroll) % width;
    uint32_t bar_idx = (sx * 8u) / width;
    if (bar_idx > 7u) bar_idx = 7u;
    if (is_front != 0u) bar_idx = 7u - bar_idx;

    float r = kBars[bar_idx][0];
    float g = kBars[bar_idx][1];
    float b = kBars[bar_idx][2];
    const uint32_t scan_x = (frame_index * 12u) % width;
    if (x >= scan_x && x < scan_x + 12u) {
        r = 1.0f - r; g = 1.0f - g; b = 1.0f - b;
    }
    *out_r = r; *out_g = g; *out_b = b;
}

extern "C" void pdx_cam_cpu_render_colorbar_nv12(uint8_t *plane_y,
                                                 uint32_t stride_y,
                                                 uint8_t *plane_uv,
                                                 uint32_t stride_uv,
                                                 uint32_t width,
                                                 uint32_t height,
                                                 uint32_t frame_index,
                                                 uint32_t is_front) {
    if (!plane_y || !plane_uv || width < 2u || height < 2u) return;
    const uint32_t qw = width / 2u;
    const uint32_t qh = height / 2u;

    for (uint32_t qy = 0u; qy < qh; ++qy) {
        const uint32_t y0 = qy * 2u;
        uint8_t *row_y0 = plane_y + (size_t)y0 * stride_y;
        uint8_t *row_y1 = plane_y + (size_t)(y0 + 1u) * stride_y;
        uint8_t *row_uv = plane_uv + (size_t)qy * stride_uv;

        for (uint32_t qx = 0u; qx < qw; ++qx) {
            const uint32_t x0 = qx * 2u;
            float cb_sum = 0.0f;
            float cr_sum = 0.0f;
            for (uint32_t dy = 0u; dy < 2u; ++dy) {
                for (uint32_t dx = 0u; dx < 2u; ++dx) {
                    float r = 0.0f, g = 0.0f, b = 0.0f;
                    pdx_colorbar_rgb_cpu(x0 + dx, y0 + dy, width, height,
                                         frame_index, is_front, &r, &g, &b);
                    const float yv = pdx_clampf( 0.212600f * r + 0.715200f * g + 0.072200f * b, 0.0f, 1.0f);
                    const float cb = pdx_clampf(-0.114572f * r - 0.385428f * g + 0.500000f * b + 0.5f, 0.0f, 1.0f);
                    const float cr = pdx_clampf( 0.500000f * r - 0.454153f * g - 0.045847f * b + 0.5f, 0.0f, 1.0f);
                    if (dy == 0u) row_y0[x0 + dx] = pdx_f_to_u8(yv);
                    else          row_y1[x0 + dx] = pdx_f_to_u8(yv);
                    cb_sum += cb;
                    cr_sum += cr;
                }
            }
            row_uv[qx * 2u + 0u] = pdx_f_to_u8(cb_sum * 0.25f);
            row_uv[qx * 2u + 1u] = pdx_f_to_u8(cr_sum * 0.25f);
        }
    }
}

// Embedded MSL source for runtime newLibraryWithSource: compilation (automatically hits
// NativeAdrenoMetalV2 in-process MTLCompiler -> AIR -> air-to-nir -> .nmir3 v12 cache).
static NSString *const kPdxCamIspMetalSource = @R"MSL(
#include <metal_stdlib>
using namespace metal;
struct PdxCamIspParams {
    uint width; uint height; uint raw_stride; uint bayer_order;
    float black_level; float inv_range; float wb_r; float wb_g; float wb_b;
    float ccm[9];
    uint frame_index; uint flags; uint is_front;
    uint stats_tiles_x; uint stats_tiles_y;
    uint reserved0; uint reserved1; uint reserved2;
};
static inline float sample_raw10_norm(device const uchar *raw, constant PdxCamIspParams &p, int ix, int iy) {
    const uint x = uint(clamp(ix, 0, int(p.width) - 1));
    const uint y = uint(clamp(iy, 0, int(p.height) - 1));
    const uint off = y * p.raw_stride + (x >> 2) * 5u;
    const uint sub = x & 3u;
    const uint v10 = (uint(raw[off + sub]) << 2) | ((uint(raw[off + 4u]) >> (sub * 2u)) & 0x3u);
    return clamp((float(v10) * (1.0f / 1023.0f) - p.black_level) * p.inv_range, 0.0f, 1.0f);
}
static inline uint bayer_phase(uint x, uint y, uint order) {
    const uint idx = ((y & 1u) << 1) | (x & 1u);
    if (order == 0u) return idx;
    if (order == 1u) return idx ^ 1u;
    if (order == 2u) return idx ^ 2u;
    return idx ^ 3u;
}
static inline float3 demosaic_bilinear(device const uchar *raw, constant PdxCamIspParams &p, int x, int y) {
    const float c = sample_raw10_norm(raw, p, x, y);
    const float l = sample_raw10_norm(raw, p, x - 1, y);
    const float r = sample_raw10_norm(raw, p, x + 1, y);
    const float t = sample_raw10_norm(raw, p, x, y - 1);
    const float b = sample_raw10_norm(raw, p, x, y + 1);
    const float tl = sample_raw10_norm(raw, p, x - 1, y - 1);
    const float tr = sample_raw10_norm(raw, p, x + 1, y - 1);
    const float bl = sample_raw10_norm(raw, p, x - 1, y + 1);
    const float br = sample_raw10_norm(raw, p, x + 1, y + 1);
    const uint ph = bayer_phase(uint(x), uint(y), p.bayer_order);
    if (ph == 0u) return float3(c, 0.25f * (l + r + t + b), 0.25f * (tl + tr + bl + br));
    if (ph == 1u) return float3(0.5f * (l + r), c, 0.5f * (t + b));
    if (ph == 2u) return float3(0.5f * (t + b), c, 0.5f * (l + r));
    return float3(0.25f * (tl + tr + bl + br), 0.25f * (l + r + t + b), c);
}
static inline float srgb_c(float x) {
    const float v = clamp(x, 0.0f, 1.0f);
    return (v <= 0.0031308f) ? (12.92f * v) : (1.055f * pow(v, 1.0f / 2.4f) - 0.055f);
}
static inline float3 apply_color(float3 rgb, constant PdxCamIspParams &p) {
    const float3 wb = float3(rgb.x * p.wb_r, rgb.y * p.wb_g, rgb.z * p.wb_b);
    return float3(
        srgb_c(p.ccm[0]*wb.x + p.ccm[1]*wb.y + p.ccm[2]*wb.z),
        srgb_c(p.ccm[3]*wb.x + p.ccm[4]*wb.y + p.ccm[5]*wb.z),
        srgb_c(p.ccm[6]*wb.x + p.ccm[7]*wb.y + p.ccm[8]*wb.z));
}
static inline float3 rgb_to_yuv709(float3 rgb) {
    return float3(
        clamp( 0.212600f*rgb.x + 0.715200f*rgb.y + 0.072200f*rgb.z, 0.0f, 1.0f),
        clamp(-0.114572f*rgb.x - 0.385428f*rgb.y + 0.500000f*rgb.z + 0.5f, 0.0f, 1.0f),
        clamp( 0.500000f*rgb.x - 0.454153f*rgb.y - 0.045847f*rgb.z + 0.5f, 0.0f, 1.0f));
}
kernel void isp_raw10_to_nv12(device const uchar *raw_buf [[buffer(0)]],
                              constant PdxCamIspParams &p [[buffer(1)]],
                              device atomic_uint *tile_stats [[buffer(2)]],
                              texture2d<float, access::write> out_y [[texture(0)]],
                              texture2d<float, access::write> out_uv [[texture(1)]],
                              uint2 qid [[thread_position_in_grid]]) {
    const uint x0 = qid.x * 2u, y0 = qid.y * 2u;
    if (x0 + 1u >= p.width || y0 + 1u >= p.height) return;
    const float3 r00 = apply_color(demosaic_bilinear(raw_buf, p, int(x0), int(y0)), p);
    const float3 r10 = apply_color(demosaic_bilinear(raw_buf, p, int(x0+1u), int(y0)), p);
    const float3 r01 = apply_color(demosaic_bilinear(raw_buf, p, int(x0), int(y0+1u)), p);
    const float3 r11 = apply_color(demosaic_bilinear(raw_buf, p, int(x0+1u), int(y0+1u)), p);
    const float3 y00 = rgb_to_yuv709(r00), y10 = rgb_to_yuv709(r10), y01 = rgb_to_yuv709(r01), y11 = rgb_to_yuv709(r11);
    out_y.write(float4(y00.x,0,0,1), uint2(x0,y0)); out_y.write(float4(y10.x,0,0,1), uint2(x0+1u,y0));
    out_y.write(float4(y01.x,0,0,1), uint2(x0,y0+1u)); out_y.write(float4(y11.x,0,0,1), uint2(x0+1u,y0+1u));
    out_uv.write(float4(0.25f*(y00.y+y10.y+y01.y+y11.y), 0.25f*(y00.z+y10.z+y01.z+y11.z), 0, 1), qid);
    if ((p.flags & 1u) != 0u && ((qid.x & 3u) == 0u) && ((qid.y & 3u) == 0u) && p.stats_tiles_x > 0u && p.stats_tiles_y > 0u) {
        const uint tx = min((x0 * p.stats_tiles_x) / p.width, p.stats_tiles_x - 1u);
        const uint ty = min((y0 * p.stats_tiles_y) / p.height, p.stats_tiles_y - 1u);
        const uint base = (ty * p.stats_tiles_x + tx) * 4u;
        const float3 avg = 0.25f * (r00 + r10 + r01 + r11);
        atomic_fetch_add_explicit(&tile_stats[base+0u], uint(avg.x*255.0f+0.5f), memory_order_relaxed);
        atomic_fetch_add_explicit(&tile_stats[base+1u], uint(avg.y*255.0f+0.5f), memory_order_relaxed);
        atomic_fetch_add_explicit(&tile_stats[base+2u], uint(avg.z*255.0f+0.5f), memory_order_relaxed);
        atomic_fetch_add_explicit(&tile_stats[base+3u], 1u, memory_order_relaxed);
    }
}
static inline float3 cbar_rgb(uint x, uint y, constant PdxCamIspParams &p) {
    const float3 bars[8] = {
        float3(0.92f,0.92f,0.92f), float3(0.92f,0.92f,0.08f), float3(0.08f,0.92f,0.92f), float3(0.08f,0.85f,0.12f),
        float3(0.90f,0.12f,0.90f), float3(0.92f,0.10f,0.10f), float3(0.10f,0.16f,0.92f), float3(0.10f,0.10f,0.12f)
    };
    const uint bh = p.height / 10u, py = (p.height * 88u) / 100u, ph = p.height / 16u;
    if (y < bh) {
        const bool st = (((x / 32u) + (p.frame_index / 4u)) & 1u) != 0u;
        return p.is_front ? (st ? float3(0.08f,0.85f,0.95f) : float3(0.85f,0.15f,0.78f))
                          : (st ? float3(0.95f,0.72f,0.10f) : float3(0.12f,0.72f,0.35f));
    }
    if (y >= py && y < py + ph) {
        if (x < ((p.frame_index * 16u) % p.width)) return p.is_front ? float3(0.20f,0.92f,0.95f) : float3(0.98f,0.78f,0.15f);
        const uint bi = min((x * 16u) / p.width, 15u);
        if (y < py + (ph / 2u) && (((p.frame_index >> (15u - bi)) & 1u) != 0u)) return float3(0.95f,0.95f,0.95f);
        return float3(0.12f,0.12f,0.16f);
    }
    const uint sx = (x + (p.frame_index * 6u) % p.width) % p.width;
    uint bi = min((sx * 8u) / p.width, 7u);
    if (p.is_front) bi = 7u - bi;
    float3 rgb = bars[bi];
    const uint sc = (p.frame_index * 12u) % p.width;
    if (x >= sc && x < sc + 12u) rgb = float3(1.0f) - rgb;
    return rgb;
}
kernel void isp_colorbar_nv12(constant PdxCamIspParams &p [[buffer(0)]],
                              texture2d<float, access::write> out_y [[texture(0)]],
                              texture2d<float, access::write> out_uv [[texture(1)]],
                              uint2 qid [[thread_position_in_grid]]) {
    const uint x0 = qid.x * 2u, y0 = qid.y * 2u;
    if (x0 + 1u >= p.width || y0 + 1u >= p.height) return;
    const float3 y00 = rgb_to_yuv709(cbar_rgb(x0,y0,p)), y10 = rgb_to_yuv709(cbar_rgb(x0+1u,y0,p));
    const float3 y01 = rgb_to_yuv709(cbar_rgb(x0,y0+1u,p)), y11 = rgb_to_yuv709(cbar_rgb(x0+1u,y0+1u,p));
    out_y.write(float4(y00.x,0,0,1), uint2(x0,y0)); out_y.write(float4(y10.x,0,0,1), uint2(x0+1u,y0));
    out_y.write(float4(y01.x,0,0,1), uint2(x0,y0+1u)); out_y.write(float4(y11.x,0,0,1), uint2(x0+1u,y0+1u));
    out_uv.write(float4(0.25f*(y00.y+y10.y+y01.y+y11.y), 0.25f*(y00.z+y10.z+y01.z+y11.z), 0, 1), qid);
}
)MSL";

@implementation PdxCamMetalIsp {
    id<MTLDevice>               _device;
    id<MTLCommandQueue>         _queue;
    id<MTLComputePipelineState> _psoRaw10Nv12;
    id<MTLComputePipelineState> _psoColorbarNv12;
    id<MTLBuffer>               _statsBuf;
    PdxCamIspBackend            _backend;
}

- (instancetype)init {
    return [self initWithPrecompiledMetallibPath:@"/private/var/ngpu/cam/PdxCamIsp.metallib"];
}

- (instancetype)initWithPrecompiledMetallibPath:(NSString *)metallibPath {
    self = [super init];
    if (!self) return nil;

    _backend = PdxCamIspBackendCpuFallback;
    _device = MTLCreateSystemDefaultDevice();
    if (!_device) {
        os_log_info(pdx_cam_isp_log(), "Metal device unavailable; using CPU fallback");
        return self;
    }
    _queue = [_device newCommandQueue];
    if (!_queue) {
        os_log_error(pdx_cam_isp_log(), "Failed to create MTLCommandQueue; using CPU fallback");
        return self;
    }

    id<MTLLibrary> lib = nil;
    NSError *err = nil;

    // 1. Precompiled .metallib / .nmir3 seed mount interface (zero cold-compile latency when shipped)
    if (metallibPath.length > 0 && [[NSFileManager defaultManager] fileExistsAtPath:metallibPath]) {
        NSURL *url = [NSURL fileURLWithPath:metallibPath];
        lib = [_device newLibraryWithURL:url error:&err];
        if (lib) {
            _backend = PdxCamIspBackendMetalPrecompiled;
        } else {
            os_log_error(pdx_cam_isp_log(), "Precompiled metallib load failed; falling back to runtime MSL");
        }
    }

    // 2. Runtime newLibraryWithSource: path (NativeAdrenoMetalV2 compiles via in-process MTLCompiler & caches v12 .nmir3)
    if (!lib) {
        err = nil;
        MTLCompileOptions *opts = [[MTLCompileOptions alloc] init];
        opts.mathMode = MTLMathModeFast;
        lib = [_device newLibraryWithSource:kPdxCamIspMetalSource options:opts error:&err];
        if (lib) {
            _backend = PdxCamIspBackendMetalRuntimeSource;
        } else {
            os_log_error(pdx_cam_isp_log(), "Runtime MSL compile failed; using CPU fallback");
            return self;
        }
    }

    id<MTLFunction> fnRaw  = [lib newFunctionWithName:@"isp_raw10_to_nv12"];
    id<MTLFunction> fnCbar = [lib newFunctionWithName:@"isp_colorbar_nv12"];
    if (fnRaw) {
        err = nil;
        _psoRaw10Nv12 = [_device newComputePipelineStateWithFunction:fnRaw error:&err];
    }
    if (fnCbar) {
        err = nil;
        _psoColorbarNv12 = [_device newComputePipelineStateWithFunction:fnCbar error:&err];
    }
    _statsBuf = [_device newBufferWithLength:PDX_CAM_ISP_STATS_BYTES
                                     options:MTLResourceStorageModeShared];

    if (!_psoColorbarNv12 && !_psoRaw10Nv12) {
        _backend = PdxCamIspBackendCpuFallback;
        os_log_error(pdx_cam_isp_log(), "Compute PSO creation failed; using CPU fallback");
    } else {
        os_log_info(pdx_cam_isp_log(), "PdxCamMetalIsp initialized backend=%ld", (long)_backend);
    }
    return self;
}

- (PdxCamIspBackend)backend {
    return _backend;
}

- (BOOL)gpuAvailable {
    return (_backend != PdxCamIspBackendCpuFallback && _queue != nil &&
            (_psoColorbarNv12 != nil || _psoRaw10Nv12 != nil));
}

- (id<MTLDevice>)device {
    return _device;
}

+ (IOSurfaceRef)createAligned420IOSurfaceWithFormat:(uint32_t)pixelFormat width:(uint32_t)width height:(uint32_t)height {
    if (width < 2u || height < 2u || (width & 1u) != 0u || (height & 1u) != 0u) {
        return NULL;
    }
    const uint32_t yBpr  = pdx_cam_isp_align64(width);
    const uint32_t ySize = yBpr * height;
    const uint32_t uvW   = width / 2u;
    const uint32_t uvH   = height / 2u;
    const uint32_t uvBpr = pdx_cam_isp_align64(uvW * 2u);
    const uint32_t uvOff = (ySize + 4095u) & ~4095u;
    const uint32_t uvSz  = uvBpr * uvH;
    const uint32_t total = uvOff + uvSz;

    NSDictionary *plane0 = @{
        (id)kIOSurfacePlaneWidth:          @(width),
        (id)kIOSurfacePlaneHeight:         @(height),
        (id)kIOSurfacePlaneBytesPerElement:@(1),
        (id)kIOSurfacePlaneBytesPerRow:    @(yBpr),
        (id)kIOSurfacePlaneOffset:         @(0),
        (id)kIOSurfacePlaneSize:           @(ySize),
    };
    NSDictionary *plane1 = @{
        (id)kIOSurfacePlaneWidth:          @(uvW),
        (id)kIOSurfacePlaneHeight:         @(uvH),
        (id)kIOSurfacePlaneBytesPerElement:@(2),
        (id)kIOSurfacePlaneBytesPerRow:    @(uvBpr),
        (id)kIOSurfacePlaneOffset:         @(uvOff),
        (id)kIOSurfacePlaneSize:           @(uvSz),
    };
    NSDictionary *props = @{
        (id)kIOSurfaceWidth:       @(width),
        (id)kIOSurfaceHeight:      @(height),
        (id)kIOSurfacePixelFormat: @(pixelFormat),
        (id)kIOSurfaceAllocSize:   @(total),
        (id)kIOSurfacePlaneInfo:   @[plane0, plane1],
    };
    return IOSurfaceCreate((__bridge CFDictionaryRef)props);
}

- (BOOL)_bind420fSurface:(IOSurfaceRef)surface
                   width:(uint32_t)width
                  height:(uint32_t)height
                    outY:(id<MTLTexture> _Nullable __autoreleasing *)outY
                   outUV:(id<MTLTexture> _Nullable __autoreleasing *)outUV {
    if (!_device || !surface || !outY || !outUV) return NO;

    MTLTextureDescriptor *descY = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatR8Unorm
                                                                                     width:width
                                                                                    height:height
                                                                                 mipmapped:NO];
    descY.usage       = MTLTextureUsageShaderWrite | MTLTextureUsageShaderRead;
    descY.storageMode = MTLStorageModeShared;

    MTLTextureDescriptor *descUV = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRG8Unorm
                                                                                      width:width / 2u
                                                                                     height:height / 2u
                                                                                  mipmapped:NO];
    descUV.usage       = MTLTextureUsageShaderWrite | MTLTextureUsageShaderRead;
    descUV.storageMode = MTLStorageModeShared;

    id<MTLTexture> texY  = [_device newTextureWithDescriptor:descY iosurface:surface plane:0];
    id<MTLTexture> texUV = [_device newTextureWithDescriptor:descUV iosurface:surface plane:1];
    if (!texY || !texUV) return NO;
    *outY  = texY;
    *outUV = texUV;
    return YES;
}

- (BOOL)processRaw10NoCopy:(void *)rawPtr
                    length:(size_t)rawLength
                    params:(const PdxCamIspParams *)params
             intoIOSurface:(IOSurfaceRef)surface
                  statsOut:(PdxCamIspTileStat *)statsOut
                     async:(BOOL)asyncDispatch {
    if (!rawPtr || rawLength == 0u || !params || !surface || !_psoRaw10Nv12 || !_queue) {
        return NO;
    }
    if ((((uintptr_t)rawPtr) & 16383u) != 0u || (rawLength & 16383u) != 0u) {
        return NO; // NativeMetal newBufferWithBytesNoCopy: requires 16 KiB page alignment
    }

    @autoreleasepool {
        id<MTLBuffer> rawBuf = [_device newBufferWithBytesNoCopy:rawPtr
                                                          length:rawLength
                                                         options:MTLResourceStorageModeShared
                                                     deallocator:nil];
        if (!rawBuf) return NO;

        id<MTLTexture> texY = nil, texUV = nil;
        if (![self _bind420fSurface:surface width:params->width height:params->height outY:&texY outUV:&texUV]) {
            return NO;
        }

        if ((params->flags & PDX_CAM_ISP_FLAG_ENABLE_STATS) != 0u && _statsBuf) {
            memset(_statsBuf.contents, 0, PDX_CAM_ISP_STATS_BYTES);
        }

        id<MTLCommandBuffer> cmd = [_queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (!cmd || !enc) return NO;

        [enc setComputePipelineState:_psoRaw10Nv12];
        [enc setBuffer:rawBuf offset:0 atIndex:0];
        [enc setBytes:params length:sizeof(*params) atIndex:1];
        if (_statsBuf) {
            [enc setBuffer:_statsBuf offset:0 atIndex:2];
        }
        [enc setTexture:texY atIndex:0];
        [enc setTexture:texUV atIndex:1];

        const MTLSize grid = MTLSizeMake(params->width / 2u, params->height / 2u, 1u);
        const MTLSize tg   = MTLSizeMake(16u, 8u, 1u);
        [enc dispatchThreads:grid threadsPerThreadgroup:tg];
        [enc endEncoding];
        [cmd commit];

        if (!asyncDispatch || statsOut != NULL) {
            [cmd waitUntilCompleted];
            if (statsOut != NULL && _statsBuf != nil) {
                memcpy(statsOut, _statsBuf.contents, PDX_CAM_ISP_STATS_BYTES);
            }
        }
        return (cmd.status != MTLCommandBufferStatusError);
    }
}

- (BOOL)renderColorbarIntoIOSurface:(IOSurfaceRef)surface
                              width:(uint32_t)width
                             height:(uint32_t)height
                         frameIndex:(uint32_t)frameIndex
                            isFront:(BOOL)isFront
                              async:(BOOL)asyncDispatch {
    if (!surface || width < 2u || height < 2u) return NO;

    if (self.gpuAvailable && _psoColorbarNv12 != nil) {
        @autoreleasepool {
            id<MTLTexture> texY = nil, texUV = nil;
            if ([self _bind420fSurface:surface width:width height:height outY:&texY outUV:&texUV]) {
                PdxCamIspParams p;
                pdx_cam_isp_default_params(&p, width, height, 0u);
                p.frame_index = frameIndex;
                p.is_front    = isFront ? 1u : 0u;

                id<MTLCommandBuffer> cmd = [_queue commandBuffer];
                id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
                if (cmd && enc) {
                    [enc setComputePipelineState:_psoColorbarNv12];
                    [enc setBytes:&p length:sizeof(p) atIndex:0];
                    [enc setTexture:texY atIndex:0];
                    [enc setTexture:texUV atIndex:1];
                    [enc dispatchThreads:MTLSizeMake(width / 2u, height / 2u, 1u)
                   threadsPerThreadgroup:MTLSizeMake(16u, 8u, 1u)];
                    [enc endEncoding];
                    [cmd commit];
                    if (!asyncDispatch) {
                        [cmd waitUntilCompleted];
                    }
                    if (cmd.status != MTLCommandBufferStatusError) {
                        return YES;
                    }
                }
            }
        }
    }

    // Automatic CPU fallback: guaranteed 100% frame delivery even when Metal is unavailable
    if (IOSurfaceLock(surface, 0, NULL) != kIOReturnSuccess) {
        return NO;
    }
    uint8_t *baseY  = static_cast<uint8_t *>(IOSurfaceGetBaseAddressOfPlane(surface, 0));
    uint8_t *baseUV = static_cast<uint8_t *>(IOSurfaceGetBaseAddressOfPlane(surface, 1));
    const uint32_t bprY  = static_cast<uint32_t>(IOSurfaceGetBytesPerRowOfPlane(surface, 0));
    const uint32_t bprUV = static_cast<uint32_t>(IOSurfaceGetBytesPerRowOfPlane(surface, 1));
    if (baseY && baseUV) {
        pdx_cam_cpu_render_colorbar_nv12(baseY, bprY, baseUV, bprUV, width, height,
                                         frameIndex, isFront ? 1u : 0u);
    }
    IOSurfaceUnlock(surface, 0, NULL);
    return (baseY != NULL && baseUV != NULL);
}

@end
