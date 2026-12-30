/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* c36: the Metal picture path. Everything here may say NO; the caller then converts on the CPU as c33 did. */
#ifndef PDX_CAM_GPU_H
#define PDX_CAM_GPU_H
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdint.h>
NS_ASSUME_NONNULL_BEGIN
/* Options word of the kernel (CAMHW ISP mode hdr), top four bits of status.flip. The last of them, scalar, means nothing since c36. */
enum { PDX_ISP_CPU = 0, PDX_ISP_GPU, PDX_ISP_FULL, PDX_ISP_P3 };
static inline uint32_t pdx_isp_mode(uint32_t options) {return options >> 20 & 3u;}
static inline BOOL pdx_isp_hdr(uint32_t options) {return (options >> 22 & 1u) != 0u;}

typedef struct PdxGpuPicture {      /* what the sensor gave */
    uint32_t lens, width, height, stride, black, mean, flip;
    float boost;
    float white[3];                 /* c38: r, g, b of the CPU converter for the same picture */
    BOOL whiteValid, whiteFresh;    /* measured at all; measured in this very picture */
    float dark[3]; uint32_t darkCells;  /* c38: pdx_raw_dark(); 0 cells: not looked at */
    bool modern;
    float recover;                    // v36: times the kernel exposed this frame below its meter, 0 not at all
    bool moving;                      // v36: its exposure is on the way somewhere
} PdxGpuPicture;
typedef struct PdxGpuOut {          /* a locked 420 surface */
    uint8_t *y, *uv;
    uint32_t y_stride, uv_stride, width, height;
    BOOL full, bt709;
    uint64_t epoch, deadline;
    uint32_t route;
} PdxGpuOut;

@interface PdxCamGpu : NSObject
+ (instancetype)shared;
- (uint64_t)streamEpoch;
// v36: a photo waits for its burst or copies it. The exposure must not start to move now.
+ (BOOL)taking;
- (BOOL)takePhoto:(const PdxGpuOut *)target hdr:(BOOL)hdr zoom:(float)zoom;
/* The first call starts the shader compiler in the background. YES once the pipelines are there and nothing has failed. */
- (BOOL)readyFor:(uint32_t)options;
/* A buffer for the next raw picture; nil: none free. */
- (nullable id<MTLBuffer>)slotOf:(size_t)bytes options:(uint32_t)options;
/* The slot is filled. It must not change any more. */
- (void)picture:(const PdxGpuPicture *)p in:(id<MTLBuffer>)slot options:(uint32_t)options;
/* The newest picture, its centred 1/zoom. Returns when out is written. */
- (BOOL)render:(const PdxGpuOut *)out zoom:(float)zoom;
/* c38: a photo from the newest picture, whole and in the sensor's own resolution, with buffers of its own that go away again; the live path goes on. */
- (BOOL)still:(const PdxGpuOut *)out;
/* Six to eight pictures merged, on a queue and thread of its own; the live path goes on meanwhile. NO: use render. */
- (BOOL)mergeInto:(const PdxGpuOut *)out zoom:(float)zoom;
+ (void)prewarmPhoto;
// Process-local runtime controls. 0 natural, 1 neutral, 2 cool.
+ (BOOL)setPhotoStyle:(unsigned)index;
+ (void)setWideCorrection:(BOOL)enabled;
/* The camera is off: gives the memory back. */
- (void)reset;
@end
NS_ASSUME_NONNULL_END
#endif
