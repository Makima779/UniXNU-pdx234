/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* PDX234 Virtual & Hardware-Bridged Camera Source (6-Slot 64B-Aligned 420f IOSurface Pool).
 *
 * Supports:
 *   - 1920x1080 and 2016x1512 64B-aligned '420f' IOSurface 6-slot ring pool
 *   - 30 fps GCD timer frame pump with animated rolling colorbars + Back/Front visual markers
 *   - Preferred Adreno 740 PdxCamMetalIsp GPU generation with automatic CPU fallback
 *   - Still-photo capture producing high-res CMSampleBufferRef on demand
 *   - Live v2: legacy HW_IMX663 mode delivers the selected physical sensor's pictures (PdxCamSensorFeed) and nothing when there are none;
 *     every other mode is the colour bars
 */
#ifndef PDX_CAM_VIRTUAL_SOURCE_H
#define PDX_CAM_VIRTUAL_SOURCE_H

#include <stdint.h>
// Local source selector, never transmitted to the live service.
typedef enum { PDX_CAM_SOURCE_VIRTUAL, PDX_CAM_SOURCE_HW_TPG13, PDX_CAM_SOURCE_HW_IMX663_TPG, PDX_CAM_SOURCE_HW_IMX663 } PdxCamSourceMode;

#ifdef __OBJC__
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import "PdxCamMetalIsp.h"
#import "PdxCamSensorFeed.h"

NS_ASSUME_NONNULL_BEGIN

typedef void (^PdxCamPixelBufferCallback)(CVPixelBufferRef pixelBuffer, CMTime pts);
typedef void (^PdxCamTickCallback)(uint32_t frameIndex, CMTime pts);

@interface PdxCamVirtualSource : NSObject

@property (nonatomic, readonly) BOOL isFront;
@property (nonatomic, readonly) uint32_t width;
@property (nonatomic, readonly) uint32_t height;
@property (nonatomic, readonly) uint32_t fps;
@property (nonatomic, readonly) PdxCamSourceMode sourceMode;
@property (nonatomic, readonly) BOOL running;
@property (nonatomic, readonly) uint64_t framesEmitted;

- (instancetype)initWithLens:(uint32_t)lens
                     sourceMode:(PdxCamSourceMode)mode
                       metalIsp:(nullable PdxCamMetalIsp *)isp;

- (BOOL)configureWidth:(uint32_t)width height:(uint32_t)height fps:(uint32_t)fps;
/* 420v (default) or 420f; plane layout is identical. */
- (BOOL)configurePixelFormat:(uint32_t)pixelFormat;
/* Calls back at the configured rate; the owner pulls the buffers it needs for each output. */
- (BOOL)startWithTickCallback:(PdxCamTickCallback)callback;
- (void)stop;

/* Render one frame into a buffer from `pool`, or into an own surface of the configured size when nil.
 * Returns NULL when the pool is exhausted or its pixel format is not 420v/420f. */
- (nullable CVPixelBufferRef)copyPixelBufferFromPool:(nullable CVPixelBufferPoolRef)pool
                                         frameIndex:(uint32_t)frameIndex
                                              bt709:(BOOL)bt709
                                               zoom:(float)zoom CF_RETURNS_RETAINED;

@end

NS_ASSUME_NONNULL_END
#endif /* __OBJC__ */

#endif /* PDX_CAM_VIRTUAL_SOURCE_H */
