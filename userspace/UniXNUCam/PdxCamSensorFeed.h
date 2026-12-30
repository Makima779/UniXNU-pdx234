/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Live v2: the selected sensor's pictures for UniXNUCam: fetches them from the kernel (PdxCamFeedCore.h) and converts them (PdxCamRaw10.h). */
#ifndef PDX_CAM_SENSOR_FEED_H
#define PDX_CAM_SENSOR_FEED_H
#import <CoreMedia/CoreMedia.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>

NS_ASSUME_NONNULL_BEGIN
@interface PdxCamSensorFeed : NSObject
- (instancetype)initWithLens:(uint32_t)lens;
- (BOOL)activate;
/* c31: the options of the kernel service as of the newest frame, any lens. Any thread. */
+ (uint32_t)options;
/* pull and shut: from one queue only. Starts the camera when needed. YES: there is a new picture, taken at *pts. */
- (BOOL)pull:(CMTime *)pts;
/* Returns when the camera is off. */
- (void)shut;
/* c36: the last picture rendered is coded as Display P3. */
- (BOOL)lastWasP3;
/* The newest picture, its centred 1/zoom scaled to fill the 420v/420f surface. From any thread. waitMs not 0: a photo, of all of it; that long for the first picture. */
- (BOOL)renderInto:(IOSurfaceRef)surface bt709:(BOOL)bt709 waitMs:(uint32_t)waitMs zoom:(float)zoom;
@end
NS_ASSUME_NONNULL_END
#endif
