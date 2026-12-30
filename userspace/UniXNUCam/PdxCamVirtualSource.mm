// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 Virtual & Hardware-Bridged Camera Source Implementation.

#import "PdxCamVirtualSource.h"
#import "PdxCamSensorFeed.h"
#include "PdxCamEnc.h"
#import "PdxCamGpu.h"

#include <IOKit/IOKitLib.h>
#include <os/lock.h>
#include <os/log.h>
#include <string.h>

static os_log_t pdx_cam_src_log(void) {
    static os_log_t sLog = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        sLog = os_log_create("org.unixnu.cam", "source");
    });
    return sLog;
}

static char kPumpKey;
static uint32_t gPoolDrops;    // c33: pictures lost because the consumers held every buffer
extern "C" uint32_t pdx_cam_pool_drops(void) {return __atomic_load_n(&gPoolDrops, __ATOMIC_RELAXED);}

@implementation PdxCamVirtualSource {
    BOOL                      _isFront;
    uint32_t                  _width;
    uint32_t                  _height;
    uint32_t                  _fps;
    PdxCamSourceMode          _sourceMode;
    PdxCamMetalIsp           *_isp;
    uint32_t                  _pixelFormat;
    dispatch_queue_t          _pumpQueue;
    dispatch_source_t         _timer;
    PdxCamTickCallback        _callback;
    os_unfair_lock            _lock;
    BOOL                      _running;
    BOOL                      _dropLogged;
    uint64_t                  _framesEmitted;
    CMTime                    _lastPts;        // pump queue

    PdxCamSensorFeed         *_feed;          // the real camera; nil: colour bars
}

- (instancetype)initWithLens:(uint32_t)lens
                     sourceMode:(PdxCamSourceMode)mode
                       metalIsp:(PdxCamMetalIsp *)isp {
    self = [super init];
    if (!self) return nil;
    const BOOL isFront=lens==0;
    _isFront    = isFront;
    _sourceMode = mode;
    _isp        = isp;
    _width      = isFront ? 2016u : 1920u;
    _height     = isFront ? 1512u : 1080u;
    _fps        = 30u;
    _pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
    _lock       = OS_UNFAIR_LOCK_INIT;
    if (mode == PDX_CAM_SOURCE_HW_IMX663) _feed = [[PdxCamSensorFeed alloc] initWithLens:lens];
    _pumpQueue  = dispatch_queue_create(isFront ? "org.unixnu.cam.pump.front"
                                                : "org.unixnu.cam.pump.back",
                                        dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INITIATED, 0));
    dispatch_queue_set_specific(_pumpQueue, &kPumpKey, (__bridge void *)_pumpQueue, NULL);
    return self;
}

- (void)dealloc {
    [self stop];
}

- (BOOL)isFront { return _isFront; }
- (uint32_t)width { return _width; }
- (uint32_t)height { return _height; }
- (uint32_t)fps { return _fps; }
- (PdxCamSourceMode)sourceMode { return _sourceMode; }
- (BOOL)running { return _running; }
- (uint64_t)framesEmitted { return _framesEmitted; }

- (CVPixelBufferRef)copyPixelBufferFromPool:(CVPixelBufferPoolRef)pool
                                frameIndex:(uint32_t)frameIndex
                                     bt709:(BOOL)bt709
                                      zoom:(float)zoom CF_RETURNS_RETAINED {
    CVPixelBufferRef pb = NULL;
    if (pool) {
        // Bounded so a stalled consumer makes us drop frames instead of growing memory.
        NSDictionary *aux = @{ (__bridge id)kCVPixelBufferPoolAllocationThresholdKey: @(pdx_enc_pool([PdxCamSensorFeed options] >> 1)) };
        const CVReturn cvr = CVPixelBufferPoolCreatePixelBufferWithAuxAttributes(
            kCFAllocatorDefault, pool, (__bridge CFDictionaryRef)aux, &pb);
        if (cvr != kCVReturnSuccess || !pb) {
            __atomic_fetch_add(&gPoolDrops, 1u, __ATOMIC_RELAXED);
            [self _logDropOnce:cvr format:0u];
            return NULL;
        }
    } else {
        os_unfair_lock_lock(&_lock);
        const uint32_t w = _width, h = _height, fmt = _pixelFormat;
        os_unfair_lock_unlock(&_lock);
        IOSurfaceRef own = [PdxCamMetalIsp createAligned420IOSurfaceWithFormat:fmt width:w height:h];
        if (!own) return NULL;
        const CVReturn cvr = CVPixelBufferCreateWithIOSurface(kCFAllocatorDefault, own, NULL, &pb);
        CFRelease(own);
        if (cvr != kCVReturnSuccess || !pb) return NULL;
    }

    const OSType fmt = CVPixelBufferGetPixelFormatType(pb);
    IOSurfaceRef surf = CVPixelBufferGetIOSurface(pb);
    if (!surf || (fmt != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange &&
                  fmt != kCVPixelFormatType_420YpCbCr8BiPlanarFullRange) ||
        ![self _renderOneFrameIntoSurface:surf
                                    width:static_cast<uint32_t>(CVPixelBufferGetWidth(pb))
                                   height:static_cast<uint32_t>(CVPixelBufferGetHeight(pb))
                               frameIndex:frameIndex
                                    bt709:bt709
                                     zoom:zoom]) {
        [self _logDropOnce:0 format:fmt];
        CVPixelBufferRelease(pb);
        return NULL;
    }
    // c36, mode 3 only: the pixels are Display P3, so the buffer has to say so. CMCapture itself asked for sRGB; whether it heeds this is to be seen.
    static BOOL tagged;
    const BOOL p3 = _feed && [_feed lastWasP3];
    if (p3 || tagged) {
        tagged = YES;
        CVBufferSetAttachment(pb, kCVImageBufferColorPrimariesKey, p3 ? kCVImageBufferColorPrimaries_P3_D65 : kCVImageBufferColorPrimaries_ITU_R_709_2, kCVAttachmentMode_ShouldPropagate);
        CVBufferSetAttachment(pb, kCVImageBufferTransferFunctionKey, p3 ? kCVImageBufferTransferFunction_sRGB : kCVImageBufferTransferFunction_ITU_R_709_2, kCVAttachmentMode_ShouldPropagate);
    }
    return pb;
}

- (void)_logDropOnce:(CVReturn)cvr format:(uint32_t)fmt {
    if (__atomic_exchange_n(&_dropLogged, YES, __ATOMIC_RELAXED)) return;
    os_log_error(pdx_cam_src_log(), "c4: frame dropped cvr=%d format=0x%{public}x", (int)cvr, fmt);
}

- (BOOL)_renderOneFrameIntoSurface:(IOSurfaceRef)surface
                             width:(uint32_t)w
                            height:(uint32_t)h
                        frameIndex:(uint32_t)frameIndex
                             bt709:(BOOL)bt709
                              zoom:(float)zoom {
    // The real camera: its picture or none, never the bars. A photo (UINT32_MAX) may come before the first picture.
    if (_feed) return [_feed renderInto:surface bt709:bt709 waitMs:(frameIndex == UINT32_MAX ? 2500u : 0u) zoom:zoom];

    // Colour bars: GPU isp_colorbar_nv12 preferred, CPU seamless fallback
    if (_isp != nil) {
        if ([_isp renderColorbarIntoIOSurface:surface width:w height:h
                                   frameIndex:frameIndex isFront:_isFront async:NO]) {
            return YES;
        }
    }

    if (IOSurfaceLock(surface, 0, NULL) != kIOReturnSuccess) return NO;
    uint8_t *y  = static_cast<uint8_t *>(IOSurfaceGetBaseAddressOfPlane(surface, 0));
    uint8_t *uv = static_cast<uint8_t *>(IOSurfaceGetBaseAddressOfPlane(surface, 1));
    const uint32_t yBpr  = static_cast<uint32_t>(IOSurfaceGetBytesPerRowOfPlane(surface, 0));
    const uint32_t uvBpr = static_cast<uint32_t>(IOSurfaceGetBytesPerRowOfPlane(surface, 1));
    if (y && uv) {
        pdx_cam_cpu_render_colorbar_nv12(y, yBpr, uv, uvBpr, w, h, frameIndex, _isFront ? 1u : 0u);
    }
    IOSurfaceUnlock(surface, 0, NULL);
    return (y != NULL && uv != NULL);
}

- (BOOL)configureWidth:(uint32_t)width height:(uint32_t)height fps:(uint32_t)fps {
    if (width < 64u || height < 64u || (width & 1u) != 0u || (height & 1u) != 0u) return NO;
    if (fps == 0u || fps > 60u) fps = 30u;
    os_unfair_lock_lock(&_lock);
    _width  = width;
    _height = height;
    _fps    = fps;
    os_unfair_lock_unlock(&_lock);
    return YES;
}

- (BOOL)configurePixelFormat:(uint32_t)pixelFormat {
    if (pixelFormat != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange &&
        pixelFormat != kCVPixelFormatType_420YpCbCr8BiPlanarFullRange) return NO;
    os_unfair_lock_lock(&_lock);
    _pixelFormat = pixelFormat;
    os_unfair_lock_unlock(&_lock);
    return YES;
}

- (BOOL)startWithTickCallback:(PdxCamTickCallback)callback {
    if (!callback) return NO;
    [self stop];
    if (_feed && ![_feed activate]) return NO;

    os_unfair_lock_lock(&_lock);
    const uint32_t w   = _width;
    const uint32_t h   = _height;
    const uint32_t fps = _fps ? _fps : 30u;
    _callback = [callback copy];
    os_unfair_lock_unlock(&_lock);

    __weak PdxCamVirtualSource *weakSelf = self;
    dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _pumpQueue);
    const uint64_t intervalNs = NSEC_PER_SEC / (uint64_t)fps;
    // c38: one shot at a time against a fixed schedule. A repeating timer drops the ticks that a slow picture runs over (29 of 30 pictures/s);
    // here the next one comes early instead, by one picture at most, and a tick without a picture asks again shortly.
    dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, 0), DISPATCH_TIME_FOREVER, NSEC_PER_MSEC);
    __weak dispatch_source_t weakTimer = t;
    __block uint64_t due = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    dispatch_source_set_event_handler(t, ^{
        PdxCamVirtualSource *strong = weakSelf;
        dispatch_source_t timer = weakTimer;
        if (!strong || !timer) return;
        const BOOL sent = [strong _emitTick];
        const uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        if (sent) due += intervalNs;
        if (due + intervalNs < now) due = now - intervalNs;
        uint64_t wait = due > now ? due - now : 0u;
        if (!sent && wait < 4u * NSEC_PER_MSEC) wait = 4u * NSEC_PER_MSEC;
        dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)wait), DISPATCH_TIME_FOREVER, NSEC_PER_MSEC);
    });

    os_unfair_lock_lock(&_lock);
    _timer   = t;
    _running = YES;
    os_unfair_lock_unlock(&_lock);

    dispatch_resume(t);
    os_log_info(pdx_cam_src_log(), "Source started front=%d %ux%u@%ufps mode=%u",
                (int)_isFront, w, h, fps, (unsigned)_sourceMode);
    return YES;
}

- (BOOL)_emitTick {
    os_unfair_lock_lock(&_lock);
    if (!_running) {
        os_unfair_lock_unlock(&_lock);
        return NO;
    }
    PdxCamTickCallback cb = _callback;
    const uint32_t frameIdx = static_cast<uint32_t>(_framesEmitted);
    os_unfair_lock_unlock(&_lock);

    if (!cb) return NO;
    CMTime pts = CMClockGetTime(CMClockGetHostTimeClock());
    if (_feed) {
        if (![_feed pull:&pts]) return NO;               // no new picture: nothing for this tick
        if (CMTIME_IS_VALID(_lastPts) && CMTimeCompare(pts, _lastPts) <= 0) return NO;
        _lastPts = pts;
    }
    os_unfair_lock_lock(&_lock);
    _framesEmitted++;
    os_unfair_lock_unlock(&_lock);
    @autoreleasepool {
        cb(frameIdx, pts);
    }
    return YES;
}

- (void)stop {
    dispatch_source_t oldTimer = nil;
    os_unfair_lock_lock(&_lock);
    _running  = NO;
    oldTimer  = _timer;
    _timer    = nil;
    _callback = nil;
    os_unfair_lock_unlock(&_lock);

    if (oldTimer) {
        dispatch_source_cancel(oldTimer);
    }
    // Behind the tick that may be running; on the pump queue itself (the last reference went away inside a tick) directly.
    PdxCamSensorFeed *feed = _feed;
    if (dispatch_get_specific(&kPumpKey) == (__bridge void *)_pumpQueue) [feed shut];
    else dispatch_sync(_pumpQueue, ^{ [feed shut]; });
}

@end
