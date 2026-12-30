// SPDX-License-Identifier: BSD-2-Clause-Patent
// NM-CAM c17: see PdxCamSensorFeed.h. Compiled with -O3: the pixel loops are in here.
#import "PdxCamSensorFeed.h"
#import <CoreVideo/CoreVideo.h>
#include <IOKit/IOKitLib.h>
#include <mach/mach_time.h>
#include <os/log.h>
#include <pthread.h>
#include <stdlib.h>
#include "PdxCamFeedCore.h"
#include "PdxWireFeed.inc"
#import "PdxCamGpu.h"
#define restrict __restrict
#include "PdxCamRaw10.h"
#include "PdxGpuWhite.h"
#include "V36Ev.h"

static const size_t kStrips = 8;

static os_log_t feed_log(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("org.unixnu.cam", "sensor"); });
    return log;
}
static uint64_t now_ns(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }   // mach absolute time, as the kernel's stamps

// Runs body on lines [from, to), both even, of `lines`, on several cores; returns when all are done.
static void in_strips(uint32_t lines, void (^body)(size_t strip,uint32_t from, uint32_t to)) {
    const uint32_t pairs = lines / 2u;
    dispatch_apply(kStrips, DISPATCH_APPLY_AUTO, ^(size_t n) {
        const uint32_t from = (uint32_t)(pairs * n / kStrips) * 2u, to = (uint32_t)(pairs * (n + 1u) / kStrips) * 2u;
        if (from < to) body(n,from, to);
    });
}

typedef struct Converted {uint8_t *pixels; size_t room; uint64_t generation; uint32_t part;} Converted;
static const uint32_t kFineWidth = 2688u;       // c38: zoomed in this far the 12 MP picture is converted without binning: 5.4 MP

#include "LensGate.h"
static LensGate gate;
static __weak PdxCamSensorFeed *selected;
@implementation PdxCamSensorFeed {
    V35Meter _meter;
    V36Ev _ev;
    uint64_t _token;
    PdxFeed         _feed;              // pull's queue only
    io_connect_t    _port;
    mach_vm_address_t _map;

    pthread_mutex_t _lock;              // everything below
    pthread_cond_t  _arrived;
    uint8_t        *_raw;
    size_t          _rawRoom;
    id<MTLBuffer>   _slot;              // c36: the picture is in here instead, so the GPU can read it
    const uint8_t  *_pixels;            // the newest picture: _raw or the slot
    BOOL            _onGpu;
    uint32_t        _gpuDone, _cpuDone;
    BOOL            _p3;
    PdxCamLiveFrame _frame;
    uint64_t        _session;
    uint64_t        _generation;        // 0: no picture
    float _boost;
    PdxRawBalance   _balance;
    PdxRawBalance   _guess;             // c38: for the dark, until _balance has been measured
    PdxScratch *_scratch;
    PdxRawTables    _tables;
    Converted       _converted[4];      // [matrix * 2 + range]
    uint64_t        _spentNs, _worstNs;
    uint32_t        _spentCount;
}

static int feed_open(void *ctx, const uint8_t **memory, uint64_t *bytes) {return [(__bridge PdxCamSensorFeed *)ctx _open:memory bytes:bytes];}
static void feed_close(void *ctx) {[(__bridge PdxCamSensorFeed *)ctx _close];}
static int feed_call(void *ctx, uint32_t selector, const uint64_t *in, uint32_t count, void *out, uint32_t bytes) {
    size_t size = bytes;
    const kern_return_t kr = IOConnectCallMethod(((__bridge PdxCamSensorFeed *)ctx)->_port, selector, in, count, NULL, 0, NULL, NULL, out, &size);
    return kr != KERN_SUCCESS ? kr : size == bytes ? 0 : -74;
}
static uint64_t feed_now(void *) {return now_ns() / 1000000u;}
static void feed_picture(void *ctx, const PdxCamLiveFrame *f, const uint8_t *raw) {[(__bridge PdxCamSensorFeed *)ctx _picture:f raw:raw];}

- (instancetype)initWithLens:(uint32_t)lens {
    if (!(self = [super init])) return nil;
    const PdxFeedOps ops = {(__bridge void *)self, feed_open, feed_close, feed_call, feed_now, feed_picture};
    pdx_feed_init(&_feed, &ops);
    const char *freq=getenv("PDX_CAM_MAINS");
    _feed.route=pdxRoute(lens,freq&&!strcmp(freq,"60"));
    pthread_mutex_init(&_lock, NULL);
    pthread_cond_init(&_arrived, NULL);
    return self;
}
- (void)dealloc {
    (void)pdx_feed_stop(&_feed);
    for (Converted &c : _converted) free(c.pixels);
    free(_raw);free(_scratch);
    pthread_cond_destroy(&_arrived);
    pthread_mutex_destroy(&_lock);
}

- (int)_open:(const uint8_t **)memory bytes:(uint64_t *)bytes {
    const io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(PDX_CAM_LIVE_SERVICE));
    if (!service) {os_log_error(feed_log(), "c17: no service " PDX_CAM_LIVE_SERVICE); return -19;}
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &_port);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) {os_log_error(feed_log(), "c17: open 0x%x", kr); _port = IO_OBJECT_NULL; return kr;}
    mach_vm_address_t at = 0;
    mach_vm_size_t size = 0;
    kr = IOConnectMapMemory64(_port, PDX_CAM_LIVE_MEMORY, mach_task_self(), &at, &size, kIOMapAnywhere | kIOMapReadOnly);
    if (kr != KERN_SUCCESS || !at) {
        os_log_error(feed_log(), "c17: map 0x%x", kr);
        IOServiceClose(_port);
        _port = IO_OBJECT_NULL;
        return kr ? kr : -12;
    }
    _map = at;
    *memory = reinterpret_cast<const uint8_t *>(at);
    *bytes = size;
    return 0;
}
- (void)_close {
    _ev={};_feed.ev_want=0;
    wireClear();
    if (_map) IOConnectUnmapMemory64(_port, PDX_CAM_LIVE_MEMORY, mach_task_self(), _map);
    if (_port) IOServiceClose(_port);
    _map = 0;
    _port = IO_OBJECT_NULL;
}

- (void)_picture:(const PdxCamLiveFrame *)f raw:(const uint8_t *)raw {
    const uint64_t began=now_ns();
    const size_t need = (size_t)f->stride * f->height;
    const uint32_t options = _feed.options;
    pthread_mutex_lock(&_lock);
    PdxCamGpu *gpu = pdx_isp_mode(options) ? [PdxCamGpu shared] : nil;
    _slot = [gpu readyFor:options] ? [gpu slotOf:need options:options] : nil;
    if(_slot && !_onGpu){
        // Retire CPU preview storage before warming the HDR ring.
        free(_raw);_raw=nullptr;_rawRoom=0;
        for(Converted &c:_converted){free(c.pixels);c=Converted{};}
        free(_scratch);_scratch=nullptr;
    }
    _onGpu = _slot != nil;
    if (!_slot && _rawRoom < need) {
        free(_raw);
        _raw = static_cast<uint8_t *>(malloc(need));
        _rawRoom = _raw ? need : 0u;
    }
    uint8_t *const into = _slot ? static_cast<uint8_t *>(_slot.contents) : _raw;
    _pixels = into;
    if(!into)_generation=0;
    if (into) {
        if((_feed.route&3u)==Main888){
            uint8_t *const to=into;
            const size_t stride=f->stride;
            in_strips(f->height, ^(size_t, uint32_t a, uint32_t b) {
                memcpy(to+a*stride,raw+a*stride,(b-a)*stride);
            });
        }else memcpy(into, raw, need);
        _frame = *f;
        const PdxRawImage image = {into, f->width, f->height, f->stride, f->black};
        const BOOL balanced = pdx_raw_balance(&image, &_balance) >= 64u && _balance.valid;      // c38: enough grey in this picture
        float dark[3] = {0.0f, 0.0f, 0.0f};
        uint32_t cells = 0u;
        if (!_balance.valid) {
            cells = pdx_raw_dark(&image, dark);
            float r, b;
            pdx_white_guess(_feed.route & 3u, dark, cells, &r, &b);
            const float a = _guess.valid ? 0.125f : 1.0f;
            _guess.r += a * (r - _guess.r); _guess.b += a * (b - _guess.b); _guess.g = 1.0f; _guess.valid = 1u;
        }
        const PdxRawBalance *const grey = _balance.valid ? &_balance : &_guess;
        // Former scalar bit selects legacy photo processing for same-scene A/B.
        const bool modern=pdx_isp_hdr(options)&&!(options&(1u<<23));
        float recover=0;
        if((_feed.route&3u)==Main888){
            // PDX_CAM_EV=0 turns the bias off for good; CAMHW ISP 3 1 1 for as long as it is set.
            static const bool allowed=[]{const char *s=getenv("PDX_CAM_EV");return !s||strcmp(s,"0");}();
            const bool on=allowed&&_slot&&modern&&_feed.ev_ok;
            const unsigned want=v35Meter(image,_meter);
            recover=_ev.step(_meter,_feed.ev_word,on,pdxFocusRead(false)==0||[PdxCamGpu taking]);
            _feed.ev_want=on?_ev.want+1u:0u;
            if(!(_generation%60))os_log_error(feed_log(),"v36 clip_bp=%u near=%u hot=%u request=%u ev_ok=%u want_x100=%u applied_ev_x100=%u settled=%d recover_x100=%u",
                _meter.clip_ratio,_meter.near,_meter.hot,want,_feed.ev_ok,_ev.want*25u,v36AppliedX100(_feed.ev_word),(_feed.ev_word&PDX_LIVE_EV_SETTLED)!=0,unsigned(recover*100));
            _boost=pdx_raw_boost(_boost,recover>1?uint32_t(f->mean*recover+.5f):f->mean);
            pdx_raw_tables_boost(&_tables,f->black,grey,v36Exposure(_boost,recover));
        }else pdx_raw_tables(&_tables, f->black, grey);
        if (_slot) {
            const PdxGpuPicture g = {_feed.route & 3u, f->width, f->height, f->stride, f->black, f->mean, f->flip, (_feed.route & 3u) == Main888 ? _boost : 1.0f,
                                     {_balance.r, _balance.g, _balance.b}, _balance.valid != 0u, balanced, {dark[0], dark[1], dark[2]}, cells, modern, recover, _ev.moving!=0};
            [gpu picture:&g in:_slot options:options];
        }
        ++_generation;
        pthread_cond_broadcast(&_arrived);
    }
    id<MTLBuffer> kept=_slot;                           // c43: the copy is cached memory, the kernel's may not be
    pthread_mutex_unlock(&_lock);
    const uint64_t copied=now_ns();
    if((_feed.route&3u)!=Front663)wireSample(_port,f,kept?static_cast<const uint8_t *>(kept.contents):raw);
    static uint64_t takeNs,wireNs;static uint32_t taken;
    takeNs+=copied-began;wireNs+=now_ns()-copied;
    if(++taken>=300u){os_log_error(feed_log(),"c43: per picture take=%llu wire=%llu us",takeNs/taken/1000u,wireNs/taken/1000u);takeNs=wireNs=0;taken=0;}
}

- (BOOL)activate {
    LensGate::Guard lease(gate);
    PdxCamSensorFeed *old=selected;
    if(old==self && gate.current(_token) && !_feed.stuck)return YES;
    if(old && ![old drain])return NO;
    _token=gate.advance();
    selected=self;
    return YES;
}
static uint32_t gOptions;
+ (uint32_t)options {return __atomic_load_n(&gOptions, __ATOMIC_RELAXED);}
- (BOOL)pull:(CMTime *)pts {
    LensGate::Guard lease(gate);
    if(!gate.current(_token))return NO;
    const uint32_t before = _feed.on;
    const int result = pdx_feed_pull(&_feed, 20u);
    if (_feed.on) __atomic_store_n(&gOptions, _feed.options, __ATOMIC_RELAXED);
    if (!before && _feed.on) os_log_error(feed_log(), "c17: camera starting, try %u", _feed.failures + 1u);
    if (result == PDX_FEED_FAILED || result == PDX_FEED_GAVE_UP)
        os_log_error(feed_log(), "c17: camera failed rc=%d stuck=%u after %llu pictures, %{public}s", _feed.last_rc, _feed.stuck, _feed.pictures,
                     result == PDX_FEED_GAVE_UP ? "giving up: no picture" : "trying again");
    if (result != PDX_FEED_NEW) return NO;

    pthread_mutex_lock(&_lock);
    const uint64_t taken = _frame.uptime_ns;
    const PdxRawBalance w = _balance;
    const uint32_t mean = _frame.mean, flip=_frame.flip, count = _spentCount;
    const uint64_t spent = _spentNs, worst = _worstNs;
    const uint32_t onGpu = _gpuDone, onCpu = _cpuDone;
    const BOOL report = _feed.pictures == 1u || _feed.pictures % 300u == 0u;
    if (report) {_spentNs = _worstNs = 0u; _spentCount = 0u; _gpuDone = _cpuDone = 0u;}
    pthread_mutex_unlock(&_lock);
    const uint64_t now = now_ns(), age = now - taken;
    // A stamp that cannot be right is replaced by the time of arrival.
    *pts = CMClockMakeHostTimeFromSystemUnits(mach_absolute_time());
    if (taken <= now && age < 500000000ull) *pts = CMTimeSubtract(*pts, CMTimeMake((int64_t)age, 1000000000));
    if (report)
        os_log_error(feed_log(), "quad lens=%u flip=%u picture %llu mean=%u age=%llu us gains=%d/%d/%d%% render avg=%llu max=%llu us n=%u gpu=%u cpu=%u", _feed.route&3u, flip, _feed.pictures, mean, age / 1000u,
                     (int)(w.r * 100.0f), (int)(w.g * 100.0f), (int)(w.b * 100.0f), count ? spent / count / 1000u : 0u, worst / 1000u, count, onGpu, onCpu);
    return YES;
}

- (void)shut {
    LensGate::Guard lease(gate);
    if(!gate.current(_token))return;
    if(![self drain])return;
    selected=nil;
    gate.advance();
}
- (BOOL)drain {
    const BOOL was = _feed.opened != 0u;
    int rc = pdx_feed_stop(&_feed);
    // STOP closes the old connection even on error. Re-check on a fresh one.
    if (rc || _feed.stuck) {
        _feed.stuck=1;
        for (unsigned n=0;n<2 && _feed.stuck;++n) {
            if (_feed.ops.open(_feed.ops.ctx,&_feed.memory,&_feed.bytes))continue;
            PdxCamLiveStatus status{};
            rc=_feed.ops.call(_feed.ops.ctx,PDX_CAM_LIVE_STATUS,nullptr,0,&status,sizeof(status));
            _feed.ops.close(_feed.ops.ctx);
            _feed.memory=nullptr; _feed.bytes=0;
            if (!rc && !status.rc && status.all_off && !status.stuck && !status.cleanup)
                _feed.stuck=0;
        }
        if (_feed.stuck)return NO;
    }
    _token=0;
    pthread_mutex_lock(&_lock);
    ++_session;pthread_cond_broadcast(&_arrived);
    _generation = 0u;                                   // an old picture must not show up in the next session
    _boost=0;
    _balance = PdxRawBalance{}; _guess = PdxRawBalance{};
    for (Converted &c : _converted) {free(c.pixels); c = Converted{};}
    free(_raw);
    free(_scratch);_scratch=nullptr;
    _raw = NULL;
    _rawRoom = 0u;
    _pixels = NULL;
    if (_slot || _onGpu) [[PdxCamGpu shared] reset];
    _slot = nil; _onGpu = NO;
    pthread_mutex_unlock(&_lock);
    if (was) os_log_error(feed_log(), "c17: camera off rc=%d stuck=%u pictures=%llu", rc, _feed.stuck, _feed.pictures);
    return rc==0 && !_feed.stuck;
}

- (BOOL)lastWasP3 {return __atomic_load_n(&_p3, __ATOMIC_RELAXED);}
// c38: a photo without the GPU: every pixel of the sensor, from a copy, so the live pictures do not wait for it.
static BOOL whole_picture(const uint8_t *raw, const PdxCamLiveFrame *f, const PdxRawTables *t, const PdxNv12 *out, BOOL bt709, BOOL full) {
    const BOOL direct = out->width == f->width && out->height == f->height;
    const size_t n = (size_t)f->width * f->height;
    uint8_t *own = direct ? NULL : static_cast<uint8_t *>(malloc(n * 3u / 2u));
    PdxScratch *work = static_cast<PdxScratch *>(calloc(kStrips, sizeof(PdxScratch)));
    const BOOL ok = work && (direct || own);
    if (ok) {
        const PdxNv12 whole = direct ? *out : PdxNv12{own, own + n, f->width, f->width, f->width, f->height};
        const PdxRawImage image = {raw, f->width, f->height, f->stride, f->black};
        const PdxYuvMatrix matrix = pdx_yuv_matrix(bt709, full);
        in_strips(f->height, ^(size_t i, uint32_t a, uint32_t b) {pdx_raw_convert_scratch(work + i, &image, t, &matrix, f->flip, &whole, a, b);});
        if (!direct) in_strips(out->height, ^(size_t i, uint32_t a, uint32_t b) {pdx_nv12_fit_scratch(work + i, &whole, out, a, b);});
    }
    free(own); free(work);
    return ok;
}
- (BOOL)_still:(const PdxNv12 *)out bt709:(BOOL)bt709 full:(BOOL)full {         // _lock is held
    const uint64_t from = now_ns();
    const PdxCamLiveFrame f = _frame;
    const size_t bytes = (size_t)f.stride * f.height;
    uint8_t *raw = static_cast<uint8_t *>(malloc(bytes));
    PdxRawTables *t = static_cast<PdxRawTables *>(malloc(sizeof(PdxRawTables)));
    BOOL ok = raw && t;
    if (ok) {
        const uint8_t *const pixels = _pixels;
        in_strips(f.height, ^(size_t, uint32_t a, uint32_t b) {memcpy(raw + (size_t)a * f.stride, pixels + (size_t)a * f.stride, (size_t)(b - a) * f.stride);});
        *t = _tables;
        pthread_mutex_unlock(&_lock);
        ok = whole_picture(raw, &f, t, out, bt709, full);
        os_log_error(feed_log(), "c38: still cpu %ux%u->%ux%u ok=%d %llu ms", f.width, f.height, out->width, out->height, ok, (now_ns() - from) / 1000000u);
        pthread_mutex_lock(&_lock);
    }
    free(raw); free(t);
    return ok;
}
- (BOOL)renderInto:(IOSurfaceRef)surface bt709:(BOOL)bt709 waitMs:(uint32_t)waitMs zoom:(float)zoom {
    const uint32_t format = IOSurfaceGetPixelFormat(surface);
    const BOOL full = format == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange;
    if (!full && format != kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange) return NO;
    if (IOSurfaceLock(surface, 0, NULL) != kIOReturnSuccess) return NO;
    const PdxNv12 out = {static_cast<uint8_t *>(IOSurfaceGetBaseAddressOfPlane(surface, 0)), static_cast<uint8_t *>(IOSurfaceGetBaseAddressOfPlane(surface, 1)),
                         (uint32_t)IOSurfaceGetBytesPerRowOfPlane(surface, 0), (uint32_t)IOSurfaceGetBytesPerRowOfPlane(surface, 1),
                         (uint32_t)IOSurfaceGetWidthOfPlane(surface, 0), (uint32_t)IOSurfaceGetHeightOfPlane(surface, 0)};
    BOOL ok = NO, onGpu = NO;
    pthread_mutex_lock(&_lock);
    const uint64_t session=_session;
    for (const uint64_t until = now_ns() + waitMs * 1000000ull; session==_session && (!_generation || (waitMs && !_onGpu && pdx_isp_mode(_feed.options))) && now_ns() < until;) {
        const timespec step = {0, 20000000};
        (void)pthread_cond_timedwait_relative_np(&_arrived, &_lock, &step);
    }
    const uint64_t from = now_ns();
    if (session==_session && _generation && _onGpu && out.y && out.uv && !((out.width | out.height) & 1u) && out.width <= PDX_RAW_MAX_WIDTH) {
        PdxCamGpu *gpu = [PdxCamGpu shared];
        const PdxGpuOut g = {out.y,out.uv,out.y_stride,out.uv_stride,out.width,out.height,full,bt709,
                             waitMs?[gpu streamEpoch]:0u,0u,_feed.route&3u};
        if (waitMs) {                                   // a photo: without the lock, the preview goes on
            const BOOL hdr = pdx_isp_hdr(_feed.options);
            pthread_mutex_unlock(&_lock);
            ok = [gpu takePhoto:&g hdr:hdr zoom:zoom];
            pthread_mutex_lock(&_lock);
        } else ok = [gpu render:&g zoom:zoom];
        if (ok) {++_gpuDone; onGpu = YES;}
    }
    if (!ok && waitMs) {
        if (session==_session && _generation && _pixels && out.y && out.uv && !((out.width | out.height) & 1u) && out.width <= PDX_RAW_MAX_WIDTH) ok = [self _still:&out bt709:bt709 full:full];
        if (ok) ++_cpuDone;
    } else if (!ok) {
    ++_cpuDone;
    Converted *c = &_converted[(bt709 ? 2 : 0) + (full ? 1 : 0)];
    const PdxRegion r = pdx_region(_frame.width, _frame.height, zoom);
    const bool half=out.width < 3840u && (_feed.route&3u)==Main888 && r.w > kFineWidth;
    const uint32_t w=r.w>>(unsigned)half, h=r.h>>(unsigned)half, part=r.w<<1|(half?1u:0u);
    const size_t need = (size_t)w * h * 3u / 2u;
    if (_generation && out.y && out.uv && !((out.width | out.height) & 1u) && out.width <= PDX_RAW_MAX_WIDTH) {
        if (c->room < need) {
            free(c->pixels);
            c->pixels = static_cast<uint8_t *>(malloc(need));
            c->room = c->pixels ? need : 0u;
            c->generation = 0u;
        }
        if(!_scratch)_scratch=(PdxScratch*)calloc(kStrips,sizeof(PdxScratch));
        PdxScratch *work=_scratch;
        if (c->pixels && work) {
            const PdxNv12 whole = {c->pixels, c->pixels + (size_t)w * h, w, w, w, h};
            if (c->generation != _generation || c->part != part) {
                const PdxRawImage image = {_pixels + (size_t)r.y * _frame.stride + (size_t)(r.x / 4u) * 5u, r.w, r.h, _frame.stride, _frame.black};
                const PdxYuvMatrix matrix = pdx_yuv_matrix(bt709, full);
                const PdxRawTables *tables = &_tables;
                const uint32_t flip = _frame.flip;
                in_strips(h, ^(size_t i,uint32_t a, uint32_t b) {(half?pdx_raw_half_scratch:pdx_raw_convert_scratch)(work+i,&image, tables, &matrix, flip, &whole, a, b);});
                c->generation = _generation; c->part = part;
            }
            in_strips(out.height, ^(size_t i,uint32_t a, uint32_t b) {pdx_nv12_view_scratch(work+i,&whole, &out, r.vw / (half ? 2.0f : 1.0f), r.vh / (half ? 2.0f : 1.0f), a, b);});
            ok = YES;
        }
    }
    }
    if(session!=_session)ok=NO;
    __atomic_store_n(&_p3, onGpu && pdx_isp_mode(_feed.options) == PDX_ISP_P3, __ATOMIC_RELAXED);
    const uint64_t spent = now_ns() - from;
    if (ok && !waitMs) {_spentNs += spent; ++_spentCount; if (spent > _worstNs) _worstNs = spent;}
    pthread_mutex_unlock(&_lock);
    IOSurfaceUnlock(surface, 0, NULL);
    return ok;
}
@end
