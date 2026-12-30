// SPDX-License-Identifier: BSD-2-Clause-Patent
// c36: see PdxCamGpu.h. The shaders are Quad.metal, Merge.metal, Cooperative.metal and Live.metal, compiled on the phone (air/check.sh takes the same
// text through the same back end on the PC). measure() of Quad.metal runs here on the CPU: one GPU thread would need milliseconds for it.
#import "PdxCamGpu.h"
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <mach/mach.h>
#include <os/log.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include "Config.h"
#include "Quad.metal"
#include "../V36Exposure.h"
#include "Source.inc"       // metalShared, metalIsp, metalMerge, metalCooperative
#define restrict __restrict
#include "PdxCamRaw10.h"
#include "PdxGpuFit.h"
#include "PdxGpuStrip.h"
#include "PdxGpuWhite.h"
#include "V3Control.h"
#include "V3Budget.h"
static std::atomic<unsigned> v3Style{0};
static std::atomic<bool> v3Ldc{true};
static V3Once v3Warm;
static std::atomic<bool> v36Taking{false};

typedef id<MTLBuffer> Buf;
typedef NSDictionary<NSString *, id<MTLComputePipelineState>> Pipes;
struct FitArgs {int dw, dh, ss, ds;};
#include "V36Night.h"
#ifndef PDX_PHOTO_FRAMES
#define PDX_PHOTO_FRAMES 6
#endif
static const NSUInteger kBurst = PDX_PHOTO_FRAMES, kMost = std::max<NSUInteger>(kBurst,kV36Most), kSlots = kMost+2;
static_assert(kBurst>=6 && kMost<=8);
static const uint64_t kLiveWait = 700, kBurstWait = 2500, kWarmWait = 60000, kMergeLimit = 8000;      // ms
static const uint64_t kCompileWait = 6000;                    // c38: ms a photo waits for the merge to be compiled
static const uint32_t kFineWidth = 2304;                      // c38: zoomed in this far the 12 MP picture itself is developed: 4 MP, about 20 ms

static os_log_t gpu_log(void) {
    static os_log_t log; static dispatch_once_t once;
    dispatch_once(&once, ^{log = os_log_create("org.unixnu.cam", "gpu");});
    return log;
}
static uint64_t now_us(void) {return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000u;}
static uint32_t footprint_mb(void) {
    task_vm_info_data_t i; mach_msg_type_number_t n = TASK_VM_INFO_COUNT;
    return task_info(mach_task_self(), TASK_VM_INFO, reinterpret_cast<task_info_t>(&i), &n) == KERN_SUCCESS ? static_cast<uint32_t>(i.phys_footprint >> 20) : 0u;
}
// Leave room for queue metadata and a preview frame arriving between measurements.
static bool v3Room(uint64_t bytes){
    const uint64_t mib=footprint_mb();
    return mib && v3CanReserve((mib+1)*1048576ULL,bytes);
}
// c39: what a finished command let go of arrives a little later. Say so when a photo is refused.
static bool v3Need(const char *what,uint64_t bytes){
    for(int i=0;i<30;++i){if(v3Room(bytes))return true;usleep(10000);}
    os_log_error(gpu_log(),"isp3: no room for %{public}s: have=%u need=%llu MiB",what,footprint_mb(),bytes>>20);
    return false;
}
// c39: uptime ms of ctor, ISP, basic photo, full photo, HDR. Written by the compiler queue, printed with each photo.
static std::atomic<uint32_t> v3Marks[5];
static void v3Mark(int i){v3Marks[i].store(uint32_t(now_us()/1000u),std::memory_order_relaxed);}
// c39: GPU ms per kernel, over all its strips and bands.
static NSString *v3Times(NSDictionary<NSString *,NSNumber *> *t){
    NSMutableString *s=[NSMutableString string];
    for(NSString *k in [t.allKeys sortedArrayUsingSelector:@selector(compare:)])[s appendFormat:@"%@=%.0f ",k,t[k].doubleValue];
    return s;
}
static bool v3ValidOutput(const PdxGpuOut *o){
    return o && o->width>=2 && o->height>=2 && o->width<=4224 && o->height<=3024 &&
           !((o->width|o->height)&1) && o->y && o->uv && o->y_stride>=o->width && o->uv_stride>=o->width;
}
static const Lens *lens_of(uint32_t route) {
    static const int ids[4] = {663, 563, 888, 650};             // PDX_FRONT663 ...
    for (const Lens &l : lenses) if (l.id == ids[route & 3u]) return &l;
    return nullptr;
}
// Without a usable neutral in the picture, and none before: what these sensors needed in the rooms measured so far.
static void usual_white(uint32_t route, White *w) {
    w->r = kUsualWhite[route & 3u][0]; w->g = 1.f; w->b = kUsualWhite[route & 3u][1];
}
static BOOL put(id<MTLCommandBuffer> cb, Pipes *ps, NSString *name, const void *args, size_t bytes, NSArray<Buf> *buffers, int w, int h) {
    id<MTLComputePipelineState> state = ps[name];
    const BOOL team = [name isEqualToString:@"mergeCooperative"];
    if (!state || !cb || !buffers.count || w <= 0 || h <= 0) return NO;
    if (state.maxTotalThreadsPerThreadgroup < 64u || state.staticThreadgroupMemoryLength > 16384u) return NO;
    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
    if (!enc) return NO;
    enc.label = name;
    [enc setComputePipelineState:state];
    [enc setBytes:args length:bytes atIndex:1];
    for (NSUInteger i = 0; i < buffers.count; ++i) [enc setBuffer:buffers[i] offset:0 atIndex:i ? i + 1u : 0u];
    const MTLSize group = MTLSizeMake(8, 8, 1);
    [enc dispatchThreadgroups:team ? MTLSizeMake(w, h, 1) : MTLSizeMake((w + 7) / 8, (h + 7) / 8, 1) threadsPerThreadgroup:group];
    [enc endEncoding];
    return YES;
}
// 0 done, 1 error, 2 no answer: then the GPU may still use the buffers, which the command buffer keeps.
static int finish(id<MTLCommandBuffer> cb, uint64_t ms, double *gpu) {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    [cb addCompletedHandler:^(id<MTLCommandBuffer>) {dispatch_semaphore_signal(done);}];
    [cb commit];
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, static_cast<int64_t>(ms * NSEC_PER_MSEC)))) return 2;
    if (gpu && cb.GPUEndTime > cb.GPUStartTime) *gpu += (cb.GPUEndTime - cb.GPUStartTime) * 1000.0;
    return cb.status == MTLCommandBufferStatusCompleted && !cb.error ? 0 : 1;
}
static void copy_out(const PdxGpuOut *o, Buf y, Buf uv, size_t pitch) {
    const uint8_t *a = static_cast<const uint8_t *>(y.contents), *b = static_cast<const uint8_t *>(uv.contents);
    for (uint32_t j = 0; j < o->height; ++j) memcpy(o->y + static_cast<size_t>(j) * o->y_stride, a + j * pitch, o->width);
    for (uint32_t j = 0; j < o->height / 2u; ++j) memcpy(o->uv + static_cast<size_t>(j) * o->uv_stride, b + j * pitch, o->width);
}

// The buffers between the raw picture and the output surface. One user at a time.
struct PdxGpuTarget {
    Buf table, outY, outUV;
    uint32_t dw = 0, dh = 0, sw = 0, sh = 0, flip = 0;
    float vw = 0, vh = 0;
    size_t pitch = 0;
};
@interface PdxGpuWork : NSObject {
@public
    Buf mosaic, rgb, y, uv, white, bin;
    int w, h;
    NSUInteger room;
    PdxGpuTarget out, spare;    // c43: 4K and its preview take turns
}
@end
@implementation PdxGpuWork
- (BOOL)of:(id<MTLDevice>)gpu width:(int)nw height:(int)nh binned:(BOOL)binned {
    NSUInteger n = static_cast<NSUInteger>(nw) * static_cast<NSUInteger>(nh);
    if (n > room || !mosaic) {
        n = (n + 0xfffffu) & ~static_cast<NSUInteger>(0xfffffu);        // c38: the zoom moves the size with every picture
        room = 0; bin = nil;
        mosaic = [gpu newBufferWithLength:n * sizeof(Storage) options:MTLResourceStorageModePrivate];
        rgb = [gpu newBufferWithLength:n * sizeof(StoredRGB) options:MTLResourceStorageModePrivate];
        y = [gpu newBufferWithLength:n options:MTLResourceStorageModePrivate];
        uv = [gpu newBufferWithLength:n / 2u options:MTLResourceStorageModePrivate];
        white = [gpu newBufferWithLength:sizeof(White) options:MTLResourceStorageModeShared];
        if (!mosaic || !rgb || !y || !uv || !white) {mosaic = nil; return NO;}
        room = n;
    }
    w = nw; h = nh;
    if (binned && (!bin || bin.length < NSUInteger(nw)*nh*sizeof(float))) {
        const NSUInteger bn=(NSUInteger(nw)*nh+0xfffffu)&~NSUInteger(0xfffffu);
        bin = [gpu newBufferWithLength:bn * sizeof(float) options:MTLResourceStorageModePrivate];
    }
    return !binned || bin;
}
- (BOOL)out:(const PdxGpuOut *)o of:(id<MTLDevice>)gpu flip:(uint32_t)f seen:(float)nvw by:(float)nvh {
    if (out.dw != o->width || out.dh != o->height || !out.outY) {
        std::swap(out, spare);
        if (out.dw != o->width || out.dh != o->height || !out.outY) {
            out = PdxGpuTarget(); out.pitch = (o->width + 63u) & ~63u;
            out.outY = [gpu newBufferWithLength:out.pitch * o->height options:MTLResourceStorageModeShared];
            out.outUV = [gpu newBufferWithLength:out.pitch * o->height / 2u options:MTLResourceStorageModeShared];
            out.table = [gpu newBufferWithLength:pdx_fit_count(o->width, o->height) * sizeof(uint32_t) options:MTLResourceStorageModeShared];
            if (!out.outY || !out.outUV || !out.table) {out = PdxGpuTarget(); return NO;}
            out.dw = o->width; out.dh = o->height;
        }
    }
    if (out.sw != static_cast<uint32_t>(w) || out.sh != static_cast<uint32_t>(h) || out.flip != f || out.vw != nvw || out.vh != nvh) {
        out.sw = w; out.sh = h; out.flip = f; out.vw = nvw; out.vh = nvh;
        pdx_fit_table(static_cast<uint32_t *>(out.table.contents), out.sw, out.sh, out.dw, out.dh, f, nvw, nvh);
    }
    return YES;
}
- (BOOL)video:(id<MTLCommandBuffer>)cb with:(Pipes *)ps params:(const Params &)p raw:(Buf)raw grid:(Buf)grid {
    return put(cb, ps, @"vraw", &p, sizeof p, @[raw, white, grid, mosaic], p.w, p.h) &&
           put(cb, ps, @"vnv12", &p, sizeof p, @[mosaic, white, y, uv], p.w / 4, p.h / 2);
}
// source: float samples; nil: raw is packed RAW10
- (BOOL)develop:(id<MTLCommandBuffer>)cb with:(Pipes *)ps params:(const Params &)p raw:(Buf)raw grid:(Buf)grid source:(nullable Buf)source {
    return put(cb, ps, @"correctRaw", &p, sizeof p, @[raw, white, grid, source ?: grid, mosaic], p.w, p.h) &&
           put(cb, ps, @"develop", &p, sizeof p, @[mosaic, white, rgb], p.w, p.h) &&
           put(cb, ps, @"nv12w", &p, sizeof p, @[rgb, y, uv], p.w / 4, p.h / 2);
}
- (BOOL)fit:(id<MTLCommandBuffer>)cb with:(Pipes *)ps {
    const FitArgs f = {static_cast<int>(out.dw), static_cast<int>(out.dh), w, static_cast<int>(out.pitch)};
    return put(cb, ps, @"fit", &f, sizeof f, @[y, uv, out.table, out.outY, out.outUV], (f.dw + 3) / 4, f.dh / 2);
}
@end

static int width_at(int n, int l) {return (n / 2 + (1 << l) - 1) >> l;}
static int blocks(int n) {return (n + 7) / 8;}

@implementation PdxCamGpu {
    id<MTLDevice> _gpu;
    id<MTLCommandQueue> _live, _slow;
    dispatch_queue_t _worker, _compiler;
    Pipes *_isp, *_photoPipes, *_merge;                       // atomic by _lock
    V3Boot _boot;
    BOOL _dead, _bursting, _copied;
    uint64_t _epoch;
    id<MTLCommandQueue> _warmQueue;
    Buf _held;                                  // the picture a photo is being made of
    pthread_mutex_t _lock;                      // everything here
    pthread_mutex_t _drawing;                   // _work and its caches; taken before _lock
    NSMutableArray<Buf> *_slots;
    NSMutableArray<Buf> *_ring;                 // oldest first; the last one is the newest picture
    uint32_t _means[kMost];
    NSUInteger _burst;                          // v36: pictures a photo takes, kBurst or, in the dark, kMost; 0 before the first picture
    size_t _slotBytes;
    PdxGpuPicture _now;
    uint32_t _options;
    uint64_t _generation;
    White _white;
    BOOL _whiteKnown;
    PdxWhiteTrack _track;
    PdxGpuWork *_work;
    uint64_t _done;                             // generation and kind in _work->y
    uint32_t _doneKind;
    PdxRegion _doneRegion;
    Buf _grids[4];
    struct {uint32_t count, fresh, reports; double gpuMs; uint64_t wall, worst, copy; uint32_t spent[300];} _stat[2];      // c43: [1] the 4K output
    uint64_t _uhdAt; uint32_t _uhdKind; PdxRegion _uhdRegion;          // c43: the preview beside a 4K recording is cut from its picture
}
+ (void)prewarmPhoto {
    if(v3Warm.claim()){v3Mark(0);(void)[[self shared] readyFor:v3WarmOptions];}
}
+ (BOOL)setPhotoStyle:(unsigned)index {
    if(index>2)return NO;
    v3Style.store(index,std::memory_order_relaxed);
    return YES;
}
+ (void)setWideCorrection:(BOOL)enabled {v3Ldc.store(enabled,std::memory_order_relaxed);}
+ (instancetype)shared {
    static PdxCamGpu *one; static dispatch_once_t once;
    dispatch_once(&once, ^{one = [[PdxCamGpu alloc] init];});
    return one;
}
- (instancetype)init {
    if (!(self = [super init])) return nil;
    pthread_mutex_init(&_lock, NULL);
    pthread_mutex_init(&_drawing, NULL);
    _slots = [NSMutableArray array]; _ring = [NSMutableArray array];
    _worker = dispatch_queue_create("org.unixnu.cam.hdr", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_UTILITY, 0));
    _compiler = dispatch_queue_create("org.unixnu.cam.msl", dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_UTILITY, 0));
    return self;
}
- (void)_fail:(const char *)what code:(int)code {
    pthread_mutex_lock(&_lock); _dead = YES; pthread_mutex_unlock(&_lock);
    os_log_error(gpu_log(), "c38: %{public}s failed (%d), CPU from here on", what, code);
}
- (nullable Pipes *)_build:(NSString *)text names:(NSArray<NSString *> *)names what:(const char *)what {
    NSError *error = nil;
    MTLCompileOptions *o = [MTLCompileOptions new];
    o.languageVersion = MTLLanguageVersion2_4;
    uint64_t from = now_us();
    id<MTLLibrary> lib = [_gpu newLibraryWithSource:text options:o error:&error];
    if (!lib) {os_log_error(gpu_log(), "c38: %{public}s library: %{public}@", what, error.localizedDescription ?: @"-"); return nil;}
    os_log_error(gpu_log(), "c38: %{public}s library %llu ms", what, (now_us() - from) / 1000u);
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    for (NSString *n in names) {
        from = now_us();
        id<MTLFunction> f = [lib newFunctionWithName:n];
        id<MTLComputePipelineState> s = f ? [_gpu newComputePipelineStateWithFunction:f error:&error] : nil;
        os_log_error(gpu_log(), "c38: %{public}@ %{public}s %llu ms threads=%lu shared=%lu %{public}@", n, s ? "ok" : "FAILED", (now_us() - from) / 1000u,
                     static_cast<unsigned long>(s.maxTotalThreadsPerThreadgroup), static_cast<unsigned long>(s.staticThreadgroupMemoryLength), s ? @"" : error.localizedDescription ?: @"-");
        if (!s || s.maxTotalThreadsPerThreadgroup<64 || s.staticThreadgroupMemoryLength>16384) return nil;
        d[n] = s;
        if([n isEqualToString:@"v3Fit"]||[n isEqualToString:@"v3Warp"]){
            Pipes *stage=[d copy];
            if(![self _warm:stage])return nil;
            pthread_mutex_lock(&_lock);_photoPipes=stage;
            v3Mark(stage[@"v3Warp"]?3:2);
            _boot.publish(stage[@"v3Warp"]?V3Boot::Photo:V3Boot::Basic);
            pthread_mutex_unlock(&_lock);
        }
    }
    return [d copy];
}
- (void)_buildIsp {
    // No device discovery on the loader or sensor thread. A transient early-boot failure
    // permits one new attempt on a later readyFor: call after the back-off.
    _gpu=MTLCreateSystemDefaultDevice();
    _live=[_gpu newCommandQueue]; _slow=[_gpu newCommandQueue]; _warmQueue=[_gpu newCommandQueue];
    if(!_gpu||!_live||!_slow||!_warmQueue){
        pthread_mutex_lock(&_lock);
        _boot.retry(now_us(),500000);
        pthread_mutex_unlock(&_lock);
        return;
    }
    NSString *text = [@(metalShared) stringByAppendingString:@(metalIsp)];
    Pipes *p = [self _build:text names:@[@"correctRaw", @"develop", @"nv12w", @"fit", @"binRaw", @"vraw", @"vnv12"] what:"isp"];
    if(!p){
        pthread_mutex_lock(&_lock);
        _boot.retry(now_us(),2000000);
        pthread_mutex_unlock(&_lock);
        return;
    }
    pthread_mutex_lock(&_lock); _isp = p; v3Mark(1); _boot.publish(V3Boot::Preview); pthread_mutex_unlock(&_lock);
}
- (void)_buildMerge {
    NSString *text = [NSString stringWithFormat:@"%s%s%s%s%s",metalShared,metalIsp,metalMerge,metalCooperative,metalV3];
    Pipes *p = [self _build:text names:@[@"stamp", @"v3Raw", @"v3RGB", @"v3Basic", @"v3Fit",
        @"v3Seed", @"v3Down", @"v3Up", @"v3Finish", @"v3Pack", @"v3Warp",
        @"sharpness", @"pickRef", @"grayBase", @"gaussian", @"align8", @"mergeCooperative",
        @"v3Back", @"v3SR", @"v3Guide"] what:"photo"];
    if (p && ![self _warm:p]) p=nil;
    pthread_mutex_lock(&_lock); _merge = p; if(p)v3Mark(4); _boot.done(p!=nil); pthread_mutex_unlock(&_lock);
    os_log_error(gpu_log(), "c38: merge ready=%d mem=%u MB", p != nil, footprint_mb());
}
- (BOOL)readyFor:(uint32_t)options {
    if (pdx_isp_mode(options) == PDX_ISP_CPU) return NO;
    pthread_mutex_lock(&_lock);
    if(_boot.request(now_us(),_dead)){
        dispatch_async(_compiler, ^{
            @autoreleasepool {[self _buildIsp];}
            pthread_mutex_lock(&self->_lock);
            const BOOL build=self->_isp && !self->_dead;
            pthread_mutex_unlock(&self->_lock);
            if(build) @autoreleasepool {[self _buildMerge];}
        });
    }
    const BOOL ready = !_dead && _isp;
    pthread_mutex_unlock(&_lock);
    return ready;
}
- (BOOL)takePhoto:(const PdxGpuOut *)target hdr:(BOOL)hdr zoom:(float)zoom {
    PdxGpuOut o=*target;
    o.deadline=now_us()+1000*kCompileWait;
    const uint64_t from=now_us();
    const BOOL merged=hdr && [self mergeInto:&o zoom:zoom];
    const BOOL ok=merged || [self still:&o];
    uint32_t t[5];for(int i=0;i<5;i++)t[i]=v3Marks[i].load(std::memory_order_relaxed);
    os_log_error(gpu_log(),"isp3: take %{public}s hdr=%d zoom=%d%% wall=%llu ms mem=%u MiB warm ctor@%u isp@%u basic@%u photo@%u hdr@%u now@%llu ms",
                 merged?"merged":ok?"single":"refused",hdr,int(100*zoom),(now_us()-from)/1000u,footprint_mb(),t[0],t[1],t[2],t[3],t[4],now_us()/1000u);
    return ok;
}
+ (BOOL)taking {return v36Taking.load(std::memory_order_relaxed);}
- (uint64_t)streamEpoch {
    pthread_mutex_lock(&_lock);const uint64_t value=_epoch;pthread_mutex_unlock(&_lock);
    return value;
}
- (nullable Buf)slotOf:(size_t)bytes options:(uint32_t)options {
    Buf free = nil;
    pthread_mutex_lock(&_lock);
    if (_slotBytes != bytes) {++_epoch;if(_bursting)_copied=YES;[_slots removeAllObjects]; [_ring removeAllObjects]; _slotBytes = bytes;}
    // Until the copy retires keep the snapshot frozen. Afterwards retain one moving preview frame.
    const NSUInteger keep = !_copied && pdx_isp_hdr(options) ? std::max(kBurst,_burst) : 1u;
    if (!_bursting||_copied) while (_ring.count > keep) [_ring removeObjectAtIndex:0];
    for (Buf b in _slots) if (b != _held && [_ring indexOfObjectIdenticalTo:b] == NSNotFound) {free = b; break;}
    if (!free && !_dead && (!_copied||v3Room(bytes)) && _slots.count < (keep == 1u ? (_held ? 4u : 3u) : kSlots)) {
        free = [_gpu newBufferWithLength:bytes options:MTLResourceStorageModeShared];
        if (free) [_slots addObject:free];
    }
    pthread_mutex_unlock(&_lock);
    return free;
}
- (void)picture:(const PdxGpuPicture *)p in:(Buf)slot options:(uint32_t)options {
    const Lens *lens = lens_of(p->lens);
    Params q = config(*lens, static_cast<int>(p->width), static_cast<int>(p->height), static_cast<int>(p->stride));
    q.black = static_cast<float>(p->black);
    White w; memset(&w, 0, sizeof w);
    if (validParams(q)) measure(static_cast<const uchar *>(slot.contents), q, &w, nullptr, {0, 0});
    pthread_mutex_lock(&_lock);
    if(_whiteKnown && (_now.lens!=p->lens||_now.width!=p->width||_now.height!=p->height||_now.stride!=p->stride)){
        ++_epoch;if(_bursting)_copied=YES;
        [_ring removeAllObjects];memset(_means,0,sizeof _means);_whiteKnown=NO;
    }
    if (_now.lens != p->lens || !_whiteKnown) {usual_white(p->lens, &_white); pdx_white_begin(&_track, _white.r, _white.b); _white.sigmaDark = _white.sigmaMid = 0;}
    // measure() says 1/1 when it found no neutral: then the CPU converter's, or the last good one.
    pdx_white_next(&_track, w.r, w.b, p->white, p->whiteValid, p->whiteFresh);
    if (_track.from == PDX_WHITE_NONE) {            // c38: too dark for both
        float r, b;
        pdx_white_guess(p->lens, p->dark, p->darkCells, &r, &b);
        const float a = _track.age <= kWhiteStart ? 1.f : .12f;
        _track.r += a * (r - _track.r); _track.b += a * (b - _track.b);
    }
    _white.r = _track.r; _white.b = _track.b;
    const float c = _white.sigmaDark > 0 ? .12f : 1.f;
    _white.black = _white.sigmaDark > 0 ? _white.black + c * (w.black - _white.black) : w.black;
    _white.sigmaDark += c * (w.sigmaDark - _white.sigmaDark);
    _white.sigmaMid = _white.sigmaMid > 0 ? _white.sigmaMid + c * (w.sigmaMid - _white.sigmaMid) : w.sigmaMid;
    _whiteKnown = YES;
    if (!_bursting) _burst = p->modern ? std::max<NSUInteger>(kBurst,v36Frames(unsigned(_burst),_white.sigmaDark)) : kBurst;
    const NSUInteger keep = !_copied && pdx_isp_hdr(options) ? _burst : 1u;
    if (_bursting && !_copied && _ring.count == _burst + 1u) [_ring removeLastObject];
    [_ring addObject:slot];
    if (!_bursting||_copied) while (_ring.count > keep) [_ring removeObjectAtIndex:0];
    memmove(_means, _means + 1, sizeof _means - sizeof *_means);    // of the last pictures, whatever the ring holds
    _means[kMost - 1u] = p->mean;
    _now = *p; _options = options; ++_generation;
    pthread_mutex_unlock(&_lock);
}
- (nullable Buf)_grid:(uint32_t)route {
    const Lens *l = lens_of(route);
    pthread_mutex_lock(&_lock);                 // the live path and a merge both ask
    if (!_grids[route & 3u]) _grids[route & 3u] = [_gpu newBufferWithBytes:l->grid length:sizeof l->grid options:MTLResourceStorageModeShared];
    Buf g = _grids[route & 3u];
    pthread_mutex_unlock(&_lock);
    return g;
}
// c38: the noise that finishPixel (Quad.metal) sees is that of this very picture. No sigma yet: the default of config() stays.
static void pdx_noise(Params *p, const White &w, float k) {
    if (w.sigmaDark > 0) p->readVar = w.sigmaDark * w.sigmaDark * k * k;
}
static Params params_for(const PdxGpuPicture &n, const PdxGpuOut *o, BOOL p3, BOOL binned, const PdxRegion &r) {
    Params p = config(*lens_of(n.lens), static_cast<int>(n.width), static_cast<int>(n.height), static_cast<int>(n.stride));
    p.black = static_cast<float>(n.black);
    p.exposure = v36Exposure(n.boost, n.recover);
    p.full = o->full; p.p3 = p3;
    if (!o->bt709) {p.kr = .299f; p.kb = .114f;}
    const int half = binned ? 1 : 0;
    p.fw = p.w >> half; p.fh = p.h >> half;
    p.ox = static_cast<int>(r.x) >> half; p.oy = static_cast<int>(r.y) >> half;
    p.w = static_cast<int>(r.w) >> half; p.h = static_cast<int>(r.h) >> half;
    p.ys = p.uvs = p.w; p.src = half;
    return p;
}
- (BOOL)render:(const PdxGpuOut *)o zoom:(float)zoom {
    @autoreleasepool {
        pthread_mutex_lock(&_drawing);
        pthread_mutex_lock(&_lock);
        const PdxGpuPicture n = _now; const uint32_t options = _options; const uint64_t gen = _generation;
        White w = _white; const uint32_t whiteFrom = _track.from; Pipes *ps = _dead ? nil : _isp; Buf raw = _ring.lastObject;
        pthread_mutex_unlock(&_lock);
        const uint64_t from = now_us();
        const uint32_t mode = pdx_isp_mode(options);
        PdxRegion r = pdx_region(n.width, n.height, zoom);
        const BOOL uhd = o->width >= 3840u, video = mode != PDX_ISP_FULL;
        const uint32_t base = 1u | (o->full ? 2u : 0u) | (o->bt709 ? 4u : 0u) | mode << 3;
        BOOL quick = NO, reuse = NO;
        if (video && uhd) {r = pdx_region_rows(r, o->width, o->height); quick = YES;}
        else if (video && from - _uhdAt < 500000u && _uhdKind == (base | 512u)) {
            const PdxRegion v = pdx_region_rows(r, 3840u, 2160u);
            quick = !memcmp(&v, &_uhdRegion, sizeof v) && (uint64_t)o->width * 9u + 64u >= (uint64_t)o->height * 16u;
            if (quick) {r = v; reuse = _doneKind == (base | 512u) && !memcmp(&_doneRegion, &r, sizeof r) && _done && gen >= _done && gen - _done <= 1u;}
        }
        const BOOL binned = !quick && !uhd && n.width > 2112u && r.w > kFineWidth && mode != PDX_ISP_FULL;
        const float seen = binned ? .5f : 1.f;
        const uint32_t kind = base | (binned ? 256u : 0u) | (quick ? 512u : 0u);
        BOOL ok = NO; int rc = 0; double gpu = 0; uint64_t copied = 0, made_at = _done;
        if (ps && raw) {
            Params p = params_for(n, o, mode == PDX_ISP_P3, binned, r);
            pdx_noise(&p, w, binned ? .625f : 1.f);
            Buf grid = [self _grid:n.lens];
            if (!_work) _work = [PdxGpuWork new];
            if (validParams(p) && grid && [_work of:_gpu width:p.w height:p.h binned:binned] && [_work out:o of:_gpu flip:n.flip seen:r.vw * seen by:r.vh * seen]) {
                id<MTLCommandBuffer> cb = [_live commandBuffer];
                BOOL made = YES;
                if (!reuse && (_done != gen || _doneKind != kind || memcmp(&_doneRegion, &r, sizeof r))) {
                    _done = 0; made_at = gen;
                    if (binned) {w.sigmaDark *= .625f; w.sigmaMid *= .625f; made = put(cb, ps, @"binRaw", &p, sizeof p, @[raw, _work->bin], p.w, p.h);}
                    memcpy(_work->white.contents, &w, sizeof w);
                    made = made && (quick ? [_work video:cb with:ps params:p raw:raw grid:grid] : [_work develop:cb with:ps params:p raw:raw grid:grid source:binned ? _work->bin : nil]);
                    ++_stat[uhd].fresh;
                }
                made = made && [_work fit:cb with:ps];
                rc = made ? finish(cb, kLiveWait, &gpu) : 3;
                if (!rc && gpu > 450.0) rc = 5;          // so long only when the GPU was reset under it
                ok = rc == 0;
                if (ok) {
                    copied = now_us(); copy_out(o, _work->out.outY, _work->out.outUV, _work->out.pitch); copied = now_us() - copied;
                    _done = made_at; _doneKind = kind; _doneRegion = r;
                    if (uhd && quick) {_uhdAt = now_us(); _uhdKind = kind; _uhdRegion = r;}
                }
            } else rc = 4;
        }
        if (ok) {
            const uint64_t spent = now_us() - from;
            auto &c = _stat[uhd];
            if (c.count < 300u) c.spent[c.count] = static_cast<uint32_t>(spent);
            ++c.count; c.wall += spent; c.gpuMs += gpu; c.copy += copied; if (spent > c.worst) c.worst = spent;
            if (c.count >= (c.reports < 3u ? 10u : 300u)) {
                const uint32_t kept = std::min(c.count, 300u), at = kept * 95u / 100u;
                std::nth_element(c.spent, c.spent + at, c.spent + kept);
                os_log_error(gpu_log(), "c43: live lens=%u %dx%d->%ux%u zoom=%d%% mode=%u quick=%d reuse=%d n=%u fresh=%u wall=%llu p95=%u max=%llu gpu=%llu copy=%llu us sigma=%d/%d black=%d (x100) wb=%d/%d from=%u mem=%u MB",
                             n.lens, _work->w, _work->h, o->width, o->height, static_cast<int>(zoom * 100), mode, quick, reuse, c.count, c.fresh, c.wall / c.count, c.spent[at], c.worst,
                             static_cast<uint64_t>(c.gpuMs * 1000.0 / c.count), c.copy / c.count, static_cast<int>(w.sigmaDark * 100), static_cast<int>(w.sigmaMid * 100), static_cast<int>(w.black * 100),
                             static_cast<int>(w.r * 100), static_cast<int>(w.b * 100), whiteFrom, footprint_mb());
                const uint32_t reports = c.reports + 1u;
                memset(&c, 0, sizeof c); c.reports = reports;
            }
        } else if (rc) {
            _work = nil;                        // no answer: these belong to the GPU now
            [self _fail:"live" code:rc];
        }
        pthread_mutex_unlock(&_drawing);
        return ok;
    }
}

// Use the earliest warmed striped pipeline, even when the HDR compiler is still running.
- (BOOL)still:(const PdxGpuOut *)o {
    @autoreleasepool {
        pthread_mutex_lock(&_lock);
        const uint64_t epoch=o->epoch,until=o->deadline;
        while(!_dead && epoch==_epoch && _boot.waitPhoto(now_us(),until)){
            pthread_mutex_unlock(&_lock);usleep(20000);pthread_mutex_lock(&_lock);
        }
        const PdxGpuPicture n=_now;const White w=_white;const uint32_t options=_options;
        Pipes *ps=(_dead||_held||_bursting||epoch!=_epoch||n.lens!=o->route)?nil:_photoPipes;
        Buf raw=_ring.lastObject;
        if(ps&&raw)_held=raw;
        pthread_mutex_unlock(&_lock);
        if(!ps||!raw)return NO;
        const PdxRegion r=pdx_region(n.width,n.height,1.f);
        Params p=params_for(n,o,pdx_isp_mode(options)==PDX_ISP_P3,NO,r);
        BOOL ok=[self _photo:p frame:n white:w raw:&raw fused:NO sr:nil photo:ps into:o];
        pthread_mutex_lock(&_lock);_held=nil;ok=ok&&epoch==_epoch;pthread_mutex_unlock(&_lock);
        return ok;
    }
}

// Commits cb with a stamp behind the dispatch that wrote `after`. 5: completed, but the GPU was reset on the way (Metal does not say so).
static int step(id<MTLCommandBuffer> cb, Pipes *ps, Params p, Buf after, Buf mark, int *serial, uint64_t wait, double *gpu) {
    p.mark = ++*serial;
    if (!put(cb, ps, @"stamp", &p, sizeof p, @[after, mark], 1, 1)) return 3;
    const int rc = finish(cb, wait, gpu);
    return rc ? rc : *static_cast<volatile const int *>(mark.contents) == p.mark ? 0 : 5;
}
#include "V36Photo.h"
#include "V3Photo.inc"
// The driver compiles a kernel again for its group size at the first dispatch (1 to 2 s each). Have that done here and not in the first photo.
- (BOOL)_warm:(Pipes *)ps {
    pthread_mutex_lock(&_lock); const PdxGpuPicture n = _now; pthread_mutex_unlock(&_lock);
    const Lens *l = lens_of(n.width ? n.lens : 2u);
    Params p = n.width ? config(*l, static_cast<int>(n.width), static_cast<int>(n.height), static_cast<int>(n.stride)) : config(*l, 4000, 3000, 5008);
    p.count = 0; p.rows = 0;                    // every kernel returns before it touches a picture
    Buf none = [_gpu newBufferWithLength:4096 options:MTLResourceStorageModeShared], mark = [_gpu newBufferWithLength:4 options:MTLResourceStorageModeShared];
    if (!none || !mark) return NO;
    memset(none.contents, 0, 4096);
    int serial = 0;
    pthread_mutex_lock(&_lock);Pipes *already=_photoPipes;pthread_mutex_unlock(&_lock);
    for (NSString *name in ps) @autoreleasepool {
        if(already[name]==ps[name])continue;
        if ([name hasPrefix:@"v3"]) {
            const NSUInteger count=[name isEqualToString:@"v3SR"]?8:
                [name isEqualToString:@"v3Back"]||[name isEqualToString:@"v3Fit"]?5:
                [name isEqualToString:@"v3Raw"]?5:
                [name isEqualToString:@"v3Guide"]||[name isEqualToString:@"v3Seed"]||[name isEqualToString:@"v3Up"]?2:
                [name isEqualToString:@"v3Basic"]||[name isEqualToString:@"v3RGB"]||[name isEqualToString:@"v3Warp"]||[name isEqualToString:@"v3Pack"]?3:4;
            NSMutableArray *buffers=[NSMutableArray array];
            for(NSUInteger i=0;i<count;++i)[buffers addObject:none];
            id<MTLCommandBuffer> warm=[_warmQueue commandBuffer];
            if(!put(warm,ps,name,&p,sizeof p,buffers,1,1)||step(warm,ps,p,none,mark,&serial,kWarmWait,nullptr))return NO;
            continue;
        }
        if ([name isEqualToString:@"stamp"]) continue;
        const uint64_t from = now_us();
        const BOOL two = [name isEqualToString:@"sharpness"] || [name isEqualToString:@"pickRef"] || [name isEqualToString:@"grayBase"] || [name isEqualToString:@"gaussian"];
        id<MTLCommandBuffer> cb = [_warmQueue commandBuffer];
        const int rc = put(cb, ps, name, &p, sizeof p, two ? @[none, none] : @[none, none, none, none], 1, 1) ? step(cb, ps, p, none, mark, &serial, kWarmWait, nullptr) : 3;
        os_log_error(gpu_log(), "c38: warm %{public}@ rc=%d %llu ms", name, rc, (now_us() - from) / 1000u);
        if (rc) {os_log_error(gpu_log(), "c38: no merge after warm-up (%d)", rc); return NO;}        // the live path has not lost anything
    }
    return YES;
}
// Each step its own command buffer, so the screen's work gets in between and no dispatch comes near the kernel's hang check.
- (BOOL)_merge:(NSMutableArray<Buf> *)frames picture:(const PdxGpuPicture &)n white:(White)w
          with:(Pipes *)ps p3:(BOOL)p3 zoom:(float)zoom epoch:(uint64_t)epoch into:(const PdxGpuOut *)o {
    const uint64_t from=now_us(),deadline=from+kMergeLimit*1000;
    double gpu=0,longest=0;
    int serial=0;
    const PdxRegion r=pdx_region(n.width,n.height,1.f);
    Params p=params_for(n,o,p3,NO,r);
    p.count=int(frames.count);
    // v36: the merge tells noise from movement by this model, and it had been that of a clean picture at any gain.
    if(n.modern)v36BurstNoise(p,w);
    if(!validParams(p)||p.count<int(kBurst)||!v3ValidOutput(o))return NO;
    const NSUInteger bytes=NSUInteger(p.stride)*p.h,pixels=NSUInteger(p.w)*p.h;
    for(Buf b in frames)if(b.length!=bytes)return NO;
    const bool sr=v3Zoom(n.lens,zoom);
    auto plan=v3Budget(p.w,p.h,p.stride,p.count,sr,o->width,o->height);
    // v36: the two extra pictures of a dark scene are dropped again where the process has no room for them.
    while(frames.count>kBurst&&!v36Fits(uint64_t(footprint_mb())*1048576,plan,p.count)){
        [frames removeObjectAtIndex:0];p.count=int(frames.count);
        plan=v3Budget(p.w,p.h,p.stride,p.count,sr,o->width,o->height);
    }
    if(plan.peak>=kV3PeakMB*1048576||!v3Need("copy",plan.copy))return NO;
    auto alloc=[&](NSUInteger size){return [_gpu newBufferWithLength:size options:MTLResourceStorageModePrivate];};
    auto valid=[&](){
        pthread_mutex_lock(&_lock);
        bool ok=epoch==_epoch&&!_dead;
        pthread_mutex_unlock(&_lock);
        return ok;
    };
    Buf stack=alloc(bytes*p.count);
    Buf mark=[_gpu newBufferWithLength:4 options:MTLResourceStorageModeShared];
    if(!stack||!mark)return NO;
    *static_cast<int *>(mark.contents)=0;
    NSMutableDictionary<NSString *,NSNumber *> *times=[NSMutableDictionary new];
    auto execute=[&](NSString *name,NSArray<Buf> *args,int width,int height){
        if(!valid())return false;
        const double before=gpu;
        int rc=v3Run(_slow,ps,name,p,args,width,height,mark,serial,gpu,longest,deadline);
        times[name]=@(times[name].doubleValue+gpu-before);
        if(rc==6)os_log_error(gpu_log(),"isp3: shot deadline at %{public}@",name);
        else if(rc)[self _fail:"merge dispatch" code:rc];
        return !rc;
    };
    // No command, encoder, argument array or block-held snapshot may pin a second
    // stack once the CPU starts allocating the alignment pyramid.
    @autoreleasepool {
        id<MTLCommandBuffer> cb=[_slow commandBuffer];
        id<MTLBlitCommandEncoder> copy=[cb blitCommandEncoder];
        if(!copy)return NO;
        for(NSUInteger i=0;i<frames.count;i++)
            [copy copyFromBuffer:frames[i] sourceOffset:0 toBuffer:stack destinationOffset:i*bytes size:bytes];
        [copy endEncoding];
        int rc=step(cb,ps,p,stack,mark,&serial,kBurstWait,&gpu);
        if(rc){[self _fail:"raw copy" code:rc];return NO;}
        pthread_mutex_lock(&_lock);
        if(epoch!=_epoch){pthread_mutex_unlock(&_lock);return NO;}
        _copied=YES;
        if(_ring.count>1)[_ring removeObjectsInRange:NSMakeRange(0,_ring.count-1)];
        for(Buf b in frames)if(b!=_ring.lastObject)[_slots removeObjectIdenticalTo:b];
        [frames removeAllObjects];
        pthread_mutex_unlock(&_lock);
    }
    const uint32_t copyMB=footprint_mb();
    if(!v3Need("alignment",plan.alignment-plan.stack))return NO;
    Buf ref=alloc(4),offsets=nil,gray=nil;
    if(!ref)return NO;
    @autoreleasepool {
        Buf scores=alloc(64u*p.count*4u);
        if(!scores||!execute(@"sharpness",@[stack,scores],p.count,64)||
           !execute(@"pickRef",@[scores,ref],1,1))return NO;
    }
    uint32_t high=copyMB;
    @autoreleasepool {
        Buf levels[4]={};
        for(int i=0;i<4;++i) @autoreleasepool {
            const int width=width_at(p.w,i),height=width_at(p.h,i)*p.count;
            p.level=i;
            levels[i]=alloc(NSUInteger(width)*height*4);
            if(!levels[i]||!execute(i?@"gaussian":@"grayBase",@[i?levels[i-1]:stack,levels[i]],width,height))return NO;
        }
        for(int i=3;i>=0;--i) @autoreleasepool {
            int bw=blocks(width_at(p.w,i)),bh=blocks(width_at(p.h,i))*p.count;
            p.level=i;
            Buf next=alloc(NSUInteger(bw)*bh*sizeof(Flow));
            if(!next||!execute(@"align8",@[levels[i],ref,offsets?:ref,next],bw,bh))return NO;
            high=std::max(high,footprint_mb());
            offsets=next;
            if(sr&&!i)gray=levels[i];
            levels[i]=nil;
        }
    }
    Buf scatter=nil,fused=nil,guide=nil;
    if(sr){
        @autoreleasepool {
            const int bw=blocks(p.w/2),bh=blocks(p.h/2);
            Buf gate=alloc(NSUInteger(bw)*bh*p.count*4);
            const V3Window window=v3Window(p.w,p.h,zoom);
            Buf roi=[_gpu newBufferWithBytes:&window length:sizeof window options:MTLResourceStorageModeShared];
            if(!gate||!roi)return NO;
            float mesh[884];v3Calibrate(p,n.lens,w,mesh);
            if(n.modern){v36BurstNoise(p,w);p.hdr=3;}
            @autoreleasepool {
                if(!execute(@"v3Back",@[gray,ref,offsets,gate,roi],bw,bh*p.count))return NO;
            }
            gray=nil;
            if(!v3Need("scatter",v3Page(pixels*6)))return NO;
            scatter=alloc(pixels*6);
            Buf grid=[_gpu newBufferWithBytes:mesh length:sizeof mesh options:MTLResourceStorageModeShared];
            Buf white=[_gpu newBufferWithBytes:&w length:sizeof w options:MTLResourceStorageModeShared];
            if(!scatter||!grid||!white||!execute(@"v3SR",@[stack,ref,offsets,gate,grid,white,scatter,roi],p.w,p.h))return NO;
            os_log_error(gpu_log(),"isp3: zoom=%d%% sensor inset=%d,%d",int(100*zoom),window.left,window.top);
        }
    }else @autoreleasepool {
        if(!v3Need("fused",v3Page(pixels*4)))return NO;
        fused=[_gpu newBufferWithLength:pixels*4 options:MTLResourceStorageModeShared];
        if(!fused)return NO;
        for(p.level=0;p.level<4;++p.level)
            if(!execute(@"mergeCooperative",@[stack,ref,offsets,fused],4*blocks(p.w/2+4),blocks(p.h/2+4)))return NO;
    }
    offsets=nil;stack=nil;ref=nil;
    if(sr) @autoreleasepool {
        if(!v3Need("guide",v3Page(pixels*6)))return NO;
        guide=alloc(pixels*6);
        if(!guide||!execute(@"v3Guide",@[scatter,guide],p.w,p.h))return NO;
        scatter=nil;
    }
    p.level=0;p.hdr=1;p.src=1;
    if(n.modern)os_log_error(gpu_log(),"v36: burst noise read=%d shot=%d (x1000) exposure=%d%%",int(p.readVar*1000),int(p.shot*1000),int(p.exposure*100));
    if(fused){
        White m;measure(nullptr,p,&m,static_cast<const float *>(fused.contents),{0,0});
        w.black=64.f;w.sigmaDark=m.sigmaDark;w.sigmaMid=m.sigmaMid;
        if(n.modern)v36Merged(w);
    }
    if(!valid())return NO;
    os_log_error(gpu_log(),"isp3: burst n=%d sr=%d pieces=%d gpu=%d longest=%d ms copy=%u align=%u developedFrom=%u MiB",
                 p.count,sr,serial,int(gpu),int(longest),copyMB,high,footprint_mb());
    os_log_error(gpu_log(),"isp3: burst ms %{public}@",v3Times(times));
    // sampleDN reads fused only for hdr=1. The unused raw slot aliases it.
    return [self _photo:p frame:n white:w raw:&fused fused:fused!=nil sr:guide photo:ps into:o];
}
- (bool)_moved:(uint32_t *)low high:(uint32_t *)high {
    *low = UINT32_MAX; *high = 0;
    for (NSUInteger i = kMost - std::max(kBurst,_burst); i < kMost; i++) {const uint32_t m = _means[i]; *low = std::min(*low, m); *high = std::max(*high, m);}
    return *high > *low + *low / 8u + 4u;
}
- (bool)_moved {uint32_t low, high; return [self _moved:&low high:&high];}
- (BOOL)mergeInto:(const PdxGpuOut *)out zoom:(float)zoom {
    pthread_mutex_lock(&_lock);
    const uint64_t begun=now_us(),epoch=out->epoch;
    v36Taking.store(true,std::memory_order_relaxed);        // until the six pictures are chosen
    while (epoch==_epoch && pdx_isp_hdr(_options) && !_dead && !_held && !_bursting &&
           (_boot.waitMerge(now_us(),out->deadline) ||
            (_merge && _ring.count<std::max(kBurst,_burst) && now_us()-begun<400000u) ||
            (_merge && _now.recover>0 && (_now.moving || [self _moved]) && now_us()-begun<900000u))) {
        pthread_mutex_unlock(&_lock); usleep(20000); pthread_mutex_lock(&_lock);
    }
    if (now_us() - begun > 20000u) os_log_error(gpu_log(), "c38: waited %llu ms for the merge kernels, there=%d", (now_us() - begun) / 1000u, _merge != nil);
    v36Taking.store(false,std::memory_order_relaxed);
    uint32_t low = 0, high = 0;
    const bool moved = [self _moved:&low high:&high];
    const char *why = epoch!=_epoch || out->route!=_now.lens ? "new stream" : !pdx_isp_hdr(_options) ? "off" : _dead || !_isp || !_merge ? "not compiled" : (_bursting || _held) ? "busy" : _ring.count != std::max(kBurst,_burst) ? "too few pictures" :
                      moved ? "exposure moved" : nullptr;
    NSMutableArray<Buf> *frames = why ? nil : [_ring mutableCopy];
    const PdxGpuPicture n = _now; const White w = _white; Pipes *ps = _merge;
    const BOOL p3 = pdx_isp_mode(_options) == PDX_ISP_P3;
    if (!why) _bursting = YES;
    pthread_mutex_unlock(&_lock);
    if (why) {
        if (strcmp(why, "off")) os_log_error(gpu_log(), "c38: no merge: %{public}s, mean %u..%u", why, low, high);
        return NO;
    }
    // Every wait inside has its own limit, so this comes back; out stays locked by the caller until then.
    __block BOOL ok = NO;
    const PdxGpuOut o = *out;
    dispatch_sync(_worker, ^{@autoreleasepool {ok = [self _merge:frames picture:n white:w with:ps p3:p3 zoom:zoom epoch:epoch into:&o];}});
    pthread_mutex_lock(&_lock);
    _bursting=NO;_copied=NO;ok=ok&&epoch==_epoch;
    if (epoch==_epoch && _ring.count > 1u) [_ring removeObjectsInRange:NSMakeRange(0, _ring.count - 1u)];   // the others are old by now; six new ones take 0.2 s
    if (_dead) {[_slots removeAllObjects]; [_ring removeAllObjects];}
    pthread_mutex_unlock(&_lock);
    return ok;
}
- (void)reset {
    pthread_mutex_lock(&_drawing);
    pthread_mutex_lock(&_lock);
    [_slots removeAllObjects]; [_ring removeAllObjects];       // a merge keeps its own references
    ++_epoch; if(_bursting)_copied=YES; _slotBytes = 0; _whiteKnown = NO; memset(_means, 0, sizeof _means); memset(&_now, 0, sizeof _now);
    pthread_mutex_unlock(&_lock);
    _work = nil; _done = 0;
    pthread_mutex_unlock(&_drawing);
}
@end
