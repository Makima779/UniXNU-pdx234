// Standalone 24A446 alternative. 0 off, 1 measure, 2 input repair.
#ifndef PDX_MIC_TAIL
#define PDX_MIC_TAIL 0
#endif
#if PDX_MIC_TAIL == 1 || PDX_MIC_TAIL == 2
#import <AudioToolbox/AudioToolbox.h>
#import <CoreMedia/CoreMedia.h>
#import <objc/runtime.h>
#import <mach/mach_time.h>
#import <ptrauth.h>
#import <dlfcn.h>
#include <atomic>
#include <pthread.h>
#include "InputChain.h"
#include "Continuity.h"
#import <objc/message.h>
#import <dispatch/dispatch.h>
namespace micchain {
constexpr bool fix=PDX_MIC_TAIL==2;
using NodeMethod=BOOL(*)(id,SEL,id __autoreleasing*);
static NodeMethod start0,stop0;
static double (*latency0)(id,SEL);
static Class cls;
static uintptr_t baseStart;
static decltype(&AudioUnitGetProperty) readAU;
static decltype(&AudioUnitSetProperty) setAU;
static decltype(&AudioUnitAddRenderNotify) addAU;
static decltype(&AudioUnitRemoveRenderNotify) removeAU;
struct Session {
    Continuity line;
    __unsafe_unretained dispatch_queue_t rtq=nullptr;
    dispatch_source_t timer=nullptr;
    void (^flush)(uint64_t)=nullptr;
    State stream;
    Stats st;
    AURenderCallbackStruct orig{};
    AudioUnit au=nullptr;
    CMClockRef clock=nullptr;
    std::atomic<bool> active{false};
    std::atomic_flag busy=ATOMIC_FLAG_INIT;
    std::atomic<unsigned> outside{0},overlap{0};
    bool allow=false,notify=false;
    uint64_t pre=0,post=0,ordered=0,postError=0,miss=0,early=0;
};
static Session pool[128]; // no reuse while any retired refCon might be seen
static std::atomic<unsigned> allocated{0};
struct Startup {void* node;Session *s;bool attempted;};
static thread_local Startup *phase;
struct Observation {Session *s;uint64_t tick;uint32_t n;unsigned order;};
static thread_local Observation *trace;
static OSStatus observe(void* ctx,AudioUnitRenderActionFlags* flags,const AudioTimeStamp* ts,
                        UInt32 bus,UInt32 n,AudioBufferList*){
    auto &s=*static_cast<Session*>(ctx);
    if(!trace||trace->s!=&s||!flags||!ts||bus!=1||trace->tick!=ts->mHostTime||n!=trace->n){
        ++s.outside;return noErr;
    }
    if(*flags&kAudioUnitRenderAction_PreRender){
        ++s.pre;trace->order=trace->order==0?1:3;
    }
    if(*flags&kAudioUnitRenderAction_PostRender){
        ++s.post;
        if(*flags&kAudioUnitRenderAction_PostRenderError)++s.postError;
        trace->order=trace->order==1?2:3;
    }
    return noErr;
}
static bool mono(void* node){
    auto fd=get<CMAudioFormatDescriptionRef>(node,0x128);
    auto a=fd?CMAudioFormatDescriptionGetStreamBasicDescription(fd):nullptr;
    return a&&a->mSampleRate==fs&&a->mChannelsPerFrame==1&&a->mFormatID==kAudioFormatLinearPCM;
}
static void drained(void* ptr){static_cast<Session*>(ptr)->line.drained();}
static OSStatus input(void *ctx,AudioUnitRenderActionFlags* flags,const AudioTimeStamp* ts,
                      UInt32 bus,UInt32 n,AudioBufferList* inputData){
    auto &s=*static_cast<Session*>(ctx);
    void* p=s.orig.inputProcRefCon;
    auto original=[&](){return s.orig.inputProc(p,flags,ts,bus,n,inputData);};
    if(!s.active.load())return original();
    if(s.busy.test_and_set()){++s.overlap;return original();}
    if(!s.active.load()){s.busy.clear();return original();}
    int64_t boundary=fix?s.line.enter():0;
    if(boundary<0){s.busy.clear();return noErr;}
    if(!get<uint8_t>(p,0x1c0))++s.early;
    auto invoke=[&](){
        if(fix)return original();
        Observation ob{&s,ts?ts->mHostTime:0,n,0};
        auto saved=trace;trace=&ob;
        auto rc=original();trace=saved;
        if(ob.order==2)++s.ordered;else ++s.miss;
        return rc;
    };
    auto map=[&](uint64_t tick)->int64_t{
        auto t=CMSyncConvertTime(CMClockMakeHostTimeFromSystemUnits(tick),
                                 CMClockGetHostTimeClock(),s.clock);
        if(!CMTIME_IS_NUMERIC(t)||t.epoch||t.timescale<=0)return -1;
        t=CMTimeConvertScale(t,fs,kCMTimeRoundingMethod_Default);
        return CMTIME_IS_NUMERIC(t)&&t.timescale==fs?t.value:-1;
    };
    Packet a{};
    void* head=nullptr;
    if(ts && bus==1 && !inputData && get<AudioUnit>(p,0x138)==s.au &&
       get<CMClockRef>(p,0x118)==s.clock && mono(p) &&
       (!fix||get<uint8_t>(p,0x288)==1)){
        a={ts->mHostTime,mach_absolute_time(),ts->mSampleTime,n,ts->mFlags};
        auto q=get<CMSimpleQueueRef>(p,0x150);
        if(q)head=const_cast<void*>(CMSimpleQueueGetHead(q));
    }
    auto before=s.st.commits;
    OSStatus result=run(s.stream,s.st,fix,s.allow,p,head,a,map,invoke,s.line.fault.load()?0:boundary);
    if(fix){
        s.line.leave(boundary,s.stream.end,before!=s.st.commits,result==0);
        dispatch_async_f(s.rtq,&s,drained);
    }
    s.busy.clear();
    return result;
}
static bool readCallback(AudioUnit au,AURenderCallbackStruct& cb){
    UInt32 bytes=sizeof cb;
    return !readAU(au,kAudioOutputUnitProperty_SetInputCallback,kAudioUnitScope_Global,
                   0,&cb,&bytes)&&bytes==sizeof cb;
}
static OSStatus setCallback(AudioUnit au,const AURenderCallbackStruct& cb){
    return setAU(au,kAudioOutputUnitProperty_SetInputCallback,kAudioUnitScope_Global,0,&cb,sizeof cb);
}
static void arm(Startup& phase0){
    phase0.attempted=true;
    void* p=phase0.node;
    auto u=get<AudioUnit>(p,0x138);
    auto clock=get<CMClockRef>(p,0x118);
    if(!u||get<uint8_t>(p,0x1c0)||!clock||CFGetTypeID(clock)!=CMClockGetTypeID()||
       !mono(p)||!get<CMSimpleQueueRef>(p,0x150))return;
    AURenderCallbackStruct cb{};
    if(!readCallback(u,cb)||!cb.inputProc||cb.inputProcRefCon!=p)return;
    auto addr=(uintptr_t)ptrauth_strip(cb.inputProc,ptrauth_key_function_pointer);
    if(addr-baseStart!=0x1b054d700ULL-0x1b04b5a54ULL)return;
    auto i=allocated.fetch_add(1);
    if(i>=128)return;
    auto &s=pool[i];
    s.rtq=(__bridge dispatch_queue_t)get<void*>(p,0x1b8);
    if(!s.rtq)return;
    s.orig=cb;s.au=u;s.clock=clock;s.allow=!get<uint8_t>(p,0x288);
    AURenderCallbackStruct replacement{input,&s},check{};
    if(setCallback(u,replacement))return;
    if(!readCallback(u,check)||check.inputProc!=replacement.inputProc||check.inputProcRefCon!=&s){
        auto rc=setCallback(u,cb);
        os_log_error(pdx_cam_fig_log(),"chain24 readback fail restore=%{public}d",int(rc));
        return;
    }
    if(fix)put(p,0x288,uint8_t(1)); // timer off, bounded prepend on resume
    else s.notify=!addAU(u,observe,&s);
    phase0.s=&s;s.active.store(true);
}
static double latency(id o,SEL sel){
    auto caller=(uintptr_t)ptrauth_strip(__builtin_return_address(0),ptrauth_key_return_address);
    double answer=latency0(o,sel);
    auto f=phase;
    if(f&&!f->attempted && baseStart-caller==0x1b04b5a54ULL-0x1b04a5938ULL &&
       get<void*>(f->node,0xa0)==(__bridge void*)o)arm(*f);
    return answer;
}
static void retire(Session& s,void* p){
    s.active.store(false);
    // Caller has returned from stop: or failed start:. Never reuse a disposed AU.
    if(get<AudioUnit>(p,0x138)==s.au&&!get<uint8_t>(p,0x1c0)){
        if(s.notify)removeAU(s.au,observe,&s);
        AURenderCallbackStruct current{};
        const AURenderCallback mine=input;
        if(readCallback(s.au,current)&&current.inputProc==mine&&current.inputProcRefCon==&s)
            if(setCallback(s.au,s.orig))os_log_error(pdx_cam_fig_log(),"chain24 restore failed");
    }
    if(fix&&!get<uint8_t>(p,0x1c0))put(p,0x288,uint8_t(!s.allow));
    if(s.busy.test_and_set()){os_log_error(pdx_cam_fig_log(),"chain24 busy");return;}
    const auto &v=s.st;
    os_log_error(pdx_cam_fig_log(),"chain24 calls=%{public}llu first=%{public}llu early=%{public}llu valid=%{public}llu commits=%{public}llu skipped=%{public}llu errors=%{public}llu mismatch=%{public}llu overlap=%{public}u",
        v.calls,v.first,s.early,v.valid,v.commits,v.skipped,v.errors,v.mismatch,s.overlap.load());
    os_log_error(pdx_cam_fig_log(),"chain24 pairs=%{public}llu native=%{public}llu legacy=%{public}llu synth=%{public}llu stale=%{public}llu ageUs=%{public}lld gaps=%{public}llu fill=%{public}llu disjoint=%{public}llu",
        v.transitions,v.native,v.legacy,v.synthetic,v.stale,v.firstAgeUs,v.gaps,v.fill,v.disjoint);
    if(!fix)os_log_error(pdx_cam_fig_log(),"chain24 notify=%{public}d pre=%{public}llu post=%{public}llu ordered=%{public}llu missing=%{public}llu postError=%{public}llu outside=%{public}u",
        int(s.notify),s.pre,s.post,s.ordered,s.miss,s.postError,s.outside.load());
    s.busy.clear();
}
static bool field(const char*,ptrdiff_t,const char*);
#include "Silence.inc"
static BOOL start(id obj,SEL sel,id __autoreleasing* e){
    if(object_getClass(obj)!=cls)return start0(obj,sel,e);
    void* p=(__bridge void*)obj;
    if(get<uint8_t>(p,0x1c0))return start0(obj,sel,e);
    Startup context{p,nullptr,false};
    auto prior=phase;phase=&context;
    BOOL ok=start0(obj,sel,e);
    phase=prior;
    if(context.s){
        if(ok)beginTimer(*context.s,p);
        else {closeTimer(*context.s);retire(*context.s,p);}
    }
    os_log_error(pdx_cam_fig_log(),"chain24 stage=%{public}d armed=%{public}d ok=%{public}d",
        int(context.attempted),int(context.s!=nullptr),int(ok));
    return ok;
}
static BOOL stop(id obj,SEL sel,id __autoreleasing* e){
    void* p=(__bridge void*)obj;
    Session* slot=nullptr;
    auto limit=allocated.load();
    for(unsigned i=0;i<128&&i<limit;++i)
        if(pool[i].active.load()&&pool[i].orig.inputProcRefCon==p){slot=&pool[i];break;}
    if(slot){
        closeTimer(*slot);
        os_log_error(pdx_cam_fig_log(),"tail24 markerCandidates=%{public}u unchanged=%{public}u",
                     slot->line.markers.load(),slot->line.rejected.load());
    }
    BOOL ok=stop0(obj,sel,e);
    if(!ok&&slot&&get<uint8_t>(p,0x1c0)){
        slot->line.closed.store(false);
        beginTimer(*slot,p);
    }
    if(slot&&!get<uint8_t>(p,0x1c0))retire(*slot,p);
    return ok;
}
static bool field(const char* name,ptrdiff_t off,const char* type){
    Ivar iv=class_getInstanceVariable(cls,name);
    return iv&&ivar_getOffset(iv)==off&&!strcmp(ivar_getTypeEncoding(iv),type);
}
static void install(){
    mach_timebase_info_data_t t{};
    if(mach_timebase_info(&t)||!t.denom||uint64_t(t.numer)*12!=uint64_t(t.denom)*625)return;
    cls=objc_getClass("BWAudioSourceNode");
    const char* time="{?=\"value\"q\"timescale\"i\"flags\"I\"epoch\"q}";
    if(!cls||class_getInstanceSize(cls)!=0x2a0||
       !field("_audioSession",0xa0,"@\"AVAudioSession\"")||!field("_clock",0x118,"^{OpaqueCMClock=}")||
       !field("_auOutputFormatDescription",0x128,"^{opaqueCMFormatDescription=}")||
       !field("_audioUnit",0x138,"^{OpaqueAudioComponentInstance=}")||
       !field("_inactiveBuffersQueue",0x150,"^{opaqueCMSimpleQueue=}")||
       !field("_nextExpectedHostTime",0x160,"Q")||!field("_nextExpectedSampleTime",0x168,time)||
       !field("_prevPTS",0x198,time)||!field("_prevNumFrames",0x1b0,"I")||
       !field("_streamStarted",0x1c0,"B")||!field("_silenceFramesFillingDisabled",0x288,"B"))return;
    auto a=class_getInstanceMethod(cls,sel_registerName("start:"));
    auto b=class_getInstanceMethod(cls,sel_registerName("stop:"));
    auto l=class_getInstanceMethod(objc_getClass("AVAudioSession"),sel_registerName("inputLatency"));
    if(!a||!b||!l||strcmp(method_getTypeEncoding(a),"B24@0:8^@16")||
       strcmp(method_getTypeEncoding(b),"B24@0:8^@16")||strcmp(method_getTypeEncoding(l),"d16@0:8"))return;
    IMP x=method_getImplementation(a),y=method_getImplementation(b),z=method_getImplementation(l);
    baseStart=(uintptr_t)ptrauth_strip(x,ptrauth_key_function_pointer);
    if((uintptr_t)ptrauth_strip(y,ptrauth_key_function_pointer)-baseStart!=0x1b0615260ULL-0x1b04b5a54ULL||
       baseStart-(uintptr_t)ptrauth_strip(z,ptrauth_key_function_pointer)!=0x1b04b5a54ULL-0x19f0e0dacULL)return;
    readAU=(decltype(readAU))dlsym(RTLD_DEFAULT,"AudioUnitGetProperty");
    setAU=(decltype(setAU))dlsym(RTLD_DEFAULT,"AudioUnitSetProperty");
    addAU=(decltype(addAU))dlsym(RTLD_DEFAULT,"AudioUnitAddRenderNotify");
    removeAU=(decltype(removeAU))dlsym(RTLD_DEFAULT,"AudioUnitRemoveRenderNotify");
    if(!readAU||!setAU||(!fix&&(!addAU||!removeAU)))return;
    start0=(NodeMethod)x;stop0=(NodeMethod)y;latency0=(decltype(latency0))z;
    if(!tailInstall())return;
    method_setImplementation(l,(IMP)latency);
    method_setImplementation(b,(IMP)stop);
    method_setImplementation(a,(IMP)start);
    os_log_error(pdx_cam_fig_log(),"chain24 installed mode=%{public}d",PDX_MIC_TAIL);
}
}
#else
namespace micchain {static void install(){}}
#endif
