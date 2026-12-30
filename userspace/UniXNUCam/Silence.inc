// Included inside micchain. No dispatch_sync, no synthetic producer on either
// CMSimpleQueue. Execute the PCM producer only on the node's generator queue.
// Control-plane handoff only. The render callback and timer never take this mutex.
static pthread_mutex_t ownership=PTHREAD_MUTEX_INITIALIZER;
static SEL liveSel,formatSel,descriptionSel,emitSel;
static id msgObj(id o,SEL sel){
    return ((id(*)(id,SEL))objc_msgSend)(o,sel);
}
static int64_t atScale(CMTime t){
    if(!CMTIME_IS_NUMERIC(t)||t.epoch||t.timescale<=0)return -1;
    auto v=CMTimeConvertScale(t,fs,kCMTimeRoundingMethod_Default);
    return CMTIME_IS_NUMERIC(v)&&v.timescale==fs?v.value:-1;
}
static int64_t frameAt(CMClockRef clock,uint64_t tick){
    return atScale(CMSyncConvertTime(CMClockMakeHostTimeFromSystemUnits(tick),
                                    CMClockGetHostTimeClock(),clock));
}
static CMSampleBufferRef buildZeros(CMAudioFormatDescriptionRef fd,int64_t pts,uint32_t n){
    const auto *a=fd?CMAudioFormatDescriptionGetStreamBasicDescription(fd):nullptr;
    if(!a||pts<0||!n||n>Continuity::quantum||a->mSampleRate!=fs||
       a->mChannelsPerFrame!=1||a->mFormatID!=kAudioFormatLinearPCM||
       !(a->mFormatFlags&(kAudioFormatFlagIsSignedInteger|kAudioFormatFlagIsFloat))||
       a->mFramesPerPacket!=1||!a->mBytesPerFrame||a->mBytesPerFrame>8)return nullptr;
    const size_t size=a->mBytesPerFrame,bytes=n*size;
    CMBlockBufferRef data=nullptr;
    CMSampleBufferRef pcm=nullptr;
    if(CMBlockBufferCreateWithMemoryBlock(nullptr,nullptr,bytes,nullptr,nullptr,0,bytes,
                                       kCMBlockBufferAssureMemoryNowFlag,&data))return nullptr;
    CMSampleTimingInfo ti{CMTimeMake(1,fs),CMTimeMake(pts,fs),kCMTimeInvalid};
    if(!CMBlockBufferFillDataBytes(0,data,0,bytes)){
        if(CMSampleBufferCreateReady(nullptr,data,fd,n,1,&ti,1,&size,&pcm)){
            if(pcm)CFRelease(pcm);
            pcm=nullptr;
        }
    }
    CFRelease(data);
    return pcm;
}
static void produce(Continuity& line,id out,CMClockRef clock,int64_t latency,
                    uint64_t tick,bool final){
    if(!tick||(!final&&line.closed.load())||line.fault.load())return;
    int64_t now=frameAt(clock,tick);
    uint64_t h=line.hint.load();
    int64_t cut=h&&h<=tick?frameAt(clock,h):0;
    line.service(now,cut,final,[&](int64_t at,uint32_t n)->CMSampleBufferRef{
        if(!msgObj(out,liveSel))return nullptr;
        id format=msgObj(out,formatSel);
        if(![format respondsToSelector:descriptionSel])return nullptr;
        auto fd=((CMAudioFormatDescriptionRef(*)(id,SEL))objc_msgSend)(format,descriptionSel);
        return buildZeros(fd,at-latency,n);
    },[&](CMSampleBufferRef sb){
        ((void(*)(id,SEL,CMSampleBufferRef))objc_msgSend)(out,emitSel,sb);
    },[](CMSampleBufferRef sb){CFRelease(sb);});
    if(h&&cut>0&&line.end.load()>=cut)line.hint.compare_exchange_strong(h,0);
}
static void beginTimer(Session& s,void* node){
    if(!fix||!s.allow||!s.rtq||!s.active.load()||s.line.closed.load())return;
    auto delay=atScale(get<CMTime>(node,0x1c8));
    if(delay<0||delay>fs/2)return;
    id out=(__bridge id)get<void*>(node,0x10);
    if(!out||![out respondsToSelector:liveSel]||![out respondsToSelector:formatSel]||
       ![out respondsToSelector:emitSel])return;
    // Only the verified single-output mono path.
    unsigned count=0;
    for(unsigned i=0;i<3;++i)if(get<void*>(node,0x80+8*i))++count;
    if(count>1)return;
    id clockOwner=(__bridge id)s.clock;
    auto clock=(__bridge CMClockRef)clockOwner;
    auto source=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,s.rtq);
    if(!source)return;
    auto *line=&s.line;
    line->boot(frameAt(clock,mach_absolute_time()));
    pthread_mutex_lock(&ownership);
    if(line->closed.load()||s.timer||!s.active.load()){
        pthread_mutex_unlock(&ownership);
        dispatch_source_cancel(source);dispatch_resume(source);return;
    }
    s.timer=source;
    dispatch_source_set_event_handler(source,^{
        @autoreleasepool{
            produce(*line,out,(__bridge CMClockRef)clockOwner,delay,mach_absolute_time(),false);
        }
    });
    s.flush=^(uint64_t cutoff){
        @autoreleasepool{
            produce(*line,out,(__bridge CMClockRef)clockOwner,delay,cutoff,true);
            os_log_error(pdx_cam_fig_log(),"tail24 syntheticFrames=%{public}lld tail=%{public}lld cuts=%{public}u failed=%{public}u races=%{public}u abandoned=%{public}u pending=%{public}u fault=%{public}d",
                line->silence,line->tail,line->hit,line->failures,line->late,line->abandon,
                line->pending.load(),int(line->fault.load()));
        }
    };
    dispatch_source_set_timer(source,dispatch_time(DISPATCH_TIME_NOW,11500000),11500000,1000000);
    dispatch_resume(source);
    pthread_mutex_unlock(&ownership);
    os_log_error(pdx_cam_fig_log(),"tail24 timer armed");
}
static void closeTimer(Session& s){
    const auto cutoff=mach_absolute_time();
    pthread_mutex_lock(&ownership);
    if(s.line.closed.exchange(true)){pthread_mutex_unlock(&ownership);return;}
    ++s.line.generation;s.line.coordinator.store(0);
    if(s.timer){dispatch_source_cancel(s.timer);s.timer=nullptr;}
    auto task=s.flush;s.flush=nullptr;
    auto generation=s.line.generation.load();
    auto *line=&s.line;
    pthread_mutex_unlock(&ownership);
    if(task)dispatch_async(s.rtq,^{
        if(line->closed.load()&&line->generation.load()==generation)task(cutoff);
    });
}
// Caller passes CMTime by value and the signed settings ID. Wrap once, keep
// the original callback queue and forward zero/invalid/ambiguous cases intact.
using Completion=void(^)(CMTime,int64_t);
using Prepare=void(*)(id,SEL,int,int64_t,BOOL,Completion);
using EndFile=void(*)(id,SEL,int,BOOL);
static Prepare prepare0;
static EndFile end0;
static Session* sessionFor(void* p){
    unsigned n=allocated.load();
    for(unsigned i=0;i<128&&i<n;++i){
        auto& s=pool[i];
        if(s.active.load()&&!s.line.closed.load()&&s.orig.inputProcRefCon==p)return &s;
    }
    return nullptr;
}
static CMTime restoreMarker(CMTime value,CMClockRef clock,CMTime latency,uint64_t begin){
    if(atScale(value)<=0||atScale(latency)<0||atScale(latency)>fs/2)return value;
    auto hc=CMClockGetHostTimeClock();
    auto raw=CMSyncConvertTime(CMTimeAdd(value,latency),clock,hc);
    if(!CMTIME_IS_NUMERIC(raw)||raw.epoch)return value;
    auto ns=CMTimeConvertScale(raw,1000000000,kCMTimeRoundingMethod_Default);
    uint64_t tick;
    if(!CMTIME_IS_NUMERIC(ns)||ns.timescale!=1000000000||
       !Marker::recover(ns.value,begin,mach_absolute_time(),tick))return value;
    auto corrected=frameAt(clock,tick);
    if(corrected<=atScale(latency))return value;
    return CMTimeSubtract(CMTimeMake(corrected,fs),latency);
}
static void prepare(id obj,SEL sel,int orientation,int64_t settings,BOOL prefer,Completion cb){
    const auto caller=(uintptr_t)ptrauth_strip(__builtin_return_address(0),ptrauth_key_return_address);
    auto p=(__bridge void*)obj;
    auto s=sessionFor(p);
    if(!cb||!s||caller-baseStart!=0x1b060aaacULL-0x1b04b5a54ULL||
       get<CMClockRef>(p,0x118)!=s->clock){
        prepare0(obj,sel,orientation,settings,prefer,cb);return;
    }
    // This exact call site captures its coordinator at block +0x20.
    // Compare identity only. Never dereference the captured coordinator.
    auto key=get<uintptr_t>((__bridge void*)cb,0x20);
    auto *line=&s->line;
    pthread_mutex_lock(&ownership);
    if(line->closed.load()||!s->active.load()){
        pthread_mutex_unlock(&ownership);
        prepare0(obj,sel,orientation,settings,prefer,cb);return;
    }
    unsigned generation=++line->generation;
    line->hint.store(0);line->settings.store(settings);line->coordinator.store(key);
    pthread_mutex_unlock(&ownership);
    id owner=(__bridge id)s->clock;
    auto lag=get<CMTime>(p,0x1c8);
    uint64_t begin=mach_absolute_time();
    prepare0(obj,sel,orientation,settings,prefer,^(CMTime v,int64_t sid){
        CMTime result=v;
        if(!line->closed.load()&&line->generation.load()==generation&&settings==sid&&line->settings.load()==sid){
            auto t=restoreMarker(v,(__bridge CMClockRef)owner,lag,begin);
            if(atScale(t)!=atScale(v)){++line->markers;if(fix)result=t;}
            else ++line->rejected;
        }
        cb(result,sid);
    });
}
static void endFile(id obj,SEL sel,int error,BOOL wait){
    if(!error){
        auto key=(uintptr_t)(__bridge void*)obj;
        pthread_mutex_lock(&ownership);
        unsigned n=allocated.load();
        for(unsigned i=0;i<128&&i<n;++i){
            auto& s=pool[i];
            if(!s.active.load()||s.line.closed.load())continue;
            auto expected=key;
            if(s.line.coordinator.compare_exchange_strong(expected,0))
                s.line.hint.store(mach_absolute_time());
        }
        pthread_mutex_unlock(&ownership);
    }
    end0(obj,sel,error,wait);
}
static bool tailInstall(){
    liveSel=sel_registerName("liveFormat");formatSel=sel_registerName("format");
    descriptionSel=sel_registerName("formatDescription");emitSel=sel_registerName("emitSampleBuffer:");
    auto output=class_getInstanceVariable(cls,"_output");
    if(!output||ivar_getOffset(output)!=0x10||
       !field("_generateSamplesDispatchQueue",0x1b8,"@\"NSObject<OS_dispatch_queue>\"")||
       !field("_outputsByMicSourcePosition",0x80,"[3@\"BWNodeOutput\"]")||
       !field("_latencyOffset",0x1c8,"{?=\"value\"q\"timescale\"i\"flags\"I\"epoch\"q}"))return false;
    auto pm=class_getInstanceMethod(cls,sel_registerName("prepareToStartRecordingWithOrientation:recordingSettingsID:prefersNoInterruptionsByRingtonesAndAlerts:completionHandler:"));
    auto em=class_getInstanceMethod(objc_getClass("BWFileCoordinatorNode"),sel_registerName("stopRecordingWithErrorCode:setupToAllowWaitingForRecordingToStop:"));
    auto om=class_getInstanceMethod(objc_getClass("BWNodeOutput"),emitSel);
    if(!pm||!em||!om||strcmp(method_getTypeEncoding(pm),"v40@0:8i16q20B28@?32")||
       strcmp(method_getTypeEncoding(em),"v24@0:8i16B20")||
       strcmp(method_getTypeEncoding(om),"v24@0:8^{opaqueCMSampleBuffer=}16"))return false;
    IMP a=method_getImplementation(pm),b=method_getImplementation(em);
    if((uintptr_t)ptrauth_strip(a,ptrauth_key_function_pointer)-baseStart!=0x1b0617554ULL-0x1b04b5a54ULL||
       (uintptr_t)ptrauth_strip(b,ptrauth_key_function_pointer)-baseStart!=0x1b05fd294ULL-0x1b04b5a54ULL)return false;
    prepare0=(Prepare)a;end0=(EndFile)b;
    method_setImplementation(pm,(IMP)prepare);
    method_setImplementation(em,(IMP)endFile);
    return true;
}
