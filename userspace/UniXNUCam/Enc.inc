// c33: the movie encoder's switches (CAMHW ENC, PdxCamEnc.h) and the time of every frame in it. In cameracaptured only.
// BWVideoCompressorNode makes its VTCompressionSession when the "Start" (or "Prewarm") marker comes through renderSampleBuffer:, from the
// marker's RecordingVideoSettings, which nobody else reads; without them from its _compressionSettings. "Stop" empties the encoder before
// it returns. _didPrepareToEncode is true in between. So the marker's settings are changed on the way in, and with every switch at 0
// nothing is.
#include "PdxCamEnc.h"
#include <sys/resource.h>
#include <time.h>
extern "C" uint32_t pdx_cam_pool_drops(void);
namespace enc {
typedef void (*Render)(id,SEL,CMSampleBufferRef,id);
typedef void (*Emit)(id,SEL,CMSampleBufferRef);
typedef void (*End)(id,SEL,id,id);
static Render render0; static Emit emit0; static End end0;
static ptrdiff_t settingsAt,sessionAt,preparedAt,outputAt;
static os_unfair_lock lock=OS_UNFAIR_LOCK_INIT;
static PdxEncStats now,total;                       // this window, this movie
static uint64_t cpu0,cpuMovie; static uint32_t drops0,dropsMovie,word,wanted;     // the switches of the session there is, and of the one about to be made
static void *node,*output;                          // whose frames are being timed: compared, never used
static char keyBase,keyMine;

template<class T> static T &at(id obj,ptrdiff_t offset){return *reinterpret_cast<T *>(reinterpret_cast<uint8_t *>((__bridge void *)obj)+offset);}
static uint64_t clockNs(){return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);}
static uint64_t cpuUs(){
    rusage u{}; getrusage(RUSAGE_SELF,&u);
    return uint64_t(u.ru_utime.tv_sec+u.ru_stime.tv_sec)*1000000u+uint64_t(u.ru_utime.tv_usec+u.ru_stime.tv_usec);
}
static int64_t stamp(CMSampleBufferRef sb){
    const CMTime t=CMTimeConvertScale(CMSampleBufferGetPresentationTimeStamp(sb),1000000000,kCMTimeRoundingMethod_RoundTowardZero);
    return CMTIME_IS_NUMERIC(t)?t.value:INT64_MIN;
}
// kind 0: a window, 1: the whole movie
static void report(int kind,const PdxEncStats &s,uint64_t cpu,uint32_t drops,uint64_t flush){
    if(!s.frames&&!s.out)return;
    const uint64_t ms=s.last>s.first?(s.last-s.first)/1000000u:0u;
    const uint32_t out=s.out?s.out:1u,in=s.frames?s.frames:1u;
    os_log_error(pdx_cam_fig_log(),"c33: enc %d opt=0x%x in=%u out=%u ms=%llu lat=%llu/%llu us sync=%llu/%llu us fly=%u/%u cpu=%llu us bytes=%llu nobuf=%u lost=%u stray=%u flush=%llu us",
        kind,word,s.frames,s.out,ms,s.lat_sum/out/1000u,s.lat_max/1000u,s.sync_sum/in/1000u,s.sync_max/1000u,s.flying,s.fly_max,cpu,s.bytes/out,drops,s.lost,s.stray,flush/1000u);
}
static NSDictionary *changed(NSDictionary *base,uint32_t w){
    if(!w||![base isKindOfClass:[NSDictionary class]]||![base[@"AVVideoCodecKey"] isEqual:@"avc1"])return base;
    NSMutableDictionary *s=[base mutableCopy];
    NSDictionary *was=base[@"AVVideoCompressionPropertiesKey"];
    NSMutableDictionary *p=[was isKindOfClass:[NSDictionary class]]?[was mutableCopy]:[NSMutableDictionary dictionary];
    if(pdx_enc_get(w,PDX_ENC_CAVLC))p[@"H264EntropyMode"]=@"CAVLC";
    if(const uint32_t n=pdx_enc_get(w,PDX_ENC_MBPS)){
        p[@"AverageBitRate"]=@(n*1000000u);
        [p removeObjectForKey:@"DataRateLimits"];                       // made for the old rate
        [p removeObjectForKey:@"AverageDataRate"];
    }
    if(const uint32_t n=pdx_enc_get(w,PDX_ENC_USAGE))p[@"EncoderUsage"]=@(n==1u?0x28:0x29);
    if(const uint32_t n=pdx_enc_get(w,PDX_ENC_CORES))p[@"NumberOfParallelCores"]=@(n);
    if(const uint32_t n=pdx_enc_get(w,PDX_ENC_SLICES))p[@"NumberOfSlices"]=@(n);
    uint64_t width=[s[@"AVVideoWidthKey"] unsignedLongLongValue],height=[s[@"AVVideoHeightKey"] unsignedLongLongValue];
    if(pdx_enc_size(w,&width,&height)){
        s[@"AVVideoWidthKey"]=@(width); s[@"AVVideoHeightKey"]=@(height);
        [p removeObjectForKey:@"CleanAperture"];                        // it is in pixels of the old size
    }
    s[@"AVVideoCompressionPropertiesKey"]=[p copy];
    return [s copy];
}
static NSString *const kSettings=@"RecordingVideoSettings";
// Before a marker that may make the session.
static void change(id self,CMSampleBufferRef sb){
    CMAttachmentMode mode=0;
    id action=(__bridge id)CMGetAttachment(sb,CFSTR("FileWriterAction"),&mode);
    if(![action isEqual:@"Start"]&&![action isEqual:@"Prewarm"])return;
    const uint32_t w=[PdxCamSensorFeed options]>>1&PDX_ENC_MASK;
    wanted=w;
    void *&slot=at<void *>(self,settingsAt);
    NSDictionary *have=(__bridge NSDictionary *)slot,*mine=objc_getAssociatedObject(self,&keyMine),*want;
    NSDictionary *given=(__bridge NSDictionary *)CMGetAttachment(sb,(__bridge CFStringRef)kSettings,&mode);
    if(given){
        if(![given isKindOfClass:[NSDictionary class]]||!given[@"AVVideoCodecKey"])return;   // a set of settings for several nodes
        want=changed(given,w);
        if(want!=given)CMSetAttachment(sb,(__bridge CFStringRef)kSettings,(__bridge CFTypeRef)want,mode);
        objc_setAssociatedObject(self,&keyBase,given,OBJC_ASSOCIATION_RETAIN);
    }else{
        NSDictionary *base=mine&&[have isEqual:mine]?objc_getAssociatedObject(self,&keyBase):have;    // what it had before this function
        want=changed(base,w);
        if(want!=have){
            objc_setAssociatedObject(self,&keyBase,base,OBJC_ASSOCIATION_RETAIN);
            void *old=slot;
            slot=(void *)CFBridgingRetain(want);                        // the node releases what it holds, as with its own
            if(old)CFRelease(old);
        }
    }
    objc_setAssociatedObject(self,&keyMine,want,OBJC_ASSOCIATION_RETAIN);
    // A session made earlier for other switches is not used again: the node does the same for one kind of time lapse.
    if(at<bool>(self,preparedAt)&&w!=word&&[self respondsToSelector:sel_registerName("_releaseCompressionSession")]){
        ((void(*)(id,SEL))objc_msgSend)(self,sel_registerName("_releaseCompressionSession"));
        at<bool>(self,preparedAt)=false;
    }
}
static void started(id self){
    id out=((id(*)(id,SEL))objc_msgSend)(self,sel_registerName("output"));
    NSDictionary *have=(__bridge NSDictionary *)at<void *>(self,settingsAt);
    os_unfair_lock_lock(&lock);
    now=PdxEncStats{}; total=PdxEncStats{}; word=wanted;
    node=(__bridge void *)self; output=(__bridge void *)out;
    os_unfair_lock_unlock(&lock);
    os_log_error(pdx_cam_fig_log(),"c33: movie starts opt=0x%x size=%dx%d",word,[have[@"AVVideoWidthKey"] intValue],[have[@"AVVideoHeightKey"] intValue]);
}
static void finished(id self,uint64_t flush){
    PdxEncStats copy{}; uint64_t cpu=0; uint32_t drops=0; bool mine;
    os_unfair_lock_lock(&lock);
    mine=node==(__bridge void *)self;
    if(mine){copy=total;cpu=cpuUs()-cpuMovie;drops=pdx_cam_pool_drops()-dropsMovie;node=output=nullptr;}
    os_unfair_lock_unlock(&lock);
    if(mine)report(1,copy,cpu,drops,flush);
}
// What the encoder says it was given. Off the frame's thread: the session answers behind its own lock.
static void readBack(void *session){
    if(!session)return;
    CFRetain(session);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        typedef OSStatus (*Copy)(CFTypeRef,CFStringRef,CFAllocatorRef,void *);
        static Copy copy=(Copy)dlsym(RTLD_DEFAULT,"VTSessionCopyProperty");
        static const char *const names[]={"H264EntropyMode","AverageBitRate","EncoderUsage","NumberOfParallelCores","NumberOfSlices","ProfileLevel","RealTime","DataRateLimits"};
        char text[480]; size_t used=0; text[0]=0;
        for(const char *name:names){
            CFTypeRef v=NULL; char one[72]="";
            NSString *key=@(name);
            const OSStatus rc=copy?copy(session,(__bridge CFStringRef)key,kCFAllocatorDefault,&v):-1;
            id value=CFBridgingRelease(v);
            if(rc)snprintf(one,sizeof one,"rc%d",(int)rc);
            else if([value isKindOfClass:[NSArray class]])snprintf(one,sizeof one,"%s",[[value componentsJoinedByString:@","] UTF8String]);
            else snprintf(one,sizeof one,"%s",value?[[value description] UTF8String]:"none");
            const int n=snprintf(text+used,sizeof text-used," %s=%s",name,one);
            if(n<0||size_t(n)>=sizeof text-used)break;
            used+=size_t(n);
        }
        os_log_error(pdx_cam_fig_log(),"c33: session%{public}s",text);
        CFRelease(session);
    });
}
static void render(id self,SEL cmd,CMSampleBufferRef sb,id input){
    const bool picture=sb&&CMSampleBufferGetImageBuffer(sb)!=NULL,before=at<bool>(self,preparedAt);
    if(sb&&!picture&&!CMSampleBufferGetDataBuffer(sb))change(self,sb);
    const int64_t pts=picture?stamp(sb):0;
    const uint64_t begin=clockNs();
    bool mine=false;
    if(picture){
        os_unfair_lock_lock(&lock);
        mine=before&&node==(__bridge void *)self;
        if(mine){
            if(!total.first){cpu0=cpuMovie=cpuUs();drops0=dropsMovie=pdx_cam_pool_drops();}
            pdx_enc_in(&now,pts,begin);pdx_enc_in(&total,pts,begin);
        }
        os_unfair_lock_unlock(&lock);
    }
    void *session=at<void *>(self,sessionAt);
    render0(self,cmd,sb,input);
    const uint64_t spent=clockNs()-begin;
    const bool after=at<bool>(self,preparedAt);
    if(!picture){
        if(after&&(!before||at<void *>(self,sessionAt)!=session)){started(self);readBack(at<void *>(self,sessionAt));}
        else if(before&&!after)finished(self,spent);
        return;
    }
    if(!mine)return;
    PdxEncStats copy{}; bool due=false; uint64_t cpu=0; uint32_t drops=0;
    os_unfair_lock_lock(&lock);
    pdx_enc_sync(&now,spent);pdx_enc_sync(&total,spent);
    if(now.frames>=60u){
        const uint64_t c=cpuUs(); const uint32_t d=pdx_cam_pool_drops();
        copy=now;due=true;cpu=c-cpu0;drops=d-drops0;cpu0=c;drops0=d;
        pdx_enc_window(&now);
    }
    os_unfair_lock_unlock(&lock);
    if(due)report(0,copy,cpu,drops,0);
}
static void emit(id self,SEL cmd,CMSampleBufferRef sb){
    if((__bridge void *)self==__atomic_load_n(&output,__ATOMIC_RELAXED)&&sb&&CMSampleBufferGetDataBuffer(sb)){
        const uint64_t t=clockNs(),bytes=CMSampleBufferGetTotalSampleSize(sb); const int64_t pts=stamp(sb);
        os_unfair_lock_lock(&lock);
        pdx_enc_out(&now,pts,t,bytes);pdx_enc_out(&total,pts,t,bytes);
        os_unfair_lock_unlock(&lock);
    }
    emit0(self,cmd,sb);
}
static void end(id self,SEL cmd,id config,id input){                    // the graph is taken down without a "Stop"
    end0(self,cmd,config,input);
    finished(self,0);
}
static bool field(Class c,const char *name,char type,ptrdiff_t &offset){
    Ivar v=c?class_getInstanceVariable(c,name):nullptr;
    const char *t=v?ivar_getTypeEncoding(v):nullptr;
    if(!t||t[0]!=type)return false;
    offset=ivar_getOffset(v);
    return true;
}
static void install(){
    Class c=objc_getClass("BWVideoCompressorNode"),o=objc_getClass("BWNodeOutput");
    Method r=c?class_getInstanceMethod(c,sel_registerName("renderSampleBuffer:forInput:")):nullptr;
    Method d=c?class_getInstanceMethod(c,sel_registerName("didReachEndOfDataForConfigurationID:input:")):nullptr;
    Method e=o?class_getInstanceMethod(o,sel_registerName("emitSampleBuffer:")):nullptr;
    const char *rt=r?method_getTypeEncoding(r):"",*dt=d?method_getTypeEncoding(d):"",*et=e?method_getTypeEncoding(e):"";
    const bool ok=!strcmp(rt?:"","v32@0:8^{opaqueCMSampleBuffer=}16@24")&&!strcmp(dt?:"","v32@0:8@16@24")&&
        !strcmp(et?:"","v24@0:8^{opaqueCMSampleBuffer=}16")&&
        field(c,"_compressionSettings",'@',settingsAt)&&field(c,"_compressionSession",'^',sessionAt)&&field(c,"_didPrepareToEncode",'B',preparedAt)&&
        class_getInstanceMethod(c,sel_registerName("output"));
    if(ok){
        render0=(Render)method_getImplementation(r);end0=(End)method_getImplementation(d);emit0=(Emit)method_getImplementation(e);
        method_setImplementation(e,(IMP)emit);method_setImplementation(d,(IMP)end);method_setImplementation(r,(IMP)render);
    }
    os_log_error(pdx_cam_fig_log(),"c33: encoder hooks=%d types %{public}s %{public}s %{public}s",ok,rt?:"",dt?:"",et?:"");
}
}
