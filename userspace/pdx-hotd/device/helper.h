#pragma once
// The helper process: "pdx-hotd --helper3 shot|stream|open ...", started by screen.h with a pipe as its output.
// Records on the pipe: type and length (native 32-bit), then the bytes. 'H' JSON greeting, 'F' picture data, 'E' error text.
// Everything here may hang or crash inside a system framework without touching the service.
#include "PdxGsc2Core.h"
#include "lazy.h"
#include <sys/mman.h>
enum { SHOW_W=1096, SHOW_H=2560 };
static int helper_out;

static int record(unsigned type,const void *p,size_t n) {
    uint32_t h[2]={type,(uint32_t)n};
    const unsigned char *part[2]={(unsigned char *)h,p};
    size_t left[2]={sizeof h,n};
    for(int i=0;i<2;i++) while(left[i]) {
        ssize_t k=write(helper_out,part[i],left[i]);
        if(k<0 && errno==EINTR) continue;
        if(k<=0) return 0;
        part[i]+=k; left[i]-=(size_t)k;
    }
    return 1;
}
__attribute__((format(printf,1,2))) static int helper_error(const char *fmt,...) {
    char m[256];
    va_list ap; va_start(ap,fmt);
    int k=vsnprintf(m,sizeof m,fmt,ap);
    va_end(ap);
    if(k>=(int)sizeof m) k=sizeof m-1;
    record('E',m,k<0 ? 0 : (size_t)k);
    return 1;
}
static int missing(const char *what) { return helper_error("%s: missing symbol %s",what,lazy_missing ? lazy_missing : "?"); }
static void *pages(size_t n) {
    void *p=mmap(NULL,n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
    return p==MAP_FAILED ? NULL : p;
}

// The render server answers as soon as its GPU work is queued, and nothing on this system tells when it is done: IOSurfaceLock does
// not wait, and the use count, in-use flag and seed of the surface stay the same (measured, work/fence). The picture itself shows it:
// SPOTS pixels get a transparent marker first, the display always draws opaque ones over them. The picture is taken once every
// marker is gone and no spot has changed for a while. The second part covers a picture drawn in several passes.
enum { SPOT_X=137, SPOT_Y=160, SPOTS=SPOT_X*SPOT_Y, SETTLE_CAP_US=250000 };
typedef struct { uint32_t at[SPOTS],last[SPOTS]; uint8_t skip[SPOTS]; } Spots;
typedef struct { void *surface; const void *name; unsigned w,h; const uint32_t *base; size_t stride; uint32_t *scaled;
    Spots *spots; uint32_t mark; unsigned calm,share,settle_us; int settled; } Grab; // calm: quiet time needed, at least 1/share of the drawing time
static void *surface_make(unsigned w,unsigned h) {
    int v[]={(int)w,(int)h,4,(int)((w*4+63)&~63u),0x42475241}; // 'BGRA', linear
    const void *k[]={*(void **)D(kIOSurfaceWidth),*(void **)D(kIOSurfaceHeight),*(void **)D(kIOSurfaceBytesPerElement),
                     *(void **)D(kIOSurfaceBytesPerRow),*(void **)D(kIOSurfacePixelFormat)},*n[5];
    for(int i=0;i<5;i++) if(!(n[i]=L(CFNumberCreate)(NULL,3,v+i))) return NULL; // kCFNumberSInt32Type
    void *d=L(CFDictionaryCreate)(NULL,k,n,5,D(kCFTypeDictionaryKeyCallBacks),D(kCFTypeDictionaryValueCallBacks));
    void *surface=d ? L(IOSurfaceCreate)(d) : NULL;
    for(int i=0;i<5;i++) L(CFRelease)(n[i]);
    if(d) L(CFRelease)(d);
    return surface;
}
static int grab_open(Grab *g,unsigned w,unsigned h) {
    g->w=w; g->h=h;
    if(!lazy_load(CORE) || !lazy_load(SURFACE) || !lazy_load(QUARTZ)) { missing("screen-unsupported"); return 0; }
    // The render server answers 0 for a missing name, so the main display is always named.
    g->name=L(CFStringCreateWithCString)(NULL,"LCD",0x08000100);
    g->surface=g->name ? surface_make(w,h) : NULL;
    if(g->surface && (w!=SHOW_W || h!=SHOW_H)) g->scaled=pages((size_t)SHOW_W*SHOW_H*4);
    g->spots=pages(sizeof *g->spots);
    if(!g->surface || !g->spots || ((w!=SHOW_W || h!=SHOW_H) && !g->scaled)) { helper_error("surface-create-failed"); return 0; }
    return 1;
}
static int surface_lock(Grab *g,uint32_t readonly) {
    if(L(IOSurfaceLock)(g->surface,readonly,NULL)) { helper_error("surface-lock-failed"); return 0; }
    g->base=L(IOSurfaceGetBaseAddress)(g->surface);
    if(!g->base) { helper_error("surface-layout"); return 0; }
    return 1;
}
// Before a picture: a new marker everywhere. After one that never covered some spots (old!=0): those become black and are left out.
static int spots_write(Grab *g,uint32_t old) {
    Spots *s=g->spots;
    if(!surface_lock(g,0)) return 0;
    uint32_t *p=(uint32_t *)(uintptr_t)g->base;
    if(!old) g->mark=0x00a5c300u|((g->mark+1)&255);
    for(unsigned i=0;i<SPOTS;i++) {
        if(s->skip[i]) continue;
        if(!old) p[s->at[i]]=g->mark;
        else if(p[s->at[i]]==old) { p[s->at[i]]=0xff000000u; s->skip[i]=1; }
    }
    L(IOSurfaceUnlock)(g->surface,0,NULL);
    return 1;
}
// 1 the picture is complete and locked for reading, 0 it is not after SETTLE_CAP_US (unlocked), -1 error.
static int settle(Grab *g) {
    Spots *s=g->spots; unsigned open=0; int seen=0;
    uint64_t t0=mono_us(),same=t0,quiet=0;
    for(;;) {
        if(!surface_lock(g,1)) return -1;
        const volatile uint32_t *p=g->base; // the GPU writes behind the compiler's back
        while(open<SPOTS && (s->skip[open] || p[s->at[open]]!=g->mark)) open++;
        int changed=!seen;
        if(open==SPOTS) {
            for(unsigned i=0;i<SPOTS;i++) { uint32_t v=p[s->at[i]]; if(v!=s->last[i]) { s->last[i]=v; changed=1; } }
            seen=1;
        }
        uint64_t t=mono_us();
        g->settle_us=(unsigned)(t-t0);
        if(seen && changed) { same=t; quiet=(t-t0)/g->share; if(quiet<g->calm) quiet=g->calm; }
        if(seen && !changed && t-same>=quiet) return 1;
        L(IOSurfaceUnlock)(g->surface,1,NULL);
        if(t-t0>=SETTLE_CAP_US) return 0;
        usleep(400);
    }
}
// Renders the display into the surface, waits until it is drawn and leaves it locked for reading.
static int grab(Grab *g,const uint32_t **src,unsigned *stride) {
    size_t row=L(IOSurfaceGetBytesPerRow)(g->surface);
    if(row<g->w*4 || row%4 || row/4>4096) { helper_error("surface-layout row=%zu",row); return 0; }
    if(!g->mark) for(unsigned y=0;y<SPOT_Y;y++) for(unsigned x=0;x<SPOT_X;x++) // rows are shifted against each other
        g->spots->at[y*SPOT_X+x]=(uint32_t)((y*2+1)*g->h/(SPOT_Y*2)*(row/4)+(x*8+y*3%8)*g->w/(SPOT_X*8));
    for(int again=0;;again=1) {
        if(!spots_write(g,0)) return 0;
        if(!L(CARenderServerRenderDisplay)(0,g->name,g->surface,0,0) &&
           !L(CARenderServerCaptureDisplay)(0,g->name,g->surface,0,0)) { helper_error("render-refused"); return 0; }
        g->settled=settle(g);
        if(g->settled<0) return 0;
        if(g->settled) break;
        if(!again) continue; // the GPU may have been held up once
        if(!spots_write(g,g->mark) || !surface_lock(g,1)) return 0;
        break;
    }
    *src=g->base; *stride=(unsigned)(row/4);
    if(g->scaled) { // a display larger than the 1096x2560 wire size, nearest pixel
        for(unsigned y=0;y<SHOW_H;y++) {
            const uint32_t *p=g->base+(size_t)(y*g->h/SHOW_H)*(row/4);
            for(unsigned x=0;x<SHOW_W;x++) g->scaled[y*SHOW_W+x]=p[x*g->w/SHOW_W];
        }
        *src=g->scaled; *stride=SHOW_W;
    }
    return 1;
}
static void grab_done(Grab *g) { L(IOSurfaceUnlock)(g->surface,1,NULL); }
// Without com.apple.QuartzCore.global-capture the server draws only the caller's own (no) layers and still reports success.
static int blank(const uint32_t *p,unsigned stride) {
    for(unsigned y=0;y<SHOW_H;y++) for(unsigned x=0;x<SHOW_W;x++) if(p[(size_t)y*stride+x]&0xffffff) return 0;
    return 1;
}
static void framebuffer_probe(Out *o) {
    void *fb=NULL,*layer=NULL; double size[2]={0,0};
    lazy_missing=NULL;
    if(!lazy_load(MOBILE_FB)) { putf(o,",\"iomfb\":{\"available\":false,\"reason\":\"missing %s\"}",lazy_missing); return; }
    int rc=L(IOMobileFramebufferGetMainDisplay)(&fb),size_rc=-1,layer_rc=-1;
    if(!rc && fb) {
        size_rc=L(IOMobileFramebufferGetDisplaySize)(fb,size);
        layer_rc=L(IOMobileFramebufferGetLayerDefaultSurface)(fb,0,&layer);
    }
    // 0xe00002e2 is kIOReturnNotPermitted and 0xe00002c1 kIOReturnNotPrivileged. This is information only; pictures never use it.
    putf(o,",\"iomfb\":{\"available\":%s,\"main_rc\":\"0x%x\",\"size_rc\":\"0x%x\",\"width\":%d,\"height\":%d,\"layer_rc\":\"0x%x\",\"layer_surface\":%s,\"reason\":\"%s\"}",
        !rc && fb ? "true" : "false",(unsigned)rc,(unsigned)size_rc,(int)size[0],(int)size[1],(unsigned)layer_rc,layer ? "true" : "false",
        (unsigned)rc==0xe00002e2u ? "not-permitted" : (unsigned)rc==0xe00002c1u ? "not-privileged" : rc || !fb ? "open-failed" : "ok");
}
static int hello(Grab *g,unsigned step,unsigned fps,const char *fmt,int is_blank,int probe) {
    char text[1024]; Out o={text,0,sizeof text,0};
    putf(&o,"{\"w\":%u,\"h\":%u,\"step\":%u,\"fmt\":\"%s\"",SHOW_W/step,SHOW_H/step,step,fmt);
    if(fps) putf(&o,",\"fps\":%u",fps);
    putf(&o,",\"source\":[%u,%u],\"blank\":%s",g->w,g->h,is_blank ? "true" : "false");
    putf(&o,",\"settled\":%s,\"settle_us\":%u",g->settled ? "true" : "false",g->settle_us);
    if(probe) framebuffer_probe(&o);
    putf(&o,"}");
    return !o.bad && record('H',o.p,o.n);
}
static int helper_shot(unsigned step,const char *fmt,unsigned w,unsigned h,int probe) {
    Grab g={.calm=6000,.share=2}; const uint32_t *src; unsigned stride,dw=SHOW_W/step,dh=SHOW_H/step;
    uint64_t t0=mono_us();
    if(!grab_open(&g,w,h) || !grab(&g,&src,&stride)) return 1;
    unsigned us=(unsigned)(mono_us()-t0);
    if(!hello(&g,step,0,fmt,blank(src,stride),probe)) return 1;
    if(!strcmp(fmt,"gsc2")) {
        GscWork *work=pages(sizeof *work);
        uint32_t *prev=pages((size_t)dw*dh*4); uint8_t *out=pages(gsc_bound(dw,dh));
        if(!work || !prev || !out) return helper_error("no-memory");
        gsc_init(work);
        unsigned n=gsc_encode(work,src,stride,step,step,prev,out,gsc_bound(dw,dh),0,1,us);
        return !n ? helper_error("encode-failed") : !record('F',out,n);
    }
    size_t raw=(size_t)dw*dh*4;
    uint32_t *dst=pages(raw);
    if(!dst) return helper_error("no-memory");
    for(unsigned y=0;y<dh;y++) for(unsigned x=0;x<dw;x++) dst[y*dw+x]=src[(size_t)y*step*stride+x*step]|0xff000000u;
    if(!strcmp(fmt,"bgra")) return !record('F',dst,raw);
    uLongf n=compressBound(raw);
    unsigned char *z=pages(n);
    if(!z || compress2(z,&n,(unsigned char *)dst,raw,1)!=Z_OK) return helper_error("no-memory");
    return !record('F',z,n);
}
static int helper_stream(unsigned step,unsigned fps,unsigned w,unsigned h) {
    Grab g={.calm=2500,.share=5}; unsigned dw=SHOW_W/step,dh=SHOW_H/step,cap=gsc_bound(dw,dh);
    GscWork *work=pages(sizeof *work);
    uint32_t *prev=pages((size_t)dw*dh*4); uint8_t *out=pages(cap);
    if(!work || !prev || !out) return helper_error("no-memory");
    if(!grab_open(&g,w,h)) return 1;
    gsc_init(work);
    uint64_t due=mono_us();
    for(uint32_t seq=0;;seq++) {
        alarm(15); // a render server that stops answering must not leave this process behind
        uint64_t t=mono_us();
        if(t<due) { usleep((useconds_t)(due-t)); t=mono_us(); }
        due+=1000000/fps;
        if(due<t) due=t; // a slow reader lowers the rate, it never builds a queue
        const uint32_t *src; unsigned stride;
        if(!grab(&g,&src,&stride)) return 1;
        unsigned us=(unsigned)(mono_us()-t);
        if(!seq && !hello(&g,step,fps,"gsc2",blank(src,stride),0)) return 1;
        unsigned n=gsc_encode(work,src,stride,step,step,prev,out,cap,seq,!seq,us);
        grab_done(&g);
        if(!n) return helper_error("encode-failed");
        if(!record('F',out,n)) return 1;
    }
}

typedef void *(*Msg0)(void *,void *);
typedef signed char (*MsgB)(void *,void *,void *);
typedef signed char (*MsgBB)(void *,void *,void *,void *);
typedef signed char (*MsgSel)(void *,void *,void *);
static int helper_open(int url,const char *value) {
    if(!lazy_load(CORE) || !lazy_load(OBJC)) return missing("open-unsupported");
#ifdef __APPLE__
    if(!dlopen(SERVICES,RTLD_LAZY)) return helper_error("open-unsupported: CoreServices");
#endif
    void *msg=(void *)L(objc_msgSend),*pool=L(objc_autoreleasePoolPush)();
    void *class=L(objc_getClass)("LSApplicationWorkspace"),*responds=L(sel_registerName)("respondsToSelector:");
#define SEL_(name) L(sel_registerName)(name)
#define CAN(object,name) ((MsgSel)msg)(object,responds,SEL_(name))
    if(!class || !CAN(class,"defaultWorkspace")) return helper_error("open-unsupported: LSApplicationWorkspace");
    void *ws=((Msg0)msg)(class,SEL_("defaultWorkspace"));
    if(!ws) return helper_error("open-unsupported: no workspace");
    void *text=L(CFStringCreateWithCString)(NULL,value,0x08000100),*target=text;
    if(url && text) target=L(CFURLCreateWithString)(NULL,text,NULL);
    if(!target) return helper_error("bad-url");
    int ok=0; const char *used=NULL;
    if(!url) {
        if(CAN(ws,"applicationIsInstalled:") && !((MsgB)msg)(ws,SEL_("applicationIsInstalled:"),target)) return helper_error("app-not-installed");
        if(CAN(ws,(used="openApplicationWithBundleID:"))) ok=((MsgB)msg)(ws,SEL_(used),target);
        else return helper_error("open-unsupported: openApplicationWithBundleID:");
    } else if(CAN(ws,(used="openSensitiveURL:withOptions:"))) ok=((MsgBB)msg)(ws,SEL_(used),target,NULL);
    else if(CAN(ws,(used="openURL:"))) ok=((MsgB)msg)(ws,SEL_(used),target);
    else return helper_error("open-unsupported: openURL:");
    if(url) L(CFRelease)(target);
    L(CFRelease)(text);
    L(objc_autoreleasePoolPop)(pool);
    // The system gives one yes/no answer here: a missing entitlement and an unknown scheme look the same.
    if(!ok) return helper_error("open-refused: %s",used);
    char m[128]; int k=snprintf(m,sizeof m,"{\"opened\":true,\"method\":\"%s\"}",used);
    return !record('H',m,(size_t)k);
}

static int helper_main(int argc,char **argv) {
    // Frameworks may print; keep the record pipe away from descriptors 1 and 2.
    int null=open("/dev/null",O_WRONLY);
    helper_out=fcntl(1,F_DUPFD_CLOEXEC,10);
    if(null<0 || helper_out<0 || dup2(null,1)<0 || dup2(null,2)<0) return 2;
#ifdef __APPLE__
    struct {int32_t priority;uint64_t data;} band={180,0};
    memorystatus_control(2,getpid(),0,&band,sizeof band);
#endif
    alarm(15);
    uint64_t v[5]={0};
    int shot=argc==8 && !strcmp(argv[2],"shot"),stream=argc==7 && !strcmp(argv[2],"stream");
    if(argc==5 && !strcmp(argv[2],"open")) return helper_open(!strcmp(argv[3],"url"),argv[4]);
    if(!shot && !stream) return 2;
    for(int i=3;i<argc;i++) if(!(shot && i==4) && !number(argv[i],10,&v[i-3])) return 2;
    return shot ? helper_shot((unsigned)v[0],argv[4],(unsigned)v[2],(unsigned)v[3],(int)v[4])
                : helper_stream((unsigned)v[0],(unsigned)v[1],(unsigned)v[2],(unsigned)v[3]);
}
