// Linux stand-in for the iOS frameworks the helper loads. Exports the same names, so the device's own dlopen path runs unchanged
// under the sanitizers. Behaviour comes from the text file $PDX_FAKE_CTL, read before every picture:
//   anim | still N | blank | fail | hang | crash | noent      plus the scene file $PDX_FAKE_SCENE (gzip, 1096x2560 BGRA)
//   late N | late still N: the same, but another process draws it after the call has returned: nothing for 3 ms, the top half in
//   grey, then all of it in grey, then after 1 ms the real picture from the bottom up. Like the GPU of the phone, no lock waits for it.
//   part N | the right quarter is never drawn.   never: nothing is drawn
// Picture n of a run is the scene rolled up by 8*n rows; its first 32x32 pixels hold 0xff000000|n.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <zlib.h>
typedef struct { int kind,refs,number; char *text; const void *key[8],*value[8]; int n; unsigned w,h,row; uint32_t *px; int locked; } Obj;
enum { NUMBER=1, STRING, DICT, SURFACE, URL };
static Obj *make(int kind) { Obj *o=calloc(1,sizeof *o); o->kind=kind; o->refs=1; return o; }
static int names[5];
const void *kIOSurfaceWidth=names,*kIOSurfaceHeight=names+1,*kIOSurfaceBytesPerElement=names+2,*kIOSurfaceBytesPerRow=names+3,*kIOSurfacePixelFormat=names+4;
const char kCFTypeDictionaryKeyCallBacks[48],kCFTypeDictionaryValueCallBacks[40];
void *CFNumberCreate(const void *a,long type,const void *v) { if(a || type!=3) abort(); Obj *o=make(NUMBER); memcpy(&o->number,v,4); return o; }
void *CFStringCreateWithCString(const void *a,const char *t,uint32_t enc) { if(a || enc!=0x08000100) abort(); Obj *o=make(STRING); o->text=strdup(t); return o; }
void *CFURLCreateWithString(const void *a,const void *t,const void *base) { if(a || base) abort(); const Obj *s=t; Obj *o=make(URL); o->text=strdup(s->text); return o; }
void *CFDictionaryCreate(const void *a,const void **k,const void **v,long n,const void *kc,const void *vc) {
    if(a || n>8 || kc!=kCFTypeDictionaryKeyCallBacks || vc!=kCFTypeDictionaryValueCallBacks) abort();
    Obj *o=make(DICT); o->n=(int)n;
    for(int i=0;i<n;i++) { o->key[i]=k[i]; o->value[i]=v[i]; ((Obj *)(uintptr_t)v[i])->refs++; }
    return o;
}
void CFRelease(const void *p) {
    Obj *o=(Obj *)(uintptr_t)p;
    if(!o || o->refs<1) abort();
    if(--o->refs) return;
    for(int i=0;i<o->n;i++) CFRelease(o->value[i]);
    free(o->text); if(o->px) munmap(o->px,(size_t)o->h*o->row); free(o);
}
void *IOSurfaceCreate(const void *p) {
    const Obj *d=p; int v[5]={0};
    if(d->kind!=DICT || d->n!=5) abort();
    for(int i=0;i<5;i++) v[(const int *)d->key[i]-names]=((const Obj *)d->value[i])->number;
    if(v[2]!=4 || v[4]!=0x42475241 || v[3]<v[0]*4 || v[3]%64) return NULL;
    Obj *o=make(SURFACE); o->w=(unsigned)v[0]; o->h=(unsigned)v[1]; o->row=(unsigned)v[3]; o->px=mmap(NULL,(size_t)o->h*o->row,PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    return o;
}
int IOSurfaceLock(void *p,uint32_t opt,uint32_t *seed) { Obj *o=p; (void)seed; if(opt>1 || o->locked) return -1; o->locked=1+(opt==0); return 0; }
int IOSurfaceUnlock(void *p,uint32_t opt,uint32_t *seed) { Obj *o=p; (void)seed; if(opt>1 || o->locked!=1+(opt==0)) abort(); o->locked=0; return 0; }
void *IOSurfaceGetBaseAddress(void *p) { Obj *o=p; if(!o->locked) abort(); return o->px; }
size_t IOSurfaceGetBytesPerRow(void *p) { return ((Obj *)p)->row; }
static const uint32_t *scene(void) {
    static uint32_t *px;
    if(!px) {
        px=malloc(1096*2560*4);
        gzFile f=gzopen(getenv("PDX_FAKE_SCENE"),"rb");
        if(!f || gzread(f,px,1096*2560*4)!=1096*2560*4) abort();
        gzclose(f);
    }
    return px;
}
signed char CARenderServerRenderDisplay(uint32_t port,const void *name,void *surface,int x,int y) {
    static unsigned shown; char mode[32]=""; unsigned n=shown++; const Obj *s=name; Obj *o=surface;
    if(port || x || y || !s || strcmp(s->text,"LCD") || o->locked) return 0;
    FILE *f=fopen(getenv("PDX_FAKE_CTL"),"r");
    if(f) { if(!fgets(mode,sizeof mode,f)) mode[0]=0; fclose(f); }
    if(!strncmp(mode,"fail",4)) return 0;
    if(!strncmp(mode,"hang",4)) for(;;) pause();
    if(!strncmp(mode,"crash",5)) _exit(139);
    if(!strncmp(mode,"blank",5)) { memset(o->px,0,(size_t)o->h*o->row); return 1; }
    if(!strncmp(mode,"never",5)) return 1;
    char *m=mode; int late=!strncmp(m,"late",4),part=!strncmp(m,"part",4);
    if(late) m+=5;
    if(part) n=(unsigned)atoi(m+4);
    if(!strncmp(m,"still",5)) n=(unsigned)atoi(m+5);
    const uint32_t *src=scene();
    if(late) {
        signal(SIGCHLD,SIG_IGN);
        pid_t k=fork();
        if(k) return k>0;
        usleep(3000);
        for(unsigned half=1;half<3;half++) { for(size_t i=0;i<(size_t)o->h*o->row/8*half;i++) ((volatile uint32_t *)o->px)[i]=0xff808080u; usleep(500*half); }
        for(unsigned r=o->h;r--;) {
            uint32_t line[4096]; const uint32_t *from=src+(size_t)((r*2560/o->h+8*n)%2560)*1096;
            for(unsigned c=0;c<o->w;c++) line[c]=r<32 && c<32 ? 0xff000000u|n : from[c*1096/o->w];
            memcpy((char *)o->px+(size_t)r*o->row,line,o->w*4);
        }
        _exit(0);
    }
    if(part) {
        for(unsigned r=0;r<o->h;r++) memcpy((char *)o->px+(size_t)r*o->row,src+(size_t)((r*2560/o->h+8*n)%2560)*1096,o->w*3);
        return 1;
    }
    for(unsigned r=0;r<o->h;r++) {
        uint32_t *dst=(uint32_t *)((char *)o->px+(size_t)r*o->row);
        const uint32_t *from=src+(size_t)((r*2560/o->h+8*n)%2560)*1096;
        if(o->w==1096) memcpy(dst,from,4384); else for(unsigned c=0;c<o->w;c++) dst[c]=from[c*1096/o->w];
        if(r<32) for(unsigned c=0;c<32;c++) dst[c]=0xff000000u|n;
    }
    return 1;
}
signed char CARenderServerCaptureDisplay(uint32_t port,const void *name,void *surface,int x,int y) { (void)port;(void)name;(void)surface;(void)x;(void)y; return 0; }
int IOMobileFramebufferGetMainDisplay(void **fb) { const char *v=getenv("PDX_FAKE_FB"); static int d; *fb=v ? &d : NULL; return v ? 0 : (int)0xe00002e2u; }
int IOMobileFramebufferGetDisplaySize(void *fb,double *size) { (void)fb; size[0]=1096; size[1]=2560; return 0; }
int IOMobileFramebufferGetLayerDefaultSurface(void *fb,int layer,void **s) { (void)fb; (void)layer; *s=NULL; return (int)0xe00002c7u; }

static int class_,space_,pools;
void *objc_getClass(const char *n) { return getenv("PDX_FAKE_NOLS") || strcmp(n,"LSApplicationWorkspace") ? NULL : &class_; }
void *sel_registerName(const char *n) {
    static const char *const known[]={"respondsToSelector:","defaultWorkspace","applicationIsInstalled:","openApplicationWithBundleID:","openSensitiveURL:withOptions:","openURL:"};
    for(unsigned i=0;i<sizeof known/sizeof *known;i++) if(!strcmp(known[i],n)) return (void *)(uintptr_t)known[i];
    abort();
}
void *objc_autoreleasePoolPush(void) { return &pools; }
void objc_autoreleasePoolPop(void *p) { if(p!=&pools) abort(); }
void *objc_msgSend(void *self,const char *sel,void *a,void *b) {
    if(!strcmp(sel,"respondsToSelector:")) return (void *)(uintptr_t)((self==&class_)==!strcmp(a,"defaultWorkspace"));
    if(!strcmp(sel,"defaultWorkspace") && self==&class_) return &space_;
    if(self!=&space_) abort();
    const Obj *o=a;
    if(strstr(sel,"URL") && (o->kind!=URL || b)) abort();
    if(!strcmp(sel,"applicationIsInstalled:")) return (void *)(uintptr_t)!strncmp(o->text,"com.apple.",10);
    if(!strcmp(sel,"openApplicationWithBundleID:")) return (void *)(uintptr_t)(strcmp(o->text,"com.apple.locked")!=0);
    return (void *)(uintptr_t)(!strncmp(o->text,"prefs:",6) || !strncmp(o->text,"https:",6));
}
