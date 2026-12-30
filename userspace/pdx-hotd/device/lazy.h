#pragma once
// System frameworks are found at run time, only inside the short-lived helper process, so the service itself links libSystem and libz only.
// tests/dsc_symbols.py checks this table against the 24A446 shared cache.
#include <dlfcn.h>
#define QUARTZ "/System/Library/Frameworks/QuartzCore.framework/QuartzCore"
#define SURFACE "/System/Library/Frameworks/IOSurface.framework/IOSurface"
#define CORE "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
#define MOBILE_FB "/System/Library/PrivateFrameworks/IOMobileFramebuffer.framework/IOMobileFramebuffer"
#define SERVICES "/System/Library/Frameworks/CoreServices.framework/CoreServices"
#define OBJC "/usr/lib/libobjc.A.dylib"
#define LAZY(X) \
    X(QUARTZ,CARenderServerRenderDisplay,signed char,(uint32_t,const void *,void *,int,int)) \
    X(QUARTZ,CARenderServerCaptureDisplay,signed char,(uint32_t,const void *,void *,int,int)) \
    X(SURFACE,IOSurfaceCreate,void *,(const void *)) \
    X(SURFACE,IOSurfaceLock,int,(void *,uint32_t,uint32_t *)) \
    X(SURFACE,IOSurfaceUnlock,int,(void *,uint32_t,uint32_t *)) \
    X(SURFACE,IOSurfaceGetBaseAddress,void *,(void *)) \
    X(SURFACE,IOSurfaceGetBytesPerRow,size_t,(void *)) \
    X(CORE,CFDictionaryCreate,void *,(const void *,const void **,const void **,long,const void *,const void *)) \
    X(CORE,CFNumberCreate,void *,(const void *,long,const void *)) \
    X(CORE,CFStringCreateWithCString,void *,(const void *,const char *,uint32_t)) \
    X(CORE,CFURLCreateWithString,void *,(const void *,const void *,const void *)) \
    X(CORE,CFRelease,void,(const void *)) \
    X(MOBILE_FB,IOMobileFramebufferGetMainDisplay,int,(void **)) \
    X(MOBILE_FB,IOMobileFramebufferGetDisplaySize,int,(void *,double *)) \
    X(MOBILE_FB,IOMobileFramebufferGetLayerDefaultSurface,int,(void *,int,void **)) \
    X(OBJC,objc_getClass,void *,(const char *)) \
    X(OBJC,sel_registerName,void *,(const char *)) \
    X(OBJC,objc_autoreleasePoolPush,void *,(void)) \
    X(OBJC,objc_autoreleasePoolPop,void,(void *)) \
    X(OBJC,objc_msgSend,void,(void))
#define LAZY_DATA(X) \
    X(SURFACE,kIOSurfaceWidth) X(SURFACE,kIOSurfaceHeight) X(SURFACE,kIOSurfaceBytesPerElement) X(SURFACE,kIOSurfaceBytesPerRow) \
    X(SURFACE,kIOSurfacePixelFormat) X(CORE,kCFTypeDictionaryKeyCallBacks) X(CORE,kCFTypeDictionaryValueCallBacks)

static const char *lazy_missing; // first name that could not be found
static void *lazy_find(const char *image,const char *name) {
#ifndef __APPLE__
    image=getenv("PDX_FAKE_FW"); // the test library exports the same names
#endif
    void *h=image ? dlopen(image,RTLD_LAZY|RTLD_LOCAL) : NULL,*p=h ? dlsym(h,name) : NULL;
    if(!p && !lazy_missing) lazy_missing=name;
    return p;
}
#define X(image,name,type,args) typedef type (*name##_t) args;
LAZY(X)
#undef X
// L(name) is the typed function, D(name) the address of the exported variable.
#define L(name) ((name##_t)lazy_table[LAZY_##name])
#define D(name) (lazy_table[LAZY_##name])
enum {
#define X(image,name,type,args) LAZY_##name,
    LAZY(X)
#undef X
#define X(image,name) LAZY_##name,
    LAZY_DATA(X)
#undef X
    LAZY_COUNT };
static void *lazy_table[LAZY_COUNT];
static int lazy_load(const char *image) {
    int ok=1;
#define X(from,name,type,args) if(!strcmp(image,from) && !(lazy_table[LAZY_##name]=lazy_find(from,#name))) ok=0;
    LAZY(X)
#undef X
#define X(from,name) if(!strcmp(image,from) && !(lazy_table[LAZY_##name]=lazy_find(from,#name))) ok=0;
    LAZY_DATA(X)
#undef X
    return ok;
}
