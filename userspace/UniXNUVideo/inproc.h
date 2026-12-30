/* Build VideoToolbox sessions in this process, where the plug-in is loaded. */
#pragma once
#include <dlfcn.h>
extern OSStatus VTCompressionSessionCreateWithOptions(CFAllocatorRef,int32_t,int32_t,CMVideoCodecType,CFDictionaryRef,CFDictionaryRef,CFAllocatorRef,
 VTCompressionOutputCallback,void *,CFDictionaryRef,VTCompressionSessionRef *);
extern OSStatus VTDecompressionSessionCreateWithOptions(CFAllocatorRef,CMVideoFormatDescriptionRef,CFDictionaryRef,CFDictionaryRef,
 const VTDecompressionOutputCallbackRecord *,CFDictionaryRef,VTDecompressionSessionRef *);
static CFDictionaryRef pdx_inproc(const char *name){
 CFStringRef *key=(CFStringRef *)dlsym(RTLD_DEFAULT,name);if(!key||!*key){printf("no %s\n",name);return NULL;}
 const void *k=*key,*v=kCFBooleanTrue;
 return CFDictionaryCreate(NULL,&k,&v,1,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
}
static OSStatus pdx_cs(CFAllocatorRef a,int32_t w,int32_t h,CMVideoCodecType c,CFDictionaryRef s,CFDictionaryRef p,CFAllocatorRef b,VTCompressionOutputCallback cb,void *x,VTCompressionSessionRef *o){
 CFDictionaryRef d=pdx_inproc("kVTCompressionSessionOption_AllowClientProcessEncode");
 OSStatus r=VTCompressionSessionCreateWithOptions(a,w,h,c,s,p,b,cb,x,d,o);if(d)CFRelease(d);return r;
}
static inline OSStatus pdx_ds(CFAllocatorRef a,CMVideoFormatDescriptionRef f,CFDictionaryRef s,CFDictionaryRef p,const VTDecompressionOutputCallbackRecord *cb,VTDecompressionSessionRef *o){
 CFDictionaryRef d=pdx_inproc("kVTDecompressionSessionOption_AllowClientProcessDecode");
 OSStatus r=VTDecompressionSessionCreateWithOptions(a,f,s,p,cb,d,o);if(d)CFRelease(d);return r;
}
#define VTCompressionSessionCreate pdx_cs
#define VTDecompressionSessionCreate pdx_ds
