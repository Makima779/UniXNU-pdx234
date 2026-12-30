#import "PdxCamSensorFeed.h"
#include "Fast.h"
static uint32_t (*pdx_file_orig)(id,SEL);
static uint32_t (*pdx_codec_orig)(id,SEL);
static SEL pdx_special[6];
static bool pdx_jpeg_always;
static char pdx_jpeg_key;
// c32: one answer per settings object, taken at its first question, so the codec and the file type agree when the switch is moved in between.
static bool pdx_wants_jpeg(id obj,uint32_t type,uint32_t codec){
 @synchronized(obj){
  NSNumber *known=objc_getAssociatedObject(obj,&pdx_jpeg_key);
  if(known)return known.boolValue;
  if(!type||!codec)return false;                                  // not filled in yet: no answer to keep
  bool special=false;
  for(SEL getter:pdx_special)if(((uint32_t(*)(id,SEL))objc_msgSend)(obj,getter)){special=true;break;}
  const bool fast=pdx_jpeg_always||([PdxCamSensorFeed options]&1u);
  const bool yes=chooseCodec(codec,type,fast,special)!=codec;
  objc_setAssociatedObject(obj,&pdx_jpeg_key,@(yes),OBJC_ASSOCIATION_RETAIN);
  if(yes)os_log_error(pdx_cam_fig_log(),"c32: photo %x/%x -> jpeg/jfif",codec,type);
  return yes;
 }
}
static uint32_t pdx_jpeg(id obj,SEL s){
 const uint32_t t=pdx_file_orig(obj,s);
 return pdx_wants_jpeg(obj,t,pdx_codec_orig(obj,sel_registerName("outputFormat")))?chooseFile(t,true,false):t;
}
static uint32_t pdx_jpeg_codec(id obj,SEL s){
 const uint32_t c=pdx_codec_orig(obj,s),t=pdx_file_orig(obj,sel_registerName("outputFileType"));
 return pdx_wants_jpeg(obj,t,c)?chooseCodec(c,t,true,false):c;
}
// 24A446 BWPhotoEncoderController +0x94 reads vtCompressionProperties,
// then Quality. Leave HEIF, special captures and metadata dictionaries alone.
static NSDictionary *(*pdx_vt_orig)(id,SEL);
static NSDictionary *pdx_quality(id obj,SEL cmd){
 NSDictionary *base=pdx_vt_orig(obj,cmd);
 if(([PdxCamSensorFeed options]&(1u<<23)) ||
    (base&&![base isKindOfClass:[NSDictionary class]]))return base;
 const auto codec=pdx_codec_orig(obj,sel_registerName("outputFormat"));
 const auto type=pdx_file_orig(obj,sel_registerName("outputFileType"));
 if(codec==0x6a706567u){
  for(SEL g:pdx_special)if(((uint32_t(*)(id,SEL))objc_msgSend)(obj,g))return base;
 }else if(!pdx_wants_jpeg(obj,type,codec))return base;
 NSMutableDictionary *copy=base?[base mutableCopy]:[NSMutableDictionary dictionary];
 copy[@"Quality"]=@(0.92f);
 return [copy copy];
}
static void pdx_fast_photo_install(){
 const char *mode=getenv("PDX_CAM_PHOTO");
 pdx_jpeg_always=mode&&!strcmp(mode,"jpeg");
 Class settings=objc_getClass("FigCaptureStillImageSettings");
 Method m=class_getInstanceMethod(settings,sel_registerName("outputFileType"));
 if(!m||method_getNumberOfArguments(m)!=2)return;
 char ty[16];
 method_getReturnType(m,ty,sizeof ty);
 if(ty[0]!='I'&&ty[0]!='i')return;
 Method codec=class_getInstanceMethod(settings,sel_registerName("outputFormat"));
 if(!codec||method_getNumberOfArguments(codec)!=2)return;
 method_getReturnType(codec,ty,sizeof ty);
 if(ty[0]!='I'&&ty[0]!='i')return;
 const char *keys[]={"rawOutputFormat","rawOutputFileType","bracketImageCount","depthDataDeliveryEnabled","portraitEffectsMatteDeliveryEnabled","constituentPhotoDeliveryEnabled"};
 for(int i=0;i<6;i++){
  pdx_special[i]=sel_registerName(keys[i]);
  Method g=class_getInstanceMethod(settings,pdx_special[i]);
  if(!g||method_getNumberOfArguments(g)!=2)return;
  method_getReturnType(g,ty,sizeof ty);
  if(!strchr("iIBcCQq",ty[0]))return;
 }
 pdx_file_orig=reinterpret_cast<decltype(pdx_file_orig)>(method_getImplementation(m));
 pdx_codec_orig=reinterpret_cast<decltype(pdx_codec_orig)>(method_getImplementation(codec));   // both before either swap
 method_setImplementation(codec,reinterpret_cast<IMP>(pdx_jpeg_codec));
 method_setImplementation(m,reinterpret_cast<IMP>(pdx_jpeg));
 Method quality=class_getInstanceMethod(settings,sel_registerName("vtCompressionProperties"));
 if(quality&&method_getNumberOfArguments(quality)==2){
  method_getReturnType(quality,ty,sizeof ty);
  if(ty[0]=='@'){
   pdx_vt_orig=reinterpret_cast<decltype(pdx_vt_orig)>(method_getImplementation(quality));
   method_setImplementation(quality,reinterpret_cast<IMP>(pdx_quality));
  }
 }
 os_log_error(pdx_cam_fig_log(),"v35: photo switch always=%d quality=%d",(int)pdx_jpeg_always,pdx_vt_orig!=nullptr);
}
