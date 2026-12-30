#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <pthread.h>
extern void nx789j_vt_register_decoders(void);
extern void nx789j_vt_register_encoders(void);
static pthread_once_t once=PTHREAD_ONCE_INIT;
#ifdef __APPLE__
#include <os/log.h>
#include <unistd.h>
#include "pdx_transport.h"
static int ready(void){
 int port=pdx_open();
 if(port<0)return 0;
 struct iris_device_info info;memset(&info,0,sizeof(info));
 int rc=pdx_call(port,IRIS_IOC_GET_INFO,&info);
 pdx_close(port);
 os_log_error(OS_LOG_DEFAULT,"iris-d5 info pid=%d rc=%d flags=%x codecs=%x",getpid(),rc,info.flags,info.codecs_mask);
 return !rc&&(info.flags&IRIS_INFO_FW_PRESENT);
}
#endif
static void bind_iris(void){
 nx789j_vt_register_decoders();
 nx789j_vt_register_encoders();
}
#ifdef __APPLE__
static void *late_register(void *unused){
 (void)unused;
 for(unsigned n=0;n<6;++n){
  usleep(50000u<<n);
  if(ready()){
   os_log_error(OS_LOG_DEFAULT,"iris-d5 late service ready pid=%d",getpid());
   pthread_once(&once,bind_iris);
   return NULL;
  }
 }
 os_log_error(OS_LOG_DEFAULT,"iris-d5 no service pid=%d, retaining software codecs",getpid());
 return NULL;
}
static void try_register(void){
 if(ready()){pthread_once(&once,bind_iris);return;}
 pthread_t thread;
 if(!pthread_create(&thread,NULL,late_register,NULL))pthread_detach(thread);
 else os_log_error(OS_LOG_DEFAULT,"iris-d5 cannot schedule retry");
}
#endif
__attribute__((visibility("default"))) void UniXNUVideoRegister(void){
 const char *enabled=getenv("UNIXNU_VIDEO");
 if(!enabled || strcmp(enabled,"1"))return;
 char pid[16];snprintf(pid,sizeof(pid),"%d",(int)getpid());
 const char *done=getenv("UNIXNU_VIDEO_PID");   /* H8.videodecoder and UniXNUVideo.dylib may both be loaded here */
 if(done && !strcmp(done,pid))return;
 setenv("UNIXNU_VIDEO_PID",pid,1);
#ifdef __APPLE__
 static pthread_once_t started=PTHREAD_ONCE_INIT;
 pthread_once(&started,try_register);
#else
 pthread_once(&once,bind_iris);
#endif
}
__attribute__((constructor)) static void attach(void){
#ifdef __APPLE__
 const char *e=getenv("UNIXNU_VIDEO");
 os_log_error(OS_LOG_DEFAULT,"iris-d5 attach pid=%d enabled=%d",getpid(),e&&!strcmp(e,"1"));
#endif
 UniXNUVideoRegister();
}
__attribute__((visibility("default"))) void H8Register(void){UniXNUVideoRegister();}
__attribute__((visibility("default"))) void HEVCH9EncoderRegister(void){UniXNUVideoRegister();}
