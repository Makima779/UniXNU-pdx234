#include <errno.h>
#include <os/log.h>
#include <stdio.h>
#include <string.h>
#include <IOKit/IOKitLib.h>
#include "pdx_transport.h"
int pdx_open(void){
 io_service_t s=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceMatching("PdxIrisVideo"));
 if(!s){os_log_error(OS_LOG_DEFAULT,"iris-d5 match PdxIrisVideo failed");errno=ENODEV;return -1;}
 io_connect_t p=MACH_PORT_NULL;
 kern_return_t kr=IOServiceOpen(s,mach_task_self(),0,&p);
 IOObjectRelease(s);
 if(kr!=KERN_SUCCESS){os_log_error(OS_LOG_DEFAULT,"iris-d5 IOServiceOpen kr=%x",kr);errno=EACCES;return -1;}
 if(!MACH_PORT_VALID(p)||p>0x7fffffffU){if(MACH_PORT_VALID(p))IOServiceClose(p);errno=EIO;return -1;}
 return (int)p;
}
int pdx_close(int p){if(IOServiceClose((io_connect_t)p)){errno=EIO;return -1;}return 0;}
int pdx_call(int p,unsigned long cmd,void *arg){
 size_t len=IOCPARM_LEN(cmd),out=len;
 union {uint64_t align;unsigned char bytes[512];} tmp={0};
 if(!arg||!len||len>sizeof(tmp)){errno=EINVAL;return -1;}
 uint64_t status=0;uint32_t count=1;
 if(!(cmd&IOC_IN))memset(arg,0,len);
 kern_return_t kr=IOConnectCallMethod((io_connect_t)p,(uint32_t)(cmd&255),NULL,0,arg,len,&status,&count,&tmp,&out);
 if(kr!=KERN_SUCCESS||out!=len||count!=1||status){errno=kr==KERN_SUCCESS&&status&&status<256?(int)status:EIO;return -1;}
 if(cmd&IOC_OUT)memcpy(arg,&tmp,out);
 return 0;
}

int pdx_read_stats(int stats,char *buf,size_t *cap){
 if(!buf||!cap||!*cap){errno=EINVAL;return -1;}
 int p=pdx_open();if(p<0)return -1;
 struct pdx_stats v={0};int rc=pdx_call(p,stats?PDX_STATS:PDX_STATE,&v);
 int saved=errno;pdx_close(p);errno=saved;if(rc)return -1;
 size_t n=strnlen(v.text,sizeof(v.text));if(n>=*cap)n=*cap-1;
 memcpy(buf,v.text,n);buf[n]=0;*cap=n;return 0;
}
