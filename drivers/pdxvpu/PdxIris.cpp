#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOLocks.h>
#include <string.h>
#include "backend.h"
#include "sys/nx789j_iris.h"
extern "C" void proc_selfname(char *,int);
class PdxIrisVideo : public IOService {
 OSDeclareDefaultStructors(PdxIrisVideo)
public:
 void publish(){
  setName("PdxIrisVideo");
  setProperty("IOUserClientClass","PdxIrisClient");
  setProperty("NativeSandboxGrantProcess","iris_enc_test,iris_dec_test,cameracaptured,videocodecd,mediaplaybackd");
  registerService();
 }
};
OSDefineMetaClassAndStructors(PdxIrisVideo,IOService)
extern "C" int pdx_vpu_off(void);
static bool admitted(const char *n){
 static const char *const who[]={"iris_enc_test","iris_dec_test","cameracaptured","videocodecd","mediaplaybackd"};
 for(auto w:who)if(!strcmp(n,w))return true;
 return false;
}
/* The two test tools need pixel buffers to drive VideoToolbox; nobody else is named here. */
static void surfaceForTools(){
 static const char *const roots[]={"IOSurfaceRoot","IOCoreSurfaceRoot"};
 for(auto c:roots){
  auto match=IOService::serviceMatching(c);if(!match)continue;
  auto surface=IOService::copyMatchingService(match);match->release();if(!surface)continue;
  if(!surface->getProperty("NativeSandboxGrantProcess"))surface->setProperty("NativeSandboxGrantProcess","iris_enc_test,iris_dec_test");
  surface->release();return;
 }
}
static unsigned generation;
class PdxIrisClient : public IOUserClient {
 OSDeclareDefaultStructors(PdxIrisClient)
 IOLock *serial=nullptr;
 task_t owner=nullptr;
 int token=0;
 bool diagnostics=false;
 void end(){
  if(!serial)return;
  IOLockLock(serial);
  if(token){pdx_disconnect(token);token=0;}
  IOLockUnlock(serial);
 }
public:
 bool initWithTask(task_t t,void *sec,UInt32 type,OSDictionary *props) override {
  char name[64]={};proc_selfname(name,sizeof(name));
  if(type||!t||current_task()!=t||
    !admitted(name))return false;
  if(!IOUserClient::initWithTask(t,sec,type,props))return false;
  if(!strncmp(name,"iris_",5))surfaceForTools();
  else if(pdx_vpu_off())return false;
  diagnostics=!strcmp(name,"iris_enc_test");
  serial=IOLockAlloc();if(!serial)return false;
  unsigned id=__atomic_load_n(&generation,__ATOMIC_RELAXED);
  do {if(id>=0x7fffffffu)return false;}
  while(!__atomic_compare_exchange_n(&generation,&id,id+1,false,__ATOMIC_RELAXED,__ATOMIC_RELAXED));
  token=(int)(id+1);owner=t;return true;
 }
 bool start(IOService *s) override {return OSDynamicCast(PdxIrisVideo,s)&&IOUserClient::start(s);}
 IOReturn clientDied() override {return clientClose();}
 IOReturn clientClose() override {end();if(!isInactive())terminate();return kIOReturnSuccess;}
 void stop(IOService *s) override {end();IOUserClient::stop(s);}
 void free() override {end();if(serial)IOLockFree(serial);serial=nullptr;IOUserClient::free();}
 IOReturn externalMethod(uint32_t index,IOExternalMethodArguments *a,IOExternalMethodDispatch*,OSObject*,void*) override {
  static const unsigned long ops[]={0,IRIS_IOC_OPEN_SESSION,IRIS_IOC_DECODE_FRAME,IRIS_IOC_CLOSE_SESSION,
     IRIS_IOC_GET_INFO,IRIS_IOC_FLUSH_SESSION,IRIS_IOC_ENCODE_FRAME,IRIS_IOC_SET_ENC_PARAM,PDX_DIAG,PDX_STATE,PDX_STATS};
  if(!a||index>10||!index||current_task()!=owner||!serial)return kIOReturnBadArgument;
  if(index==8&&!diagnostics)return kIOReturnNotPrivileged;
  unsigned long cmd=ops[index];size_t n=IOCPARM_LEN(cmd);
  alignas(8) char buf[512]={};
  if(n>sizeof(buf)||!a->structureInput||!a->structureOutput||a->structureInputDescriptor||a->structureOutputDescriptor||
     a->scalarInputCount||a->scalarOutputCount!=1||!a->scalarOutput||
     a->structureInputSize!=n||a->structureOutputSize!=n)return kIOReturnBadArgument;
  if(cmd&IOC_IN)memcpy(buf,a->structureInput,n);
  IOLockLock(serial);
  if(!token){IOLockUnlock(serial);return kIOReturnNotOpen;}
  int rc=pdx_request(token,cmd,buf);
  IOLockUnlock(serial);
  a->scalarOutput[0]=(uint32_t)rc;
  if(rc||!(cmd&IOC_OUT))memset(buf,0,n);
  memcpy(a->structureOutput,buf,n);return kIOReturnSuccess;
 }
};
OSDefineMetaClassAndStructors(PdxIrisClient,IOUserClient)
extern "C" int pdx_iris_publish(void);
extern "C" int pdx_iris_publish(void){
 auto parent=IOService::getResourceService();if(!parent)return -19;
 auto service=OSTypeAlloc(PdxIrisVideo);if(!service)return -12;
 if(!service->init()||!service->attach(parent)){service->release();return -12;}
 if(!service->start(parent)){service->detach(parent);service->release();return -5;}
 service->publish();service->release();
 surfaceForTools();
 return 0;
}
