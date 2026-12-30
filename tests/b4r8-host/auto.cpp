#include "fixture.h"
static Bridge76 &br76=br;
enum {IInitRes=1,KQTo=0,QDpm=1,QWda,QDsdBind,QDataOn,QDsdSys,QWdaGet,DdsEnd};
unsigned native_modem_r11[1],netAbort,cellEnabled,netMode,netSealed,netStopPending,gQmiHandle;
unsigned gIpaClk=1,gIpaModemReady=1,gIpaUcReady=1,gQmiMask,gProvPhase,cellOwner,netWda=1;
int gQmiCur=-1,stage=1,initFail;
struct {unsigned fault,cold=1,closed,armed,installed=1,result;} c30;
struct {unsigned iface;} cn;
struct {unsigned up,txOnly,initStep,va=1,errSaved=1;int initRc;} gD;
struct {unsigned st=DdsEnd,cur=1,curType,why,ok=~0u;} dds123;
struct {unsigned txOpen;} cc124;
struct {unsigned preMask,preMs,preSub,preSubMs;
void change(unsigned &m,unsigned &t,unsigned v,unsigned now){if(m!=v){m=v;t=now;}}} ga5;
bool netLive(){return false;} bool ccOwner124(){return false;} bool ddsBusy(){return false;}
int cStage(){return stage;}int dInit(){stage=4;gD.up=1;return initFail;}
unsigned ccReady123(){return 0;}
#include "auto-def.inc"
bool ccAutoQueuePdn126(const char*,unsigned st,uint32_t,bool,unsigned now){
 auto126.st=st;auto126.stageAt=now;return true;
}
#include "pump.inc"
void disable(){
#include "off.inc"
}
void init(){
 fresh();auto126={};initFail=netMode=gQmiMask=gD.up=0;stage=1;gNow=58335;
 for(unsigned m=0;m<4;m++)for(unsigned f=0;f<2;f++)br.slotMux129(m,f).state=br.Off123;
 br.single126=0;br.sahOpens93=1;br.live105=2;br.reg101=1;br.modeSeen89=1;br.mode89=0;
 br.subNet132[0].reg=1;br.stage93=5;br.reason93=10;br.commit93=1;
 br.imss128.stage=Bridge76::ImssDone128;br.imss128.closed=br.imss128.setHave=1;
}
int main(){
 init();initFail=-1;ccAutoPump126();assert(auto126.err==A126ErrInit&&!br.a126Arming84);
 for(unsigned s=A126Wait;s<=A126Reopen;s++){
   init();for(unsigned i=A126Wait;i<s;i++)ccAutoPump126();
   assert(auto126.st==s);if(s>A126Wait)assert(br.a126Arming84);
   disable();assert(!br.a126Arming84&&!br.a126EarlyHold84);ccAutoPump126();assert(!br.a126Arming84);
   init();for(unsigned i=A126Wait;i<s;i++)ccAutoPump126();
   if(s==A126Wait)gNow=180000;
   else if(s==A126Reopen)gNow=220000;
   else {gNow+=12001;gQmiMask=1;stage=1;}
   ccAutoPump126();assert(auto126.st==A126Fail&&!br.a126Arming84&&!br.a126EarlyHold84);
 }
 init();br.lpa133.step=Lpa133::StepApdu;ccAutoPump126();assert(auto126.st==A126Wait&&!br.a126EarlyHold84);
 br.lpa133.step=Lpa133::StepIdle;
 for(int i=0;i<5;i++)ccAutoPump126();
 assert(auto126.st==A126Reopen&&br.a126Arming84&&br.a126EarlyHold84);
 br.sec132.rebind133=1;ccAutoPump126();assert(auto126.st==A126Reopen);
 gNow+=8000;assert(br.s2BounceSafe136b());
 br.sec132.rebind133=0;ccAutoPump126();assert(auto126.st==A126Done&&!br.a126Arming84&&!br.a126EarlyHold84);
 puts("PASS real A126 pump, init failure, all 6 auto-off + timeout states, APDU/rebind, bounded deferral, arm success");
}
