#include <initializer_list>
#include <cassert>
#include <cstring>
#include <cstdio>
#include <cstdint>
#include <mutex>
#include <thread>
#include <atomic>
#define QF(...) ((void)0)
struct Tlv {const uint8_t *v;unsigned n;};
bool tlv(const uint8_t*,unsigned,unsigned,Tlv&){return false;}
void qadd(const char*){}
std::mutex lock73;auto lk73=&lock73;
thread_local bool held;
void IOLockLock(std::mutex *m){assert(!held);m->lock();held=true;}
void IOLockUnlock(std::mutex *m){assert(held);held=false;m->unlock();}
unsigned now84=42332,gQmiMask,gProvPhase,cellPhysical=1,native_modem_ipa[1],gModemBusy;
constexpr unsigned IFatalMs=0,kEvMGlink=0;
bool gQmiFresh;
int gQmiCur=-1;
unsigned dMs(int){return now84;}
unsigned nload(unsigned &v){return __atomic_load_n(&v,__ATOMIC_ACQUIRE);}
struct {unsigned close,ready;} ev79;
struct Ga5Trace {
 unsigned isdrTries,isdrLastPhase,isdrLastRes,isdrLastErr;
 static void put(unsigned &v,unsigned n){__atomic_store_n(&v,n,__ATOMIC_RELEASE);}
 static unsigned get(unsigned &v){return nload(v);}
 void finish(unsigned,bool){}
} ga5;
struct {
 struct {unsigned len[4],ready;} tape;
 struct {bool pending;unsigned at;} gate109[2];
 unsigned firstReset91,cycles96,resetRequest92,lastResetReq132,down95,restart94,stopped91,isdrExtBusy133,b;
 struct {unsigned rebind133;} sec132;
 bool busy;
 bool lpaBusy136b()const{return busy||isdrExtBusy133;}
} br76;
void *cbq_server_find(unsigned*,unsigned){return lk73;}
void wake(unsigned){assert(!held);}
void IOSleep(unsigned);
#include "isdr.inc"
char cellReply[128];
void boot(){
#include "retry.inc"
}
unsigned delays[3],steps;
bool racing=false;
std::atomic<int> turn{0};
void IOSleep(unsigned ms){
 assert(!held);
 if(racing){turn.store(1);while(turn.load()!=2)std::this_thread::yield();return;}
 now84+=ms;
 if(ms!=25){assert(steps<3);delays[steps++]=ms;return;}
 assert(esPhase84()==1&&br76.isdrExtBusy133);gQmiMask=0;
 esReply(nullptr,0,1,steps==3?0x5e:3);
}
void closeStart(){
 gQmiMask=0;es.ch=3;es.phase=5;es.closeTries=0;br76.isdrExtBusy133=1;
 br76.tape.len[0]=br76.tape.len[1]=br76.tape.len[2]=1;
}
int main(){
 es.slot=es.valid=true;br76.gate109[0]={true,41179};
 boot();
 assert(ga5.isdrTries==4&&steps==3&&delays[0]==100&&delays[1]==150&&delays[2]==250&&ga5.isdrLastErr==0x5e);
 assert(!br76.isdrExtBusy133&&!esPhase84());
 for(unsigned e:{1u,5u,0x1cu,0x25u,0x5eu,0xffffu})assert(!isTransientIsdrOpenErr109(1,e));
 assert(!isTransientIsdrOpenErr109(0,0));
 esResult84(1,1,3);now84=10;br76.gate109[0].at=now84-2149;
 assert(retryEarlyIsdr109(100)&&!retryEarlyIsdr109(101));assert(!retryEarlyIsdr109(~0u));
 br76.gate109[1]={true,now84-2250};assert(!retryEarlyIsdr109(0));br76.gate109[1]={};
 br76.gate109[0].at=now84+1;assert(!retryEarlyIsdr109(0));br76.gate109[0].at=now84;
 for(auto p:{&br76.cycles96,&br76.firstReset91,&br76.stopped91,&br76.resetRequest92,&br76.sec132.rebind133,&br76.isdrExtBusy133,&br76.tape.ready,&es.ch,&ev79.close,&gQmiMask,&gProvPhase}){
   *p=1;assert(!retryEarlyIsdr109(0));*p=0;
 }
 br76.busy=true;assert(!retryEarlyIsdr109(0));br76.busy=false;
 puts("PASS real boot loop 100/150/250, final error, permanent exclusions, wrap, oldest gate, reset/LPA");
 for(unsigned i=0;i<4;i++){
   closeStart();
   if(i&1)esFailed84(0xfffe,true);else esReply(nullptr,0,1,3);
   assert(es.ch==3&&es.closeTries==1&&gQmiMask==(1u<<QEs)&&br76.isdrExtBusy133);
   gQmiMask=0;
   if(i&2)esFailed84(0xfffe,true);else esReply(nullptr,0,1,3);
   assert(!es.ch&&!es.phase&&!br76.isdrExtBusy133&&!br76.tape.ready&&!ev79.close&&!gQmiMask);
 }
 closeStart();esFailed84(0xfffc,false);assert(!es.ch&&!es.phase&&!br76.isdrExtBusy133);
 closeStart();es.started=now84-11500;gQmiCur=QEs;gQmiMask=1u<<QEs;esDeadline84();
 assert(!es.ch&&!es.phase&&!br76.isdrExtBusy133&&!gQmiMask&&gQmiCur==-1);
 closeStart();esReply(nullptr,0,1,3);gQmiMask=0;esReply(nullptr,0,0,0);
 assert(!es.ch&&!es.phase&&!br76.isdrExtBusy133&&br76.tape.ready&&ev79.close);
 puts("PASS close failure/timeout combinations, missing peer, deadline, successful retry only publishes tape");
 racing=true;
 std::thread worker([]{
   while(turn.load()!=1)std::this_thread::yield();
   assert(esPhase84()==1&&br76.isdrExtBusy133);gQmiMask=0;esReply(nullptr,0,1,3);
   IOLockLock(lk73);assert(!br76.isdrExtBusy133);br76.isdrExtBusy133=1;IOLockUnlock(lk73);
   turn.store(2);
 });
 esimCommand("isdr",cellReply,sizeof cellReply,0);worker.join();
 assert(br76.isdrExtBusy133==1&&!es.phase);
 puts("PASS threaded interleaving, old waiter cannot clear newer reservation, no sleeps under lock");
}
