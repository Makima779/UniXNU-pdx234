#include <cstdio>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#define IOMallocData malloc
#define IOFreeData(X,Y) free(X)
unsigned cellPhysical=1,now=50000;
uint32_t dMs(uint64_t){return now;}
static unsigned native_modem_ipa[1],native_modem_stats[2]={1,0},gGlinkMStarted=1,gIpcUp=1;
static unsigned native_data_persist_state,native_data_persist_header,native_data_persist_errors,runs61;
static int pdx_cc_pid71;
enum {IFatalMs=0,MGlink=1,kEvMGlink=1};
static void wake(unsigned){}
#include "pdxpower/PdxBridge76.h"
static Bridge76 x;
static void clear(){
 for(auto &r:x.rx)while(r.count)Queue76::done(r.take());
 memset(&x,0,sizeof x);for(unsigned s=1;s<=11;s++)cbq_server_new(&x.b,s,1,3,4);
}
static void syncChannel(unsigned ch){
 uint8_t q[]={1,11,0,0,0,0,0,1,0x27,0,0,0};
 x.host(ch,q,sizeof q);
}
static void sendGet(unsigned ch,unsigned i,unsigned s,unsigned m){
 uint8_t q[]={1,12,0,0,(uint8_t)s,x.b.client[i].cid,0,1,0,(uint8_t)m,0,0,0};
 x.host(ch,q,sizeof q);
}
static void testNasRetirement(){
 for(unsigned path=0;path<4;path++)for(unsigned m=0;m<2;m++)for(unsigned guard=0;guard<10;guard++){
  clear();
  const unsigned ch=1,slot=cbq_client_alloc(&x.b,ch,3);
  assert(slot<CBQ_MAX_CLIENTS);
  auto &c=x.b.client[slot];
  const uint8_t cid=c.cid;
  const unsigned port=cbq_port85(&x.b,slot);
  const uint16_t msg=m?3:0x4f;
  assert(x.allocNasMuxTxn128(1,false,slot,port,ch,cid,0xabcd,msg));
  auto &e=x.nasTxn128[0];
  switch(guard){
   case 1:e.internal=1;break;
   case 2:e.abandoned=1;break;
   case 3:cbq_client_free(&x.b,slot);break;
   case 4:cbq_client_free(&x.b,slot);++x.b.epoch85[slot];c.release_pending=0;
          x.b.last_cid[ch][3]=0;assert(cbq_client_alloc(&x.b,ch,3)==(int)slot&&c.cid==cid);break;
   case 5:x.stopped91=6;break;
   case 6:c.service=4;break;
   case 7:c.channel=0;break;
   case 8:c.cid++;break;
   case 9:e.vSlot=CBQ_MAX_CLIENTS;break;
  }
  memset(x.out,0x5a,sizeof x.out);
  switch(path){
   case 0:x.retireNasPoolSub132(1);break;
   case 1:x.reapNasTxn128(now+14999);assert(e.used&&!x.rx[ch].count);x.reapNasTxn128(now+15000);break;
   case 2:
    for(unsigned j=1;j<=x.kNasTxnCap128;j++){
     assert(!x.rx[ch].count);
     assert(x.allocNasMuxTxn128(1,true,slot,port,ch,cid,0,0x45));
    }
    assert(e.used&&e.internal&&e.msg==0x45);break;
   case 3:x.retireAllNasPools128();break;
  }
  assert(path==2||!e.used);
  for(auto byte:x.out)assert(byte==0x5a);
  assert(!x.rx[0].count&&x.rx[ch].count==!guard);
  if(!guard){
   auto *p=x.rx[ch].take();
   assert(p&&p->len==20);
   const uint8_t *q=p->d;
   assert(q[4]==3&&q[5]==cid&&q[6]==2&&cbq_rd16(q+7)==0xabcd&&cbq_rd16(q+9)==msg);
   assert(q[13]==2&&cbq_rd16(q+14)==4&&cbq_rd16(q+16)==!m&&cbq_rd16(q+18)==(m?0:0x4a));
   Queue76::done(p);
  }
 }
 puts("PASS NAS 4 paths x 2 messages x 10 client states");
}
int main(){
 testNasRetirement();
 clear();
 int i=cbq_client_alloc(&x.b,0,11);sendGet(0,i,11,47);assert(x.held89);
 x.active89=x.card89=x.have89=1;x.channel89=0;x.ic89[0]=8;
 syncChannel(1);
 printf("secondary sync: primary active=%u card=%u held=%u cache=%u\n",x.active89,x.card89,!!x.held89,x.have89);
#ifdef EXPECT91
 assert(x.active89&&x.card89&&x.held89&&x.have89);
#endif
 clear();
 i=cbq_client_alloc(&x.b,0,2);int j=cbq_client_alloc(&x.b,1,3);
 x.head=250;
 for(int k=0;k<10;k++){sendGet(0,i,2,45);sendGet(1,j,3,36);}
 syncChannel(0);
 printf("sync primary: queued=%u other live=%u stale jobs=%u\n",x.count,x.b.client[j].used,x.count-10);
#ifdef EXPECT91
 assert(x.count==10);for(unsigned k=0;k<10;k++)assert(x.jobs[(250+k)%256].r.channel==1);
#endif
 clear();
 x.verify90=now-4000;x.work89();assert(x.verifySlot90);
 x.reset89();
 printf("reset: pending private mode check=%u\n",!!x.verifySlot90);
#ifdef EXPECT91
 assert(!x.verifySlot90);
#endif
 clear();
 i=cbq_client_alloc(&x.b,0,2);unsigned port=cbq_port85(&x.b,i);
 syncChannel(0);
 uint8_t response[]={2,1,0,45,0,11,0,2,4,0,0,0,0,0,1,1,0,5};
 x.remote(port,3,4,response,sizeof response);
 printf("late reply before DEL_CLIENT: bad=%u stale=%u\n",x.bad,x.stale85);
#ifdef EXPECT91
 assert(!x.bad&&x.stale85==1);
#endif
 clear();
 // Physical USIM DETECTED without PRI_GW: read through nonprovisioning
 // slot 1 only. This request never allocates or alters PRI_GW.
 uint8_t ext[64]={2,255,255,255,255,0,2,1,0,0,0,0,1,2,1,0,0,0,0,7,0xa0,0,0,0,0x87,0x10,2};
 ext[34]=1;
 assert(x.tape.extended82(ext,40));
 assert(x.tape.first92.primary==1&&x.tape.first92.eligible&&x.tape.aidLen90==7&&!x.tape.gwReady90&&!x.tape.gwPhysical90);
 x.tape.ready=x.card89=x.stamp89=1;
 {int nas=cbq_client_alloc(&x.b,0,3);assert(nas>=0);
  x.nas102[x.nnas102++]={1,x.b.client[nas].cid,0,1,cbq_port85(&x.b,nas),0x34,13,7,0,0,1,0,{}};}
 x.work89();assert(x.count==5);
 auto &im=x.jobs[1];assert(im.r.service==11&&cbq_rd16(im.sdu+3)==32&&im.sdu[10]==4&&im.sdu[11]==7&&im.r.len==36);
 assert(!memcmp(im.sdu+12,ext+20,7));
 x.reset89();assert(x.count==0&&!x.tape.aidLen90&&!im.sdu[12]);
 ext[28]=1;assert(x.tape.extended82(ext,40)&&!x.tape.aidLen90&&!x.tape.latest92.eligible);
 ext[28]=0;ext[14]=2;assert(x.tape.extended82(ext,40)&&!x.tape.aidLen90);
 ext[14]=1;ext[20]=1;assert(x.tape.extended82(ext,40)&&!x.tape.aidLen90);
 assert(!x.tape.extended82(ext,39));
 clear();
 return 0;
}
