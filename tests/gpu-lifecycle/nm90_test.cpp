#include <cassert>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#define IOMallocData malloc
#define IOFreeData(X,Y) free(X)
unsigned cellPhysical=1,now=1803;
uint32_t dMs(uint64_t){return now;}
#include "pdxpower/PdxBridge76.h"
static Bridge76 x;
int main(){
 uint8_t a[10]={},z[10]={};
 assert(x.decode89(0x2fe2,a,10,z));a[0]=255;assert(!x.decode89(0x2fe2,a,10,z));
 a[0]=8;a[1]=9;assert(x.decode89(0x6f07,a,9,z)&&z[7]==15);a[5]=255;assert(!x.decode89(0x6f07,a,9,z));
 assert(!policy90(1,32,a,0)&&!policy90(2,46,a,0)&&!policy90(11,56,a,0));
 x.work89();assert(!x.count);
 x.tape.gwPhysical90=x.tape.ready=x.card89=x.stamp89=1;
 for(int s=2;s<=11;s++)cbq_server_new(&x.b,s,1,3,4);
 // c105: the NAS pair borrows an answered CC port instead of opening two clients.
 int nas=cbq_client_alloc(&x.b,0,3);assert(nas>=0);
 x.nas102[x.nnas102++]={1,x.b.client[nas].cid,0,1,cbq_port85(&x.b,nas),0x34,13,7,0,0,1,0,{}};
 x.work89();assert(x.count==5&&x.nint105==2);
 int id=cbq_client_alloc(&x.b,0,226);assert(id>=0);x.cid89=x.b.client[id].cid;x.active89=1;
 x.indicate89();auto *q=x.rx[0].take();assert(q&&q->len==53&&q->d[16]==0&&q->d[17]==0x15&&q->d[18]==1&&q->d[19]==0&&q->d[20]==1);Queue76::done(q);
 for(unsigned i=0;i<5;i++){
   auto &j=x.jobs[i];unsigned l=i==0?10:9;
   uint8_t resp[40]={2,0,0,0,0,0,0, 2,4,0,0,0,0,0, 0x10,2,0,0x90,0, 0x11,0,0,0,0};
   memcpy(resp+1,j.sdu+1,4);cbq_wr16(resp+5,i<2?17+l:7);
   cbq_wr16(resp+20,l+2);cbq_wr16(resp+22,l);
   if(i==1){resp[24]=8;resp[25]=9;}
   x.remote(j.r.local_port,3,4,resp,i<2?24+l:14);
 }
 assert(x.ok89==31&&x.have89==3&&x.cc89==0&&!x.bad);
 q=x.rx[0].take();assert(q&&q->len==66&&q->d[17]==0x15&&q->d[20]==1);Queue76::done(q);
 q=x.rx[0].take();assert(q&&q->len==77&&q->d[17]==0x15&&q->d[20]==1);Queue76::done(q);
 assert(!x.rx[0].count);
 x.reset89();assert(!x.have89&&!x.active89&&!x.im89[7]);
 x.count=0;x.tape.ready=0;x.held89=10;now=8009;x.work89();assert(!x.count);
 now=8010;x.work89();assert(x.count==1&&x.delay89==8000);
 x.held89=8010;x.tape.ready=1;now=8350;x.work89();assert(x.count==2&&x.delay89==340);
 uint8_t mode[]={1,1,0,0,1,1,0,0};
 for(unsigned v=0;v<256;v++){
   mode[3]=v;assert(policy90(2,46,mode,4)==(v<2));
   assert(!policy90(2,46,mode,8));
   for(unsigned s=0;s<256;s++)assert(!policy90(s,0x5500+v,mode,4));
   assert(!policy90(36,v,nullptr,0)&&!policy90(26,v,nullptr,0));
   if(v>=224)assert(!policy90(v,1,mode,4));
 }
 mode[3]=0;
 unsigned deny[][2]={{1,32},{1,33},{1,39},{1,40},{1,41},{1,162},{2,75},{3,51},{3,153},{9,32},{5,32},{5,33},{5,36},{11,34},{11,35},{11,56},{11,59},{11,110},{42,78},{42,52}};
 for(auto &d:deny)assert(!policy90(d[0],d[1],mode,4)&&!policy90(d[0],d[1],nullptr,0));
 uint8_t mask[]={1,4,0,1,0,0,0};
 assert(policy90(11,46,mask,7)&&policy90(2,1,mode,4)&&policy90(3,3,mode,4)&&policy90(42,37,mode,4));
 assert(policy90(2,84,mask,7)&&policy90(3,69,mode,4)&&policy90(9,68,mode,4)&&policy90(5,76,mode,4));
 uint8_t tt[]={0,4,0,3,0,8,0,0x10,1,0,1,0x81,1,0,0},out[20]={};
 assert(clean90(out,tt,15,20)==15&&!memcmp(out,tt,15));
 assert(!clean90(out,tt,14,20)&&!clean90(out,tt,15,14));tt[11]=0x10;assert(!clean90(out,tt,15,20));
 uint8_t ef[]={1,2,0,0,0,2,7,0,0xc5,0x6f,4,0,0x3f,0xff,0x7f,3,4,0,1,0,0,0};
 assert(policy90(11,33,ef,22)&&!policy90(11,32,ef,22)&&policy90(11,36,ef,15));
 ef[3]=2;assert(!policy90(11,33,ef,22));ef[3]=0;ef[8]=0xff;assert(!policy90(11,33,ef,22));
 memset(&x,0,sizeof x);
 for(int s=1;s<=11;s++)cbq_server_new(&x.b,s,1,3,4);
 int u=cbq_client_alloc(&x.b,0,11);unsigned port=cbq_port85(&x.b,u);
 uint8_t ev[100]={4,0,0,50,0,0,0,18,0,0};
 unsigned at=10;uint8_t prefix[]={1,0,0,0,2,1,0,0,0,0,1,2,7,0,0,0,0,7,0xa0,0,0,0,0x87,0x10,2};
 memcpy(ev+at,prefix,sizeof prefix);at+=sizeof prefix+7;ev[at]=1;ev[at+5]=1;at+=20;
 cbq_wr16(ev+8,at-10);cbq_wr16(ev+5,at-7);
 x.active89=x.tape.ready=x.card89=x.have89=1;x.ic89[0]=7;
 x.remote(port,3,4,ev,at);q=x.rx[0].take();assert(q&&q->len==at+11&&q->d[at+6]==33);Queue76::done(q);
 assert(x.card89&&x.active89&&x.have89&&x.tape.gwReady90&&x.tape.gwPhysical90&&x.tape.aidLen90==7&&x.ind90==1);
 ev[7]=19;ev[at]=23;ev[at+1]=3;ev[at+3]=2;at+=6;cbq_wr16(ev+5,at-7);
 x.remote(port,3,4,ev,at);q=x.rx[0].take();assert(q&&q->d[13]==18&&q->d[at]==20&&x.tape.converted90==1);Queue76::done(q);
 x.issued89=x.stamp89=1;now=9900;x.work89();assert(x.count==1&&x.jobs[0].sdu[10]==4&&x.jobs[0].r.len==36);
 ev[15]=0;x.remote(port,3,4,ev,at);Queue76::done(x.rx[0].take());
 assert(!x.have89&&!x.active89&&!x.ic89[0]&&!x.tape.aidLen90&&x.absent90==1);
 int di=cbq_client_alloc(&x.b,0,2);uint8_t req[]={1,16,0,0,2,x.b.client[di].cid,0,1,0,46,0,4,0,1,1,0,0};
 x.count=0;x.host(0,req,17);assert(x.count==1&&x.rn90==1);
 req[16]=4;x.host(0,req,17);q=x.rx[0].take();assert(q&&cbq_rd16(q->d+18)==94&&x.count==1);Queue76::done(q);
 uint8_t resp[]={2,1,0,45,0,20,0,2,4,0,0,0,0,0,1,1,0,5,16,2,0,1,0,17,1,0,0};
 x.remote(cbq_port85(&x.b,di),3,4,resp,27);Queue76::done(x.rx[0].take());
 assert(x.mode89==5&&x.rf90[2].reason==1&&!x.rf90[2].hw);
 for(unsigned i=0;i<13;i++)x.host(0,req,i);
}
