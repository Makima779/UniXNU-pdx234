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
 assert(!allow85(1,32,a,0)&&!allow85(2,46,a,0)&&!allow85(11,56,a,0));
 x.work89();assert(!x.count);
 x.tape.ready=x.card89=x.stamp89=1;
 for(int s=2;s<=11;s++)cbq_server_new(&x.b,s,1,3,4);
 x.work89();assert(x.count==5);
 int id=cbq_client_alloc(&x.b,0,226);assert(id>=0);x.cid89=x.b.client[id].cid;x.active89=1;
 x.indicate89();auto *q=x.rx[0].take();assert(q&&q->len==49&&q->d[16]==0);Queue76::done(q);
 for(unsigned i=0;i<5;i++){
   auto &j=x.jobs[i];unsigned l=i==0?10:9;
   uint8_t resp[40]={2,0,0,0,0,0,0, 2,4,0,0,0,0,0, 0x10,2,0,0x90,0, 0x11,0,0,0,0};
   memcpy(resp+1,j.sdu+1,4);cbq_wr16(resp+5,i<2?17+l:7);
   cbq_wr16(resp+20,l+2);cbq_wr16(resp+22,l);
   if(i==1){resp[24]=8;resp[25]=9;}
   x.remote(j.r.local_port,3,4,resp,i<2?24+l:14);
 }
 assert(x.ok89==31&&x.have89==3&&x.cc89==0&&!x.bad);
 q=x.rx[0].take();assert(q&&q->len==62);Queue76::done(q);
 q=x.rx[0].take();assert(q&&q->len==73);Queue76::done(q);
 assert(!x.rx[0].count);
 x.reset89();assert(!x.have89&&!x.active89&&!x.im89[7]);
 x.count=0;x.tape.ready=0;x.held89=10;now=8009;x.work89();assert(!x.count);
 now=8010;x.work89();assert(x.count==1&&x.delay89==8000);
 x.held89=8010;x.tape.ready=1;now=8350;x.work89();assert(x.count==2&&x.delay89==340);
}
