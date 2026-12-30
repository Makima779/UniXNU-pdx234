#define main lifecycleMain
#include "nm91_lifecycle.cpp"
#undef main
static Bridge76 &br76=x;
static int lk73=1,gIpcUp=1,native_modem_ipa[1];
constexpr unsigned IFatalMs=0,QData=1,QDelClient=6,kTxSlots=32,kCtrlPort=0xfffffffe,kLocalNode=1,kBcastNode=0xffffffff;
unsigned gTxCount=0,nDel=0,nSend=0,wantNode=3;
uint8_t lastTx102[512];unsigned lastLen102;
struct E{unsigned uim,revoked;void note(unsigned,unsigned,unsigned,const uint8_t*,unsigned){}}ev79;
void IOLockLock(int){}
void IOLockUnlock(int){}
uint32_t g32(const uint8_t *p){return cbq_rd16(p)|(unsigned(cbq_rd16(p+2))<<16);}
void p32(uint8_t*p,unsigned v){cbq_wr16(p,v);cbq_wr16(p+2,v>>16);}
void qrtrSend(unsigned type,unsigned sp,unsigned dn,unsigned dp,const uint8_t*data,unsigned len){
 assert(gTxCount<kTxSlots-4);++gTxCount;
 if(type==QDelClient){
    assert(cbq_range85(sp)&&dn==wantNode&&dp==kCtrlPort&&len==20&&g32(data)==6&&g32(data+4)==1&&g32(data+8)==sp);
    ++nDel;
 }else {++nSend;if(len<=sizeof lastTx102){memcpy(lastTx102,data,len);lastLen102=len;}}
}
void sample79(){}
struct TxSlot {uint32_t len; uint8_t data[4160];};
static int gGlinkM,gIpc,QcomGlinkArgument=-6,QcomGlinkOk,attempts93,mock93;
int qcom_glink_send(int*,int,uint8_t*,unsigned){++attempts93;return mock93;}
#include "pdxpower/PdxRoute76.inc"
static void start93(){
 clear();now=60500;x.nprobe104=10;native_modem_ipa[0]=0;
 x.tape.ready=x.card89=x.active89=x.modeSeen89=1;x.firstMode91=56001;
 x.arm93=60000;x.stage93=1;
}
static void test93(){
 uint8_t ext[48]={2,255,255,255,255,2,255,255,255,255,2,1,0,0,0,0,1,2,1,0,0,0,0,7,0xa0,0,0,0,0x87,0x10,2};
 ext[38]=1;
 uint8_t slot[70]={2,92,0,71,0,60,0,2,4,0,0,0,0,0,16,31,0,2,2,0,0,0,1,0,0,0,1,10};
 slot[46]=2;slot[48]=17;slot[49]=16;slot[51]=2;slot[57]=1;slot[66]=1;
 uint8_t status[80]={2,93,0,47,0,66,0,2,4,0,0,0,0,0,20,3,0,2,2,2,21,3,0,2,0,0,19,44,0};
 memcpy(status+29,ext,44);
 start93();assert(x.tape.extended82(ext,44)&&x.eligible93());
 assert(x.slotCheck93(slot,67)&&x.empty93(status,73));
 slot[26]=2;assert(!x.slotCheck93(slot,67));slot[26]=1;
 slot[59]=1;assert(!x.slotCheck93(slot,67));slot[59]=0;
 unsigned idx[]={30,31,32,33,35,36,37,38,40,45,46,47,48,53,24,18};
 for(unsigned k:idx){auto old=status[k];status[k]=(old==255?0:old==2?3:1);if(old==1)status[k]=2;assert(!x.empty93(status,73));status[k]=old;}
 for(unsigned k=0;k<73;k++)assert(!x.empty93(status,k));
 x.arm93=0;x.stage93=0;x.work93();assert(!x.count);
 for(unsigned mode=0;mode<5;mode++){
    start93();assert(x.tape.extended82(ext,44));
    x.work93();assert(x.count==1&&x.stage93==2);
    auto port=x.jobs[0].r.local_port;x.count=0;
    x.remote(port,3,4,slot,67);assert(x.stage93==3&&x.count==1);x.count=0;
    x.remote(port,3,4,status,73);assert(x.stage93==4&&x.count==1);
    auto &j=x.jobs[0];TxSlot t={};t.len=32+j.r.len;p32(t.data+20,j.r.len);memcpy(t.data+32,j.sdu,j.r.len);
    attempts93=0;mock93=mode==4?-1:0;
    if(mode==1)++x.tape.seen92;
    if(mode==2)t.data[32+15]=2;
    if(mode==3)now+=151;
    commitOnce93(port,t);
    assert(attempts93==(mode==0||mode==4));
    if(!mode){
       assert(x.at106[2]&&x.at106[3]&&x.at106[4]);
       uint8_t ok[]={2,94,0,56,0,7,0,2,4,0,0,0,0,0};
       x.remote(port,3,4,ok,sizeof ok);assert(x.reason93==10);
    }
    commitOnce93(port,t);x.reset89();x.work93();assert(attempts93<=1&&!x.count&&x.stage93==5);
 }
 clear();
}
static void test99(){
 clear();int w=cbq_client_alloc(&x.b,0,1);assert(w>=0);
 uint8_t q[]={1,19,0,0,1,x.b.client[w].cid,0,7,0,0xc8,0,7,0,0x11,4,0,1,2,3,4};
 unsigned g=gTxCount;x.host(0,q,sizeof q);
 auto *a=x.rx[0].take();assert(a&&a->len==20&&cbq_rd16(a->d+16)==0&&cbq_rd16(a->d+18)==0&&cbq_rd16(a->d+9)==0xc8);Queue76::done(a);
 assert(x.apn99==1&&!x.count&&!x.rx[0].count);pump76();assert(gTxCount==g);
 x.stopped91=6;x.host(0,q,sizeof q);a=x.rx[0].take();assert(a&&cbq_rd16(a->d+18)==0&&x.apn99==2&&!x.count);Queue76::done(a);
 // WDS other messages keep the old NOT_SUPPORTED path.
 x.stopped91=0;q[9]=0xc9;x.host(0,q,sizeof q);a=x.rx[0].take();assert(a&&cbq_rd16(a->d+18)==94&&x.apn99==2&&!x.count);Queue76::done(a);
 // BSP 0xa000: two segments, 0xa001 done indication unchanged, fileType ring recorded once.
 clear();int bsp=cbq_client_alloc(&x.b,0,226);assert(bsp>=0);
 uint8_t f[]={1,21,0,0,226,x.b.client[bsp].cid,0,8,0,0,0xa0,9,0,1,6,0,2,0,0,0,2,0};
 x.host(0,f,sizeof f);a=x.rx[0].take();assert(a&&cbq_rd16(a->d+18)==0&&a->d[a->len-5]==0x40&&cbq_rd16(a->d+a->len-2)==1);Queue76::done(a);
 assert(!x.rx[0].count&&x.nft99==1&&x.ft99[0]==(2u|2u<<8));
 f[18]=1;x.host(0,f,sizeof f);a=x.rx[0].take();assert(a&&cbq_rd16(a->d+18)==0);Queue76::done(a);
 a=x.rx[0].take();assert(a&&cbq_rd16(a->d+9)==0xa001);
 const uint8_t done[]={1,2,0,2,0,16,1,0,1};assert(a->len==13+sizeof done&&!memcmp(a->d+13,done,sizeof done));Queue76::done(a);
 assert(x.nft99==1&&x.transfers89==1&&x.segments89==2&&!x.count);
 clear();
}
static void test100(){
 clear();now=100000;x.nprobe104=10;gTxCount=0;x.abort91[0]=99000;
 int w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 const unsigned port=cbq_port85(&x.b,(unsigned)w);
 uint8_t q[]={1,12,0,0,3,x.b.client[w].cid,0,18,0,0x34,0,0,0};
 x.host(0,q,sizeof q);assert(x.reopen100==100000&&x.count==1&&x.nring100==1&&(x.ring100[0].verdict&255)==1);
 assert(x.ring100[0].node==3&&x.ring100[0].port==4&&x.nasN0==3&&x.nasP0==4);
 pump76();assert(gTxCount==1&&(x.ring100[0].verdict>>24)==1);
 uint8_t ans[370]={2,18,0,0x34,0,0x6b,1,2,4,0,0,0,0,0,0x10,0x61,1};
 now+=40;x.remote(port,3,4,ans,sizeof ans);
 auto *a=x.rx[0].take();assert(a&&a->len==376);Queue76::done(a);
 assert(x.cache34n==370&&x.ring100[0].ans==41&&x.nasOk100==1&&x.nasRaw100==1);
 // Second request never answered: replay after 5 s with its own txid and client.
 q[7]=19;x.host(0,q,sizeof q);gTxCount=0;pump76();assert(gTxCount==1&&!x.fb100);
 now+=4999;gTxCount=0;pump76();assert(!x.fb100&&!x.rx[0].count);
 now+=1;gTxCount=0;pump76();assert(x.fb100==1);
 a=x.rx[0].take();
 assert(a&&a->len==376&&a->d[4]==3&&a->d[5]==x.b.client[w].cid&&cbq_rd16(a->d+7)==19&&cbq_rd16(a->d+9)==0x34&&!memcmp(a->d+13,ans+7,363));
 Queue76::done(a);
 assert(x.ring100[1].ans==(0x80000000u|5000u));
 pump76();assert(x.fb100==1&&!x.rx[0].count);
 // A late real answer is counted and not delivered twice.
 ans[1]=19;x.remote(port,3,4,ans,sizeof ans);assert(x.late100==1&&!x.rx[0].count);
 // Wrong source port: node/port class.
 x.remote(port,3,5,ans,sizeof ans);assert(x.drop100c[4]==1&&!x.rx[0].count);
 // Other NAS messages never replay.
 q[7]=20;q[9]=0x4f;x.host(0,q,sizeof q);gTxCount=0;pump76();now+=6000;gTxCount=0;pump76();
 assert(x.fb100==1);
 while(auto *z=x.rx[0].take())Queue76::done(z);
 // No cache: count only.
 clear();now=200000;gTxCount=0;x.abort91[0]=1;w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 q[5]=x.b.client[w].cid;q[9]=0x34;
 x.host(0,q,sizeof q);pump76();now+=6000;gTxCount=0;pump76();assert(!x.fb100&&x.fbMiss100==1&&!x.rx[0].count);
 now+=6000;gTxCount=0;pump76();assert(x.fbMiss100==1&&!x.rx[0].count);
 clear();gTxCount=0;nSend=0;nDel=0;
}
static void nas107(int w,unsigned txn,unsigned msg){
 uint8_t q[]={1,12,0,0,3,x.b.client[w].cid,0,(uint8_t)txn,0,(uint8_t)msg,0,0,0};
 x.host(0,q,sizeof q);
}
static void drain107(){for(unsigned k=0;k<80&&x.count;k++){gTxCount=0;pump76();}gTxCount=0;assert(!x.count);}
static void refused107(unsigned txn){
 auto *a=x.rx[0].take();assert(a&&a->d[4]==3&&cbq_rd16(a->d+7)==txn&&cbq_rd16(a->d+9)==0x4f&&cbq_rd16(a->d+18)==CBQ_ERR_NOT_SUPPORTED);
 Queue76::done(a);assert(!x.rx[0].count);
}
static void empty107(){while(auto *z=x.rx[0].take())Queue76::done(z);}
static void test101(){
 clear();now=300000;gTxCount=0;nSend=0;x.nprobe104=10;x.ctlDone105=1;x.n106=Bridge76::groups106;
 int w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 const unsigned port=cbq_port85(&x.b,(unsigned)w);
 // Before the first 0x24 indication 0x4f goes to the modem, as in c106.
 nas107(w,21,0x4f);assert(x.count==1&&!x.blk101&&x.fwd107==1&&!x.pass107&&x.sig107[0].how==1);
 uint8_t ind[]={4,0,0,0x24,0,0,0};
 now+=10;x.remote(port,3,4,ind,sizeof ind);assert(x.reg101==300010);empty107();
 // After it: queued for the same port, no local answer.
 nas107(w,22,0x4f);assert(x.count==2&&!x.blk101&&x.pass107==1&&x.fwd107==2&&x.sig107[1].how==2&&!x.rx[0].count);
 pump76();assert(nSend==2&&lastLen102==7&&cbq_rd16(lastTx102+1)==22&&cbq_rd16(lastTx102+3)==0x4f&&x.live105==1&&x.sig107[1].wire==now&&x.sig107[1].port==port);
 // The real answer reaches CC unchanged, with an error code or with values.
 uint8_t bad[]={2,21,0,0x4f,0,7,0,2,4,0,1,0,0x4a,0};
 now+=3;x.remote(port,3,4,bad,sizeof bad);
 auto *a=x.rx[0].take();assert(a&&a->len==6+sizeof bad&&!memcmp(a->d+7,bad+1,sizeof bad-1)&&a->d[5]==x.b.client[w].cid);Queue76::done(a);
 assert(x.sig107[0].ans==14&&x.sig107[0].err==0x4a&&!x.sig107[0].have&&x.serr107==1&&!x.sig107[1].ans);
 uint8_t good[]={2,22,0,0x4f,0,28,0,2,4,0,0,0,0,0,0x14,6,0,0xc4,0xf5,0xa6,0xff,0x32,0,0x17,4,0,0xa1,0xff,0x78,0,0x18,2,0,0xf4,0xff};
 x.remote(port,3,4,good,sizeof good);
 a=x.rx[0].take();assert(a&&a->len==6+sizeof good&&!memcmp(a->d+7,good+1,sizeof good-1));Queue76::done(a);
 {const auto &e=x.sig107[1];assert(e.ans==4&&!e.err&&e.have==7&&e.val[0]==-60&&e.val[1]==-11&&e.val[2]==-90&&e.val[3]==50&&e.val[4]==-95&&e.val[5]==120&&e.val[6]==-12&&e.nt==4);}
 assert(x.sans107==2&&x.smax107==14);
 // Wrong lengths: type and length only.
 nas107(w,23,0x4f);drain107();
 uint8_t odd[]={2,23,0,0x4f,0,12,0,2,4,0,0,0,0,0,0x14,2,0,0xc4,0xf5};x.remote(port,3,4,odd,sizeof odd);empty107();
 assert(x.sig107[2].ans&&!x.sig107[2].have&&x.sig107[2].tl[1]==0x14&&x.sig107[2].ln[1]==2&&!x.sig107[2].val[0]);
 // No answer: no replay, only counted as old after 5 s while the port is online.
 x.abort91[0]=1;nas107(w,24,0x4f);drain107();unsigned first=9;const unsigned sent=now;
 now+=5000;gTxCount=0;pump76();assert(!x.old107(first)&&!first);
 now+=3000;gTxCount=0;pump76();assert(x.old107(first)==1&&first==sent&&!x.fb100&&!x.rx[0].count);
 // Reopen in progress, halt and a full queue still refuse locally.
 x.restart94=now;x.notified94=0;nas107(w,25,0x4f);assert(!x.count&&x.blk101==1&&x.gate107==1&&!x.cap107);refused107(25);
 x.restart94=0;x.count=256;nas107(w,26,0x4f);assert(x.count==256&&x.gate107==2);x.count=0;refused107(26);
 x.stopped91=6;nas107(w,27,0x4f);assert(!x.count&&x.gate107==3&&x.blk101==3&&x.blkLast101==now);refused107(27);x.stopped91=0;
 // Other NAS messages are untouched: 0x03 goes out, 0x6c and 0x45 stay refused.
 nas107(w,28,0x03);assert(x.count==1&&x.blk101==3);nas107(w,29,0x6c);nas107(w,30,0x45);assert(x.count==1);empty107();
 // Port rule, online ports: 10 online, an 11th port is refused, an online one passes, a free place lets the new one through.
 clear();now=1000;gTxCount=0;x.nprobe104=10;x.ctlDone105=1;x.n106=Bridge76::groups106;x.reg101=1;int c[12];
 for(int &k:c){k=cbq_client_alloc(&x.b,0,3);assert(k>=0);}
 for(unsigned k=0;k<10;k++)nas107(c[k],k+1,0x34);
 assert(x.ports107()==10&&!x.live105);drain107();assert(x.live105==10&&x.ports107()==10);
 nas107(c[10],40,0x4f);assert(!x.count&&x.cap107==1&&x.blk101==1&&x.sig107[0].how==3&&x.sig107[0].ports==10);refused107(40);
 nas107(c[9],41,0x4f);assert(x.count==1&&x.pass107==1&&!x.rx[0].count);drain107();assert(x.live105==10&&!x.live11Port105);
 // No general 11th-port limit: another message on an 11th port goes out and is counted; then no more probes are due.
 nas107(c[10],42,0x34);assert(x.count==1);drain107();assert(x.live105==11&&x.live11Port105&&!x.rx[0].count);
 now=400000;x.n106=0;assert(!x.due106());x.live11Port105=0;assert(x.due106());x.n106=Bridge76::groups106;now=1000;
 x.retire105(cbq_port85(&x.b,(unsigned)c[0]));x.retire105(cbq_port85(&x.b,(unsigned)c[1]));assert(x.live105==9);
 nas107(c[11],43,0x4f);assert(x.count==1&&x.pass107==2&&x.ports107()==10);drain107();assert(x.live105==10&&!x.live11Port105);
 // Queued ports count once each, together with the online ones.
 clear();now=1000;gTxCount=0;x.nprobe104=10;x.ctlDone105=1;x.n106=Bridge76::groups106;x.reg101=1;
 for(int &k:c){k=cbq_client_alloc(&x.b,0,3);assert(k>=0);}
 for(unsigned k=0;k<4;k++)nas107(c[k],k+1,0x34);
 drain107();assert(x.live105==4);
 for(unsigned k=4;k<9;k++){nas107(c[k],k+1,0x34);nas107(c[k],k+21,0x24);}
 nas107(c[0],50,0x24);assert(x.ports107()==9);
 nas107(c[9],51,0x4f);assert(x.pass107==1&&x.ports107()==10);
 nas107(c[10],52,0x4f);assert(x.cap107==1);refused107(52);
 drain107();assert(x.live105==10&&!x.live11Port105);
 // Ring full: the newest 32 stay.
 for(unsigned k=0;k<40;k++){nas107(c[0],60+k,0x4f);drain107();}
 assert(x.nsig107==42&&x.sig107[41%32].txn==99&&x.pass107==41);
 // Ind 0x24 on another service does not count.
 clear();now=1;int d=cbq_client_alloc(&x.b,0,2);assert(d>=0);
 x.remote(cbq_port85(&x.b,(unsigned)d),3,4,ind,sizeof ind);assert(!x.reg101&&!x.nind107);
 clear();gTxCount=0;nSend=0;nDel=0;
}
// Whitelist: the private fields below are filled with E1..E9 only; none of these bytes may remain in the record.
static unsigned frame107(uint8_t *f,unsigned type,unsigned m,const uint8_t *t,unsigned n){
 f[0]=(uint8_t)type;f[1]=f[2]=0;cbq_wr16(f+3,m);cbq_wr16(f+5,n);memcpy(f+7,t,n);return n+7;
}
static void clean107(){
 for(const auto &e:x.ind107){
    auto *b=(const uint8_t *)&e;
    for(unsigned i=0;i<sizeof e;i++)assert(b[i]<0xe1||b[i]>0xe9);
 }
}
static void test107(){
 clear();now=1;x.nprobe104=10;x.ctlDone105=1;x.n106=Bridge76::groups106;
 int w=cbq_client_alloc(&x.b,0,3),w2=cbq_client_alloc(&x.b,0,3);assert(w>=0&&w2>=0);
 const unsigned port=cbq_port85(&x.b,(unsigned)w),port2=cbq_port85(&x.b,(unsigned)w2);uint8_t f[512];unsigned n;
 const uint8_t rej[]={1,1,0,12,2,1,0,2,3,1,0,15,0x10,5,0,0xe1,0xe2,0xe3,0xe4,0xe5,0x11,4,0,0xe6,0xe7,0xe8,0xe9};
 n=frame107(f,4,0x68,rej,sizeof rej);x.remote(port,3,4,f,n);
 {auto *a=x.rx[0].take();assert(a&&a->len==n+6&&!memcmp(a->d+13,rej,sizeof rej));Queue76::done(a);}
 const uint8_t vr[]={1,1,12,2,1,2,3,1,15};
 assert(x.nind107==1&&x.ind107[0].m==0x68&&x.ind107[0].nt==5&&x.ind107[0].tl[3]==0x10&&x.ind107[0].ln[3]==5&&x.ind107[0].nv==sizeof vr&&!memcmp(x.ind107[0].v,vr,sizeof vr));
 // The same indication for the second client is merged; another content is not.
 now=2;x.remote(port2,3,4,f,n);empty107();assert(x.nind107==1&&x.ind107[0].rep==2&&x.ind107[0].last==2&&x.merged107==1);
 uint8_t si[3*3+3+2*(3+29)+4+7+4+4+6],*s=si;
 auto put=[&](unsigned t,unsigned l,const uint8_t *v){*s++=(uint8_t)t;cbq_wr16(s,l);s+=2;memcpy(s,v,l);s+=l;};
 const uint8_t st[]={2,2,1};
 uint8_t lte[29]={1,3,1,3,1,0,1,0,1,0xe1,0xe2,1,0xe3,0xe4,0xe5,0xe6,1,2,15,1,0xe7,0xe8,0xe9,0xe1,0xe2,0xe3,1,0xe4,0xe5};
 const uint8_t one[]={1},sim[]={1,0,0,0},tac[]={0xe1,0xe2,0xe3};
 put(0x14,3,st);put(0x19,29,lte);put(0x4d,29,lte);put(0x21,1,one);put(0x28,4,sim);put(0x50,1,one);put(0x52,3,tac);
 n=frame107(f,4,0x4e,si,(unsigned)(s-si));x.remote(port,3,4,f,n);empty107();
 const uint8_t vs[]={0x14,3,2,2,1,0x19,11,1,3,1,3,1,0,1,0,1,2,15,0x4d,11,1,3,1,3,1,0,1,0,1,2,15,0x21,1,1,0x28,4,1,0,0,0,0x50,1,1};
 assert(x.nind107==2&&x.ind107[1].nt==7&&x.ind107[1].nv==sizeof vs&&!memcmp(x.ind107[1].v,vs,sizeof vs)&&!x.ind107[1].more);
 // Another length or a layout whose flags are not flags: type and length only.
 s=si;put(0x19,28,lte);lte[16]=0xe9;put(0x4d,29,lte);put(0x14,4,lte+9);
 n=frame107(f,4,0x4e,si,(unsigned)(s-si));x.remote(port,3,4,f,n);empty107();
 assert(x.nind107==3&&x.ind107[2].nt==3&&!x.ind107[2].nv&&x.ind107[2].ln[0]==28);
 const uint8_t ss[]={1,6,0,1,2,1,1,1,12,0x12,5,0,0xe1,0xe2,0xe3,0xe4,0xe5,0x1c,4,0,0xe1,0xe2,0xe3,0xe4,0x22,5,0,2,3,0,0,0,0x25,2,0,0xe1,0xe2};
 n=frame107(f,4,0x24,ss,sizeof ss);x.remote(port,3,4,f,n);empty107();
 const uint8_t vv[]={1,6,1,2,1,1,1,12,0x22,5,2,3,0,0,0};
 assert(x.nind107==4&&x.ind107[3].nt==5&&x.ind107[3].nv==sizeof vv&&!memcmp(x.ind107[3].v,vv,sizeof vv));
 // A radio list that does not fit its TLV.
 const uint8_t sb[]={1,6,0,1,2,1,1,2,0xe1};n=frame107(f,4,0x24,sb,sizeof sb);x.remote(port,3,4,f,n);empty107();assert(x.nind107==5&&!x.ind107[4].nv);
 const uint8_t sg[]={0x14,6,0,0xc4,0xf5,0xa6,0xff,0x32,0,0x17,4,0,0xa1,0xff,0x78,0,0x18,2,0,0xf4,0xff};
 n=frame107(f,4,0x51,sg,sizeof sg);x.remote(port,3,4,f,n);empty107();assert(x.nind107==6&&x.ind107[5].nv==18);
 // Truncated tail is flagged and not read past the end.
 const uint8_t cut[]={1,1,0,8,2,9,0,0xe1};n=frame107(f,4,0x68,cut,sizeof cut);x.remote(port,3,4,f,n);empty107();
 assert(x.nind107==7&&x.ind107[6].nt==1&&x.ind107[6].nv==3&&(x.ind107[6].more&128));
 n=frame107(f,4,0x68,cut,0);x.remote(port,3,4,f,n);empty107();assert(x.nind107==8&&!x.ind107[7].nt&&!x.ind107[7].more);
 // Answers, other indications and other services leave no record.
 n=frame107(f,2,0x24,ss,sizeof ss);x.remote(port,3,4,f,n);n=frame107(f,4,0x74,rej,sizeof rej);x.remote(port,3,4,f,n);empty107();assert(x.nind107==8);
 clean107();
 // Full: the newest 64 stay.
 for(unsigned k=0;k<70;k++){uint8_t r[]={3,1,0,(uint8_t)(k+1)};n=frame107(f,4,0x68,r,sizeof r);x.remote(port,3,4,f,n);empty107();}
 assert(x.nind107==78&&x.ind107[77%64].v[2]==70&&x.ind107[14].v[2]==7);
 clear();gTxCount=0;nSend=0;nDel=0;
}
static void test102(){
 clear();now=500000;gTxCount=0;
 int w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 const unsigned port=cbq_port85(&x.b,(unsigned)w);
 // 0x03 with 0x10, 0xb0, 0x19 (1 byte each): 0xb0 is removed before the modem sees it.
 uint8_t q[]={1,24,0,0,3,x.b.client[w].cid,0,31,0,3,0,12,0,0x10,1,0,1,0xb0,1,0,1,0x19,1,0,1};
 x.host(0,q,sizeof q);assert(x.count==1&&x.strip102==1&&x.stripTlv102==1&&x.nnas102==1);
 auto &e=x.nas102[0];
 assert(e.n==25&&e.sent==15&&e.strip==1&&e.ntl==3&&e.tl[1]==0xb0&&e.lport==port&&e.txn==31);
 gTxCount=0;nSend=0;pump76();assert(gTxCount==1);
 const uint8_t *s=lastTx102;
 assert(lastLen102==15&&cbq_rd16(s+5)==8&&s[7]==0x10&&s[10]==1&&s[11]==0x19);
 // Error answer: latency and error recorded.
 uint8_t a[]={2,31,0,3,0,7,0,2,4,0,1,0,5,0};
 now+=7;x.remote(port,3,4,a,sizeof a);
 assert(e.ans==8&&e.err==5&&x.ans102==1&&x.err102==1);
 while(auto *z=x.rx[0].take())Queue76::done(z);
 // Plain 0x03 untouched; other NAS messages logged, not stripped.
 uint8_t p2[]={1,15,0,0,3,x.b.client[w].cid,0,32,0,3,0,3,0,0x10,0,0};
 x.host(0,p2,sizeof p2);assert(x.strip102==1&&x.nas102[1].sent==10&&!x.nas102[1].strip);
 uint8_t p3[]={1,12,0,0,3,x.b.client[w].cid,0,33,0,0x4d,0,0,0};
 x.host(0,p3,sizeof p3);assert(x.strip102==1&&x.nas102[2].sent==7&&x.nas102[2].m==0x4d);
 clear();gTxCount=0;nSend=0;nDel=0;
}
static void test103(){
 clear();now=600000;gTxCount=0;
 int w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 // 0x03 with only TLV 0x3f: answered locally with success, nothing queued.
 uint8_t q[]={1,16,0,0,3,x.b.client[w].cid,0,41,0,3,0,4,0,0x3f,1,0,1};
 x.host(0,q,sizeof q);assert(x.count==0&&x.local103==1&&x.strip3f103==1&&x.nnas102==1&&x.nas102[0].strip==2);
 auto *a=x.rx[0].take();
 assert(a&&a->d[4]==3&&cbq_rd16(a->d+7)==41&&cbq_rd16(a->d+9)==3&&cbq_rd16(a->d+16)==0&&cbq_rd16(a->d+18)==0);
 Queue76::done(a);
 // 0x19 + 0x3f: 0x19 goes out alone.
 uint8_t r[]={1,20,0,0,3,x.b.client[w].cid,0,42,0,3,0,8,0,0x19,1,0,1,0x3f,1,0,1};
 x.host(0,r,sizeof r);assert(x.count==1&&x.local103==1&&x.strip3f103==2&&x.nas102[1].sent==11);
 gTxCount=0;nSend=0;pump76();assert(lastLen102==11&&lastTx102[7]==0x19&&cbq_rd16(lastTx102+5)==4);
 // Untouched 0x03 (no 0x3f / high TLV) is still sent.
 uint8_t u[]={1,16,0,0,3,x.b.client[w].cid,0,43,0,3,0,4,0,0x19,1,0,1};
 x.host(0,u,sizeof u);assert(x.count==1&&x.local103==1&&x.nas102[2].sent==11);
 clear();gTxCount=0;nSend=0;nDel=0;
}
static void test104(){
 clear();now=50000;gTxCount=0;
 int w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 const unsigned port=cbq_port85(&x.b,(unsigned)w);
 // CC 0x34 forwarded and answered: its port becomes the probe port.
 uint8_t q[]={1,12,0,0,3,x.b.client[w].cid,0,18,0,0x34,0,0,0};
 x.host(0,q,sizeof q);gTxCount=0;pump76();assert(gTxCount==1);
 uint8_t a[]={2,18,0,0x34,0,7,0,2,4,0,0,0,0,0};
 now+=2;x.remote(port,3,4,a,sizeof a);assert(x.nas102[0].ans==3);
 while(auto *z=x.rx[0].take())Queue76::done(z);
 x.ctlDone105=1;now=57999;gTxCount=0;nSend=0;pump76();assert(!x.nprobe104&&!gTxCount);
 now=58000;pump76();assert(x.nprobe104==1&&gTxCount==1&&lastLen102==7);
 assert(cbq_rd16(lastTx102+1)==0xF100&&cbq_rd16(lastTx102+3)==0x34&&cbq_rd16(lastTx102+5)==0&&x.probe104[0].port==port);
 // Reply is recorded and kept from CC; a duplicate counts late.
 uint8_t r[]={2,0,0xF1,0x34,0,7,0,2,4,0,0,0,0,0};
 now+=5;x.remote(port,3,4,r,sizeof r);assert(x.probe104[0].ans==6&&!x.probe104[0].err&&x.ok104==1&&!x.rx[0].take());
 x.remote(port,3,4,r,sizeof r);assert(x.late104==1&&!x.rx[0].take());
 // Error reply.
 now=64000;gTxCount=0;pump76();assert(x.nprobe104==2&&gTxCount==1&&cbq_rd16(lastTx102+1)==0xF101);
 uint8_t e[]={2,1,0xF1,0x34,0,7,0,2,4,0,1,0,3,0};
 x.remote(port,3,4,e,sizeof e);assert(x.probe104[1].ans==1&&x.probe104[1].err==3&&x.ok104==1&&!x.rx[0].take());
 // Client gone: skipped, no send.
 cbq_client_free(&x.b,w);now=70000;gTxCount=0;pump76();assert(x.nprobe104==3&&x.skip104==1&&!x.probe104[2].port&&!x.count);
 // Window closed at 116 s.
 now=200000;pump76();assert(x.nprobe104==3);
 clear();gTxCount=0;nSend=0;nDel=0;
}
static unsigned nas105(){
 unsigned k=0;for(auto &c:x.b.client)k+=c.used&&c.service==3;return k;
}
static void say105(unsigned port,unsigned txn,unsigned msg,unsigned err){
 uint8_t r[]={2,(uint8_t)txn,(uint8_t)(txn>>8),(uint8_t)msg,(uint8_t)(msg>>8),7,0,2,4,0,(uint8_t)(err!=0),0,(uint8_t)err,(uint8_t)(err>>8)};
 x.remote(port,3,4,r,sizeof r);
}
static unsigned ask105(int w,unsigned txn){
 uint8_t q[]={1,12,0,0,3,x.b.client[w].cid,0,(uint8_t)txn,0,0x34,0,0,0};
 x.host(0,q,sizeof q);gTxCount=0;pump76();return cbq_port85(&x.b,(unsigned)w);
}
static void flush105(){
 while(auto *z=x.rx[0].take())Queue76::done(z);
}
// Card ready and 1.8 s old: work89 runs its round on the next pump. Only the NAS pair is left to ask.
static void round105(){
 x.card89=1;x.stamp89=now-1800;x.issued89=0;x.have89=3;x.mask89=4;gTxCount=0;nSend=0;
}
static void test105(){
 clear();now=53870;gTxCount=0;nDel=0;
 int w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 const unsigned port=ask105(w,18);assert(x.live105==1&&x.peak105==1&&x.total105==1&&!x.firstAns105);
 // Control probe: not before a real answer, nor earlier than 500 ms after it.
 now=53900;gTxCount=0;nSend=0;pump76();assert(!nSend&&!x.ctlDue105());
 now=53901;say105(port,18,0x34,0);flush105();assert(x.firstAns105==53901);
 now=54400;pump76();assert(!nSend&&!x.ctlDue105());
 now=54401;assert(x.ctlDue105());pump76();
 assert(nSend==1&&x.ctlDone105==1&&!x.ctlDue105()&&x.ctl105.port==port&&x.ctl105.t==54401&&x.ctl105.wire==54401&&lastLen102==7);
 assert(cbq_rd16(lastTx102+1)==0xF110&&cbq_rd16(lastTx102+3)==0x34&&cbq_rd16(lastTx102+5)==0);
 now+=3;say105(port,0xF110,0x34,0);assert(x.ctl105.ans==4&&!x.ctl105.err&&!x.rx[0].count&&!x.ok89&&!x.nprobe104);
 gTxCount=0;pump76();assert(nSend==1);
 // Round 1: 0x24 and 0x4d borrow the CC port, the number of NAS clients and modem ports stays the same.
 x.nprobe104=10;now=60495;round105();const unsigned had=nas105();
 pump76();assert(nSend==2&&x.nint105==2&&nas105()==had&&x.live105==1&&x.total105==1&&!x.slot89[2]);
 assert(x.int105[0].msg==0x24&&x.int105[1].msg==0x4d&&x.int105[0].txn==0xF200&&x.int105[1].txn==0xF201);
 for(unsigned i=0;i<2;i++)assert(x.int105[i].port==port&&x.int105[i].t==60495&&x.int105[i].wire==60495);
 assert(cbq_rd16(lastTx102+1)==0xF201&&cbq_rd16(lastTx102+3)==0x4d&&lastLen102==7);
 // Success is kept from CC; an error answer is recorded, also kept, and does not set probeOK; duplicates count late.
 now+=2;say105(port,0xF200,0x24,0);assert(x.int105[0].ans==3&&!x.int105[0].err&&x.ok89==8&&!x.rx[0].count);
 say105(port,0xF201,0x4d,5);assert(x.int105[1].ans==3&&x.int105[1].err==5&&x.ok89==8&&!x.rx[0].count);
 say105(port,0xF201,0x4d,0);assert(x.late105==1&&x.int105[1].err==5&&x.ok89==8&&!x.rx[0].count&&!x.bad);
 // The lender is untouched: its own traffic still reaches CC.
 assert(x.b.client[w].used&&ask105(w,19)==port);say105(port,19,0x34,0);assert(x.rx[0].count==1);flush105();
 // A private txn on another NAS port is not ours.
 int o=cbq_client_alloc(&x.b,0,3);say105(cbq_port85(&x.b,o),0xF200,0x24,0);assert(x.late105==1&&x.rx[0].count==1);flush105();
 // Reopen: reset89, the lender is released. Without an answered port the round is skipped, nothing is sent or opened.
 x.reset89();cbq_client_free(&x.b,w);now=117000;gTxCount=0;pump76();
 assert(x.ndel105==1&&x.del105[0].t==117000&&x.del105[0].port==port&&!x.del105[0].live&&!x.live105&&x.peak105==1&&nDel==1);
 const unsigned left=nas105();now=122000;round105();pump76();
 assert(!nSend&&x.nint105==2&&x.intSkip105==2&&nas105()==left&&!x.count&&x.issued89==1);
 // Second round after a new CC port was answered: same path, next private txns.
 const unsigned port2=ask105(o,20);say105(port2,20,0x34,0);flush105();assert(x.live105==1&&x.total105==2);
 x.reset89();now=123000;round105();pump76();
 assert(nSend==2&&x.nint105==4&&x.int105[2].port==port2&&x.int105[2].txn==0xF202&&x.int105[3].txn==0xF203&&nas105()==left&&x.total105==2);
 say105(port2,0xF203,0x4d,0);assert(x.int105[3].ans==1&&(x.ok89&16)&&!x.rx[0].count);
 // CC already sent its own 0x4d: only 0x24 is asked (c104 second round).
 x.reset89();now=124000;round105();x.mask89=4|16;pump76();assert(nSend==1&&x.nint105==5&&x.int105[4].msg==0x24);
 // A queued loan dies with its lender.
 x.reset89();now=125000;round105();x.work89();assert(x.count==2);cbq_client_free(&x.b,o);x.prune91();assert(!x.count&&x.nint105==7&&!x.int105[6].wire);
 // reset89 cancels a queued loan but leaves CC requests alone.
 {int v=cbq_client_alloc(&x.b,0,3);say105(ask105(v,21),21,0x34,0);flush105();
  uint8_t q[]={1,12,0,0,3,x.b.client[v].cid,0,22,0,0x34,0,0,0};x.reset89();round105();x.host(0,q,sizeof q);x.work89();assert(x.count==3);
  x.reset89();assert(x.count==1&&cbq_rd16(x.jobs[x.head].sdu+1)==22);gTxCount=0;pump76();assert(!x.count&&!x.bad);}
 // Bounded log: full means no send.
 x.nint105=16;x.ask105(0x24);assert(x.intFull105==1&&!x.count);
 // A locally answered or failed request does not make a port usable.
 clear();now=53000;x.nprobe104=10;w=cbq_client_alloc(&x.b,0,3);
 uint8_t l3[]={1,16,0,0,3,x.b.client[w].cid,0,41,0,3,0,4,0,0x3f,1,0,1};x.host(0,l3,sizeof l3);flush105();
 const unsigned bad=ask105(w,42);say105(bad,42,0x34,0x4a);flush105();assert(!x.firstAns105);
 now=57000;round105();pump76();assert(!nSend&&x.intSkip105==2&&!x.ctlDone105);
 now=58000;gTxCount=0;pump76();assert(x.ctlDone105==2&&!nSend);
 // Port count: 11th concurrent and 11th ever; DEL log with the ports still open; a never-sent port is not counted.
 clear();now=53870;x.nprobe104=10;x.ctlDone105=1;nDel=0;int c[12];
 for(int i=0;i<11;i++){
    c[i]=cbq_client_alloc(&x.b,0,3);now=53870+i;const unsigned p=ask105(c[i],1);
    assert(x.live105==unsigned(i+1)&&(i<10?!x.live11Port105&&!x.total11Port105:x.live11Port105==p&&x.total11Port105==p));
 }
 assert(x.peak105==11&&x.peakMs105==53880&&x.live11Ms105==53880&&x.total11Ms105==53880);
 const unsigned p0=cbq_port85(&x.b,c[0]);ask105(c[0],2);assert(x.live105==11&&x.total105==11);
 cbq_client_free(&x.b,c[0]);now=54000;gTxCount=0;pump76();assert(x.live105==10&&x.ndel105==1&&x.del105[0].port==p0&&x.del105[0].live==10);
 c[11]=cbq_client_alloc(&x.b,0,3);cbq_client_free(&x.b,c[11]);gTxCount=0;pump76();assert(x.ndel105==1&&x.live105==10);
 // A retired non-NAS port is not logged.
 int d=cbq_client_alloc(&x.b,0,2);x.sent94[d]=cbq_port85(&x.b,d);x.destination97[d]=3;x.destValid97[d]=1;cbq_client_free(&x.b,d);
 const unsigned before=nDel;gTxCount=0;pump76();assert(nDel==before+1&&x.ndel105==1);
 clear();gTxCount=0;nSend=0;nDel=0;
}
static void serve106(unsigned port,unsigned txn,unsigned type,unsigned reg){
 uint8_t r[]={(uint8_t)type,(uint8_t)txn,(uint8_t)(txn>>8),0x24,0,16,0,2,4,0,0,0,0,0,1,6,0,(uint8_t)reg,1,1,1,1,12};
 x.remote(port,3,4,r,sizeof r);
}
static void test106(){
 clear();now=117000;x.nprobe104=10;x.ctlDone105=1;nDel=0;
 int w=cbq_client_alloc(&x.b,0,3);assert(w>=0);
 const unsigned port=ask105(w,18);say105(port,18,0x34,0);flush105();
 now=129999;gTxCount=0;nSend=0;pump76();assert(!nSend&&!x.due106());
 const unsigned had=nas105();
 for(unsigned k=0;k<12;k++){
    if(k==11){now=349999;gTxCount=0;nSend=0;pump76();assert(!nSend&&!x.due106());}
    now=130000+20000*k;gTxCount=0;nSend=0;assert(x.due106());pump76();
    assert(nSend==2&&x.n106==k+1&&!x.due106()&&nas105()==had&&x.live105==1&&x.total105==1&&lastLen102==7);
    assert(cbq_rd16(lastTx102+1)==0xF301+2*k&&cbq_rd16(lastTx102+3)==0x24&&cbq_rd16(lastTx102+5)==0);
    auto &a=x.probe106[2*k],&b=x.probe106[2*k+1];
    assert(a.msg==0x34&&b.msg==0x24&&a.port==port&&b.port==port&&a.wire==now&&b.wire==now);
    now+=2;say105(port,0xF300+2*k,0x34,0);serve106(port,0xF301+2*k,2,k?1:2);
    assert(a.ans==3&&b.ans==3&&!a.err&&!b.err&&b.srv==(0x01010100u|(k?1:2))&&b.radio==0x1000&&!a.srv&&!x.rx[0].count);
    gTxCount=0;pump76();assert(nSend==2);
 }
 now=390000;gTxCount=0;nSend=0;pump76();assert(!nSend&&!x.due106()&&x.n106==12&&!x.skip106&&!x.miss106&&!x.ok89&&!x.bad);
 assert(x.probe106[21].txn==0xF315&&x.probe106[22].txn==0xF316&&x.probe106[23].txn==0xF317);
 assert(x.probe106[22].wire==350000&&x.probe106[23].wire==350000);
 uint8_t outOfRange[]={2,0x18,0xF3,0x24,0,0,0};
 assert(!x.reply106(port,outOfRange,sizeof outOfRange));
 // Kept from CC and not counted as CC registration; duplicates and other ports are not ours.
 assert(!x.reg90);say105(port,0xF300,0x34,0);assert(x.late106==1&&!x.rx[0].count);
 int o=cbq_client_alloc(&x.b,0,3);say105(cbq_port85(&x.b,o),0xF300,0x34,0);assert(x.late106==1&&x.rx[0].count==1);flush105();
 // No answered port: recorded as skipped, nothing sent. Late start drops the missed slots instead of a burst.
 clear();now=171000;x.nprobe104=10;x.ctlDone105=1;gTxCount=0;nSend=0;pump76();
 assert(!nSend&&x.miss106==2&&x.n106==3&&x.skip106==2&&!x.probe106[4].port);
 now=180001;pump76();assert(x.n106==3);
 // Halted bridge: nothing is due.
 x.stop91(6);now=190000;assert(!x.due106());pump76();assert(!nSend&&x.n106==3&&x.state106[x.nstate106-1].halt==6);
 // A queued probe is cancelled by reset89, the CC request stays.
 clear();now=117000;x.nprobe104=10;x.ctlDone105=1;w=cbq_client_alloc(&x.b,0,3);
 const unsigned p2=ask105(w,30);say105(p2,30,0x34,0);flush105();now=130000;
 uint8_t q[]={1,12,0,0,3,x.b.client[w].cid,0,31,0,0x34,0,0,0};x.host(0,q,sizeof q);x.work106();assert(x.count==3);
 x.reset89();assert(x.count==1&&cbq_rd16(x.jobs[x.head].sdu+1)==31&&!x.probe106[0].wire);gTxCount=0;pump76();
 // c116 final pair: cancel before wire, no new port and no catch-up on expiry.
 clear();now=117000;gTxCount=0;x.nprobe104=10;x.ctlDone105=1;
 w=cbq_client_alloc(&x.b,0,3);const unsigned last=ask105(w,44);say105(last,44,0x34,0);flush105();
 x.n106=11;now=350000;x.work106();assert(x.count==2&&x.n106==12);
 x.reset89();assert(!x.count&&!x.probe106[22].wire&&!x.probe106[23].wire);
 clear();now=350000;x.n106=11;x.live11Port105=1;assert(!x.due106());
 x.live11Port105=0;x.work106();assert(!x.count&&x.skip106==2&&x.n106==12);
 clear();now=360000;x.n106=11;x.work106();assert(!x.count&&x.miss106==1&&x.n106==12);
 // Change log: only changes are written, bounded.
 clear();now=60000;gTxCount=0;pump76();assert(x.nstate106==1);now+=5;gTxCount=0;pump76();assert(x.nstate106==1);
 w=cbq_client_alloc(&x.b,0,3);x.remote(0,0,0,q,0);
 {uint8_t r[]={4,1,0,0x24,0,9,0,1,6,0,1,1,1,1,1,12};now=62602;receive76(cbq_port85(&x.b,w),3,4,r,sizeof r);flush105();}
 assert(x.nstate106==2&&x.state106[1].ms==62602&&x.state106[1].reg==2&&x.state106[1].radio==0x1000);
 for(unsigned i=0;i<60;i++){x.reg90=1+(i&1);x.note106();}assert(x.nstate106==48&&x.overState106);
 clear();gTxCount=0;nSend=0;nDel=0;
}
int main(){
 test106();
 test105();
 test104();
 test103();
 test102();
 test101();
 test107();
 test100();
 test99();
 test93();
 clear();now=108000;x.nprobe104=10;
 x.firstPush92=70000;x.resetRequest92=98000;x.transfers89=x.segDone90=x.modeSeen89=1;
 x.abort91[0]=x.abort91[1]=107995;
 assert(!x.recover94()&&!x.ending95(0,0)&&!x.ended95);
 assert(!x.ending95(0,8)&&!x.ending95(0,8)&&!x.down95);
 assert(x.ending95(1,8)&&!x.ending95(1,8)&&x.down95==now);
 assert(x.recover94()&&x.count==1&&!x.recover94());
 assert(x.jobs[0].r.channel==CBQ_INTERNAL&&cbq_rd16(x.jobs[0].sdu+3)==45);
 uint8_t state[]={2,6,0,45,0,11,0,2,4,0,0,0,0,0,1,1,0,5};
 x.checked94(state,sizeof state);assert(!x.confirmed94);
 state[17]=0;x.remote(x.jobs[0].r.local_port,3,4,state,sizeof state);assert(x.confirmed94==now);
 x.begin96();assert(x.resetRequest92==98000);
 x.notified94=now;x.arm93=61214;x.commit93=61215;
 x.begin96();assert(x.cycles96==1&&!x.resetRequest92&&!x.abort91[0]&&!x.abort91[1]&&!x.notified94);
 assert(x.commit93==61215&&x.arm93==61214&&x.done96==1&&x.configs96==1);
 x.firstPush92=110000;x.resetRequest92=135000;now=146000;x.abort91[0]=x.abort91[1]=now;
 assert(!x.ending95(0,8)&&!x.ended95);
 ++x.transfers89;assert(!x.ending95(1,8)&&!x.ended95);
 ++x.segDone90;x.count=0;assert(!x.ending95(0,8)&&!x.ending95(1,8)&&!x.down95);
 x.down95=now;assert(!x.recover94()&&x.cycles96==1);
 x.confirmed94=x.notified94=now;x.begin96();assert(!x.recover94()&&x.cycles96==1);
 uint8_t serving[]={4,0,0,36,0,9,0,1,6,0,1,0,0,0,1,8};
 x.outcome90(3,36,serving,sizeof serving);assert(x.servingMs96==now&&x.reg90==2&&x.radio96==256);
 ++now;serving[14]=2;x.outcome90(3,36,serving,sizeof serving);assert(x.servingMs96!=now);
 clear();now=109000;x.nprobe104=10;x.firstPush92=70000;x.resetRequest92=98000;x.transfers89=x.segDone90=x.modeSeen89=1;
 assert(!x.recover94());
 x.abort91[0]=x.abort91[1]=108999;x.bad=1;assert(!x.ending95(0,8)&&!x.ending95(1,8)&&!x.recover94());
 x.bad=0;now+=5100;assert(!x.ending95(0,8)&&!x.recover94());
 clear();int local=cbq_client_alloc(&x.b,0,3);cbq_client_free(&x.b,local);
 assert(!release91(x)&&x.localOnly94==1&&!nDel);
 
 clear();uint8_t tmp[24]={};p32(tmp+4,42);p32(tmp+12,3);p32(tmp+16,4);
 server76(true,tmp);server76(false,tmp);
 receive76(0x4100,3,4,tmp,10);
 int di=cbq_client_alloc(&x.b,1,2),old=cbq_client_alloc(&x.b,0,3);
 unsigned port=cbq_port85(&x.b,old);
 x.sent94[old]=port;x.destination97[old]=3;x.destValid97[old]=1;assert(wire91(port));syncChannel(0);assert(!wire91(port));
 for(unsigned i=0;i<100;i++)sendGet(1,di,2,45);
 pump76();assert(gTxCount==4&&nDel==1&&nSend==3&&x.count==97);
 progress91(1);now+=231;progress91(0);assert(x.stallMs91==231&&x.wireCount91==1);
 x.stop91(6);assert(!x.count&&x.canceled91==97);
 sendGet(1,di,2,45);assert(!x.count);gTxCount=0;pump76();assert(!gTxCount);
 assert(!wire91(cbq_port85(&x.b,di)));
 clear();
 for(unsigned i=0;i<25;++i){
    int slot=cbq_client_alloc(&x.b,0,3);
    x.sent94[slot]=cbq_port85(&x.b,slot);x.destination97[slot]=3;x.destValid97[slot]=1;
 }
 syncChannel(0);
 for(unsigned i=0;i<25;++i){
    gTxCount=0;pump76();assert(gTxCount==1&&x.del==i+1&&x.peak97==1);
 }
 gTxCount=0;
 int badNode=cbq_client_alloc(&x.b,0,3);
 x.sent94[badNode]=cbq_port85(&x.b,badNode);x.destination97[badNode]=kBcastNode;x.destValid97[badNode]=1;
 syncChannel(0);pump76();assert(x.stopped91==21&&!gTxCount&&x.rejected97==1);
 // c98: real MPSS node 0 must release normally; header src=port dst=0.
 clear();gTxCount=0;nDel=0;wantNode=0;
 {int z=cbq_client_alloc(&x.b,0,3);x.sent94[z]=cbq_port85(&x.b,z);x.destination97[z]=0;x.destValid97[z]=1;
  syncChannel(0);pump76();assert(!x.stopped91&&x.del==1&&nDel==1&&!x.rejected97&&!x.destValid97[z]);}
 // Node 0 recorded by the real send path (pump76 stamps validity).
 clear();gTxCount=0;nDel=0;nSend=0;
 for(unsigned s=1;s<=11;s++)cbq_server_del(&x.b,s,3,4);
 for(unsigned s=1;s<=11;s++)cbq_server_new(&x.b,s,1,0,4);
 {int z=cbq_client_alloc(&x.b,0,2);sendGet(0,z,2,45);pump76();
  assert(nSend==1&&x.destValid97[z]==1&&x.destination97[z]==0);
  gTxCount=0;syncChannel(0);pump76();assert(!x.stopped91&&nDel==1&&x.del==1&&!x.rejected97);}
 // Uninitialized record (sent but no destination) is still rejected.
 clear();gTxCount=0;nDel=0;wantNode=3;
 {int u=cbq_client_alloc(&x.b,0,3);x.sent94[u]=cbq_port85(&x.b,u);
  syncChannel(0);pump76();assert(x.stopped91==21&&!nDel&&x.rejected97==1);}
 clear();progress91(1);now+=250;progress91(1);assert(x.stopped91==20);
 clear();di=cbq_client_alloc(&x.b,0,2);sendGet(0,di,2,45);
 native_modem_ipa[0]=1;pump76();assert(x.stopped91==9&&x.canceled91==1&&!gTxCount);
 for(unsigned s=0;s<256;s++)for(unsigned m=0;m<256;m++)
  if(x.scope91(s,m))assert(s==2||s==3||s==11||s==42);
 clear();
}
