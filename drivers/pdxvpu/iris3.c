/* Immutable PDX234 resource descriptors. See audit/stock-annotated.txt for
 * module offsets. The board provider owns clocks and SMMU transactions. */
#include "iris3.h"
#include <string.h>
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "This queue ABI is little endian only"
#endif
enum { UC=0x25800000, UC_LEN=0x300000, SFR=0x25c00000,
 IRQ_MASK=0xb0010, IRQ_STATUS=0xb000c, IRQ_ACK=0xa001c, DOORBELL=0xa0150,
 START=0xa0048, STATUS=0xa004c };
static const struct pdx_resource desc[NSTEPS]={
 [VOTE]={VOTE,0,0,0},
 [CONTROL_GDSC]={CONTROL_GDSC,0xabf804c,0,0x2bf},
 [AXI_RESET]={AXI_RESET,0x100000,0x32018,0x21},
 [AXI]={AXI,0x100000,0x32018,0xa8},
 [CORE_BRANCH]={CORE_BRANCH,0xaaf0000,0x8064,5},
 [CODEC]={CODEC,0xabf80a4,0,0x4e0},
 [CODEC_BRANCH]={CODEC_BRANCH,0xaaf0000,0x80b8,2},
 [CLOCKS]={CLOCKS,0xaaf0000,0x8000,3},
 [CB_CLAIM]={CB_CLAIM,0x15000000,0,0x42},
 [DOMAINS]={DOMAINS,0x15000000,0,0x42},
 [QUEUES]={QUEUES,UC,UC_LEN,SFR},
 [DECODE]={DECODE,0,0,0},[ENCODE]={ENCODE,0,0,0}
};
int pdx_i3_rate(uint32_t hz,uint32_t *parent){
 /* Source entries from the v2 ftbl, not computed by multiplying a rounded rate. */
 static const uint32_t t[][2]={{240000000,720000000},{338000000,1014000000},
 {366000000,1098000000},{444000000,1332000000},{533333333,1600000000}};
 for(unsigned i=0;parent&&i<5;i++)if(t[i][0]==hz){*parent=t[i][1];return 0;}
 return PDX_BAD;
}
int pdx_i3_gdsc_status(uint32_t cfg,unsigned on){
 /* Provider must have a separate legal mapping for CFG_GDSCR at +4. */
 return on<=1 && (cfg&0x18000u)==(on?0x10000u:0x8000u)?0:PDX_DENIED;
}
static void put32(uint8_t *p,uint32_t x){pdx_plain(p,&x,4);}
int pdx_i3_queue(uint8_t *buf,uint32_t n,uint8_t *sfr,uint32_t m){
 uintptr_t a=(uintptr_t)buf,b=(uintptr_t)sfr;
 if(!buf||!sfr||n!=UC_LEN||m!=4096||((a|b)&3u)||a>UINTPTR_MAX-n||b>UINTPTR_MAX-m||
    (a<b+m&&b<a+n))return PDX_BAD;
 pdx_plain(buf,NULL,n);pdx_plain(sfr,NULL,m);put32(sfr,m);
 const uint32_t header[]={0,0x1c8,0x120,0x38,3,3};
 pdx_plain(buf,header,sizeof(header));pdx_plain(buf+32,"msm_v4l2_vidc",14);
 for(unsigned i=0;i<3;i++){
  uint32_t q[]={1,UC+0x1c8+i*0xc8000,0x1010000u|i,0x32000,0,0,1,1,i!=2,0,0,0,0,0};
  pdx_plain(buf+0x120+i*0x38,q,sizeof(q));
 }
 return 0;
}
static int sample(struct pdx_i3 *m){
 memset(&m->snap,0,sizeof(m->snap));
 if(m->provider.sample(m->provider.context,&m->snap)||pdx_inventory(&m->snap))return PDX_DENIED;
 if(m->lease_cb && m->snap.cb!=m->lease_cb)return PDX_DENIED;
 return 0;
}
static int regout(struct pdx_i3 *m,uint32_t r,uint32_t v){
 if(m->provider.write(m->provider.context,r,v)){m->broken=1;return PDX_IO;}
 return 0;
}
static int regin(struct pdx_i3 *m,uint32_t r,uint32_t *v){
 if(m->provider.read(m->provider.context,r,v)||*v==UINT32_MAX){m->broken=1;return PDX_IO;}
 return 0;
}
static int running(struct pdx_i3 *m){
 return m&&!m->broken&&!m->gate.poison&&(m->gate.held&(1u<<SYS_INIT));
}
int pdx_i3_kick(struct pdx_i3 *m){
 if(!running(m))return PDX_DENIED;
 if(m->provider.sync(m->provider.context,1)){m->broken=1;return PDX_IO;}
 return regout(m,DOORBELL,1);
}
int pdx_i3_irq(struct pdx_i3 *m,uint32_t *irq){
 if(!irq||!running(m))return PDX_DENIED;
 *irq=0;
 if(regin(m,IRQ_STATUS,&m->last_irq))return PDX_IO;
 if((m->last_irq&0x40000000u)||m->provider.sync(m->provider.context,0)){m->broken=1;return PDX_IO;}
 *irq=m->last_irq&12u;return 0;
}
int pdx_i3_ack(struct pdx_i3 *m){
 if(!running(m)||!(m->last_irq&12u))return PDX_DENIED;
 m->last_irq=0;return regout(m,IRQ_ACK,1);
}
static int boot(struct pdx_i3 *m){
 /* qtable fields +0x24/+0x28 in stock contain a host pointer. Explicit
  * zero-cookie policy must be approved by the queue provider. */
 static const uint32_t table[][2]={{0xa0064,UC},{0xa0068,UC_LEN},{0xa0054,UC},
   {0xa0050,1},{0xa0024,0},{0xa0028,0},{0xa005c,SFR+1},{START,1}};
 if(m->provider.sync(m->provider.context,1)||regin(m,IRQ_MASK,&m->irq_original))return PDX_IO;
 m->irq_owned=1;
 if(regout(m,IRQ_MASK,m->irq_original&~12u))return PDX_IO;
 for(unsigned i=0;i<sizeof(table)/sizeof(table[0]);i++)
  if(regout(m,table[i][0],table[i][1]))return PDX_IO;
 for(m->polls=0;m->polls<1000;m->polls++){
  if(regin(m,STATUS,&m->last_status)||(m->last_status&0xfeu))return PDX_IO;
  if(m->last_status&1){
   if(regout(m,0xa0148,1)||regout(m,0xa0168,0))return PDX_IO;
   return 0;
  }
  m->provider.wait_us(m->provider.context,50);
 }
 return PDX_IO;
}
static int perform_step(void *ctx,int op,int undo){
 struct pdx_i3 *m=ctx;struct pdx_i3_io *io=&m->provider;
 if(op<0||op>=NSTEPS)return PDX_BAD;
 if(op==PROBE)return sample(m);
 if(op>=PAS_INIT&&op<=PAS_RESET){
  if(!undo&&sample(m))return PDX_DENIED;
  return pdx_pil_step(&m->pas,&m->snap,op,undo);
 }
 if(op==SYS_INIT){
  if(undo)return 0;
  if(boot(m))return PDX_IO;
  uint32_t unused=0;
  if(io->exchange(io->context,SYS_INIT,NULL,&unused)||m->broken)return PDX_IO;
  return 0;
 }
 if(op==VERSION){
  memset(m->version,0,sizeof(m->version));m->version_size=0;
  if(undo)return 0;
  uint32_t n=sizeof(m->version);
  if(io->exchange(io->context,VERSION,m->version,&n)||!n||n>sizeof(m->version)||m->broken)return PDX_IO;
  m->version_size=n;return 0;
 }
 if(op==CAPS){
  m->codec_mask=0;if(undo)return 0;
  uint32_t mask=0;
  if(!m->version_size||io->capabilities(io->context,m->version,m->version_size,&mask)||
     mask!=6u||m->broken)return PDX_DENIED;
  m->codec_mask=mask;return 0;
 }
 if(!undo&&(op==VOTE||op==CB_CLAIM)){
  if(sample(m))return PDX_DENIED;
  m->lease_cb=m->snap.cb;
 }
 if(!undo&&(op==DECODE||op==ENCODE)&&m->codec_mask!=6)return PDX_DENIED;
 if(io->resource(io->context,desc+op,undo))return PDX_IO;
 if(op==QUEUES){
  if(undo){m->uc=m->sfr=NULL;m->uc_len=m->sfr_len=0;}
  else return pdx_i3_queue(m->uc,m->uc_len,m->sfr,m->sfr_len);
 }
 return 0;
}
static int quiesce(void *ctx){
 struct pdx_i3 *m=ctx;
 if(m->irq_owned){
  uint32_t now,after;
  if(regin(m,IRQ_MASK,&now)||regout(m,IRQ_MASK,(now&~12u)|(m->irq_original&12u))||
    regin(m,IRQ_MASK,&after)||((after^m->irq_original)&12u))return PDX_DIRTY;
  m->irq_owned=0;
 }
 /* The core goes into reset first (its streams still reach only our own bank), then the fence takes the root away and proves that
  * nothing arrived afterwards. No unmap until both have succeeded. */
 if(pdx_pil_step(&m->pas,&m->snap,PAS_RESET,1))return PDX_DIRTY;
 return m->provider.fence(m->provider.context)?PDX_DIRTY:0;
}
static int step(void *ctx,int op,int undo){
 struct pdx_i3 *m=ctx;
 int rc=perform_step(ctx,op,undo);
 if(!undo && rc)
  __atomic_store_n(&m->boot_error,((unsigned)op<<16)|((unsigned)rc&65535u),__ATOMIC_RELEASE);
 if(!undo && !rc && op==CAPS && !__atomic_load_n(&m->boot_size,__ATOMIC_RELAXED)){
  memcpy(m->boot_version,m->version,m->version_size);
  __atomic_store_n(&m->boot_size,m->version_size,__ATOMIC_RELEASE);
 }
 return rc;
}
static int off(void *ctx){
 struct pdx_i3 *m=ctx;
 if(m->pas.active||m->irq_owned||m->provider.off(m->provider.context))return PDX_DIRTY;
 m->broken=m->lease_cb=m->last_irq=0;return 0;
}
int pdx_i3_init(struct pdx_i3 *m,struct pdx_i3_io io){
 if(!m||m->gate.io.cookie||!io.sample||!io.resource||!io.read||!io.write||!io.wait_us||
   !io.sync||!io.fence||!io.off||!io.exchange||!io.capabilities)return PDX_BAD;
 m->provider=io;m->gate.io=(struct pdx_ops){m,step,quiesce,off};return 0;
}
int pdx_i3_level(struct pdx_i3 *m,unsigned level){
 if(!m||m->gate.io.cookie!=m)return PDX_BAD;
 if(m->broken&&level!=7)return pdx_recover(&m->gate)?PDX_DIRTY:PDX_IO;
 return pdx_level(&m->gate,level);
}

