/* PDX234 only. No auto-attach, identity map, free-bank guess or userspace
 * handles. All functions run on the serialized control path, not in an ISR. */
#include "physical.h"
#include "pdx_vpu_fastwake_core.h"
#include <string.h>
#include <stdbool.h>
#define BIT(n) (1u<<(n))
#define FAIL PDX_DENIED
#ifdef PDX_PHYS_TEST
extern bool sm8550_apps_smmu_lock(void);
extern void sm8550_apps_smmu_unlock(void);
extern void pdx_test_write(unsigned,uint32_t,uint32_t);
extern int64_t pdx_test_smc(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t *,uint64_t *);
static int take(void){return sm8550_apps_smmu_lock()?0:FAIL;}
static void barrier(void){__atomic_thread_fence(__ATOMIC_SEQ_CST);}
#else
extern bool sm8550_apps_smmu_lock(void) __attribute__((weak_import));
extern void sm8550_apps_smmu_unlock(void) __attribute__((weak_import));
static int take(void){
 return sm8550_apps_smmu_lock&&sm8550_apps_smmu_unlock&&sm8550_apps_smmu_lock()?0:FAIL;
}
static void barrier(void){__asm__ volatile("dsb sy":::"memory");}
#endif
extern void pdx_vpu_ticket(const struct pdx_ticket *);
extern void pdx_vpu_note(const char *,unsigned,unsigned,unsigned);
extern int pdx_vpu_protect(void);
static const uint32_t windows[WINDOWS][2]={
 {0x15000000,0x100000},{0xaa00000,0xf0000},{0x100000,0x1f4200},
 {0xaaf0000,0x10000},{0xabf804c,4},{0xabf80a4,4}
};
static int rd(struct pdx_phys *p,unsigned w,uint32_t off,uint32_t *v){
 if(w>=WINDOWS||off&3||off>p->o.w[w].bytes-4)return FAIL;
 barrier();*v=p->o.w[w].va[off/4];barrier();
 return *v==UINT32_MAX?PDX_IO:0;
}
static int wr(struct pdx_phys *p,unsigned w,uint32_t off,uint32_t x){
 if((w!=APPS&&w!=VIDEO)||off&3||off>p->o.w[w].bytes-4)return FAIL;
 barrier();p->o.w[w].va[off/4]=x;barrier();
#ifdef PDX_PHYS_TEST
 pdx_test_write(w,off,x);
#endif
 return 0;
}
static int ticket(struct pdx_phys *p,enum pdx_lease_op op){
 struct pdx_ticket t=p->t;
 if(p->o.lease(p->o.ctx,op,&t))return FAIL;
 if(op==LOOK)p->t=t;
 if(op==TAKE){
  p->claimed=1;
  if(t.epoch!=p->t.epoch||t.cb!=p->t.cb||t.slot[0]!=p->t.slot[0]||t.slot[1]!=p->t.slot[1]){
   /* A changed allocation is not the lease we inspected. Never access it. */
   if(!p->o.lease(p->o.ctx,GIVE,&t))p->claimed=0;
   else p->lease_uncertain=1;
   return FAIL;
  }
 }
 if(op==TAKE)pdx_vpu_ticket(&p->t);
 if(op==GIVE){p->claimed=0;return 0;}
 if(!t.epoch||pdx_denied_cb(t.cb)||t.slot[0]==t.slot[1])return FAIL;
 for(unsigned i=0;i<2;i++)if(t.slot[i]<14||t.slot[i]>=104)return FAIL;
 return t.epoch==p->t.epoch&&t.cb==p->t.cb&&t.slot[0]==p->t.slot[0]&&t.slot[1]==p->t.slot[1]?0:FAIL;
}
static int healthy(struct pdx_phys *p){
 uint32_t g,f,b;
 return rd(p,APPS,0x48,&g)||g||rd(p,APPS,0x85058,&f)||(f&0x800001feu)||
  /* an unowned bank holds whatever it had at reset */
  (p->bank_on&&(rd(p,APPS,0x80058+p->t.cb*4096,&b)||(b&0x800001feu)))?FAIL:0;
}
static uint32_t match(unsigned i){return BIT(31)|(i?0x1947:0x1940);}
/* Scan under shared lock. No speculative CBAR write. No W1C fault clear. */
static int scan(struct pdx_phys *p,struct pdx_snapshot *s){
 uint32_t cr,a,b,c,ctl;
 if(rd(p,APPS,0,&cr)||rd(p,APPS,0x20,&a)||rd(p,APPS,0x24,&b)||rd(p,APPS,0x28,&c)||
    (cr&1)||((a&256)&&(cr&8))||!(a&BIT(30))||(a&255)!=105||(b&255)!=70||
    (b>>28)!=6||!(c&4096)||((c>>4)&15)>5||healthy(p)||
    rd(p,APPS,0x80000+p->t.cb*4096,&ctl)||(p->changed?ctl!=0x21:(ctl&1)))return FAIL;
 memset(s,0,sizeof(*s));
 s->video=windows[VIDEO][0];s->length=windows[VIDEO][1];s->cc=windows[VIDEOCC][0];
 s->cc_length=windows[VIDEOCC][1];s->apps=windows[APPS][0];s->fw=0x9bb00000;
 s->fw_bytes=0x700000;s->pas=9;s->spi=174;s->sid[0]=0x1940;s->sid[1]=0x1947;
 s->ncb=b&255;s->nsmr=a&255;s->cb=p->t.cb;s->grant[s->cb]=1;s->lock_held=1;
 for(unsigned i=0;i<s->nsmr;i++){
  uint32_t m,r;
  if(rd(p,APPS,0x800+4*i,&m))return FAIL;
  if(i==p->t.slot[0]||i==p->t.slot[1]){
   if(p->changed?m!=match(i==p->t.slot[1]):m)return FAIL;
   continue;
  }
  if(!(m&BIT(31)))continue;
  if(rd(p,APPS,0xc00+4*i,&r))return FAIL;
  s->stream[i].used=1;s->stream[i].sid=m&0x7fff;s->stream[i].mask=(m>>16)&0x7fff;
  s->stream[i].cb=(r>>16)&3?0:r&255;
 }
 s->dma_blocked=1;s->global_vote_ready=1;
 return pdx_inventory(s);
}
static int snapshot(void *ctx,struct pdx_snapshot *s){
 struct pdx_phys *p=ctx;
 if(!s||(p->changed&&p->changed!=3)||p->o.blocked(p->o.ctx)||p->o.vote_ok(p->o.ctx,p->votes,p->rate)||take())return FAIL;
 int rc=ticket(p,p->claimed?CHECK:LOOK)||scan(p,s);
 sm8550_apps_smmu_unlock();return rc?FAIL:0;
}
static int check_reg(struct pdx_phys *p,unsigned r,uint32_t x){
 uint32_t v;return rd(p,APPS,r,&v)||v!=x?FAIL:0;
}
static int set_reg(struct pdx_phys *p,unsigned r,uint32_t x){
 return wr(p,APPS,r,x)||check_reg(p,r,x)?PDX_IO:0;
}
static int root_ok(struct pdx_phys *);
static int routes_locked(struct pdx_phys *p,int undo){
 if(!p->claimed||ticket(p,CHECK)||healthy(p))return FAIL;
 uint32_t cb=p->t.cb;
 if(!undo){
  if(p->changed||root_ok(p))return FAIL;
  /* Domain provider has installed an empty, verified translation root.
   * Rescan all active matches at commit, after the lock was reacquired. */
  for(unsigned i=0;i<105;i++){
   uint32_t m,r;
   if(rd(p,APPS,0x800+i*4,&m))return FAIL;
   if(!(m&BIT(31)))continue;
   if(rd(p,APPS,0xc00+i*4,&r)||(!((r>>16)&3)&&(r&255)==cb))return FAIL;
   for(unsigned n=0;n<2;n++)if(!((m^match(n))&~(m>>16)&0x7fff))return FAIL;
  }
 }
 for(unsigned j=0;j<2;j++){
  unsigned i=undo?1-j:j,k=p->t.slot[i]*4;uint32_t m,r;
  if(undo&&!(p->changed&BIT(i)))continue;
  if(rd(p,APPS,0x800+k,&m)||rd(p,APPS,0xc00+k,&r))return FAIL;
  if(!undo){
   if(m)return FAIL;
   p->old[i]=r;p->changed|=BIT(i);
   if(set_reg(p,0xc00+k,cb)||set_reg(p,0x800+k,match(i)))return PDX_IO;
  }else{
   if((m&&m!=match(i))||(r!=cb&&r!=p->old[i])||(m&&r!=cb))return PDX_DIRTY;
   if((m&&set_reg(p,0x800+k,0))||set_reg(p,0xc00+k,p->old[i]))return PDX_DIRTY;
   p->changed&=~BIT(i);
  }
 }
 return healthy(p);
}
static int routes(struct pdx_phys *p,int undo){
 if(p->o.blocked(p->o.ctx)||take())return FAIL;
 int rc=routes_locked(p,undo);
 sm8550_apps_smmu_unlock();return rc;
}

/* QcomScm.h and AdspProbe.cpp, restricted to PIL service 2 / PAS 9.
 * No caller-supplied function ID, address or length reaches the monitor. */
static int64_t invoke(uint64_t fn,uint64_t args,uint64_t b,uint64_t c,
                      uint64_t *session,uint64_t *status){
#ifdef PDX_PHYS_TEST
 return pdx_test_smc(fn,args,9,b,c,session,status);
#else
 register uint64_t x0 __asm__("x0")=fn,x1 __asm__("x1")=args,x2 __asm__("x2")=9,
 x3 __asm__("x3")=b,x4 __asm__("x4")=c,x5 __asm__("x5")=0,
 x6 __asm__("x6")=*session,x7 __asm__("x7")=0;
 __asm__ volatile("smc #0" : "+r"(x0),"+r"(x1),"+r"(x2),"+r"(x3),"+r"(x4),"+r"(x5),"+r"(x6),"+r"(x7)
  :: "x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","cc","memory");
 *session=x6;*status=x1;return (int64_t)x0;
#endif
}
static int pil_call(struct pdx_phys *p,unsigned cmd){
 if(!p->claimed||(cmd!=1&&!p->meta_live)||p->scm_pending||p->o.blocked(p->o.ctx))return FAIL;
 if(cmd!=6){
  if(take())return FAIL;
  int denied=ticket(p,CHECK)||healthy(p);
  sm8550_apps_smmu_unlock();if(denied)return FAIL;
 }
 uint64_t args=1,b=0,c=0;
 if(cmd==1){args=0x82;b=p->o.metadata_pa;}
 else if(cmd==2){args=3;b=0x9bb00000;c=0x700000;}
 else if(cmd!=5&&cmd!=6)return FAIL;
 if(p->o.tz_lock(p->o.ctx,1))return FAIL;
 /* Revalidate under the global SCM owner lock. Revoking an admission
  * must never prevent a previously authorized PAS shutdown. */
 if(cmd!=6&&(!p->o.pas_ok||p->o.pas_ok(p->o.ctx,9,p->o.metadata_pa,8192))){
  if(p->o.tz_lock(p->o.ctx,0)){p->scm_pending=1;return PDX_DIRTY;}
  return FAIL;
 }
 int rc=PDX_IO;
 for(unsigned attempt=0;attempt<20;attempt++){
  /* A BUSY retry is a fresh SMC, unlike an interrupted session resume. */
  if(attempt&&cmd!=6&&p->o.pas_ok(p->o.ctx,9,p->o.metadata_pa,8192)){rc=FAIL;break;}
  uint64_t fn=0x42000200u|cmd,status=UINT64_MAX;
  int64_t ret=1;p->session=0;
  for(unsigned resume=0;resume<100001;resume++){
   ret=invoke(fn,args,b,c,&p->session,&status);
   if(ret!=1)break;
   fn=1;
  }
  if(cmd==1&&ret!=-12)p->meta_live=1;
  if(cmd==5&&ret!=-12)p->released=1;
  pdx_vpu_note("pas call/ret/status",cmd,(unsigned)ret,(unsigned)status);
  if(ret==1){p->scm_pending=1;rc=PDX_DIRTY;break;}
  if(ret!=-12){if(!ret&&!status)rc=0;break;}
  if(attempt!=19)p->o.wait(p->o.ctx,30000);
 }
 if(p->o.tz_lock(p->o.ctx,0)){p->scm_pending=1;return PDX_DIRTY;}
 return rc;
}
static int check_claim(struct pdx_phys *);
static int verify(void *ctx,const uint8_t *f,uint32_t n,const uint8_t hash[32]){
 struct pdx_phys *p=ctx;
 return f!=p->o.fw||n!=p->o.fw_len||p->o.verified(p->o.ctx,f,n,hash)?FAIL:0;
}
static int separate(uint64_t,uint64_t,uint64_t,uint64_t);
static int meta_valid(const struct pdx_owner *o,uint64_t a,uintptr_t b){
 if(!a||!b||a>0xffffe000||((a|b)&4095)||
    !separate(a,8192,0x9bb00000,0x700000)||!separate(a,8192,o->pool.addr,o->pool.bytes)||
    !separate(a,8192,o->tables.phys,o->tables.bytes)||!separate(b,8192,o->tables.kva,o->tables.bytes)||
    !separate(b,8192,(uintptr_t)o->fw,o->fw_len)||!separate(b,8192,(uintptr_t)o->pil,0x700000))return FAIL;
 for(unsigned i=0;i<WINDOWS;i++)if(!separate(a,8192,o->w[i].pa,o->w[i].bytes)||
  !separate(b,8192,(uintptr_t)o->w[i].va,o->w[i].bytes))return FAIL;
 return 0;
}
static int init_image(void *ctx,uint32_t id,const uint8_t *f,uint32_t n,const uint8_t *h,uint32_t z){
 struct pdx_phys *p=ctx;
 if(id!=9||!p->claimed||p->meta_live||f!=p->o.fw||n!=692||h!=f+0x231000||z!=0x1268)return FAIL;
 if(p->o.meta){
  struct pdx_backing *m=&p->allocation;
  if(m->bytes||p->o.meta(p->o.ctx,m,0)||m->bytes!=8192||meta_valid(&p->o,m->phys,m->kva))return FAIL;
  p->o.metadata_pa=(uint32_t)m->phys;p->o.metadata=(uint8_t *)m->kva;
 }
 pdx_plain(p->o.metadata,NULL,8192);
 pdx_plain(p->o.metadata,f,n);pdx_plain(p->o.metadata+n,h,z);
 if(p->o.clean(p->o.ctx,p->o.metadata,8192))return PDX_IO;
 if(p->o.meta&&p->o.meta(p->o.ctx,&p->allocation,2))return PDX_IO; /* no mapping of it while the secure world holds it */
 return pil_call(p,1);
}
static int reserve_pil(void *ctx,uint32_t id,uint32_t base,uint32_t length){
 return id==9&&base==0x9bb00000&&length==0x700000?pil_call(ctx,2):FAIL;
}
static int clean_image(void *ctx,uint8_t *a,uint32_t n){
 struct pdx_phys *p=ctx;
 return a&&n==0x700000?p->o.clean(p->o.ctx,a,n):FAIL;
}
/* msm_video.ko __load_fw: authenticate and release, then the protected address ranges. The streams already lead to our empty bank. */
static int auth(void *ctx,uint32_t id){
 struct pdx_phys *p=ctx;
 if(id!=9||p->changed!=3||!p->o.empty||p->o.empty(p->o.ctx)||check_claim(p))return FAIL;
 int rc=pil_call(p,5);
 if(rc)return rc;
 if(p->o.tz_lock(p->o.ctx,1))return FAIL;
 rc=pdx_vpu_protect();
 if(p->o.tz_lock(p->o.ctx,0))return PDX_DIRTY;
 return rc;
}
static int stop(void *ctx,uint32_t id){
 /* A refused shutdown of an image that was never released leaves no master running; anything else stays dirty. */
 struct pdx_phys *p=ctx;
 if(id!=9||p->scm_pending)return PDX_DIRTY;
 int refused=p->meta_live&&pil_call(p,6);
 if(refused&&(p->released||p->scm_pending))return PDX_DIRTY;
 p->meta_live=0;p->released=0;
 if(p->o.meta&&p->allocation.bytes){
  if(p->o.meta(p->o.ctx,&p->allocation,refused?3:1))return PDX_DIRTY;
  memset(&p->allocation,0,sizeof(p->allocation));p->o.metadata=NULL;p->o.metadata_pa=0;
 }
 return 0;
}
static int check_claim(struct pdx_phys *p){
 if(!p->claimed||take())return FAIL;
 int rc=ticket(p,CHECK)||healthy(p);
 if(!rc&&p->changed==3){
  rc=root_ok(p);
  for(unsigned i=0;!rc&&i<2;i++){
   unsigned k=p->t.slot[i]*4;
   rc=check_reg(p,0x800+k,match(i))||check_reg(p,0xc00+k,p->t.cb);
  }
 }
 sm8550_apps_smmu_unlock();return rc?FAIL:0;
}
static int vote(struct pdx_phys *p,int acquire,uint32_t kbps){
 if(acquire&&check_claim(p))return FAIL;
 if(acquire)p->votes=1;
 if(p->o.vote(p->o.ctx,acquire,kbps)||p->o.vote_ok(p->o.ctx,acquire,kbps))return PDX_DIRTY;
 p->votes=acquire;p->rate=kbps;return 0;
}
static int bandwidth(void *ctx,uint32_t kbps){
 struct pdx_phys *p=ctx;
 if(!p->votes||kbps>15000000||(kbps&&kbps<1000))return FAIL;
 return vote(p,1,kbps);
}
static int power_readback(struct pdx_phys *p,unsigned op,unsigned on){
 uint32_t x;
 switch(op){
 case CONTROL_GDSC:case CODEC:{
  unsigned w=op==CONTROL_GDSC?CTL_GDSC:VC_GDSC;
  for(unsigned i=0;i<1500;i++){
   if(p->o.cfg_read_permitted(p->o.ctx,windows[w][0]+4,4))return FAIL;
   if(rd(p,w,4,&x))return PDX_IO;
   if(on?!pdx_i3_gdsc_status(x,1):!(x&0x10000)){
    uint32_t g;return rd(p,w,0,&g)||(g>>31)!=on?FAIL:0;
   }
   p->o.wait(p->o.ctx,1);
  }
  return PDX_IO;
 }
 case AXI_RESET: return rd(p,GCC,0x32018,&x)||(x&4)?FAIL:0; /* a pulse */
 case AXI: return rd(p,GCC,0x32018,&x)||(x&5)!=on?FAIL:0;
 case CORE_BRANCH:case CODEC_BRANCH:
  return rd(p,VIDEOCC,op==CORE_BRANCH?0x8064:0x80b8,&x)||(x&1)!=on?FAIL:0;
 default:return 0;
 }
}
static int release(struct pdx_phys *p){
 uint32_t ctl;
 if(p->lease_uncertain)return PDX_DIRTY;
 if(!p->claimed)return 0;
 if(p->changed||p->irq||p->meta_live||p->allocation.bytes||p->pending||p->scm_pending||take())return PDX_DIRTY;
 int rc=ticket(p,CHECK)||healthy(p)||rd(p,APPS,0x80000+p->t.cb*4096,&ctl)||(ctl&1)||
  check_reg(p,0x800+4*p->t.slot[0],0)||check_reg(p,0x800+4*p->t.slot[1],0)||ticket(p,GIVE);
 sm8550_apps_smmu_unlock();return rc?PDX_DIRTY:0;
}
static int build_tables(struct pdx_phys *);
static int transition(void *ctx,const struct pdx_resource *r,int undo){
 struct pdx_phys *p=ctx;
 unsigned op=r->stage;
 if(op==VOTE){
  if(undo){
   if(p->votes&&vote(p,0,0))return PDX_DIRTY;
   return release(p);
  }
  if(p->claimed||p->o.blocked(p->o.ctx)||take())return FAIL;
  int rc=ticket(p,TAKE);sm8550_apps_smmu_unlock();
  return rc?FAIL:vote(p,1,0);
 }
 if(op>=NSTEPS)return FAIL;
 if(undo){
  if(!(p->pending&BIT(op)))return 0;
  if(op==QUEUES&&p->irq){
   if(p->o.irq(p->o.ctx,174,206,1))return PDX_DIRTY;
   p->irq=0;
  }
  if(op==DOMAINS&&p->changed&&routes(p,1))return PDX_DIRTY;
  if(check_claim(p)||p->o.transition(p->o.ctx,r,1)||power_readback(p,op,0))return PDX_DIRTY;
  if(op==DOMAINS)p->bank_on=0;
  p->pending&=~BIT(op);return 0;
 }
 /* Never take a live shared branch away from its current owner. The
  * parent vote is aggregated, individual video branches must start off. */
 if(check_claim(p)||(p->pending&BIT(op))||power_readback(p,op,0))return FAIL;
 if(op==DOMAINS&&build_tables(p))return FAIL;
 p->pending|=BIT(op);
 if(p->o.transition(p->o.ctx,r,0)||power_readback(p,op,1))return PDX_IO;
 if(op==DOMAINS){p->bank_on=1;return routes(p,0);}
 if(op==QUEUES){
  if(p->changed!=3)return FAIL;
  p->irq=1;
  if(p->o.irq(p->o.ctx,174,206,0))return PDX_IO;
 }
 return 0;
}
static int video_rd(void *ctx,uint32_t off,uint32_t *v){
 struct pdx_phys *p=ctx;
 if(!p->irq||!v||(off!=0xb0010&&off!=0xb000c&&off!=0xa004c))return FAIL;
 return rd(p,VIDEO,off,v);
}
static int video_wr(void *ctx,uint32_t off,uint32_t x){
 struct pdx_phys *p=ctx;uint32_t now;
 if(!p->irq||p->changed!=3||!p->meta_live)return FAIL;
 switch(off){
 case 0xb0010:if(rd(p,VIDEO,off,&now)||((now^x)&~12u))return FAIL;break;
 case 0xa0064:case 0xa0054:if(x!=0x25800000)return FAIL;break;
 case 0xa0068:if(x!=0x300000)return FAIL;break;
 case 0xa005c:if(x!=0x25c00001)return FAIL;break;
 case 0xa0024:case 0xa0028:case 0xa0168:if(x)return FAIL;break;
 case 0xa0048:if(check_claim(p)||!p->live||x!=1)return FAIL;break;
 case 0xa0150:
#if PDX_VPU_FASTWAKE
  /* V2: steady-state doorbell relies on verified lease/live state; full check_claim runs on boot/open/close/recovery. */
  if(!p->live||!p->claimed||p->changed!=3||x!=1)return FAIL;
#else
  if(check_claim(p)||!p->live||x!=1)return FAIL;
#endif
  break;
 case 0xa0050:case 0xa0148:case 0xa001c:if(x!=1)return FAIL;break;
 default:return FAIL;
 }
 if(wr(p,VIDEO,off,x))return PDX_IO;
 if(off==0xa001c&&p->o.irq_rearm)return p->o.irq_rearm(p->o.ctx);
 return 0;
}
static int sync_io(void *ctx,int publish){
 struct pdx_phys *p=ctx;
#if PDX_VPU_FASTWAKE
 /* V2: run full SMMU check_claim before initial publish (boot); skip redundant global SMMU lock on live HFI polls/kicks. */
 if(!p->irq||!p->meta_live||p->changed!=3||!p->claimed)return FAIL;
 if(!p->live&&check_claim(p))return FAIL;
#else
 if(!p->irq||!p->meta_live||p->changed!=3||check_claim(p))return FAIL;
#endif
 if(p->o.sync(p->o.ctx,publish))return PDX_IO;
 if(publish)p->live=1;
 return 0;
}
extern void pdx_vpu_pte_note(int64_t delta,int reset_mode) __attribute__((weak_import));
static inline void pte_notify(int64_t delta,int reset_mode){
 if(&pdx_vpu_pte_note)pdx_vpu_pte_note(delta,reset_mode);
}
static int fence(void *ctx){
 struct pdx_phys *p=ctx;
 if(p->o.fence(p->o.ctx)||p->o.blocked(p->o.ctx)){p->tables_dirty=1;pte_notify(0,3);return PDX_DIRTY;} /* PAS is already down */
 p->live=0;
 /* Drain any in-flight interrupt before the queue owner retires mappings. */
 if(p->irq&&p->o.irq(p->o.ctx,174,206,1))return PDX_DIRTY;
 p->irq=0;return 0;
}
static int off(void *ctx){
 struct pdx_phys *p=ctx;
 if(p->lease_uncertain||p->claimed||p->changed||p->irq||p->votes||p->pending||p->meta_live||p->allocation.bytes||p->live||
    p->scm_pending||p->o.vote_ok(p->o.ctx,0,0)||p->o.off(p->o.ctx))return PDX_DIRTY;
 return 0;
}
static void delay(void *ctx,unsigned us){
 struct pdx_phys *p=ctx;p->o.wait(p->o.ctx,us);
}
static int permit(void *ctx,unsigned level){
 struct pdx_phys *p=ctx;return p->o.permit(p->o.ctx,level);
}
static int cache(void *ctx,const void *a,uint32_t n){
 struct pdx_phys *p=ctx;return p->o.clean(p->o.ctx,a,n);
}
static int capabilities(void *ctx,const uint8_t *v,uint32_t n,uint32_t *m){
 struct pdx_phys *p=ctx;return p->o.caps(p->o.ctx,v,n,m);
}
static int separate(uint64_t a,uint64_t n,uint64_t b,uint64_t z){
 return a&&b&&n&&z&&a<=UINT64_MAX-n&&b<=UINT64_MAX-z&&(a+n<=b||b+z<=a);
}
#include "translation.inc"
int pdx_physical_prepare(struct pdx_phys *p,const struct pdx_owner *o,struct pdx_platform *out){
 if(!p||p->prepared||!out||!o||!o->lease||!o->blocked||!o->permit||!o->verified||!o->clean||
    !o->tz_lock||!o->pas_ok||!o->vote||!o->vote_ok||!o->transition||!o->irq||!o->sync||!o->fence||
    !o->off||!o->caps||!o->wait||!o->dma.pin||!o->dma.unpin||!o->context_ok||
    !o->attest||o->ceiling>6||o->fw_len!=2302568||!o->cfg_read_permitted||
    (o->meta?(o->metadata_pa||o->metadata):meta_valid(o,o->metadata_pa,(uintptr_t)o->metadata))||
    ((o->pool.addr|o->pool.bytes|(uintptr_t)o->pil)&4095)||
    !separate(o->pool.addr,o->pool.bytes,0x9bb00000,0x700000)||
    !separate((uintptr_t)o->pil,0x700000,(uintptr_t)o->fw,o->fw_len))return FAIL;
 for(unsigned i=0;i<WINDOWS;i++){
  const struct pdx_window *w=o->w+i;
  if(!w->va||((uintptr_t)w->va&3)||w->pa!=windows[i][0]||
     w->bytes!=windows[i][1]+(i>=CTL_GDSC?4u:0u)||
     !separate(w->pa,w->bytes,o->pool.addr,o->pool.bytes)||
     !separate((uintptr_t)w->va,w->bytes,(uintptr_t)o->fw,o->fw_len)||
     !separate((uintptr_t)w->va,w->bytes,(uintptr_t)o->pil,0x700000))return FAIL;
  for(unsigned j=0;j<i;j++)if(!separate((uintptr_t)w->va,w->bytes,(uintptr_t)o->w[j].va,o->w[j].bytes))return FAIL;
 }
 if(table_valid(o)||o->attest(o->ctx,o))return FAIL;
 memset(p,0,sizeof(*p));p->o=*o;p->prepared=1;
 memset(out,0,sizeof(*out));
 out->io=(struct pdx_i3_io){p,snapshot,transition,video_rd,video_wr,delay,sync_io,fence,off,NULL,capabilities};
 out->dma=(struct pdx_dma_ops){p,pin_page,unpin_page,update,invalidate};out->pool=o->pool;
 out->pas=(struct pdx_pas){.ctx=p,.verify_pin=verify,.init=init_image,.reserve=reserve_pil,
  .flush=clean_image,.auth_reset=auth,.shutdown=stop,.file=o->fw,.carveout=o->pil,.len=o->fw_len,.capacity=0x700000};
 out->bandwidth=bandwidth;out->cache=cache;out->authorize=permit;out->ceiling=o->ceiling;
 return 0;
}
#ifndef PDX_PHYS_TEST
int pdx_physical_install(const struct pdx_owner *o){
 static struct pdx_phys device;
 static struct pdx_platform binding;
 if(pdx_physical_prepare(&device,o,&binding))return FAIL;
 return pdx_kernel_attach(&binding);
}
#endif
/* L0 independently audits APPS without looking at powered-off VIDC,
 * GDSC, GCC, VideoCC or a candidate bank. Return aggregate counts only. */
static struct pdx_ro ro;
static int peek(unsigned off,uint32_t *x){
 if((off&3)||off>=ro.length)return FAIL;
 barrier();*x=ro.base[off/4];barrier();return *x==UINT32_MAX?FAIL:0;
}
static int survey(uint32_t *summary){
 if(!summary||!ro.permit_read||ro.permit_read(ro.ctx,ro.base,ro.pa,ro.length)||take())return FAIL;
 uint32_t cr,a,b,c,g,f,active=0,empty=0;
 int rc=FAIL;
 if(peek(0,&cr)||peek(0x20,&a)||peek(0x24,&b)||peek(0x28,&c)||
    (cr&1)||((a&256)&&(cr&8))||!(a&BIT(30))||(a&255)!=105||(b&255)!=70||
    (b>>28)!=6||!(c&4096)||((c>>4)&15)>5||peek(0x48,&g)||g||
    peek(0x85058,&f)||(f&0x800001feu))goto done;
 for(unsigned i=0;i<105;i++){
  uint32_t m,r;
  if(peek(0x800+4*i,&m))goto done;
  if(!(m&BIT(31))){if(!m&&i>=14&&i<104)empty++;continue;}
  if(peek(0xc00+4*i,&r)||(!((r>>16)&3)&&(r&255)>=70))goto done;
  for(unsigned j=0;j<2;j++)if(!((m^match(j))&~(m>>16)&0x7fff))goto done;
  active++;
 }
 if(empty<2||peek(0x48,&g)||g||peek(0x85058,&f)||(f&0x800001feu))goto done;
 *summary=BIT(31)|(active<<16)|(empty<<8);rc=0;
done:
 sm8550_apps_smmu_unlock();return rc;
}
int pdx_ro_install(const struct pdx_ro *r){
 if(ro.base||!r||!r->base||((uintptr_t)r->base&3)||r->pa!=0x15000000||
    r->length!=0x100000||!r->permit_read||r->permit_read(r->ctx,r->base,r->pa,r->length))return FAIL;
 ro=*r;
 if(pdx_kernel_ro_attach(survey)){memset(&ro,0,sizeof(ro));return FAIL;}
 return 0;
}
