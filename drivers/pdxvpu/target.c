/* Kernel-only PDX234 owner bridge. All lease calls are serialized by
 * sm8550_apps_smmu_lock. A free-looking CB is never a positive grant. */
#include "target.h"
#include "pdx_vpu_fastwake_core.h"
#include <stdbool.h>
#include <string.h>
#ifdef PDX_TARGET_TEST
#define OPTIONAL
#include <sched.h>
static void order(void){__atomic_thread_fence(__ATOMIC_SEQ_CST);}
extern void pdx_test_irq_wake(void *event);
extern int  pdx_test_irq_wait(void *event, unsigned timeout_us, unsigned *pending_ptr, unsigned *active_ptr);
#else
#define OPTIONAL __attribute__((weak_import))
#include <kern/sched_prim.h>
#include <kern/thread.h>
static void order(void){__asm__ volatile("dsb sy":::"memory");}
#endif
extern int armcpu_spi_attach(uint32_t,bool,void (*)(void *),void *,uint32_t *,uint64_t *) OPTIONAL;
extern int armcpu_spi_mask(uint32_t,bool) OPTIONAL;
static struct pdx_ticket held;
static uint64_t sequence;
static struct pdx_target *holder;
int pdx_reserved(unsigned is_cb,unsigned index){
 if(!holder)return 0;
 return is_cb?index==held.cb:(index==held.slot[0]||index==held.slot[1]);
}
static int same(const struct pdx_ticket *a,const struct pdx_ticket *b){
 return a->epoch==b->epoch&&a->cb==b->cb&&a->slot[0]==b->slot[0]&&a->slot[1]==b->slot[1];
}
static uint32_t read_apps(struct pdx_target *t,unsigned off){
 order();uint32_t v=t->apps[off/4];order();return v;
}
extern void pdx_vpu_note(const char *,unsigned,unsigned,unsigned);
/* A missing/different incumbent is a stop condition, never "free".
 * Generated from the audited PDX234 SMRO cohort. Values are read-only. */
static int incumbents(struct pdx_target *t){
 static const struct {uint16_t id;uint8_t slot,bank;} rules[]={
  {0x60,0,0x45},{0x540,1,1},{0x80,2,2},{0x40,3,0x43},{0x480,4,4},{0x1c00,5,5},
  {0xa3,6,0x45},{0x1001,7,0x45},{0x1081,8,0x45},{0x1061,9,0x45},{0x4a0,10,0x45},{0x4a2,11,0x45},{0x1401,104,0x44}};
 if(!t->apps||!t->writers||t->writers(t,t->epoch,PDX_UFS|PDX_DISPLAY|PDX_WLAN|
    PDX_AUDIO|PDX_IPA|PDX_DWC|PDX_CAMERA|PDX_OTHER))return PDX_DENIED;
 if(read_apps(t,0x20)!=0x4c017e69||read_apps(t,0x24)!=0x60000046||
    read_apps(t,0x28)!=0x5111||(read_apps(t,0)&~0xf0000u)!=0x200406u)return /* MEMATTR[19:16] is UNKNOWN at reset (2d0406 seen twice) and only used by bypass, which USFCFG=1 rules out */ PDX_DENIED;
 for(unsigned i=0;i<sizeof(rules)/sizeof(rules[0]);i++){
  unsigned off=4*rules[i].slot;
  uint32_t expected=0x80000000u|rules[i].id|(rules[i].slot==5?0x20000u:0u);
  if(read_apps(t,0x800+off)!=expected||read_apps(t,0xc00+off)!=rules[i].bank){
   static unsigned said=~0u; /* once per slot: early in the boot some owners are not there yet */
   if(said!=i){said=i;pdx_vpu_note("incumbent slot/smr/s2cr",rules[i].slot,read_apps(t,0x800+off),read_apps(t,0xc00+off));}
   return PDX_DENIED;
  }
 }
 return 0;
}
static int choose(struct pdx_target *t,struct pdx_ticket *out){
 uint8_t used[70]={0};
 if(holder||sequence==UINT64_MAX||!t->apps)return PDX_DENIED;
 uint32_t cr=read_apps(t,0),a=read_apps(t,0x20),b=read_apps(t,0x24),c=read_apps(t,0x28);
 if((cr&1)||((a&256)&&(cr&8))||!(a&(1u<<30))||(a&255)!=105||(b&255)!=70||
    (b>>28)!=6||!(c&4096)||((c>>4)&15)>5||read_apps(t,0x48)||
    (read_apps(t,0x85058)&0x800001feu))return PDX_DENIED;
 struct pdx_ticket q={.epoch=sequence+1};unsigned count=0;
 for(unsigned i=0;i<105;i++){
  uint32_t m=read_apps(t,0x800+4*i);
  if(m==UINT32_MAX)return PDX_DENIED;
  if(!(m>>31)){
   if(count<2&&!m&&i>=14&&i<104&&t->slots[i]==1)q.slot[count++]=i;
   continue;
  }
  uint32_t r=read_apps(t,0xc00+4*i),mask=(m>>16)&0x7fff;
  if(r==UINT32_MAX||!((m^0x1940)&~mask&0x7fff)||!((m^0x1947)&~mask&0x7fff))return PDX_DENIED;
  if(((r>>16)&3)==0){if((r&255)>=70)return PDX_DENIED;used[r&255]=1;}
 }
 if(count!=2)return PDX_DENIED;
 for(unsigned i=1;i<69;i++){
  if(t->banks[i]!=1||used[i]||pdx_denied_cb(i))continue;
  /* The banks nobody owns hold random reset values with M=0 (level 0, 2026-12-23). */
  if(read_apps(t,0x80000+i*4096)&1)continue;
  q.cb=i;*out=q;return 0;
 }
 return PDX_DENIED;
}
static uint64_t grant,proposal;
static int allocate(void *ctx,enum pdx_lease_op op,struct pdx_ticket *q){
 struct pdx_target *t=ctx;
 if(!t||!q||!t->epoch||!t->exclusive||t->exclusive(t,t->epoch)||incumbents(t))return PDX_DENIED;
 if(op==LOOK||op==TAKE){
  struct pdx_ticket fresh;
  if(choose(t,&fresh))return PDX_DENIED;
  if(op==LOOK){proposal=t->epoch;*q=fresh;return 0;}
  if(proposal!=t->epoch||!same(q,&fresh))return PDX_DENIED;
  grant=t->epoch;sequence=fresh.epoch;held=fresh;holder=t;return 0;
 }
 if(t!=holder||grant!=t->epoch||!same(q,&held)||t->banks[held.cb]!=1||
    t->slots[held.slot[0]]!=1||t->slots[held.slot[1]]!=1)return PDX_DENIED;
 if(op==CHECK)return 0;
 if(op!=GIVE||read_apps(t,0x800+4*held.slot[0])||read_apps(t,0x800+4*held.slot[1])||
    (read_apps(t,0x80000+4096*held.cb)&1))return PDX_DIRTY;
 holder=NULL;memset(&held,0,sizeof(held));return 0;
}
/* armcpu_spi_attach publishes a permanent handler. It has static lifetime,
 * never touches VIDC, does not sleep and cannot touch freed client memory.
 * Mask the level line until the serialized HFI consumer ACKs the source. */
static struct {
 unsigned installed,verified,active,inflight,fault,pending,masked,seq;
 uint32_t wakeups,timeouts,rearms;
 uint64_t affinity;
} line;
static struct pdx_target *irq_target;
static void signal_waiter(void){
#if PDX_VPU_FASTWAKE
#ifdef PDX_TARGET_TEST
 pdx_test_irq_wake((void *)&line.seq);
#else
 thread_wakeup((event_t)&line.seq);
#endif
#endif
}
static void primary(void *unused){
 (void)unused;
 int wake=0;
 __atomic_add_fetch(&line.inflight,1,__ATOMIC_SEQ_CST);
 if(armcpu_spi_mask(206,true))__atomic_store_n(&line.fault,1,__ATOMIC_RELEASE);
 else __atomic_store_n(&line.masked,1,__ATOMIC_SEQ_CST);
 if(__atomic_load_n(&line.active,__ATOMIC_SEQ_CST)){
  __atomic_store_n(&line.pending,1,__ATOMIC_SEQ_CST);
  __atomic_add_fetch(&line.seq,1,__ATOMIC_SEQ_CST);
  wake=1;
 }
 __atomic_sub_fetch(&line.inflight,1,__ATOMIC_SEQ_CST);
 if(wake)signal_waiter();
}
static int drain(void){
 for(unsigned i=0;i<100000;i++){
  if(!__atomic_load_n(&line.inflight,__ATOMIC_SEQ_CST))return 0;
#ifdef PDX_TARGET_TEST
  if((i&0xffu)==0xffu)sched_yield();
#endif
 }
 return PDX_DIRTY;
}
static int rearm(void *ctx){
 struct pdx_target *t=ctx;
 if(!__atomic_load_n(&line.active,__ATOMIC_SEQ_CST)||drain()||
    __atomic_load_n(&line.fault,__ATOMIC_ACQUIRE))return PDX_DIRTY;
 if(!t||!t->irq_ok||t->affinity!=line.affinity||t->irq_ok(t,206,line.affinity)){
  if(armcpu_spi_mask(206,true))return PDX_DIRTY;
  __atomic_store_n(&line.masked,1,__ATOMIC_RELEASE);
  return PDX_DENIED;
 }
 __atomic_store_n(&line.pending,0,__ATOMIC_RELEASE);
 __atomic_store_n(&line.masked,0,__ATOMIC_SEQ_CST);
 if(armcpu_spi_mask(206,false)){
  __atomic_store_n(&line.masked,1,__ATOMIC_RELEASE);
  return PDX_IO;
 }
 return 0;
}
int pdx_target_irq_wait(unsigned timeout_us){
#if !PDX_VPU_FASTWAKE
 (void)timeout_us;
 return -1;
#else
 if(!timeout_us)timeout_us=100u;
 if(!__atomic_load_n(&line.active,__ATOMIC_ACQUIRE)||
    __atomic_load_n(&line.fault,__ATOMIC_ACQUIRE))return -1;
 if(__atomic_exchange_n(&line.pending,0,__ATOMIC_ACQ_REL)){
  __atomic_add_fetch(&line.wakeups,1u,__ATOMIC_RELAXED);
  return 1;
 }
 if(__atomic_load_n(&line.masked,__ATOMIC_ACQUIRE)){
  if(drain())return -1;
  if(__atomic_exchange_n(&line.pending,0,__ATOMIC_ACQ_REL)){
   __atomic_add_fetch(&line.wakeups,1u,__ATOMIC_RELAXED);
   return 1;
  }
  struct pdx_target *t=__atomic_load_n(&irq_target,__ATOMIC_ACQUIRE);
  if(t&&rearm(t)==0)__atomic_add_fetch(&line.rearms,1u,__ATOMIC_RELAXED);
  if(__atomic_exchange_n(&line.pending,0,__ATOMIC_ACQ_REL)){
   __atomic_add_fetch(&line.wakeups,1u,__ATOMIC_RELAXED);
   return 1;
  }
 }
#ifdef PDX_TARGET_TEST
 int woke=pdx_test_irq_wait((void *)&line.seq,timeout_us,&line.pending,&line.active);
 if(woke){__atomic_add_fetch(&line.wakeups,1u,__ATOMIC_RELAXED);return 1;}
 __atomic_add_fetch(&line.timeouts,1u,__ATOMIC_RELAXED);
 return 0;
#else
 (void)assert_wait_timeout((event_t)&line.seq,THREAD_UNINT,timeout_us,NSEC_PER_USEC);
 if(__atomic_exchange_n(&line.pending,0,__ATOMIC_ACQ_REL)||
    !__atomic_load_n(&line.active,__ATOMIC_ACQUIRE)){
  (void)clear_wait(current_thread(),THREAD_AWAKENED);
  __atomic_add_fetch(&line.wakeups,1u,__ATOMIC_RELAXED);
  return 1;
 }
 wait_result_t wr=thread_block(THREAD_CONTINUE_NULL);
 unsigned p=__atomic_exchange_n(&line.pending,0,__ATOMIC_ACQ_REL);
 if(wr==THREAD_AWAKENED||p){
  __atomic_add_fetch(&line.wakeups,1u,__ATOMIC_RELAXED);
  return 1;
 }
 __atomic_add_fetch(&line.timeouts,1u,__ATOMIC_RELAXED);
 return 0;
#endif
#endif
}
void pdx_target_irq_stats(uint32_t *wakeups,uint32_t *timeouts,uint32_t *rearms){
 if(wakeups)*wakeups=__atomic_load_n(&line.wakeups,__ATOMIC_RELAXED);
 if(timeouts)*timeouts=__atomic_load_n(&line.timeouts,__ATOMIC_RELAXED);
 if(rearms)*rearms=__atomic_load_n(&line.rearms,__ATOMIC_RELAXED);
}
static int irq(void *ctx,unsigned spi,unsigned id,int detach){
 struct pdx_target *t=ctx;
 if(spi!=174||id!=206||!t)return PDX_DENIED;
#ifndef PDX_TARGET_TEST
 if(!armcpu_spi_attach||!armcpu_spi_mask)return PDX_DENIED;
#endif
 if(detach){
  __atomic_store_n(&line.active,0,__ATOMIC_SEQ_CST);
  __atomic_store_n(&irq_target,NULL,__ATOMIC_RELEASE);
  signal_waiter();
  if(!line.installed)return 0;
  if(armcpu_spi_mask(206,true)||drain())return PDX_DIRTY;
  __atomic_store_n(&line.masked,1,__ATOMIC_RELEASE);
  __atomic_store_n(&line.pending,0,__ATOMIC_RELEASE);
  return __atomic_load_n(&line.fault,__ATOMIC_ACQUIRE)?PDX_DIRTY:0;
 }
 if(!t->irq_ok||t->irq_ok(t,id,t->affinity))return PDX_DENIED;
 if(!line.installed){
  uint32_t rb=0;uint64_t route=UINT64_MAX;
  if(armcpu_spi_attach(206,false,primary,NULL,&rb,&route))return PDX_DENIED;
  line.installed=1;line.affinity=route;
  line.verified=rb==0xa003&&route==t->affinity;
 }
 if(!line.verified||t->affinity!=line.affinity){
  return armcpu_spi_mask(206,true)?PDX_DIRTY:PDX_DENIED;
 }
 __atomic_store_n(&irq_target,t,__ATOMIC_RELEASE);
 __atomic_store_n(&line.active,1,__ATOMIC_SEQ_CST);
 return rearm(t);
}
static int cfg(void *ctx,uint32_t pa,unsigned n){
 struct pdx_target *t=ctx;
 if(!t||!t->cfg_permit||n!=4||(pa!=0xabf8050&&pa!=0xabf80a8))return PDX_DENIED;
 return !t->cfg_window||t->cfg_window(ctx,pa,n)||t->cfg_permit(ctx,pa,n)?PDX_DENIED:0;
}
static int pas_guard(void *ctx,unsigned id,uint64_t pa,uint32_t n){
 struct pdx_target *t=ctx;
 if(id!=9||n!=8192||!t->epoch||t->scm_writers(t,t->epoch,15u))return PDX_DENIED;
 return t->pas_ok(t,id,pa,n);
}
int pdx_target_bind(struct pdx_owner *o){
 if(!o||!o->ctx)return PDX_DENIED;
 struct pdx_target *t=o->ctx;
 if(!t->scm_writers||!t->fabric||!t->writers||!t->icc_ok||!t->irq_ok||!t->pas_ok||!t->cfg_window)return PDX_DENIED;
 if(!t->epoch||!t->exclusive||!t->budget||!t->cfg_permit||!t->apps||
    o->w[APPS].va!=t->apps||o->w[APPS].bytes!=0x100000||o->w[APPS].pa!=0x15000000)return PDX_DENIED;
 o->pas_ok=pas_guard;o->lease=allocate;o->irq=irq;o->irq_rearm=rearm;o->cfg_read_permitted=cfg;
 o->vote=pdx_target_vote;o->vote_ok=pdx_target_check;
 return 0;
}
