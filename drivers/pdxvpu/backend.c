#include "nx789j_iris_private.h"
#include "backend.h"
#include "platform.h"
#include "target.h"
#include "pdx_vpu_fastwake_core.h"
uint32_t pdx_event_read(vm_offset_t,uint32_t);
void pdx_event_write(vm_offset_t,uint32_t,uint32_t);
bool pdx_hfi_version(uint8_t *,uint32_t,uint32_t *);
extern void pdx_vpu_note(const char *,unsigned,unsigned,unsigned);
static struct pdx_i3 hw;
static struct pdx_dma dma;
static struct pdx_platform provider;
static int ready;
static int (*ro_probe)(uint32_t *);
int pdx_kernel_ro_attach(int (*probe)(uint32_t *)){
 if(!probe||ready||ro_probe)return PDX_DENIED;
 ro_probe=probe;return 0;
}
const struct pdx_i3 *pdx_vpu_hw(unsigned *live){if(live)*live=dma.d.count;return ready?&hw:NULL;}
static unsigned validated; /* only a successfully authorized level 5/6 */
static int retained(void){
 return ready&&validated>=5&&!hw.gate.poison&&!hw.broken&&hw.gate.all_off&&!hw.gate.held;
}
static int queue_exchange(void *ctx,unsigned op,uint8_t *v,uint32_t *n){
 (void)ctx;
 if(op==SYS_INIT)return iris_hfi_sys_init()?0:PDX_IO;
 if(op!=VERSION||!v||!n)return PDX_BAD;
 return pdx_hfi_version(v,*n,n)?0:PDX_IO;
}
extern uint32_t pdx_hfi_discover(void);
static struct pdx_vpu_caps_cache g_caps_cache;
uint32_t pdx_vpu_caps_cache_hits(void){return g_caps_cache.hits;}
int pdx_vpu_is_unhealthy(void){return ready&&(hw.broken||hw.gate.poison||dma.dirty);}
int pdx_vpu_is_powered(void){return ready&&(hw.gate.held!=0u||g_iris.hw_ready);}
static int discover(void *ctx,const uint8_t *v,uint32_t n,uint32_t *mask){
 if(provider.io.capabilities(ctx,v,n,mask))return PDX_DENIED;
#if PDX_VPU_FASTWAKE
 if(!hw.broken&&!hw.gate.poison&&pdx_vpu_caps_lookup(&g_caps_cache,v,n,mask)){
  return 0;
 }
#endif
 uint32_t c=pdx_hfi_discover();   /* bit n: codec n of HFI_PROP_CODEC opened and closed without an error */
 pdx_vpu_note("codecs opened by firmware",c,0,0);
 *mask=((c&6u)==6u?IRIS_CODEC_MASK_H264:0)|((c&24u)==24u?IRIS_CODEC_MASK_HEVC:0);
#if PDX_VPU_FASTWAKE
 if(*mask)pdx_vpu_caps_store(&g_caps_cache,v,n,*mask);
#endif
 return *mask?0:PDX_DENIED;
}
static int resource(void *ctx,const struct pdx_resource *r,int undo){
 if(undo&&r->stage==QUEUES){
  /* Gate fenced the master and completed PAS shutdown before reaching here. */
  iris_hfi_force_reclaim_all_sessions();
  if(pdx_dma_drain(&dma,1))return PDX_DIRTY;
  memset(&g_iris.uc_region,0,sizeof(g_iris.uc_region));
  memset(&g_iris.sfr_region,0,sizeof(g_iris.sfr_region));
 }
 if(provider.io.resource(ctx,r,undo))return PDX_IO;
 if(r->stage==CB_CLAIM){
  if(undo){if(dma.d.count)return PDX_DIRTY;dma.d.cb=0;}
  else if(pdx_claim(&dma.d,hw.lease_cb,hw.snap.grant,hw.snap.ncb))return PDX_DENIED;
 }
 if(!undo&&r->stage==QUEUES){
  uintptr_t u=0,s=0;
  if(pdx_dma_take(&dma,0x1940,IRIS_IOVA_UC_BASE,IRIS_IOVA_UC_SIZE,0,&u)||
     pdx_dma_take(&dma,0x1940,IRIS_IOVA_SFR_BASE,IRIS_IOVA_SFR_SIZE,0,&s))return PDX_IO;
  hw.uc=(uint8_t*)u;hw.sfr=(uint8_t*)s;
  hw.uc_len=IRIS_IOVA_UC_SIZE;hw.sfr_len=IRIS_IOVA_SFR_SIZE;
  g_iris.uc_region=(struct iris_dma_buf){.kva=u,.iova=IRIS_IOVA_UC_BASE,.size=hw.uc_len};
  g_iris.sfr_region=(struct iris_dma_buf){.kva=s,.iova=IRIS_IOVA_SFR_BASE,.size=hw.sfr_len};
 }
 return 0;
}
int pdx_kernel_attach(const struct pdx_platform *p){
 if(!p||ready||!p->io.resource||!p->authorize||!p->bandwidth||!p->cache||!p->dma.pin||
    !p->dma.unpin||!p->dma.pte||!p->dma.tlbi||p->ceiling>6||!p->io.capabilities||p->pas.active)return PDX_BAD;
 struct pdx_i3_io io=p->io;io.resource=resource;io.exchange=queue_exchange;io.capabilities=discover;
 if(pdx_i3_init(&hw,io))return PDX_BAD;
 provider=*p;dma.io=p->dma;dma.d.pool=p->pool;hw.pas=p->pas;ready=1;return 0;
}
/* Caller holds the session lock. A timeout invalidates even retained grants.
 * Keep DMA pinned until recovery has fenced the bus and stopped PAS. */
void pdx_session_fault(void){
 validated=0;pdx_vpu_caps_invalidate(&g_caps_cache);g_iris.fw_size=0;g_iris.hw_ready=false;g_iris.fw_present=false;
 if(ready&&hw.gate.held)hw.broken=1;
}
int pdx_shutdown(void){
 g_iris.hw_ready=false;g_iris.fw_present=false;
 if(!ready)return 0;
 if(hw.broken||hw.gate.poison||dma.dirty)validated=0;
 if(!hw.gate.held&&!hw.gate.poison)return 0;
 int rc=pdx_i3_level(&hw,7);
 // Recovery resumes from held bits. Never skip quiesce or the off check.
 if(rc && hw.gate.poison && !dma.dirty)rc=pdx_i3_level(&hw,7);
 if(rc)validated=0;
 if(!rc){g_iris.rpmh_active=false;g_iris.rpmh_voted=false;g_iris.fw_size=validated?hw.pas.len:0;}
 return rc;
}
int pdx_diagnose(unsigned level,uint32_t result[6]){
 if(!result||level>7)return EINVAL;
 memset(result,0,6*sizeof(*result));
 result[0]=0xaa00000;result[1]=0xf0000;result[2]=9;
 if(!ready){
  if(level)return ENOTSUP;
  return ro_probe&&ro_probe(&result[3])?EIO:0;
 }
 if(level>provider.ceiling&&level!=7)return ENOTSUP;
 if(level&&level!=7&&level<hw.gate.level)return EINVAL;
 if(level&&provider.authorize(provider.io.context,level))return EPERM;
 if(level)validated=0;
 int rc=level==7?pdx_shutdown():pdx_i3_level(&hw,level);
 if(!rc&&level>=5&&level<=6)validated=level;
 if(rc)validated=0;
 if(rc&&hw.gate.held&&level!=7&&!hw.gate.poison)(void)pdx_shutdown();
 g_iris.hw_ready=!rc&&!hw.broken&&!hw.gate.poison&&hw.gate.level>=4;
 g_iris.fw_present=g_iris.hw_ready;g_iris.fw_size=(retained()||g_iris.hw_ready)?hw.pas.len:0;
 result[3]=hw.gate.level;result[4]=hw.gate.poison;result[5]=hw.gate.all_off;
 return rc?EIO:0;
}
/* NM-VPU-V2: first use by an admitted client brings the core up once to level 6 (that run also asks the firmware which codecs it opens);
 * afterwards each session powers it up again and the last close powers it off. */
extern int pdx_vpu_auto(void);
static int raise_level(void){
 uint32_t r[6];
 if(retained()||(ready&&hw.gate.level>=6))return 0;
 if(pdx_vpu_auto())return PDX_DENIED;
 int rc=pdx_diagnose(6,r);
#ifndef NX789J_IRIS_HOST_TEST
 /* NM-DAILY48: the camera's encoder plug-in asks once, about 28 s after boot, and keeps software codecs for good if refused.
  * At that time the read-only probe can still miss an incumbent stream owner. Repeat only that untouched refusal, for a bounded time. */
 extern void IOSleep(unsigned);
 const uint64_t t0=iris_now_us();unsigned n=0;
 while(rc&&!hw.gate.fault&&!hw.gate.held&&!hw.gate.poison&&!hw.broken&&t0<90000000ULL&&iris_now_us()-t0<15000000ULL){
  IOSleep(200);++n;rc=pdx_diagnose(6,r);
 }
 if(t0<90000000ULL)pdx_vpu_note("boot raise at/ms/rc",(unsigned)(t0/1000),(unsigned)((iris_now_us()-t0)/1000),(unsigned)rc|n<<16);
#endif
 return rc?PDX_IO:0;
}
bool iris_hw_probe_firmware(void){
 return retained()||(ready&&hw.gate.level>=4&&hw.codec_mask==6&&!hw.broken&&!hw.gate.poison&&g_iris.hw_ready);
}
int pdx_raise(void){return raise_level();}
bool iris_hw_ensure_ready(void){
 if(retained()){
  if(provider.authorize(provider.io.context,validated)||pdx_i3_level(&hw,validated)){
   pdx_session_fault();return false;
  }
  g_iris.hw_ready=true;g_iris.fw_present=true;g_iris.fw_size=hw.pas.len;
 }
 return g_iris.hw_ready&&iris_hw_probe_firmware();
}
int pdx_session_allowed(unsigned encoder){
 return iris_hw_probe_firmware()&&(retained()?validated:hw.gate.level)>=(encoder?6u:5u);
}
void iris_hw_set_rpmh_active(bool active){
 if(!ready||hw.gate.poison||!hw.gate.held)return;
 /* PDX234: memory bandwidth is deliberately not voted (votes.c); the wanted figure is only kept for the statistics. */
 g_iris.rpmh_active=active;
}
#ifndef NX789J_IRIS_HOST_TEST
uint64_t iris_now_us(void){uint64_t ns;absolutetime_to_nanoseconds(mach_absolute_time(),&ns);return ns/1000;}
void iris_sleep_us(uint32_t us){delay(us);}
void iris_wait_event_us(uint32_t timeout_us){
#if PDX_VPU_FASTWAKE
 if(pdx_target_irq_wait(timeout_us)>=0)return;
#endif
 delay(timeout_us>250u?250u:timeout_us);
}
#endif
void iris_cache_clean_inval(const void *addr,size_t len){
 if(!ready||!addr||len>UINT32_MAX||provider.cache(provider.io.context,addr,(uint32_t)len)){
  hw.broken=1;g_iris.hw_ready=false;
 }
}
void iris_dma_set_owner_pid(int owner){g_iris.dma_owner_pid=owner;}
/* No idle DMA pool. Every close retires its own mappings synchronously. */
void iris_dma_pool_purge_pid(int owner){(void)owner;}
void iris_dma_pool_purge_all(void){}
uint32_t iris_dma_pool_live_count(void){return 0;}
void iris_dma_batch_begin(void){}
bool iris_dma_batch_end(void){return !dma.dirty&&!hw.broken;}
bool iris_dma_alloc_map(struct iris_dma_buf *buf,uint32_t iova,uint32_t n,bool cached){
 if(!buf||buf->kva||!g_iris.hw_ready||!pdx_session_allowed(0))return false;
 uintptr_t p=0;
 if(pdx_dma_take(&dma,iova>=IRIS_IOVA_RAW_BASE?0x1947:0x1940,iova,n,2|cached,&p)){
  if(dma.dirty){hw.broken=1;g_iris.hw_ready=false;}
  return false;
 }
 *buf=(struct iris_dma_buf){.kva=p,.iova=iova,.size=n,.cached=cached};return true;
}
bool iris_dma_free_unmap(struct iris_dma_buf *buf){
 if(!buf)return false;
 if(!buf->kva)return true;
 if(pdx_dma_drop(&dma,buf->iova,buf->kva)){hw.broken=1;g_iris.hw_ready=false;return false;}
 memset(buf,0,sizeof(*buf));return true;
}
uint32_t pdx_event_read(vm_offset_t base,uint32_t kind){
 (void)base;uint32_t status=0;
 if(kind!=VPU_WRAPPER_INTR_STATUS||pdx_i3_irq(&hw,&status))g_iris.hw_ready=false;
 return status;
}
void pdx_event_write(vm_offset_t base,uint32_t kind,uint32_t value){
 (void)base;
 if(value!=1||(kind==VPU_HOST2XTENSA_INTR?pdx_i3_kick(&hw):
    kind==VPU_WRAPPER_INTR_CLEAR?pdx_i3_ack(&hw):PDX_BAD)){
  hw.broken=1;g_iris.hw_ready=false;
 }
}
