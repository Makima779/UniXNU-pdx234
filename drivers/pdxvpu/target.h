#pragma once
#ifdef __cplusplus
extern "C" {
#endif
#include "physical.h"
/* Put first in the immutable platform owner context. Grants are supplied by
 * the system allocator only after excluding all unmanaged APPS writers. */
enum { PDX_CN0=1, PDX_SH1=2, PDX_MM1=4, PDX_SH0=8, PDX_ACV=16, PDX_MC0=32 };
enum { PDX_UFS=1, PDX_DISPLAY=2, PDX_WLAN=4, PDX_AUDIO=8, PDX_IPA=16,
       PDX_DWC=32, PDX_CAMERA=64, PDX_OTHER=128 };
struct pdx_opp {uint32_t core,src,mmcx,mxc;};
struct pdx_icc {uint32_t cnoc,llcc,ddr,covered;};
int pdx_point(uint32_t hz,struct pdx_opp *);
int pdx_icc_plan(uint32_t llcc,uint32_t ddr,struct pdx_icc *);
struct pdx_target {
 const volatile uint32_t *apps;
 uint64_t epoch,affinity;
 uint8_t banks[70],slots[105];
 int (*exclusive)(void *,uint64_t);
 int (*cfg_permit)(void *,uint32_t,uint32_t);
 /* Explicitly validated operating points and bandwidth policy. */
 uint32_t mmcx,mxc,core_hz;
 /* Every unmanaged writer must stay fenced or coordinated for the lease.
  * The external owner establishes a stable epoch before LOOK. */
 int (*writers)(void *,uint64_t,uint32_t required);
 int (*icc_ok)(void *,const struct pdx_opp *,uint32_t,uint32_t required);
 int (*irq_ok)(void *,unsigned,uint64_t);
 /* Attest common exclusion of scmSvc, fpSmcCall, scmCall, and all
  * other concurrent SCM users under the same global lock. */
 int (*scm_writers)(void *,uint64_t epoch,uint32_t required);
 int (*pas_ok)(void *,unsigned,uint64_t,uint32_t);
 int (*cfg_window)(void *,uint32_t,unsigned);
 /* Full command words in MM1, MC0, CN0, SH1, SH0, ACV order. The owner
  * serializes direct IPA/ADSP and camera writers across vote + readback.
  * Restore must compute the aggregate without this client, not a snapshot. */
 int (*fabric)(void *,uint64_t epoch,int on,uint32_t rate,uint32_t expected[6]);
 int (*budget)(void *,uint32_t,uint64_t [2],uint64_t [2]);
};
int pdx_target_install(const struct pdx_owner *);
int pdx_target_bind(struct pdx_owner *);
int pdx_reserved(unsigned is_cb,unsigned index);
int pdx_target_vote(void *,int,uint32_t);
int pdx_target_check(void *,int,uint32_t);
int pdx_target_irq_wait(unsigned timeout_us);
void pdx_target_irq_stats(uint32_t *wakeups,uint32_t *timeouts,uint32_t *rearms);
#ifdef __cplusplus
}
#endif
