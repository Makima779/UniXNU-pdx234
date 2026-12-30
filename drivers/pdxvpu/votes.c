/* PDX234 client 8 of the shared RPMh owner. NM-VPU-V1 changes, from the level 0 readings of this phone:
 *  - an RPMh read returns 0 for every resource even while votes are in force, so the ledger of acknowledged writes is the evidence;
 *  - MC0 (memory) is not voted: what the boot loader left there cannot be read, and an aggregate computed from 0 could lower it. */
#include "target.h"
#include <stddef.h>
extern int sony_shared_arc_vote(unsigned,const char *,unsigned,_Bool);
extern int sony_pdx_bcm_vote(unsigned,const char *,uint64_t,uint64_t,const uint32_t *);
extern int sony_pdx_vote_words(unsigned client,const char *name,uint32_t out[4]);
extern int pdx_vpu_bus(int on);
extern void pdx_vpu_note(const char *,unsigned,unsigned,unsigned);
static const char *const name[3]={"mmcx.lvl","mxc.lvl","MM1"};
int pdx_point(uint32_t hz,struct pdx_opp *out){
 if(!out||hz!=240000000)return PDX_DENIED;
 *out=(struct pdx_opp){240000000,720000000,64,128};return 0;
}
int pdx_icc_plan(uint32_t llcc,uint32_t ddr,struct pdx_icc *out){(void)llcc;(void)ddr;(void)out;return PDX_DENIED;}
static unsigned owned,bus;
/* out: applied word, this client's part, ledger poisoned, any other client */
static int state(unsigned i,uint32_t w[4]){
 int e=sony_pdx_vote_words(8,name[i],w);
 return e||w[2]?PDX_DIRTY:0;
}
int pdx_target_vote(void *ctx,int on,uint32_t rate){
 struct pdx_target *t=ctx;uint32_t w[4]={0};int bad=0;
 if(!t||rate)return PDX_DENIED;
 if(on){
  /* 100 kB/s encodes as X=0 Y=1, the enable mask of MM1. */
  /* MM1 has an enable mask (fabric.txt): the only valid word is X=0 Y=1, which the camera votes too since V2. Sharing it is fine;
   * any other word already in force is refused. An absent entry (nobody voted yet) is fine. */
  if(!sony_pdx_vote_words(8,"MM1",w)&&(w[2]||(w[3]&&(w[0]&0xfffffffu)!=1u))){pdx_vpu_note("MM1 in use",w[0],w[2],w[3]);return PDX_DENIED;}
  for(unsigned i=0;i<3;i++){
   if(owned&(1u<<i))continue;
   owned|=1u<<i;
   int e=i<2?sony_shared_arc_vote(8,name[i],i?t->mxc:t->mmcx,1):sony_pdx_bcm_vote(8,name[i],0,100,NULL);
   int s=state(i,w);pdx_vpu_note(name[i],w[0],w[1],(unsigned)(e|s<<8));
   if(e||s||!w[0]||!w[1])return PDX_DIRTY;
  }
  if((w[0]&0xfffffffu)!=1u)return PDX_DIRTY;
  if(!bus){bus=1;if(pdx_vpu_bus(1))return PDX_DIRTY;}
  return 0;
 }
 if(bus){if(pdx_vpu_bus(0))return PDX_DIRTY;bus=0;}
 for(unsigned i=3;i-->0;){
  if(!(owned&(1u<<i)))continue;
  int e=i<2?sony_shared_arc_vote(8,name[i],0,0):sony_pdx_bcm_vote(8,name[i],0,0,NULL);
  int s=state(i,w);pdx_vpu_note(name[i],w[0],w[1],(unsigned)(e|s<<8)|0x10000u);
  if(e||s||w[1])bad=1;else owned&=~(1u<<i);
 }
 return bad?PDX_DIRTY:0;
}
int pdx_target_check(void *ctx,int on,uint32_t rate){
 uint32_t w[4]={0};
 if(!ctx||rate||owned!=(on?7u:0u)||bus!=(on?1u:0u))return PDX_DENIED;
 for(unsigned i=0;on&&i<3;i++)if(state(i,w)||!w[1])return PDX_DIRTY;
 return 0;
}
