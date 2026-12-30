#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
enum pdx_step {PROBE, VOTE, CONTROL_GDSC, AXI_RESET, AXI, CORE_BRANCH, CODEC, CODEC_BRANCH, CLOCKS, CB_CLAIM, DOMAINS, PAS_INIT, PAS_MEM, PAS_LOAD,
 PAS_RESET, QUEUES, SYS_INIT, VERSION, CAPS, DECODE, ENCODE, NSTEPS};
enum {PDX_DENIED=-1, PDX_IO=-2, PDX_DIRTY=-3, PDX_BAD=-4};
struct pdx_ops {
 void *cookie;
 /* zero means success. Undo must also handle a partially completed apply. */
 int (*step)(void*,int,int);
 /* must fence all DMA before any unmap */
 int (*quiesce)(void*);
 int (*off)(void*);
};
struct pdx_gate {
 struct pdx_ops io;
 uint32_t held, level, fault, poison, all_off, fenced;
};
int pdx_level(struct pdx_gate*,unsigned);
int pdx_recover(struct pdx_gate*);
struct pdx_range {uint64_t addr,bytes;};
struct pdx_mapping {struct pdx_range va,pa;uint32_t sid;};
struct pdx_domain {
 uint32_t cb,count;
 struct pdx_range pool;
 struct pdx_mapping maps[128];
};
/* Static veto from c32 SMRO plus the display and camera reservations.
 * No positive allocation implied for any other bank. */
static inline int pdx_denied_cb(unsigned cb){
 return cb<=5||cb>=66 /* real owners 1,2,4,5,67,68,69 (SMRO prints hex); 66 is the camera's */;
}
int pdx_claim(struct pdx_domain*,unsigned,const uint8_t*,unsigned);
int pdx_map(struct pdx_domain*,uint32_t,uint64_t,uint64_t,uint64_t);
struct pdx_segment {uint32_t src,dst,filesz,memsz;};
struct pdx_plan {uint32_t count,header,hash_off,hash_len;struct pdx_segment seg[20];};
int pdx_parse(struct pdx_plan*,const uint8_t*,uint32_t);
/* Uncached memory: only aligned plain accesses. bzero/memset use DC ZVA, which resets the phone on these mappings (NM-R40; again in
 * NM-VPU-V1 b4, level 2). */
extern void pdx_plain(void *,const void *,uint32_t);
extern void pdx_plain_read(void *,const void *,uint32_t);
int pdx_stage(const struct pdx_plan*,const uint8_t*,uint32_t,uint8_t*,uint32_t);
#ifdef __cplusplus
}
#endif


