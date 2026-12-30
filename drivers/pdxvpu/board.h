#pragma once
#include "gate.h"
/* Inputs must be populated by the trusted platform only, never passed by a client. */
struct pdx_snapshot {
 uint32_t video,length,cc,cc_length,apps,fw,fw_bytes,pas,spi;
 uint32_t sid[2],faults,dma_blocked,lock_held,global_vote_ready;
 uint32_t ncb,nsmr,cb;
 uint8_t grant[128],busy[128];
 struct {uint16_t sid,mask;uint8_t used,cb;} stream[256];
};
int pdx_inventory(const struct pdx_snapshot*);
struct pdx_pas {
 void *ctx;
 int (*verify_pin)(void*,const uint8_t*,uint32_t,const uint8_t[32]);
 int (*init)(void*,uint32_t,const uint8_t*,uint32_t,const uint8_t*,uint32_t);
 int (*reserve)(void*,uint32_t,uint32_t,uint32_t);
 int (*flush)(void*,uint8_t*,uint32_t);
 int (*auth_reset)(void*,uint32_t);
 int (*shutdown)(void*,uint32_t);
 const uint8_t *file;
 uint8_t *carveout;
 uint32_t len,capacity,active;
 struct pdx_plan plan;
};
int pdx_pil_step(struct pdx_pas*,const struct pdx_snapshot*,int,int);
