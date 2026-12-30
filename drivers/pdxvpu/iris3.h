#pragma once
#include "board.h"
/* Trusted kernel interface. Never supplied over IOUserClient. All buffers stay
 * pinned until the DMA fence is proven. No XNU pointers on the HFI wire. */
struct pdx_resource {
 uint32_t stage,base,offset,id;
};
struct pdx_i3;
struct pdx_i3_io {
 void *context;
 int (*sample)(void *,struct pdx_snapshot *);
 int (*resource)(void *,const struct pdx_resource *,int undo);
 int (*read)(void *,uint32_t off,uint32_t *value);
 int (*write)(void *,uint32_t off,uint32_t value);
 void (*wait_us)(void *,unsigned);
 int (*sync)(void *,int publish);
 int (*fence)(void *);
 int (*off)(void *);
 int (*exchange)(void *,unsigned op,uint8_t *version,uint32_t *size);
 int (*capabilities)(void *,const uint8_t *version,uint32_t size,uint32_t *mask);
};
struct pdx_i3 {
 struct pdx_gate gate;
 struct pdx_i3_io provider;
 struct pdx_snapshot snap;
 struct pdx_pas pas;
 uint8_t *uc,*sfr;
 uint32_t uc_len,sfr_len;
 uint32_t irq_original,irq_owned,last_irq,last_status,broken,polls;
 uint32_t version_size,codec_mask,lease_cb;
 uint8_t version[128];
 /* First completed CAPS and last failed bring-up survive normal power down. */
 uint32_t boot_size,boot_error;
 uint8_t boot_version[128];
};
int pdx_i3_init(struct pdx_i3 *,struct pdx_i3_io);
int pdx_i3_level(struct pdx_i3 *,unsigned);
int pdx_i3_irq(struct pdx_i3 *,uint32_t *);
int pdx_i3_kick(struct pdx_i3 *);
int pdx_i3_ack(struct pdx_i3 *);
int pdx_i3_gdsc_status(uint32_t cfg,unsigned on);
int pdx_i3_rate(uint32_t hz,uint32_t *parent);
int pdx_i3_queue(uint8_t *,uint32_t,uint8_t *,uint32_t);

