#pragma once
#include "platform.h"
/* Immutable, trusted input. All mappings and pin lifetimes belong to the
 * platform owner. Never export this interface or a raw mapping to a task. */
struct pdx_window { volatile uint32_t *va; uint32_t pa,bytes; };
enum pdx_window_id { APPS,VIDEO,GCC,VIDEOCC,CTL_GDSC,VC_GDSC,WINDOWS };
struct pdx_ticket {uint64_t epoch;uint32_t cb,slot[2];};
enum pdx_lease_op { LOOK,TAKE,CHECK,GIVE };
enum { PDX_TABLE_BYTES=1797*4096 };
struct pdx_owner {
 void *ctx;
 struct pdx_window w[WINDOWS];
 /* Called under AppsSmmuLock. TAKE must exclude every other APPS allocator,
  * including camera. Failed TAKE must leave no new ownership. */
 int (*lease)(void *,enum pdx_lease_op,struct pdx_ticket *);
 int (*blocked)(void *); /* zero only with independently verified DMA barrier */
 int (*permit)(void *,unsigned);
 int (*verified)(void *,const uint8_t *,uint32_t,const uint8_t[32]);
 int (*clean)(void *,const void *,uint32_t);
 /* Dynamic metadata is pinned from INIT until confirmed shutdown. */
 int (*meta)(void *,struct pdx_backing *,int release);
 int (*cfg_read_permitted)(void *,uint32_t absolute,unsigned bytes);
 int (*irq_rearm)(void *);
 int (*empty)(void *); /* zero when no page is mapped in the domain */
 int (*pas_ok)(void *,unsigned,uint64_t,uint32_t);
 int (*tz_lock)(void *,int);
 /* Owner holds a shared RPMh configuration lock across each aggregate
  * change. The vote is a per-owner delta, never a global vote overwrite. */
 int (*vote)(void *,int acquire,uint32_t kbps);
 int (*vote_ok)(void *,int acquired,uint32_t kbps);
 int (*transition)(void *,const struct pdx_resource *,int);
 int (*irq)(void *,unsigned spi,unsigned intid,int detach);
 int (*sync)(void *,int);
 int (*fence)(void *);
 int (*off)(void *);
 int (*caps)(void *,const uint8_t *,uint32_t,uint32_t *);
 void (*wait)(void *,unsigned);
 /* Only pin/unpin are supplied. The adapter owns PTEs and invalidation. */
 struct pdx_dma_ops dma;
 struct pdx_backing tables;
 int (*context_ok)(void *,const struct pdx_ticket *,const struct pdx_backing *);
 struct pdx_range pool;
 const uint8_t *fw;
 uint32_t fw_len,metadata_pa;
 uint8_t *metadata,*pil;
 unsigned ceiling;
 /* Required before any access. Check KVA/PA provenance, exact extents,
  * unique RAM pinning, MMIO permissions, shared providers and zero-cookie. */
 int (*attest)(void *,const struct pdx_owner *);
};
struct pdx_phys {
 struct pdx_owner o;
 struct pdx_ticket t;
 uint32_t old[2],changed,claimed,pending,irq,live,rate,meta_live,scm_pending;
 uint32_t votes,prepared,lease_uncertain,bank_on,released;
 uint64_t session;
 struct pdx_backing allocation;
 uint64_t mapped_pages;
 uint32_t tables_built,tables_dirty;
};
int pdx_physical_prepare(struct pdx_phys *,const struct pdx_owner *,struct pdx_platform *);
int pdx_physical_install(const struct pdx_owner *);

/* Separate kernel-only APPS read permission. No power or CB requirement. */
struct pdx_ro {
 const volatile uint32_t *base;
 uint32_t pa,length;
 void *ctx;
 int (*permit_read)(void *,const volatile uint32_t *,uint32_t,uint32_t);
};
int pdx_ro_install(const struct pdx_ro *);
