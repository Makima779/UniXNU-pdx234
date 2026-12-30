#pragma once
#include "gate.h"
struct pdx_backing {uint64_t phys;uintptr_t kva;uint32_t bytes;};
struct pdx_dma_ops {
 void *ctx;
 int (*pin)(void *,uint32_t bytes,int cached,struct pdx_backing *);
 int (*unpin)(void *,const struct pdx_backing *);
 int (*pte)(void *,uint32_t cb,const struct pdx_mapping *,int remove);
 int (*tlbi)(void *,uint32_t cb,uint64_t iova,uint64_t bytes);
};
struct pdx_dma {
 struct pdx_domain d;
 struct pdx_dma_ops io;
 struct pdx_backing hold[128];
 uint32_t dirty;
};
int pdx_dma_take(struct pdx_dma *,uint32_t sid,uint32_t va,uint32_t n,int cached,uintptr_t *out);
int pdx_dma_drop(struct pdx_dma *,uint32_t va,uintptr_t addr);
int pdx_dma_drain(struct pdx_dma *,int fenced);

