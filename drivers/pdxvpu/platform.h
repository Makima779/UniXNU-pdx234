#pragma once
#include "iris3.h"
#include "dma.h"
/* One-shot registration by a trusted platform owner before service publication.
 * Callbacks are mandatory. No userspace setter or fallback physical addresses.
 * 'resource' must not map queues itself. Queue memory is owned by dma. */
struct pdx_platform {
 struct pdx_i3_io io;
 struct pdx_dma_ops dma;
 struct pdx_range pool;
 struct pdx_pas pas;
 int (*bandwidth)(void *,uint32_t kbps);
 int (*cache)(void *,const void *,uint32_t bytes);
 int (*authorize)(void *,unsigned level);
 unsigned ceiling;
};
int pdx_kernel_attach(const struct pdx_platform *);

int pdx_kernel_ro_attach(int (*probe)(uint32_t *));
