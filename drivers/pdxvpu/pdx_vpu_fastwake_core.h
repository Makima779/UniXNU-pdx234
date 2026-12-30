/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* PDX234 NM-PERF-SPEEDUP-OFFLINE: VPU V1/V2/V3 pure policy & state-machine core (host + kernel). */
#pragma once
#include <stdint.h>
#include <string.h>

#ifndef PDX_VPU_FASTWAKE
#define PDX_VPU_FASTWAKE 1
#endif

#ifndef PDX_VPU_IDLE_HOLD_MS
#define PDX_VPU_IDLE_HOLD_MS 8000u
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum pdx_vpu_idle_action {
    PDX_VPU_ACT_NONE         = 0,
    PDX_VPU_ACT_ARM_IDLE     = 1,
    PDX_VPU_ACT_SHUTDOWN_NOW = 2,
};

struct pdx_vpu_standby_state {
    uint64_t gen;
    uint32_t armed;
    uint32_t hot_reuses;
    uint32_t idle_arms;
    uint32_t idle_cancels;
    uint32_t idle_poweroffs;
    uint32_t sleep_poweroffs;
    uint32_t fault_poweroffs;
};

static inline uint32_t
pdx_vpu_standby_cancel(struct pdx_vpu_standby_state *st)
{
    st->gen++;
    if (st->armed) {
        st->armed = 0u;
        st->idle_cancels++;
        return 1u;
    }
    return 0u;
}

static inline enum pdx_vpu_idle_action
pdx_vpu_decide_on_idle(struct pdx_vpu_standby_state *st,
                       int fastwake_enabled,
                       uint32_t active_sessions,
                       int err,
                       int timed_out,
                       int hw_ready,
                       int unhealthy,
                       int display_sleeping,
                       int auto_off)
{
    if (timed_out || !hw_ready || unhealthy) {
        (void)pdx_vpu_standby_cancel(st);
        st->fault_poweroffs++;
        return PDX_VPU_ACT_SHUTDOWN_NOW;
    }
    if (active_sessions != 0u) {
        return PDX_VPU_ACT_NONE;
    }
    if (!fastwake_enabled || auto_off || err != 0) {
        (void)pdx_vpu_standby_cancel(st);
        if (err != 0) st->fault_poweroffs++;
        return PDX_VPU_ACT_SHUTDOWN_NOW;
    }
    if (display_sleeping) {
        (void)pdx_vpu_standby_cancel(st);
        st->sleep_poweroffs++;
        return PDX_VPU_ACT_SHUTDOWN_NOW;
    }
    st->gen++;
    st->armed = 1u;
    st->idle_arms++;
    return PDX_VPU_ACT_ARM_IDLE;
}

static inline int
pdx_vpu_timer_should_shutdown(struct pdx_vpu_standby_state *st,
                              uint64_t fired_gen,
                              uint32_t active_sessions)
{
    if (!st->armed || st->gen != fired_gen) {
        return 0;
    }
    st->armed = 0u;
    if (active_sessions != 0u) {
        return 0;
    }
    st->idle_poweroffs++;
    return 1;
}

static inline int
pdx_vpu_sleep_should_shutdown(struct pdx_vpu_standby_state *st,
                              uint32_t active_sessions,
                              int hw_powered)
{
    st->gen++;
    st->armed = 0u;
    if (active_sessions != 0u || !hw_powered) {
        return 0;
    }
    st->sleep_poweroffs++;
    return 1;
}

/* V3: Capability discovery cache (keyed by pinned firmware version blob). */
struct pdx_vpu_caps_cache {
    uint8_t  ver[128];
    uint32_t ver_len;
    uint32_t mask;
    uint32_t hits;
    uint32_t misses;
};

static inline void
pdx_vpu_caps_invalidate(struct pdx_vpu_caps_cache *c)
{
    c->ver_len = 0u;
    c->mask = 0u;
}

static inline int
pdx_vpu_caps_lookup(struct pdx_vpu_caps_cache *c,
                    const uint8_t *ver, uint32_t len, uint32_t *out_mask)
{
    if (!c || !ver || !len || len > sizeof(c->ver) || !out_mask) return 0;
    if (c->mask != 0u && c->ver_len == len && memcmp(c->ver, ver, len) == 0) {
        *out_mask = c->mask;
        c->hits++;
        return 1;
    }
    c->misses++;
    return 0;
}

static inline void
pdx_vpu_caps_store(struct pdx_vpu_caps_cache *c,
                   const uint8_t *ver, uint32_t len, uint32_t mask)
{
    if (!c || !ver || !len || len > sizeof(c->ver) || !mask) return;
    memcpy(c->ver, ver, len);
    c->ver_len = len;
    c->mask = mask;
}

/* V3: O(1) active leaf PTE counter replacing 917,504-entry full table scan. */
struct pdx_vpu_pte_track {
    uint64_t mapped_pages;
    uint32_t tables_built;
    uint32_t tables_dirty;
    uint32_t fast_empty_hits;
    uint32_t full_scans;
};

static inline void
pdx_vpu_pte_note_built(struct pdx_vpu_pte_track *tr, int full_zero)
{
    if (full_zero) {
        tr->mapped_pages = 0u;
        tr->tables_dirty = 0u;
    }
    tr->tables_built = 1u;
}

static inline void
pdx_vpu_pte_note_dirty(struct pdx_vpu_pte_track *tr)
{
    tr->tables_dirty = 1u;
}

static inline void
pdx_vpu_pte_note_map(struct pdx_vpu_pte_track *tr, uint64_t pages)
{
    if (pages > UINT64_MAX - tr->mapped_pages) {
        tr->tables_dirty = 1u;
        return;
    }
    tr->mapped_pages += pages;
}

static inline void
pdx_vpu_pte_note_unmap(struct pdx_vpu_pte_track *tr, uint64_t pages)
{
    if (pages > tr->mapped_pages) {
        tr->mapped_pages = 0u;
        tr->tables_dirty = 1u;
        return;
    }
    tr->mapped_pages -= pages;
}

static inline int
pdx_vpu_pte_can_fast_empty(const struct pdx_vpu_pte_track *tr)
{
    return tr->tables_built != 0u && tr->tables_dirty == 0u;
}

#ifdef __cplusplus
}
#endif
