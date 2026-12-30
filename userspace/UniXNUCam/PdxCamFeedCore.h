/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* NM-CAM c17: the client side of PdxCamLive. When to open, start, fetch, give back, try again and give up. Plain C: the host tests run it
 * against a scripted service. Not thread safe: the owner calls everything from one queue.
 *
 * A camera that fails is started again twice, a second apart; then the feed stays without pictures until the next start of the stream.
 * It never makes a picture up. */
#ifndef PDX_CAM_FEED_CORE_H
#define PDX_CAM_FEED_CORE_H
#include <stdint.h>
#include <string.h>
#include "PdxCamLiveAbi.h"

#define PDX_FEED_TRIES      3u
#define PDX_FEED_RETRY_MS   1000u
#define PDX_FEED_GOOD       120u        /* this many pictures in a row and earlier failures no longer count */
#define PDX_FEED_AGAIN      (-11)

enum { PDX_FEED_NONE = 0, PDX_FEED_NEW, PDX_FEED_FAILED, PDX_FEED_GAVE_UP };

typedef struct PdxFeedOps {
    void *ctx;
    int  (*open)(void *ctx, const uint8_t **memory, uint64_t *bytes);            /* 0 or an error; leaves nothing open on an error */
    void (*close)(void *ctx);
    int  (*call)(void *ctx, uint32_t selector, const uint64_t *in, uint32_t count, void *out, uint32_t bytes);   /* 0 or a transport error */
    uint64_t (*now_ms)(void *ctx);
    void (*picture)(void *ctx, const PdxCamLiveFrame *f, const uint8_t *raw);    /* has to copy what it needs: the buffer goes back afterwards */
} PdxFeedOps;

typedef struct PdxFeed {
    PdxFeedOps ops;
    const uint8_t *memory;
    uint64_t bytes, retry_at, sequence;
    uint32_t route, opened, on, over, failures, in_a_row, stuck;
    int32_t  last_rc;
    uint64_t pictures;
    uint32_t options;           /* c31: status.flip >> 8, as of the last frame given back; bit 0 JPEG photos */
    uint32_t ev_ok, ev_want, ev_word;   /* v36: the kernel has the exposure bias; wish + 1 of the next TAKE, 0 none; what came with the last frame */
} PdxFeed;

static inline void pdx_feed_init(PdxFeed *f, const PdxFeedOps *ops) { memset(f, 0, sizeof(*f)); f->ops = *ops; }

static inline int pdx_feed_shut(PdxFeed *f) {
    int rc = 0;
    if (f->opened) {
        PdxCamLiveStatus s;
        memset(&s, 0, sizeof(s));
        rc = f->ops.call(f->ops.ctx, PDX_CAM_LIVE_STOP, NULL, 0u, &s, sizeof(s));
        if (rc == 0) { rc = s.rc; f->stuck = s.stuck || s.cleanup; if (!rc && (!s.all_off || f->stuck)) rc=-5; }
        f->ops.close(f->ops.ctx);
    }
    f->opened = f->on = 0u;
    f->memory = NULL;
    f->bytes = 0u;
    return rc;
}
/* The stream was stopped: everything off, and the next pull begins afresh. */
static inline int pdx_feed_stop(PdxFeed *f) {
    const int rc = pdx_feed_shut(f);
    f->over = f->failures = f->in_a_row = 0u;
    f->retry_at = f->sequence = 0u;
    return rc;
}
static inline int pdx_feed_fail(PdxFeed *f, int rc) {
    f->last_rc = rc;
    f->in_a_row = 0u;
    (void)pdx_feed_shut(f);                    /* a fresh connection next time, and nothing left on meanwhile */
    f->retry_at = f->ops.now_ms(f->ops.ctx) + PDX_FEED_RETRY_MS;
    if (++f->failures >= PDX_FEED_TRIES || f->stuck) { f->over = 1u; return PDX_FEED_GAVE_UP; }
    return PDX_FEED_FAILED;
}
static inline int pdx_feed_frame_ok(const PdxFeed *f, const PdxCamLiveFrame *p) {
    return p->width >= 64u && p->width <= 4096u && !(p->width & 3u) && p->height >= 64u && p->height <= 4096u && !(p->height & 1u) &&
           p->stride >= p->width / 4u * 5u && p->stride <= 8192u && (uint64_t)p->stride * p->height <= p->bytes &&
           (uint64_t)p->offset + p->bytes <= f->bytes && p->black < 512u && p->sequence > f->sequence;
}
/* The newest picture, if there is one within wait_ms. */
static inline int pdx_feed_pull(PdxFeed *f, uint32_t wait_ms) {
    if (f->over || f->ops.now_ms(f->ops.ctx) < f->retry_at) return PDX_FEED_NONE;
    if (!f->on) {
        PdxCamLiveStatus s;
        const uint64_t request[] = { PDX_CAM_LIVE_VERSION, f->route };
        int rc = f->ops.open(f->ops.ctx, &f->memory, &f->bytes);
        if (rc != 0) return pdx_feed_fail(f, rc);
        f->opened = 1u;
        memset(&s, 0, sizeof(s));
        rc = f->ops.call(f->ops.ctx, PDX_CAM_LIVE_START, request, 2u, &s, sizeof(s));
        if (rc == 0) rc = s.rc;
        if (rc != 0) return pdx_feed_fail(f, rc);
        if(s.lens!=(f->route&3u)||s.cleanup||s.stuck)return pdx_feed_fail(f,-5);
        f->on = 1u;
        f->options = s.flip >> 8;
        f->ev_ok = (f->route & 3u) == PDX_MAIN888 && (s.flip & PDX_LIVE_HAS_EV);
        f->ev_word = 0u;
        f->sequence = 0u;
    }
    PdxCamLiveFrame p;
    const uint64_t wait = wait_ms | (uint64_t)(f->ev_ok && f->ev_want <= PDX_LIVE_EV_STEPS + 1u ? f->ev_want : 0u) << 16;
    memset(&p, 0, sizeof(p));
    int rc = f->ops.call(f->ops.ctx, PDX_CAM_LIVE_TAKE, &wait, 1u, &p, sizeof(p));
    if (rc == 0) rc = p.rc;
    if (rc == PDX_FEED_AGAIN) return PDX_FEED_NONE;
    if (rc != 0) return pdx_feed_fail(f, rc);
    f->ev_word = f->ev_ok ? p.mean >> 16 : 0u;
    p.mean &= 0xffffu;                          /* nobody behind this sees the upper half */
    const int ok = pdx_feed_frame_ok(f, &p);
    if (ok) f->ops.picture(f->ops.ctx, &p, f->memory + p.offset);
    PdxCamLiveStatus s;
    const uint64_t give[2] = { p.slot, p.sequence };
    memset(&s, 0, sizeof(s));
    rc = f->ops.call(f->ops.ctx, PDX_CAM_LIVE_GIVE, give, 2u, &s, sizeof(s));
    if (rc == 0) f->options = s.flip >> 8;
    if (!ok) return pdx_feed_fail(f, -74);      /* a reply that makes no sense */
    f->sequence = p.sequence;
    f->pictures++;
    if (++f->in_a_row >= PDX_FEED_GOOD) f->failures = 0u;
    if (rc != 0) { (void)pdx_feed_fail(f, rc); }        /* this picture is good, the next pull starts again */
    return PDX_FEED_NEW;
}
#endif
