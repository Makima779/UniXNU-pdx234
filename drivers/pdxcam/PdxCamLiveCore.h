/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* NM-CAM c17: one camera session. A worker thread owns the hardware from start to stop; one client at a time owns the session and may keep one
 * buffer. The three buffers therefore always leave one for the hardware to write next: being written, kept by the client, free or not taken yet.
 *
 * Whatever ends the session (a stop call, the client's death, five seconds without a call from it, an error in the stream), the worker
 * runs the same teardown and the state is OFF only after it. Portable: the kernel supplies the primitives, PdxCamLiveTests.c supplies pthreads. */
#ifndef PDX_CAM_LIVE_CORE_H
#define PDX_CAM_LIVE_CORE_H

#include "PdxCamStreamCore.h"
#include "PdxCamLiveAbi.h"
#include "PdxCamQuadRun.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PDX_LIVE_IDLE_MS      5000u     /* a client that has not called for this long is gone or hung: the sensor must not stay powered for it */
#define PDX_LIVE_STOP_MS      8000u     /* start-up cannot be interrupted before its first frame wait; teardown sleeps 70 ms and polls */
#define PDX_LIVE_HW_WAIT_MS   1000u     /* for a diagnostic command that is running */
#define PDX_LIVE_NO_SLOT      PDX_CAM_SLOTS

typedef struct PdxCamLiveSys {
    void *ctx;
    void (*lock)(void *ctx);
    void (*unlock)(void *ctx);
    void (*wait)(void *ctx, uint32_t ms);                   /* called locked: sleeps until wake or that long, returns locked */
    void (*wake)(void *ctx);                                /* called locked: everyone who waits */
    int  (*spawn)(void *ctx);                               /* runs pdx_live_worker(session) on a new thread */
    int  (*hw_take)(void *ctx, uint32_t ms);                /* the lock the diagnostic commands use; 0 or an error after that long */
    void (*hw_give)(void *ctx);
    uint64_t (*now_ms)(void *ctx);
    PdxCamHw *(*hw)(void *ctx);                             /* called with that lock held */
} PdxCamLiveSys;

typedef struct PdxCamLive {
    PdxCamLiveSys sys;
    PdxRController *rear;
    uint32_t route, unsafe, unverified;

    const void *owner;          /* NULL: free */
    uint32_t state, stop, idle_out;
    uint32_t let_go;            /* the owner asked for the end: the session becomes free as soon as the hardware is off, even if nobody waits */
    int32_t  last_rc;
    uint32_t stuck;
    uint32_t ready, held;       /* buffer numbers, or PDX_LIVE_NO_SLOT */
    uint32_t mean, flip, rear_flip[3];
    uint64_t ready_us, sequence, held_sequence, heard_ms;
    uint32_t produced, taken, dropped, sessions;
    uint32_t photo;             /* c31: passed on in status.flip >> 8 */
    uint32_t enc;               /* c33: PdxCamEnc.h, passed on above it */
    uint32_t isp;               /* c34: also there, the top four bits */
    uint32_t ev;                /* v36: of the newest TAKE; the stream loop reads it without the lock */
} PdxCamLive;

static inline void pdx_live_init(PdxCamLive *l, const PdxCamLiveSys *sys) {
    memset(l, 0, sizeof(*l));
    l->sys = *sys;
    l->ready = l->held = PDX_LIVE_NO_SLOT;
    /* As the sensor reads out: with 3 (turned by 180 degrees) a thing at the phone's top left showed at the bottom right of the preview
     * (c17 on the phone, 2026-12-22). CAMHW FLIP changes it while running. */
    l->flip = 0u;
}

/* ---------------------------------------------------------------- called by the stream loop */
static inline int pdx_live_op_stop(void *ctx) {
    PdxCamLive *l = (PdxCamLive *)ctx;
    l->sys.lock(l->sys.ctx);
    if (!l->stop && l->sys.now_ms(l->sys.ctx) - l->heard_ms >= PDX_LIVE_IDLE_MS) l->stop = l->idle_out = 1u;
    const int stop = l->stop != 0u;
    if (!stop && l->state == PDX_CAM_LIVE_STARTING && l->produced) l->state = PDX_CAM_LIVE_RUNNING;
    l->sys.unlock(l->sys.ctx);
    return stop;
}
static inline void pdx_live_op_ready(void *ctx, uint32_t slot, uint64_t us, uint32_t mean) {
    PdxCamLive *l = (PdxCamLive *)ctx;
    l->sys.lock(l->sys.ctx);
    if (l->ready != PDX_LIVE_NO_SLOT) l->dropped++;
    l->ready = slot;
    l->ready_us = us;
    l->mean = mean;
    l->sequence++;
    l->produced++;
    l->sys.wake(l->sys.ctx);
    l->sys.unlock(l->sys.ctx);
#ifdef PDX_WIRE_OWNER
    pdxWireFrame(); /* still on the sole CCI owner, outside session lock */
#endif
}
/* Any buffer that is neither being written nor kept; the newest finished one only if there is no other, and then it can no longer be taken. */
static inline uint32_t pdx_live_op_pick(void *ctx, uint32_t active) {
    PdxCamLive *l = (PdxCamLive *)ctx;
    uint32_t pick = PDX_LIVE_NO_SLOT;
    l->sys.lock(l->sys.ctx);
    for (uint32_t n = 0u; n < PDX_CAM_SLOTS; ++n) if (n != active && n != l->held && n != l->ready) pick = n;
    if (pick == PDX_LIVE_NO_SLOT && l->ready != PDX_LIVE_NO_SLOT && l->ready != active) {
        pick = l->ready;
        l->ready = PDX_LIVE_NO_SLOT;
        l->dropped++;
    }
    l->sys.unlock(l->sys.ctx);
    return pick;
}

// Only after a successful diagnostic OFF with the hardware mutex still held.
static inline void pdx_live_ack_off(PdxCamLive *l,PdxCamHw *h){
    l->sys.lock(l->sys.ctx);
    if(l->state==PDX_CAM_LIVE_OFF&&pdx_cam_hw_all_off(h)&&!h->st.streams_on&&
       (!l->rear||(!pdxRBusy(l->rear)&&!l->rear->cleanup)))l->unsafe=l->stuck=l->unverified=0;
    l->sys.unlock(l->sys.ctx);
}

static inline void pdx_live_worker(PdxCamLive *l) {
    const PdxCamLiveOps ops = { l, pdx_live_op_stop, pdx_live_op_ready, pdx_live_op_pick, &l->ev };
    uint32_t stuck = l->stuck, unsafe = l->unsafe;
    int rc = l->sys.hw_take(l->sys.ctx, PDX_LIVE_HW_WAIT_MS);
    const unsigned unverified=rc!=0; // no access to power state while diagnostics hold the hardware lock
    if (rc == 0) {
        PdxCamHw *h = l->sys.hw(l->sys.ctx);
        unsigned before=h->power.undo_error_count;
        rc = pdxQuadRun(l->rear,h,&ops,l->route);
        stuck = h->st.stuck;
        unsafe = !pdx_cam_hw_all_off(h)||h->st.streams_on||before!=h->power.undo_error_count||
                 (l->rear && (pdxRBusy(l->rear)||l->rear->cleanup));
        if(unsafe&&!rc)rc=-PDX_CAM_EIO;
        // Same ownership as CAMHW OFF. Never reset a busy rear pipeline.
        for(unsigned n=0;n<2 && (unsafe||stuck);++n){
            if(l->rear && (pdxRBusy(l->rear)||l->rear->cleanup))break;
            const unsigned errors=h->power.undo_error_count;
            const int off=pdx_cam_stream_off(h);
            stuck=h->st.stuck;
            unsafe=off||stuck||h->st.streams_on||!pdx_cam_hw_all_off(h)||
                   errors!=h->power.undo_error_count;
        }
        l->sys.hw_give(l->sys.ctx);
    }
    l->sys.lock(l->sys.ctx);
    if (rc == 0 && l->idle_out) rc = -PDX_CAM_ETIMEDOUT;
    l->last_rc = rc;
    l->stuck = stuck; l->unsafe = unsafe; l->unverified = unverified;
    l->state = PDX_CAM_LIVE_OFF;
    l->ready = PDX_LIVE_NO_SLOT;
    l->held = PDX_LIVE_NO_SLOT;
    l->owner = NULL;
    l->sys.wake(l->sys.ctx);
    l->sys.unlock(l->sys.ctx);
}

/* ---------------------------------------------------------------- called by the client */
static inline void pdx_live_fill(const PdxCamLive *l, PdxCamLiveStatus *s, int rc) {
    memset(s, 0, sizeof(*s));
    s->rc = rc;
    s->state = l->state; s->last_rc = l->last_rc; s->stuck = l->stuck;
    s->produced = l->produced; s->taken = l->taken; s->dropped = l->dropped; s->sessions = l->sessions;
    s->flip = ((l->route&3u)?l->rear_flip[(l->route&3u)-1u]:l->flip)|l->photo<<8|l->enc<<9|l->isp<<28;
    s->lens=l->route&3u;
    if(s->lens==PDX_MAIN888)s->flip|=PDX_LIVE_HAS_EV;
    s->cleanup=l->unsafe;
    s->all_off=l->state==PDX_CAM_LIVE_OFF&&!l->unsafe&&!l->stuck&&!l->unverified;
}
static inline void pdx_live_status(PdxCamLive *l, const void *who, PdxCamLiveStatus *out) {
    l->sys.lock(l->sys.ctx);
    if (who && who == l->owner) l->heard_ms = l->sys.now_ms(l->sys.ctx);
    pdx_live_fill(l, out, 0);
    l->sys.unlock(l->sys.ctx);
}
static inline int pdx_live_open(PdxCamLive *l, unsigned route, const void *who, PdxCamLiveStatus *out) {
    int rc = 0;
    l->sys.lock(l->sys.ctx);
    if (!who) rc = -PDX_CAM_EINVAL;
    else if (!pdxRouteValid(route)||l->unsafe||l->stuck) rc=-PDX_CAM_EPERM;
    else if (l->owner && (l->owner != who || l->route!=route)) rc = -PDX_CAM_EBUSY;
    else if (l->state == PDX_CAM_LIVE_STOPPING || (l->state != PDX_CAM_LIVE_OFF && l->stop)) rc = -PDX_CAM_EAGAIN;
    else if (l->state == PDX_CAM_LIVE_OFF) {
        l->owner = who; l->route = route;
        l->state = PDX_CAM_LIVE_STARTING;
        l->stop = l->idle_out = l->let_go = 0u;
        l->ready = l->held = PDX_LIVE_NO_SLOT;
        l->produced = l->taken = l->dropped = 0u;
        l->ev = 0u;
        l->last_rc = 0;
        l->heard_ms = l->sys.now_ms(l->sys.ctx);
        l->sessions++;
        rc = l->sys.spawn(l->sys.ctx);
        if (rc != 0) { l->state = PDX_CAM_LIVE_OFF; l->last_rc = rc; l->owner = NULL; }
    }
    pdx_live_fill(l, out, rc);
    l->sys.unlock(l->sys.ctx);
    return rc;
}
static inline int pdx_live_start(PdxCamLive *l,const void *who,PdxCamLiveStatus *s){
    return pdx_live_open(l,0,who,s);
}
/* Ends the session and waits until the hardware is off. Safe to repeat. If that takes too long the
 * caller is told, and the worker frees the session when it gets there. */
static inline int pdx_live_stop(PdxCamLive *l, const void *who, PdxCamLiveStatus *out) {
    int rc = 0;
    l->sys.lock(l->sys.ctx);
    if (!who || (l->owner && l->owner != who)) rc = -PDX_CAM_EPERM;
    else if (l->owner) {
        const uint64_t from = l->sys.now_ms(l->sys.ctx);
        const unsigned epoch=l->sessions;
        l->stop = l->let_go = 1u;
        if (l->state != PDX_CAM_LIVE_OFF) l->state = PDX_CAM_LIVE_STOPPING;
        l->sys.wake(l->sys.ctx);
        while (epoch==l->sessions && l->state != PDX_CAM_LIVE_OFF && l->sys.now_ms(l->sys.ctx) - from < PDX_LIVE_STOP_MS) l->sys.wait(l->sys.ctx, 100u);
        if(epoch!=l->sessions)rc=-PDX_CAM_EBUSY;
        else if(l->state!=PDX_CAM_LIVE_OFF)rc=-PDX_CAM_ETIMEDOUT;
        else {l->held=PDX_LIVE_NO_SLOT;l->owner=NULL;}
    }
    pdx_live_fill(l, out, rc);
    l->sys.unlock(l->sys.ctx);
    return rc;
}
static inline int pdx_live_take(PdxCamLive *l, const void *who, uint32_t wait_ms, PdxCamLiveFrame *f) {
    int rc = 0;
    memset(f, 0, sizeof(*f));
    const uint32_t ev = wait_ms >> 16;
    wait_ms &= 0xffffu;
    if (wait_ms > PDX_CAM_LIVE_MAX_WAIT_MS) wait_ms = PDX_CAM_LIVE_MAX_WAIT_MS;
    l->sys.lock(l->sys.ctx);
    if (!who || l->owner != who) rc = -PDX_CAM_EPERM;
    else if (l->held != PDX_LIVE_NO_SLOT) rc = -PDX_CAM_EBUSY;
    else {
        const uint64_t from = l->sys.now_ms(l->sys.ctx);
        const unsigned epoch=l->sessions;
        l->heard_ms = from;
        __atomic_store_n(&l->ev, ev, __ATOMIC_RELAXED);
        for (;;) {
            if (l->ready != PDX_LIVE_NO_SLOT && !l->stop) break;
            if (l->state == PDX_CAM_LIVE_OFF || l->stop) { rc = l->last_rc && l->last_rc != -PDX_CAM_EAGAIN ? l->last_rc : -PDX_CAM_ENODEV; break; }   /* never "ask again" */
            const uint64_t spent = l->sys.now_ms(l->sys.ctx) - from;
            if (spent >= wait_ms) { rc = -PDX_CAM_EAGAIN; break; }
            l->sys.wait(l->sys.ctx, wait_ms - (uint32_t)spent);
            if (l->owner != who || epoch!=l->sessions || l->held!=PDX_LIVE_NO_SLOT) { rc = -PDX_CAM_EPERM; break; }
        }
    }
    if (rc == 0) {
        l->held = l->ready;
        l->held_sequence = l->sequence;
        l->ready = PDX_LIVE_NO_SLOT;
        l->taken++;
        f->slot = l->held;
        PdxGeometry g=pdxGeometry(l->route&3u);
        f->offset=l->held*g.slot;
        f->bytes=g.bytes;
        f->width=g.width; f->height=g.height; f->stride=g.stride;
        f->black = PDX_AE_BLACK;
        f->mean = l->mean;
        f->sequence = l->sequence;
        f->uptime_ns = l->ready_us * 1000u;
    }
    f->flip = (l->route&3u)?l->rear_flip[(l->route&3u)-1u]:l->flip;
    f->rc = rc;
    l->sys.unlock(l->sys.ctx);
    return rc;
}
static inline int pdx_live_give(PdxCamLive *l, const void *who, uint32_t slot, uint64_t sequence, PdxCamLiveStatus *out) {
    int rc = 0;
    l->sys.lock(l->sys.ctx);
    if (!who || l->owner != who) rc = -PDX_CAM_EPERM;
    else if (l->held == PDX_LIVE_NO_SLOT || l->held != slot || l->held_sequence != sequence) rc = -PDX_CAM_EINVAL;
    else {
        l->held = PDX_LIVE_NO_SLOT;
        l->heard_ms = l->sys.now_ms(l->sys.ctx);
    }
    pdx_live_fill(l, out, rc);
    l->sys.unlock(l->sys.ctx);
    return rc;
}

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_LIVE_CORE_H */
