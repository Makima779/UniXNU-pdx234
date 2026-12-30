/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* c33: the movie encoder's switches and frame times. Plain C: the kernel packs the switches, UniXNUCam.dylib unpacks them, the host tests both.
 * All zero is what c32 did. The word travels in PdxCamLiveStatus.flip above the photo bit. */
#ifndef PDX_CAM_ENC_H
#define PDX_CAM_ENC_H
#include <stdint.h>
/* CAMHW ENC cavlc mbps usage cores slices p720 pool */
#define PDX_ENC_FIELDS 7u
static const uint8_t pdxEncBits[PDX_ENC_FIELDS] = {1u, 5u, 2u, 4u, 4u, 1u, 2u};      /* 19 bits */
static const uint8_t pdxEncMost[PDX_ENC_FIELDS] = {1u, 31u, 2u, 8u, 15u, 1u, 2u};
#define PDX_ENC_SHIFT 9u        /* where the word starts in status.flip */
#define PDX_ENC_MASK 0x7ffffu   /* its 19 bits; c34: PDX_ISP_SHIFT has the four above */
/* c34: what a recording gets without CAMHW ENC: 0 10 2 0 0 1, that is 720p, usage 0x29, 10 Mbit/s. Measured on c33: 29.6 fps, nothing dropped. */
#define PDX_ENC_DEFAULT (10u << 1 | 2u << 6 | 1u << 16)
#define PDX_ISP_SHIFT 28u
/* CAMHW ISP mode [hdr [scalar]]: mode 0 CPU, 1 GPU (main camera binned), 2 GPU with all 12 MP, 3 as 1 but Display P3. 0 done, -1 bad. */
static inline int pdx_isp_parse(const char *p, uint32_t *word) {
    static const uint32_t most[3] = {3u, 1u, 1u}, at[3] = {0u, 2u, 3u};
    uint32_t w = 0u; unsigned i = 0u;
    for (;; ++i) {
        while (*p == ' ') ++p;
        if (*p < '0' || *p > '9') break;
        if (i == 3u || (uint32_t)(*p - '0') > most[i] || (p[1] >= '0' && p[1] <= '9')) return -1;
        w |= (uint32_t)(*p++ - '0') << at[i];
    }
    if (!i || (*p && *p != '\n' && *p != '\r')) return -1;
    *word = w;
    return 0;
}
enum {PDX_ENC_CAVLC = 0, PDX_ENC_MBPS, PDX_ENC_USAGE, PDX_ENC_CORES, PDX_ENC_SLICES, PDX_ENC_720, PDX_ENC_POOL};

static inline uint32_t pdx_enc_get(uint32_t word, unsigned field) {
    unsigned at = 0u;
    for (unsigned i = 0u; i < field; ++i) at += pdxEncBits[i];
    return word >> at & ((1u << pdxEncBits[field]) - 1u);
}
/* 0: done. -1: a number is too large or something else follows; *word is not touched. Missing numbers are 0. */
static inline int pdx_enc_parse(const char *p, uint32_t *word) {
    uint32_t w = 0u; unsigned at = 0u, i = 0u;
    for (;;) {
        while (*p == ' ') ++p;
        if (*p < '0' || *p > '9') break;
        if (i == PDX_ENC_FIELDS) return -1;
        uint32_t n = 0u;
        for (; *p >= '0' && *p <= '9'; ++p) {n = n * 10u + (uint32_t)(*p - '0'); if (n > pdxEncMost[i]) return -1;}
        w |= n << at; at += pdxEncBits[i++];
    }
    if (!i || (*p && *p != '\n' && *p != '\r')) return -1;
    *word = w;
    return 0;
}
static inline uint32_t pdx_enc_pool(uint32_t word) {
    const uint32_t n = pdx_enc_get(word, PDX_ENC_POOL);
    return n == 1u ? 24u : n == 2u ? 32u : 16u;
}
/* 1920x1080 either way up becomes 1280x720; anything else stays. */
static inline int pdx_enc_size(uint32_t word, uint64_t *w, uint64_t *h) {
    if (!pdx_enc_get(word, PDX_ENC_720)) return 0;
    if (!((*w == 1920u && *h == 1080u) || (*w == 1080u && *h == 1920u))) return 0;
    *w = *w * 2u / 3u; *h = *h * 2u / 3u;
    return 1;
}

/* Frame times. One lock around every call. A frame is known by its time stamp. */
#define PDX_ENC_RING 64u
typedef struct PdxEncStats {
    struct {int64_t pts; uint64_t in; uint32_t used;} ring[PDX_ENC_RING];
    uint32_t flying, frames, out, lost, stray;      /* lost: the ring was full. stray: came out with a time stamp not known here */
    uint32_t fly_max;
    uint64_t lat_sum, lat_max, sync_sum, sync_max, bytes, first, last;
} PdxEncStats;
static inline void pdx_enc_in(PdxEncStats *s, int64_t pts, uint64_t now) {
    if (!s->first) s->first = now;
    s->last = now; ++s->frames;
    for (unsigned i = 0u; i < PDX_ENC_RING; ++i) if (!s->ring[i].used) {
        s->ring[i].used = 1u; s->ring[i].pts = pts; s->ring[i].in = now;
        if (++s->flying > s->fly_max) s->fly_max = s->flying;
        return;
    }
    ++s->lost;
}
static inline void pdx_enc_sync(PdxEncStats *s, uint64_t spent) {s->sync_sum += spent; if (spent > s->sync_max) s->sync_max = spent;}
static inline void pdx_enc_out(PdxEncStats *s, int64_t pts, uint64_t now, uint64_t bytes) {
    for (unsigned i = 0u; i < PDX_ENC_RING; ++i) if (s->ring[i].used && s->ring[i].pts == pts) {
        const uint64_t t = now > s->ring[i].in ? now - s->ring[i].in : 0u;
        s->ring[i].used = 0u; --s->flying; ++s->out;
        s->lat_sum += t; if (t > s->lat_max) s->lat_max = t;
        s->bytes += bytes; s->last = now;
        return;
    }
    ++s->stray;
}
/* A new window; the frames on their way stay known. */
static inline void pdx_enc_window(PdxEncStats *s) {
    s->frames = s->out = s->lost = s->stray = 0u; s->fly_max = s->flying;
    s->lat_sum = s->lat_max = s->sync_sum = s->sync_max = s->bytes = 0u; s->first = s->last;
}
#endif
