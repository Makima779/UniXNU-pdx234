#pragma once
/* NM-CAM c22: what the rear camera path was doing when the phone stopped answering.
 * Kept in DRAM that this system never hands out: the last quarter (pmsg) of live.dts ramoops_region@ffd00000, reserved by the firmware's memory
 * map too. Whether it survives the reset that ends a hang is not known; a planned reboot tells about planned reboots only. The caller therefore
 * also sends every named step to the computer before it is taken.
 * Words: 0 magic, 1 version, 2 commands so far, 3 state (1 running, 2 finished), 4 rc, 5..15 command text; from 16 the steps (8 words each:
 * sequence, time, name x3, value, 0, check); from 1024 every register access or vote, noted before it is made (4 words: kind and sequence, time,
 * address, value). The sequence word goes last, so an entry is there completely or not at all. */
#include <stdint.h>
#define PDX_CRUMB_PHYS   0xffd80000ull
#define PDX_CRUMB_WORDS  9216u
#define PDX_CRUMB_BYTES  (PDX_CRUMB_WORDS * 4u)
#define PDX_CRUMB_MAGIC  0x32524350u
#define PDX_CRUMB_STEPS  126u
#define PDX_CRUMB_OPS    2048u
#define PDX_CRUMB_OP_AT  1024u
enum { PDX_CRUMB_RD = 1, PDX_CRUMB_WR, PDX_CRUMB_SMRD, PDX_CRUMB_SMWR, PDX_CRUMB_GCC, PDX_CRUMB_VOTE, PDX_CRUMB_SPMI, PDX_CRUMB_I2C };
#if defined(__aarch64__)
#define PDX_CRUMB_SYNC() __asm__ volatile("dsb sy" ::: "memory")
#else
#define PDX_CRUMB_SYNC() __asm__ volatile("" ::: "memory")
#endif
typedef struct { volatile uint32_t *at; uint32_t steps, ops, runs, on; } PdxCrumb;
typedef void (*PdxCrumbLog)(void *ctx, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static inline uint32_t pdxCrumbCheck(const uint32_t *e) { return e[0] ^ e[1] ^ e[2] ^ e[3] ^ e[4] ^ e[5] ^ e[6] ^ 0x5a5a1234u; }
/* Once per boot: copies out what the boot before left (keep: PDX_CRUMB_WORDS), then starts empty. */
static inline int pdxCrumbOpen(PdxCrumb *c, volatile uint32_t *at, uint32_t *keep) {
    if (!c || !at || !keep || c->at) return -1;
    for (uint32_t i = 0; i < PDX_CRUMB_WORDS; ++i) keep[i] = at[i];
    for (uint32_t i = 0; i < PDX_CRUMB_WORDS; ++i) at[i] = 0u;
    PDX_CRUMB_SYNC();
    at[1] = 1u;
    at[0] = PDX_CRUMB_MAGIC;
    PDX_CRUMB_SYNC();
    c->steps = c->ops = c->runs = c->on = 0u;
    c->at = at;
    return 0;
}
static inline void pdxCrumbBegin(PdxCrumb *c, const char *cmd) {
    if (!c->at) return;
    uint32_t w = 5u, n = 0u, v = 0u;
    c->at[3] = 1u;
    c->at[2] = ++c->runs;
    for (; w < 16u; ++n) {
        const uint32_t ch = *cmd ? (uint32_t)(uint8_t)*cmd++ : 0u;
        v |= ch << (8u * (n & 3u));
        if ((n & 3u) == 3u) { c->at[w++] = v; v = 0u; }
    }
    PDX_CRUMB_SYNC();
    c->on = 1u;
}
static inline void pdxCrumbEnd(PdxCrumb *c, int rc) {
    if (!c->on) return;
    c->on = 0u;
    c->at[4] = (uint32_t)rc;
    PDX_CRUMB_SYNC();
    c->at[3] = 2u;
    PDX_CRUMB_SYNC();
}
static inline void pdxCrumbStep(PdxCrumb *c, uint32_t t, const char *name, uint32_t value) {
    if (!c->on) return;
    uint32_t e[8] = {0u, t, 0u, 0u, 0u, value, 0u, 0u};
    for (uint32_t i = 0; i < 12u && name[i]; ++i) e[2u + i / 4u] |= (uint32_t)(uint8_t)name[i] << (8u * (i & 3u));
    volatile uint32_t *p = c->at + 16u + 8u * (c->steps % PDX_CRUMB_STEPS);
    e[0] = ++c->steps;
    e[7] = pdxCrumbCheck(e);
    p[0] = 0u;
    PDX_CRUMB_SYNC();
    for (uint32_t i = 1; i < 8u; ++i) p[i] = e[i];
    PDX_CRUMB_SYNC();
    p[0] = e[0];
    PDX_CRUMB_SYNC();
}
static inline void pdxCrumbOp(PdxCrumb *c, uint32_t t, uint32_t kind, uint32_t address, uint32_t value) {
    if (!c->on) return;
    volatile uint32_t *p = c->at + PDX_CRUMB_OP_AT + 4u * (c->ops % PDX_CRUMB_OPS);
    p[0] = 0u;
    PDX_CRUMB_SYNC();
    p[1] = t;
    p[2] = address;
    p[3] = value;
    PDX_CRUMB_SYNC();
    p[0] = (kind << 28) | (++c->ops & 0x0fffffffu);
    PDX_CRUMB_SYNC();
}
/* A resource name in one word: its last four characters. */
static inline uint32_t pdxCrumbName(const char *s) {
    uint32_t v = 0u;
    while (*s) v = (v << 8) | (uint8_t)*s++;
    return v;
}
static inline void pdxCrumbText(char *to, const uint32_t *w, uint32_t bytes) {
    uint32_t i = 0;
    for (; i < bytes; ++i) {
        const uint32_t ch = (w[i / 4u] >> (8u * (i & 3u))) & 255u;
        if (!ch) break;
        to[i] = ch >= 32u && ch < 127u ? (char)ch : '?';
    }
    to[i] = 0;
}
/* The last steps and accesses of a copy, oldest first. Returns 0 when the copy holds a record. */
static inline int pdxCrumbReport(const uint32_t *k, const char *title, uint32_t maxOps, PdxCrumbLog log, void *ctx) {
    char text[48];
    if (k[0] != PDX_CRUMB_MAGIC || k[1] != 1u) {
        log(ctx, "crumb %s: none (%x %x)\n", title, k[0], k[1]);
        return -1;
    }
    pdxCrumbText(text, k + 5, 44u);
    log(ctx, "crumb %s: commands=%u state=%s rc=%d cmd=%s\n", title, k[2], k[3] == 1u ? "RUNNING" : k[3] == 2u ? "finished" : "idle", (int)k[4], text);
    uint32_t top = 0;
    for (uint32_t i = 0; i < PDX_CRUMB_STEPS; ++i) {
        const uint32_t *e = k + 16u + 8u * i;
        if (e[0] > top && (e[0] - 1u) % PDX_CRUMB_STEPS == i && e[7] == pdxCrumbCheck(e)) top = e[0];
    }
    for (uint32_t s = top > 64u ? top - 63u : 1u; s <= top; ++s) {
        const uint32_t *e = k + 16u + 8u * ((s - 1u) % PDX_CRUMB_STEPS);
        if (e[0] != s || e[7] != pdxCrumbCheck(e)) continue;
        pdxCrumbText(text, e + 2, 12u);
        log(ctx, "%u:%u:%s=%x ", s, e[1], text, e[5]);
    }
    uint32_t last = 0;
    for (uint32_t i = 0; i < PDX_CRUMB_OPS; ++i) {
        const uint32_t s = k[PDX_CRUMB_OP_AT + 4u * i] & 0x0fffffffu;
        if (s > last && (s - 1u) % PDX_CRUMB_OPS == i) last = s;
    }
    log(ctx, "\nops=%u", last);
    for (uint32_t s = last > maxOps ? last - maxOps + 1u : 1u; s <= last; ++s) {
        const uint32_t *e = k + PDX_CRUMB_OP_AT + 4u * ((s - 1u) % PDX_CRUMB_OPS);
        if ((e[0] & 0x0fffffffu) == s) log(ctx, " %u/%u:%x=%x", e[0] >> 28, e[1], e[2], e[3]);
    }
    log(ctx, "\n");
    return 0;
}
