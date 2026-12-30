/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* NM-CAM c12: one RAW10 frame from the front IMX663, in levels that are each run by their own command and each end fully powered down.
 *
 *   IMX663 (4 lanes, 2016x1512 RAW10) -> CSIPHY3 -> CSID-Lite0 RDI0 -> IFE-Lite0 write master 0 -> CAMNOC RT3 -> apps SMMU -> one buffer
 *
 * Memory safety: the camera's stream ID gets its own translation context that maps exactly one frame buffer, with unmapped pages on both
 * sides, so a wrong address ends in a terminated transaction. There is no pass-through mapping. The write master runs in line mode, which
 * limits its length. The buffer and the page tables are allocated once and never freed. Before the stream is unmapped or a clock goes
 * off, the camera interconnect has to acknowledge its power-down request, which it only does with no transaction outstanding; if it does
 * not, everything stays as it is ("stuck") and no further level runs.
 *
 * Everything is polled; no interrupt is enabled at the GIC. Pure logic: hardware access goes through PdxCamHwOps, tests in PdxCamHwTests.c.
 * Values and their sources: runs/nm-cam-c12/offline-check-c12.md.
 */
#ifndef PDX_CAM_STREAM_CORE_H
#define PDX_CAM_STREAM_CORE_H

#include "PdxCamHwCore.h"
#include "PdxCamImx663Regs.h"
#include "PdxCamPhyTable.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { PDX_CAM_ST_CLK24 = 0, PDX_CAM_ST_SMAP, PDX_CAM_ST_IFRST, PDX_CAM_ST_PHY, PDX_CAM_ST_FRAME, PDX_CAM_ST_IMAGE, PDX_CAM_ST_STREAM, PDX_CAM_ST_COUNT };
#define PDX_CAM_PASS_SMRO       0x40u
#define PDX_CAM_PASS_ST(level)  (0x80u << (level))
#define PDX_CAM_PASS_SMBANK     0x10000u
#define PDX_CAM_PASS_SMSTEP     0x20000u
/* every earlier level, down to the read-only one; from SMAP on also the one-write-at-a-time walk */
#define PDX_CAM_NEED_ST(level)  ((PDX_CAM_PASS_ST(level) - 1u) | ((level) >= PDX_CAM_ST_SMAP ? PDX_CAM_PASS_SMBANK | PDX_CAM_PASS_SMSTEP : 0u))

#define PDX_CAM_FRAME_WIDTH     2016u
#define PDX_CAM_FRAME_LINES     1512u
#define PDX_CAM_FRAME_STRIDE    2528u                               /* 158 bus words of 16 bytes; 2520 of them pixels */
#define PDX_CAM_FRAME_PIXBYTES  2520u
#define PDX_CAM_FRAME_BYTES     (PDX_CAM_FRAME_STRIDE * PDX_CAM_FRAME_LINES)
#define PDX_CAM_SLOTS           3u                                  /* one being written, one waiting, one held by this code */
#define PDX_CAM_SLOT_PAGES      936u
#define PDX_CAM_SLOT_BYTES      (PDX_CAM_SLOT_PAGES * 4096u)
#define PDX_CAM_MAP_PAGES       934u                                /* the last two pages of every slot are never mapped */
#define PDX_CAM_BUF_PAGES       (PDX_CAM_SLOTS * PDX_CAM_SLOT_PAGES)
#define PDX_CAM_BUF_BYTES       (PDX_CAM_BUF_PAGES * 4096u)
#define PDX_CAM_LEAF_TABLES     6u
#define PDX_CAM_TABLE_PAGES     (2u + PDX_CAM_LEAF_TABLES)
#define PDX_CAM_IOVA            0x10010000u
#define PDX_CAM_CANARY          0xa5u
#define PDX_CAM_MEM_FRAME       0u
#define PDX_CAM_MEM_TABLES      1u
PDX_CAM_STATIC_ASSERT(PDX_CAM_FRAME_BYTES == 3822336u && (PDX_CAM_FRAME_BYTES & 255u) == 0u, "frame size");
PDX_CAM_STATIC_ASSERT(PDX_CAM_MAP_PAGES == (PDX_CAM_FRAME_BYTES + 4095u) / 4096u && PDX_CAM_MAP_PAGES < PDX_CAM_SLOT_PAGES, "mapped pages");
PDX_CAM_STATIC_ASSERT(((PDX_CAM_IOVA >> 12) & 511u) + PDX_CAM_BUF_PAGES < 512u * PDX_CAM_LEAF_TABLES, "the leaf tables cover the window");
PDX_CAM_STATIC_ASSERT(((PDX_CAM_IOVA >> 21) & 511u) + PDX_CAM_LEAF_TABLES <= 512u, "one level 2 table covers the window");
static inline uint32_t pdx_slot_iova(uint32_t slot) { return PDX_CAM_IOVA + slot * PDX_CAM_SLOT_BYTES; }

#define PDX_CSID(off)           (PDX_CAM_CSID_LITE0_PHYS + (off))
#define PDX_PHY3(off)           (PDX_CAM_CSIPHY3_PHYS + (off))

/* First error wins; every clean-up step still runs. */
static inline void pdx_st_keep(int *first, int rc) { if (*first == 0) *first = rc; }

/* ---------------------------------------------------------------- apps SMMU */
static inline uint32_t pdx_smmu_rd(PdxCamHw *h, uint32_t off) {
    uint32_t v = 0u;
    return h->ops.smmu_rd(h->ops.ctx, off, &v) == 0 ? v : 0xffffffffu;
}
static inline int pdx_smmu_wr(PdxCamHw *h, uint32_t off, uint32_t v) {
    const PdxCamStream *s = &h->st;
    int ok = pdx_cam_check_smmu_write(off, s->slot, s->bank, s->pages, s->banks) == 0 || pdx_cam_check_smmu_write(off, s->slot2, s->bank, s->pages, s->banks) == 0;
    /* Only values this board's firmware is known to take: c12's reset came from a write nobody else here makes. No stage-2 context, no
     * masked stream entry, no stream type other than "translate through our own bank". */
    if (off >= 0x800u && off < 0xc00u) ok = ok && (v == 0u || v == (0x80000000u | PDX_CAM_SMMU_IFE_SID_PRIMARY) || v == (0x80000000u | PDX_CAM_SMMU_IFE_SID_PRIMARY | 0x20u));
    else if (off >= 0xc00u && off < 0x1000u) ok = ok && v == s->bank;
    else if (off >= 0x1000u && off < 0x1800u) ok = ok && v == 0x10000u;
    else if (off >= 0x1800u && off < 0x2000u) ok = ok && v == 1u;
    if (!ok) { h->blocked++; return -PDX_CAM_EPERM; }
    return h->ops.smmu_wr(h->ops.ctx, off, v);
}
/* Write and read back; ignore: bits the hardware may add. */
static inline int pdx_smmu_set(PdxCamHw *h, uint32_t off, uint32_t v, uint32_t ignore) {
    const int rc = pdx_smmu_wr(h, off, v);
    if (rc != 0) return rc;
    const uint32_t got = pdx_smmu_rd(h, off);
    if (((got ^ v) & ~ignore) == 0u) return 0;
    PDX_HW_LOG(h, "smmu %x wrote %x read %x\n", off, v, got);
    return -PDX_CAM_EIO;
}
static inline uint32_t pdx_smmu_cb(const PdxCamHw *h, uint32_t bank) { return (h->st.pages + bank) * 0x1000u; }

#define PDX_SMMU_FSR_FAULTS     0x800001feu
/* No global fault and none in the display's context. */
static inline int pdx_smmu_healthy(PdxCamHw *h) {
    const uint32_t gfsr = pdx_smmu_rd(h, 0x48u), cb5 = pdx_smmu_rd(h, pdx_smmu_cb(h, PDX_CAM_SMMU_DISPLAY_BANK) + 0x58u);
    if (gfsr == 0u && (cb5 & PDX_SMMU_FSR_FAULTS) == 0u) return 0;
    PDX_HW_LOG(h, "smmu unhealthy gfsr=%x cb5_fsr=%x\n", gfsr, cb5);
    return -PDX_CAM_EIO;
}

/* Reads the geometry and picks a free stream slot and a context bank no stream refers to. Writes nothing. Called under the SMMU lock. */
#ifdef __cplusplus
extern "C"
#endif
int pdx_reserved(unsigned is_cb,unsigned index);
static inline int pdx_smmu_scan(PdxCamHw *h, int verbose) {
    PdxCamStream *s = &h->st;
    const uint32_t cr0 = pdx_smmu_rd(h, 0u), id0 = pdx_smmu_rd(h, 0x20u), id1 = pdx_smmu_rd(h, 0x24u), id2 = pdx_smmu_rd(h, 0x28u);
    uint32_t used[4] = { 0u, 0u, 0u, 0u }, valid = 0u;
    s->groups = id0 & 0xffu;
    s->banks = id1 & 0xffu;
    s->pages = 1u << (((id1 >> 28) & 7u) + 1u);
    s->oas = (id2 >> 4) & 0xfu;
    s->slot = s->slot2 = s->bank = 0xffffffffu;
    if (verbose) PDX_HW_LOG(h, "smmu cr0=%x id=%x/%x/%x groups=%u banks=%u pages=%u oas=%u\n", cr0, id0, id1, id2, s->groups, s->banks, s->pages, s->oas);
    /* stage 1, AArch64 4 KiB tables, 4 KiB register pages, clients not globally disabled, no extended stream IDs */
    if (!(id0 & (1u << 30)) || !(id2 & (1u << 12)) || (id1 >> 31) || (cr0 & 1u) || ((id0 & (1u << 8)) && (cr0 & 8u))) return -PDX_CAM_ENODEV;
    if (!s->groups || s->groups > 128u || s->banks < 7u || s->banks > 128u || s->pages > 128u || (s->pages + s->banks) * 0x1000u > PDX_CAM_APPS_SMMU_SIZE ||
        s->oas > 5u) return -PDX_CAM_ENODEV;
    for (uint32_t i = 0u; i < s->groups; ++i) {
        const uint32_t smr = pdx_smmu_rd(h, 0x800u + 4u * i);
        if (!(smr & 0x80000000u)) {
            if (pdx_reserved(0,i)) continue;
            if (s->slot == 0xffffffffu) s->slot = i;
            else if (s->slot2 == 0xffffffffu) s->slot2 = i;
            continue;
        }
        const uint32_t s2cr = pdx_smmu_rd(h, 0xc00u + 4u * i);
        ++valid;
        if (((s2cr >> 16) & 3u) == 0u && (s2cr & 0xffu) < 128u) used[(s2cr & 0xffu) >> 5] |= 1u << (s2cr & 31u);
        if (verbose) PDX_HW_LOG(h, "%u:%x>%x ", i, smr, s2cr);
        /* any overlap with 0x800/0x820 would make two entries match one stream, which is a global fault */
        if (((smr ^ PDX_CAM_SMMU_IFE_SID_PRIMARY) & ~(((smr >> 16) & 0x7fffu) | 0x20u) & 0x7fffu) == 0u) {
            PDX_HW_LOG(h, "slot %u already matches the camera: %x>%x\n", i, smr, s2cr);
            return -PDX_CAM_EBUSY;
        }
    }
    /* Highest unreferenced bank that is switched off; one whose control register is all zero is preferred. */
    for (uint32_t pass = 0u; pass < 2u && s->bank == 0xffffffffu; ++pass) for (uint32_t b = s->banks - 1u; b-- > 0u;) {
        if (pdx_reserved(1,b) || b == PDX_CAM_SMMU_DISPLAY_BANK || (used[b >> 5] & (1u << (b & 31u)))) continue;
        const uint32_t ctl = pdx_smmu_rd(h, pdx_smmu_cb(h, b));
        if ((ctl & 1u) || ctl == 0xffffffffu || (pass == 0u && ctl != 0u)) continue;
        s->bank = b;
        break;
    }
    PDX_HW_LOG(h, "%svalid=%u slot=%d,%d bank=%d\n", verbose ? "\n" : "", valid, (int)s->slot, (int)s->slot2, (int)s->bank);
    if (s->slot2 == 0xffffffffu || s->bank == 0xffffffffu) return -PDX_CAM_ENOSPC;
    return pdx_smmu_healthy(h);
}

/* Level 1 at page 0, level 2 at page 1, leaves from page 2 on. Entries outside the frames stay zero: any access there faults. */
static inline int pdx_smmu_tables(PdxCamHw *h, uint64_t *root) {
    static const uint32_t width[6] = { 32u, 36u, 40u, 42u, 44u, 48u };
    const uint64_t limit = 1ull << width[h->st.oas];
    uint8_t *bytes = NULL, *frame = NULL;
    uint32_t length = 0u, frame_length = 0u;
    uint64_t pa[PDX_CAM_TABLE_PAGES];
    int rc = h->ops.mem(h->ops.ctx, PDX_CAM_MEM_TABLES, &bytes, &length);
    if (rc == 0) rc = h->ops.mem(h->ops.ctx, PDX_CAM_MEM_FRAME, &frame, &frame_length);
    if (rc != 0) return rc;
    if (!bytes || !frame || length < PDX_CAM_TABLE_PAGES * 4096u || frame_length < PDX_CAM_BUF_BYTES) return -PDX_CAM_ENOMEM;
    for (uint32_t i = 0u; i < PDX_CAM_TABLE_PAGES; ++i) {
        rc = h->ops.mem_pa(h->ops.ctx, PDX_CAM_MEM_TABLES, i, &pa[i]);
        if (rc != 0) return rc;
        if (!pa[i] || (pa[i] & 4095u) || pa[i] >= limit) return -PDX_CAM_EINVAL;
    }
    uint64_t *t = (uint64_t *)(void *)bytes;
    memset(bytes, 0, PDX_CAM_TABLE_PAGES * 4096u);
    t[PDX_CAM_IOVA >> 30] = pa[1] | 3u;
    for (uint32_t i = 0u; i < PDX_CAM_LEAF_TABLES; ++i) t[512u + ((PDX_CAM_IOVA >> 21) & 511u) + i] = pa[2u + i] | 3u;
    for (uint32_t i = 0u; i < PDX_CAM_BUF_PAGES; ++i) {
        uint64_t at = 0u;
        if (i % PDX_CAM_SLOT_PAGES >= PDX_CAM_MAP_PAGES) continue;      /* guard */
        rc = h->ops.mem_pa(h->ops.ctx, PDX_CAM_MEM_FRAME, i, &at);
        if (rc != 0) return rc;
        if (!at || (at & 4095u) || at >= limit) return -PDX_CAM_EINVAL;
        /* writable, never executable, access flag set, memory attribute 0 (normal, not cached) */
        t[1024u + ((PDX_CAM_IOVA >> 12) & 511u) + i] = at | (1ull << 54) | (1ull << 53) | (1u << 10) | (1u << 6) | 3u;
    }
    h->ops.mem_sync(h->ops.ctx, PDX_CAM_MEM_TABLES, 0u, PDX_CAM_TABLE_PAGES * 4096u);
    *root = pa[0];
    return 0;
}

/* The whole life of the mapping, one register write per entry, in the order and with the values NativeUfs.cpp uses for the Wi-Fi endpoint's
 * translated context on this very board (smmuBypassStream, then its table set-up). The teardown never puts old context attributes back:
 * an untouched bank reads as a stage-2 context, and asking for one is the hypervisor's business. */
enum { PDX_SMMU_OP_SCTLR0 = 0, PDX_SMMU_OP_ON = 11, PDX_SMMU_OP_S2CR1 = 12, PDX_SMMU_OP_SMR1 = 13, PDX_SMMU_OP_SMR2 = 15, PDX_SMMU_OP_ATTACHED = 16,
       PDX_SMMU_OP_SMR2_OFF = 16, PDX_SMMU_OP_SMR1_OFF = 17, PDX_SMMU_OP_OFF = 18, PDX_SMMU_OP_COUNT = 21 };
enum { PDX_SMMU_KIND_SET = 0, PDX_SMMU_KIND_POST, PDX_SMMU_KIND_CLEAR, PDX_SMMU_KIND_SYNC };
typedef struct PdxSmmuOp { const char *name; uint32_t off, value, ignore, kind; } PdxSmmuOp;
static inline PdxSmmuOp pdx_smmu_op(const PdxCamHw *h, uint32_t n) {
    const PdxCamStream *s = &h->st;
    const uint32_t cb = pdx_smmu_cb(h, s->bank), b = 4u * s->bank, s1 = 4u * s->slot, s2 = 4u * s->slot2, sid = 0x80000000u | PDX_CAM_SMMU_IFE_SID_PRIMARY;
    const PdxSmmuOp ops[PDX_SMMU_OP_COUNT] = {
        { "sctlr off", cb, 0u, 0u, PDX_SMMU_KIND_SET },
        { "cba2r", 0x1800u + b, 1u, 0u, PDX_SMMU_KIND_SET },
        { "cbar", 0x1000u + b, 0x10000u, 0u, PDX_SMMU_KIND_SET },
        { "ttbr0 lo", cb + 0x20u, (uint32_t)s->root, 0u, PDX_SMMU_KIND_SET },
        { "ttbr0 hi", cb + 0x24u, (uint32_t)(s->root >> 32), 0u, PDX_SMMU_KIND_SET },
        { "tcr2", cb + 0x10u, s->oas | (7u << 15), 0x60u, PDX_SMMU_KIND_SET },
        { "tcr", cb + 0x30u, (2u << 30) | 32u | (1u << 23), 0u, PDX_SMMU_KIND_SET },
        { "mair0", cb + 0x38u, 0x44u, 0u, PDX_SMMU_KIND_SET },
        { "fsr clear", cb + 0x58u, 0u, 0u, PDX_SMMU_KIND_CLEAR },
        { "tlbiall", cb + 0x618u, 0u, 0u, PDX_SMMU_KIND_POST },
        { "tlbsync", cb + 0x7f0u, 0u, 0u, PDX_SMMU_KIND_SYNC },
        { "sctlr on", cb, 0x21u, 0u, PDX_SMMU_KIND_SET },       /* translation on, faults recorded and terminated, no interrupt */
        { "s2cr 800", 0xc00u + s1, s->bank, 0u, PDX_SMMU_KIND_SET },
        { "smr 800", 0x800u + s1, sid, 0u, PDX_SMMU_KIND_SET },
        { "s2cr 820", 0xc00u + s2, s->bank, 0u, PDX_SMMU_KIND_SET },
        { "smr 820", 0x800u + s2, sid | 0x20u, 0u, PDX_SMMU_KIND_SET },
        { "smr 820 off", 0x800u + s2, 0u, 0x7fffffffu, PDX_SMMU_KIND_SET },
        { "smr 800 off", 0x800u + s1, 0u, 0x7fffffffu, PDX_SMMU_KIND_SET },
        { "sctlr off", cb, 0u, 0u, PDX_SMMU_KIND_SET },
        { "tlbiall", cb + 0x618u, 0u, 0u, PDX_SMMU_KIND_POST },
        { "tlbsync", cb + 0x7f0u, 0u, 0u, PDX_SMMU_KIND_SYNC },
    };
    return ops[n < PDX_SMMU_OP_COUNT ? n : 0u];
}
/* Performs operation n and keeps attached/streams_on true to what the hardware may now hold. Called under the SMMU lock. */
static inline int pdx_smmu_do(PdxCamHw *h, uint32_t n) {
    PdxCamStream *s = &h->st;
    const PdxSmmuOp o = pdx_smmu_op(h, n);
    int rc;
    if (n >= PDX_SMMU_OP_COUNT) return -PDX_CAM_EINVAL;
    if (n == PDX_SMMU_OP_SCTLR0) s->attached = 1u;
    if (n == PDX_SMMU_OP_SMR1) s->streams_on = 1u;
    if (o.kind == PDX_SMMU_KIND_SET) rc = pdx_smmu_set(h, o.off, o.value, o.ignore);
    else if (o.kind == PDX_SMMU_KIND_CLEAR) {
        const uint32_t old = pdx_smmu_rd(h, o.off);
        rc = old ? pdx_smmu_wr(h, o.off, old) : 0;
        if (rc == 0 && (pdx_smmu_rd(h, o.off) & PDX_SMMU_FSR_FAULTS)) rc = -PDX_CAM_EIO;
    } else rc = pdx_smmu_wr(h, o.off, o.value);
    if (o.kind == PDX_SMMU_KIND_SYNC) for (uint32_t us = 0u; rc == 0 && (pdx_smmu_rd(h, o.off + 4u) & 1u); us += 10u) {
        if (us >= 10000u) rc = -PDX_CAM_ETIMEDOUT;
        pdx_hw_delay(h, 10u);
    }
    if (rc == 0 && n == PDX_SMMU_OP_SMR1_OFF) s->streams_on = 0u;
    if (rc == 0 && n + 1u == PDX_SMMU_OP_COUNT) s->attached = 0u;
    return rc;
}

static inline int pdx_smmu_detach_locked(PdxCamHw *h) {
    PdxCamStream *s = &h->st;
    int first = 0;
    if (!s->attached) return 0;
    if (s->streams_on) for (uint32_t n = PDX_SMMU_OP_SMR2_OFF; n <= PDX_SMMU_OP_SMR1_OFF; ++n) {       /* the stream entries go first */
        if (!(pdx_smmu_rd(h, pdx_smmu_op(h, n).off) & 0x80000000u) && n != PDX_SMMU_OP_SMR1_OFF) continue;
        const int rc = pdx_smmu_do(h, n);
        if (rc != 0) return rc;                     /* still live: leave the context and its tables in place */
    }
    int rc = pdx_smmu_do(h, PDX_SMMU_OP_OFF);
    if (rc != 0) return rc;
    for (uint32_t n = PDX_SMMU_OP_OFF + 1u; n < PDX_SMMU_OP_COUNT; ++n) pdx_st_keep(&first, pdx_smmu_do(h, n));
    s->attached = 0u;                               /* a failed flush is reported; the tables are never reused for anything else */
    return first;
}
static inline int pdx_smmu_detach(PdxCamHw *h) {
    if (!h->st.attached) return 0;
    int rc = h->ops.smmu_lock(h->ops.ctx, 1);
    if (rc != 0) return rc;
    rc = pdx_smmu_detach_locked(h);
    (void)h->ops.smmu_lock(h->ops.ctx, 0);
    return rc;
}

/* Picks bank and slots and builds the tables. Touches memory only. */
static inline int pdx_smmu_prepare(PdxCamHw *h) {
    const int rc = pdx_smmu_scan(h, 0);
    return rc ? rc : pdx_smmu_tables(h, &h->st.root);
}
static inline int pdx_smmu_attach(PdxCamHw *h) {
    PdxCamStream *s = &h->st;
    int rc = h->ops.smmu_lock(h->ops.ctx, 1);
    if (rc != 0) return rc;
    rc = pdx_smmu_prepare(h);
    if (rc == 0) {
        for (uint32_t n = 0u; rc == 0 && n < PDX_SMMU_OP_ATTACHED; ++n) {
            rc = pdx_smmu_do(h, n);
            if (rc == 0 && (n == PDX_SMMU_OP_ON || n == PDX_SMMU_OP_SMR2)) rc = pdx_smmu_healthy(h);
            if (rc != 0) PDX_HW_LOG(h, "smmu op %u %s rc=%d\n", n, pdx_smmu_op(h, n).name, rc);
        }
        PDX_HW_LOG(h, "smmu attach rc=%d slot=%u,%u bank=%u root=%llx\n", rc, s->slot, s->slot2, s->bank, (unsigned long long)s->root);
        if (rc != 0) pdx_hw_note(h, pdx_smmu_detach_locked(h));
    }
    (void)h->ops.smmu_lock(h->ops.ctx, 0);
    return rc;
}

static inline uint32_t pdx_smmu_fault(PdxCamHw *h, const char *when) {
    const uint32_t cb = pdx_smmu_cb(h, h->st.bank), fsr = pdx_smmu_rd(h, cb + 0x58u);
    if (fsr & PDX_SMMU_FSR_FAULTS)
        PDX_HW_LOG(h, "camera context fault %s fsr=%x far=%x_%08x syn=%x\n", when, fsr, pdx_smmu_rd(h, cb + 0x64u), pdx_smmu_rd(h, cb + 0x60u),
                   pdx_smmu_rd(h, cb + 0x68u));
    return fsr & PDX_SMMU_FSR_FAULTS;
}

/* ---------------------------------------------------------------- SMRO */
static inline int pdx_cam_stream_ro(PdxCamHw *h) {
    static const char *const arcs[3] = { "mmcx.lvl", "mx.lvl", "mxc.lvl" };
    static const char *const names[5] = { "mx.lvl", "mxc.lvl", "MM1", "ldoe1", "ldoe3" };
    static const char *const rails[2] = { "ldoe1", "ldoe3" };
    uint32_t arcs_used = 0u, bcms_used = 0u, missing = 0u;
    int rc = 0;
    if (h->st.attached || h->st.stepping) return -PDX_CAM_EBUSY;
    for (unsigned i = 0u; i < 5u; ++i) {
        uint32_t at = 0u;
        const int r = h->ops.cmd_db(h->ops.ctx, names[i], &at);
        PDX_HW_LOG(h, "%s@%x(%d) ", names[i], at, r);
        if (r != 0) pdx_st_keep(&rc, r);
    }
    for (unsigned i = 0u; i < 3u; ++i) {
        uint32_t v = 0u;
        const int r = h->ops.arc_voted(h->ops.ctx, arcs[i], &v);
        PDX_HW_LOG(h, "%s=%u(%d) ", arcs[i], v, r);
        if (r != 0 && i != 0u) ++missing;
    }
    for (unsigned i = 0u; i < 2u; ++i) {
        uint32_t mv = 0u, on = 0u;
        const int r = h->ops.rail_state(h->ops.ctx, rails[i], &mv, &on);
        PDX_HW_LOG(h, "%s=%umV/%u(%d) ", rails[i], mv, on, r);
    }
    const int room = h->ops.vote_room(h->ops.ctx, &arcs_used, &bcms_used);
    PDX_HW_LOG(h, "arcs=%u/8 bcms=%u/16 (%d)\n", arcs_used, bcms_used, room);
    pdx_st_keep(&rc, room);
    if (room == 0 && (arcs_used + missing > 8u || bcms_used + 2u > 16u)) pdx_st_keep(&rc, -PDX_CAM_ENOSPC);
    int s = h->ops.smmu_lock(h->ops.ctx, 1);
    if (s == 0) {
        s = pdx_smmu_scan(h, 1);
        (void)h->ops.smmu_lock(h->ops.ctx, 0);
    }
    pdx_st_keep(&rc, s);
    if (rc == 0) h->passed[PDX_CAM_MOD_IMX663_FRONT] |= PDX_CAM_PASS_SMRO;
    return rc;
}

/* ---------------------------------------------------------------- SMBANK, SMSTEP */
/* Read only: one context bank as it stands; which < 0: the one the camera would get, and only that one counts as the level. */
static inline int pdx_cam_stream_bank(PdxCamHw *h, int which) {
    static const uint32_t regs[6] = { 0x0u, 0x58u, 0x20u, 0x24u, 0x30u, 0x10u };
    PdxCamStream *s = &h->st;
    if (!(h->passed[PDX_CAM_MOD_IMX663_FRONT] & PDX_CAM_PASS_SMRO)) return -PDX_CAM_EAGAIN;
    if (!pdx_cam_hw_all_off(h)) return -PDX_CAM_EBUSY;
    int rc = h->ops.smmu_lock(h->ops.ctx, 1);
    if (rc != 0) return rc;
    rc = pdx_smmu_scan(h, 0);
    if (rc == 0 && which >= (int)s->banks) rc = -PDX_CAM_EINVAL;
    if (rc == 0) {
        const uint32_t b = which < 0 ? s->bank : (uint32_t)which, cb = pdx_smmu_cb(h, b);
        uint32_t v[6];
        const uint32_t cbar = pdx_smmu_rd(h, 0x1000u + 4u * b), cba2r = pdx_smmu_rd(h, 0x1800u + 4u * b);
        for (unsigned i = 0u; i < 6u; ++i) v[i] = pdx_smmu_rd(h, cb + regs[i]);
        PDX_HW_LOG(h, "bank %u cbar=%x cba2r=%x sctlr=%x fsr=%x ttbr0=%x_%08x tcr=%x tcr2=%x\n", b, cbar, cba2r, v[0], v[1], v[3], v[2], v[4], v[5]);
        if (which < 0) for (unsigned i = 0u; i < 2u; ++i) {
            const uint32_t slot = i ? s->slot2 : s->slot;
            PDX_HW_LOG(h, "slot %u smr=%x s2cr=%x\n", slot, pdx_smmu_rd(h, 0x800u + 4u * slot), pdx_smmu_rd(h, 0xc00u + 4u * slot));
        }
        if (cbar == 0xffffffffu || cba2r == 0xffffffffu || v[0] == 0xffffffffu) rc = -PDX_CAM_EIO;
    }
    (void)h->ops.smmu_lock(h->ops.ctx, 0);
    if (rc == 0 && which < 0) h->passed[PDX_CAM_MOD_IMX663_FRONT] |= PDX_CAM_PASS_SMBANK;
    return rc;
}

/* The first call only builds the tables; every later one performs exactly one operation and says which one comes next, so that a reset
 * names its cause: it is the last "next" the host received. */
static inline int pdx_cam_stream_step(PdxCamHw *h) {
    const uint32_t front = PDX_CAM_MOD_IMX663_FRONT, need = PDX_CAM_PASS_SMRO | PDX_CAM_PASS_SMBANK;
    PdxCamStream *s = &h->st;
    if ((h->passed[front] & need) != need) return -PDX_CAM_EAGAIN;
    if (!s->stepping && !pdx_cam_hw_all_off(h)) return -PDX_CAM_EBUSY;
    if (s->stuck) return -PDX_CAM_EBUSY;
    int rc = h->ops.smmu_lock(h->ops.ctx, 1);
    if (rc != 0) return rc;
    if (!s->stepping) {
        memset(s, 0, sizeof(*s));
        rc = pdx_smmu_prepare(h);
        PDX_HW_LOG(h, "tables rc=%d root=%llx slot=%u,%u bank=%u\n", rc, (unsigned long long)s->root, s->slot, s->slot2, s->bank);
        if (rc == 0) s->stepping = 1u;
    } else {
        const uint32_t n = s->step;
        const PdxSmmuOp o = pdx_smmu_op(h, n);
        rc = pdx_smmu_do(h, n);
        PDX_HW_LOG(h, "done %u/%u %s %x=%x rc=%d read=%x\n", n + 1u, PDX_SMMU_OP_COUNT, o.name, o.off, o.value, rc, o.kind == PDX_SMMU_KIND_POST ? 0u : pdx_smmu_rd(h, o.off));
        if (rc == 0) rc = pdx_smmu_healthy(h);
        if (rc == 0 && (pdx_smmu_rd(h, pdx_smmu_cb(h, s->bank) + 0x58u) & PDX_SMMU_FSR_FAULTS) && n > 8u) rc = -PDX_CAM_EIO;
        s->step = n + 1u;
        if (rc != 0) {
            const int d = pdx_smmu_detach_locked(h);
            pdx_hw_note(h, d);
            s->stepping = 0u;
            PDX_HW_LOG(h, "undone rc=%d\n", d);
        } else if (s->step == PDX_SMMU_OP_COUNT) {
            s->stepping = 0u;
            h->passed[front] |= PDX_CAM_PASS_SMSTEP;
            PDX_HW_LOG(h, "walk complete\n");
        }
    }
    if (s->stepping) {
        const PdxSmmuOp o = pdx_smmu_op(h, s->step);
        PDX_HW_LOG(h, "next %u/%u %s %x=%x\n", s->step + 1u, PDX_SMMU_OP_COUNT, o.name, o.off, o.value);
    }
    (void)h->ops.smmu_lock(h->ops.ctx, 0);
    return rc;
}

/* ---------------------------------------------------------------- IFE-Lite clocks */
typedef struct PdxCamRcg { uint32_t rcg, cfg; } PdxCamRcg;
static const PdxCamRcg kPdxIfeRcgs[5] = {           /* lowest entries of the vendor's tables, all from PLL0 */
    { 0x13de0u, 0x203u },       /* camnoc_axi 300 MHz */
    { 0x11290u, 0x105u },       /* cphy_rx 400 MHz */
    { 0x1313cu, 0x105u },       /* csid 400 MHz */
    { 0x13000u, 0x105u },       /* ife_lite 400 MHz */
    { 0x15d20u, 0x202u },       /* csi3phytimer 400 MHz */
};
/* First the two the vendor keeps on whenever the camera block is up (its flag 2 sits at +0x90, the halt check at +0x13 is 0: a real halt bit). */
#define PDX_IFE_BRANCHES        10u
#define PDX_IFE_DRV_BRANCHES    2u
static const uint32_t kPdxIfeBranches[PDX_IFE_BRANCHES] = {     /* drv_ahb, drv_xo; ahb, cpas, cphy_rx, csid, csid_csiphy_rx, ife_lite, csiphy3, csi3phytimer */
    0x142d8u, 0x142d4u,
    0x13278u, 0x13138u, 0x13274u, 0x13268u, 0x15ab4u, 0x1312cu, 0x15e50u, 0x15e4cu,
};

/* The ICP clock, 400 MHz from PLL0's odd output (ftbl_cam_cc_icp_clk_src; live.dts clock-rates-option). The camera interconnect only answers
 * its power handshake while this clock runs (cam780_cpas100_errata_wa_list +0x40); the vendor has it on for exactly that long, both ways. */
#define PDX_ICP_RCG             0x137c4u
#define PDX_ICP_CFG             0x301u
#define PDX_ICP_BRANCH          0x138f0u
static inline int pdx_icp_off(PdxCamHw *h) {
    PdxCamStream *s = &h->st;
    int first = 0;
    if (s->icp_on & 2u) {
        first = pdx_hw_branch(h, PDX_ICP_BRANCH, 0, 0);
        if (first == 0) s->icp_on &= ~2u;
    }
    if (s->icp_on & 1u) {
        const int rc = pdx_hw_rcg_to_xo(h, PDX_ICP_RCG);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->icp_on &= ~1u;
    }
    return first;
}
static inline int pdx_icp_on(PdxCamHw *h) {
    PdxCamStream *s = &h->st;
    s->icp_on |= 1u;
    int rc = pdx_hw_rcg_set(h, PDX_ICP_RCG, PDX_ICP_CFG);
    if (rc == 0) { s->icp_on |= 2u; rc = pdx_hw_branch(h, PDX_ICP_BRANCH, 1, 1); }
    PDX_HW_LOG(h, "icp rc=%d %x/%x/%x\n", rc, pdx_hw_rd(h, PDX_CAMCC(PDX_ICP_BRANCH)), pdx_hw_rd(h, PDX_CAMCC(PDX_ICP_RCG)),
               pdx_hw_rd(h, PDX_CAMCC(PDX_ICP_RCG + 4u)));
    return rc;
}

static inline int pdx_ife_off_path(PdxCamHw *h, int keep_pll0) {
    PdxCamStream *s = &h->st;
    int first = pdx_icp_off(h);                     /* normally off already */
    for (unsigned i = PDX_IFE_BRANCHES; i-- > 0u;) {
        if (!(s->branch_on & (1u << i))) continue;
        const int rc = pdx_hw_branch(h, kPdxIfeBranches[i], 0, 0);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->branch_on &= ~(1u << i);
    }
    for (unsigned i = 5u; i-- > 0u;) {
        if (!(s->rcg_moved & (1u << i))) continue;
        const int rc = pdx_hw_rcg_to_xo(h, kPdxIfeRcgs[i].rcg);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->rcg_moved &= ~(1u << i);
    }
    if (!keep_pll0 && !s->rcg_moved && !(s->icp_on & 1u)) pdx_st_keep(&first, pdx_hw_pll_off(h, 0u));      /* only once nothing selects it any more */
    if (s->sf_axi_on) {
        const int rc = pdx_hw_gcc(h, 0x2601cu, 1u, 0u);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->sf_axi_on = 0u;
    }
    if (s->hf_axi_on) {
        const int rc = pdx_hw_gcc(h, 0x26010u, 1u, 0u);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->hf_axi_on = 0u;
    }
    if (s->mm1_on) {
        const int rc = h->ops.bcm_vote(h->ops.ctx, "MM1", 0);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->mm1_on = 0u;
    }
    return first;
}

static inline int pdx_ife_on_path(PdxCamHw *h, int rear) {
    PdxCamStream *s = &h->st;
    if (!h->titan_ready) return -PDX_CAM_EAGAIN;
    /* The camera's own interconnect node only. The shared DDR and cache nodes are held at their maximum by the power code already, and
     * their boot-time requests read back as zero, so a small vote through the shared table would lower them. */
    int rc = pdx_cam_check_rpmh_vote("MM1", 0u) ? -PDX_CAM_EPERM : 0;
    if (rc == 0) { s->mm1_on = 1u; rc = h->ops.bcm_vote(h->ops.ctx, "MM1", 1); }
    if (rc == 0 && !(pdx_hw_rd(h, PDX_GCC(0x26010u)) & 1u)) { s->hf_axi_on = 1u; rc = pdx_hw_gcc(h, 0x26010u, 0u, 1u); }
    for (uint32_t us = 0u; rc == 0 && !pdx_hw_branch_running(pdx_hw_rd(h, PDX_GCC(0x26010u))); us += 10u) {
        if (us >= 1000u) rc = -PDX_CAM_ETIMEDOUT;
        pdx_hw_delay(h, 10u);
    }
    /* The vendor's table says not to look at this one's halt bit (halt check 3), so it is only logged. */
    if (rc == 0 && !(pdx_hw_rd(h, PDX_GCC(0x2601cu)) & 1u)) { s->sf_axi_on = 1u; rc = pdx_hw_gcc(h, 0x2601cu, 0u, 1u); pdx_hw_delay(h, 10u); }
    if (rc == 0) rc = pdx_hw_pll_on(h, 0u);
    for (unsigned i = 0u; rc == 0 && i < (rear ? 4u : 5u); ++i) {
        s->rcg_moved |= 1u << i;
        rc = pdx_hw_rcg_set(h, kPdxIfeRcgs[i].rcg, kPdxIfeRcgs[i].cfg);
        if (rc != 0) PDX_HW_LOG(h, "rcg %x rc=%d\n", kPdxIfeRcgs[i].rcg, rc);
    }
    for (unsigned i = 0u; rc == 0 && i < (rear ? PDX_IFE_BRANCHES - 2u : PDX_IFE_BRANCHES); ++i) {
        if (!(pdx_hw_rd(h, PDX_CAMCC(kPdxIfeBranches[i])) & 1u)) s->branch_on |= 1u << i;
        rc = pdx_hw_branch(h, kPdxIfeBranches[i], 1, 1);
        if (rc != 0) PDX_HW_LOG(h, "branch %x rc=%d %x\n", kPdxIfeBranches[i], rc, pdx_hw_rd(h, PDX_CAMCC(kPdxIfeBranches[i])));
        if (i < PDX_IFE_DRV_BRANCHES && rc == -PDX_CAM_ETIMEDOUT) rc = 0;       /* new here and not on the data path: reported, not fatal */
    }
    /* The two branches the ID levels treat as optional are needed here. */
    if (rc == 0 && (!(pdx_hw_rd(h, PDX_CAMCC(0x13f0cu)) & 1u) || !(pdx_hw_rd(h, PDX_CAMCC(0x13c9cu)) & 1u))) rc = -PDX_CAM_EIO;
    PDX_HW_LOG(h, "ife clocks rc=%d hf_axi=%x sf_axi=%x drv=%x/%x branches+=%x\n", rc, pdx_hw_rd(h, PDX_GCC(0x26010u)), pdx_hw_rd(h, PDX_GCC(0x2601cu)),
               pdx_hw_rd(h, PDX_CAMCC(0x142d8u)), pdx_hw_rd(h, PDX_CAMCC(0x142d4u)), s->branch_on);
    return rc;
}

static inline int pdx_ife_on(PdxCamHw *h) { return pdx_ife_on_path(h,0); }
static inline int pdx_ife_off(PdxCamHw *h) { return pdx_ife_off_path(h,0); }
/* ---------------------------------------------------------------- camera interconnect power handshake */
/* Everything a failed handshake could be blamed on, while it is all still on. The RPMh read answered 0 for live votes before (c10). */
static inline void pdx_noc_report(PdxCamHw *h, const char *way) {
    uint32_t mm1 = 0u;
    const int peek = h->ops.rpmh_peek(h->ops.ctx, "MM1", 0u, &mm1);
    PDX_HW_LOG(h, "handshake %s failed: req=%x st=%x icp=%x rcg=%x/%x sf_axi=%x hf_axi=%x drv=%x/%x camnoc=%x core=%x pll0=%x mm1_on=%u peek=%x(%d)\n", way,
               pdx_hw_rd(h, PDX_CAM_CPAS_PHYS + 0x5cu), pdx_hw_rd(h, PDX_CAM_CPAS_PHYS + 0x60u), pdx_hw_rd(h, PDX_CAMCC(PDX_ICP_BRANCH)),
               pdx_hw_rd(h, PDX_CAMCC(PDX_ICP_RCG)), pdx_hw_rd(h, PDX_CAMCC(PDX_ICP_RCG + 4u)), pdx_hw_rd(h, PDX_GCC(0x2601cu)), pdx_hw_rd(h, PDX_GCC(0x26010u)),
               pdx_hw_rd(h, PDX_CAMCC(0x142d8u)), pdx_hw_rd(h, PDX_CAMCC(0x142d4u)), pdx_hw_rd(h, PDX_CAMCC(0x13f0cu)), pdx_hw_rd(h, PDX_CAMCC(0x1406cu)),
               pdx_hw_rd(h, PDX_CAMCC(0u)), h->st.mm1_on, mm1, peek);
}
static inline int pdx_noc_on(PdxCamHw *h) {
    /* want_qos (rear, c20): camera.ko cam_cpas_calculate_smart_qos @14fca8 with this port as the only real-time writer */
    const PdxCamRcg qos[5] = { { 0x7a30u, h->st.want_qos ? 0x66666543u : 0x66665433u }, { 0x7a34u, 0x66666666u }, { 0x7a38u, 0x1b30u }, { 0x7a40u, 0xffffff00u }, { 0x7a48u, 0xfu } };
    const uint64_t req = PDX_CAM_CPAS_PHYS + 0x5cu, status = PDX_CAM_CPAS_PHYS + 0x60u;
    uint32_t us = 0u;
    int rc = pdx_icp_on(h);
    if (rc == 0) { h->st.noc_on = 1u; rc = pdx_hw_wr(h, req, 1u); }
    while (rc == 0 && !(pdx_hw_rd(h, status) & 1u)) {
        if (us >= 12000u) rc = -PDX_CAM_ETIMEDOUT;
        us += 200u;
        pdx_hw_delay(h, 200u);
    }
    if (rc != 0) pdx_noc_report(h, "on");
    pdx_st_keep(&rc, pdx_icp_off(h));
    for (unsigned i = 0u; rc == 0 && i < 5u; ++i) rc = pdx_hw_wr(h, PDX_CAM_CAMNOC_PHYS + qos[i].rcg, qos[i].cfg);
    PDX_HW_LOG(h, "camnoc on rc=%d us=%u st=%x qos=%x\n", rc, us, pdx_hw_rd(h, status), pdx_hw_rd(h, PDX_CAM_CAMNOC_PHYS + 0x7a30u));
    return rc;
}
/* The proof that nothing is in flight: accepted means both status bits drop; bit 1 left standing is a refusal. A refused request is
 * withdrawn so the traffic can drain, then asked again. */
static inline int pdx_noc_off(PdxCamHw *h) {
    const uint64_t req = PDX_CAM_CPAS_PHYS + 0x5cu, status = PDX_CAM_CPAS_PHYS + 0x60u;
    if (!h->st.noc_on) return 0;
    int rc = -PDX_CAM_EBUSY;
    uint32_t seen = 0u;
    int icp = -PDX_CAM_EAGAIN;
    for (unsigned attempt = 0u; rc != 0 && attempt < 3u; ++attempt) {
        if (icp != 0) { icp = pdx_icp_on(h); pdx_hw_note(h, icp); }     /* without it the request is still made, as the vendor does */
        if (attempt) {
            (void)pdx_hw_wr(h, req, 1u);
            pdx_hw_delay(h, 40000u);
        }
        const int w = pdx_hw_wr(h, req, 0u);
        for (uint32_t us = 0u; w == 0 && us < 12000u; us += 200u) {
            seen = pdx_hw_rd(h, status);
            if (seen != 0xffffffffu && (seen & 3u) == 0u) { rc = 0; break; }
            pdx_hw_delay(h, 200u);
        }
    }
    if (rc != 0) pdx_noc_report(h, "off");
    pdx_hw_note(h, pdx_icp_off(h));                 /* a failure here is tried again with the other clocks */
    PDX_HW_LOG(h, "camnoc off rc=%d st=%x\n", rc, seen);
    if (rc == 0) h->st.noc_on = 0u;
    return rc;
}

/* ---------------------------------------------------------------- CSID, IFE write master, PHY */
static inline int pdx_csid_reset(PdxCamHw *h) {
    uint32_t us = 0u, status = 0u;
    int rc = pdx_hw_wr(h, PDX_CSID(0x80u), 1u);         /* the status only latches what the mask lets through */
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x84u), 0xffffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x14u), 1u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x0cu), 0x11u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x10u), 2u);
    while (rc == 0 && !((status = pdx_hw_rd(h, PDX_CSID(0x7cu))) & 1u)) {
        if (us >= 20000u) rc = -PDX_CAM_ETIMEDOUT;
        us += 20u;
        pdx_hw_delay(h, 20u);
    }
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x84u), status);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x14u), 1u);
    PDX_HW_LOG(h, "csid reset rc=%d us=%u st=%x\n", rc, us, status);
    return rc;
}

static inline int pdx_ife_identify(PdxCamHw *h) {
    h->st.csid_version = pdx_hw_rd(h, PDX_CSID(0u));
    h->st.bus_version = pdx_hw_rd(h, PDX_CSID(0x1200u));
    PDX_HW_LOG(h, "csid ver=%x bus ver=%x rdi0 cfg0=%x cfg1=%x ctrl=%x phy st=%x\n", h->st.csid_version, h->st.bus_version,
               pdx_hw_rd(h, PDX_CSID(0x500u)), pdx_hw_rd(h, PDX_CSID(0x510u)), pdx_hw_rd(h, PDX_CSID(0x504u)), pdx_hw_rd(h, PDX_PHY3(0x340u)));
    /* the vendor's driver compares no value either; only an unclocked block is refused */
    return (h->st.csid_version == 0u || h->st.csid_version == 0xffffffffu || h->st.bus_version == 0xffffffffu) ? -PDX_CAM_ENODEV : 0;
}

static inline int pdx_phy_on(PdxCamHw *h) {
    h->st.phy_on = 1u;
    int rc = pdx_hw_wr(h, PDX_PHY3(0x1000u), 1u);
    pdx_hw_delay(h, 10u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_PHY3(0x1084u), 0u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_PHY3(0x108cu), 0u);
    pdx_hw_delay(h, 10u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_PHY3(0x101cu), 0x7au);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_PHY3(0x1018u), 1u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_PHY3(0x1014u), 0xd5u);
    for (unsigned i = 0u; rc == 0 && i < PDX_CAM_PHY_ROWS; ++i) {
        const PdxCamPhyReg *r = &kPdxCamPhyTable[i];
        if (r->type == 6u) continue;                    /* skew calibration: not used at this rate */
        rc = pdx_hw_wr(h, PDX_PHY3(r->off), r->type == 2u ? 0x11u : r->val);
        if (r->delay_us) pdx_hw_delay(h, r->delay_us);
    }
    if (rc == 0) rc = pdx_hw_wr(h, PDX_PHY3(0x1000u), 2u);
    PDX_HW_LOG(h, "csiphy3 rc=%d lanes=%x settle=%x\n", rc, pdx_hw_rd(h, PDX_PHY3(0x1014u)), pdx_hw_rd(h, PDX_PHY3(0x0008u)));
    if (rc == 0 && (pdx_hw_rd(h, PDX_PHY3(0x1014u)) & 0xffu) != 0xd5u) rc = -PDX_CAM_EIO;
    return rc;
}
static inline int pdx_phy_off(PdxCamHw *h) {
    if (!h->st.phy_on) return 0;
    int first = pdx_hw_wr(h, PDX_PHY3(0x1014u), 0u);
    pdx_st_keep(&first, pdx_hw_wr(h, PDX_PHY3(0x1000u), 1u));
    if (first == 0) h->st.phy_on = 0u;
    return first;
}

/* Start and end of transmission seen on all four lanes. Bits 8/9 (long/short packet) only report packets selected through the capture
 * control register 0x208, which this code leaves alone: on the phone 26569 clean packets arrived with both at 0 (c14). */
#define PDX_RX_LANES            0xffu
#define PDX_RX_ERRORS           0x019f8000u     /* lane FIFO overflows, CRC, ECC, stream underflow, unbounded frame */

static inline int pdx_rx_on(PdxCamHw *h) {
    h->st.rx_on = 1u;
    int rc = pdx_hw_wr(h, PDX_CSID(0x200u), 0x00432103u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x204u), 0x41u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0xa0u), 0x1fffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0xa4u), 0xffffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x14u), 1u);
    if (rc == 0 && pdx_hw_rd(h, PDX_CSID(0x200u)) != 0x00432103u) rc = -PDX_CAM_EIO;
    return rc;
}

static inline int pdx_wm_on(PdxCamHw *h) {
    static const PdxCamRcg set[] = {
        { 0x1218u, 0xffffffffu }, { 0x1220u, 0xffffffffu }, { 0x1230u, 1u },
        { 0x1404u, PDX_CAM_IOVA >> 8 }, { 0x1470u, PDX_CAM_IOVA & 0xffu }, { 0x1408u, PDX_CAM_FRAME_BYTES >> 8 },
        { 0x140cu, (PDX_CAM_FRAME_LINES << 16) | (PDX_CAM_FRAME_STRIDE / 16u) }, { 0x1410u, 0u }, { 0x1414u, PDX_CAM_FRAME_STRIDE },
        { 0x1418u, 0u }, { 0x1460u, 1u }, { 0x1464u, 0xffffffffu }, { 0x1484u, 0xb00u },
    };
    int rc = 0;
    for (unsigned i = 0u; rc == 0 && i < sizeof(set) / sizeof(set[0]); ++i) rc = pdx_hw_wr(h, PDX_CSID(set[i].rcg), set[i].cfg);
    PDX_HW_LOG(h, "wm0 rc=%d addr=%x+%x size=%x stride=%x incr=%x\n", rc, pdx_hw_rd(h, PDX_CSID(0x1404u)), pdx_hw_rd(h, PDX_CSID(0x1470u)),
               pdx_hw_rd(h, PDX_CSID(0x140cu)), pdx_hw_rd(h, PDX_CSID(0x1414u)), pdx_hw_rd(h, PDX_CSID(0x1408u)));
    /* the address and the length limit have to be what was written before the master may run */
    if (rc == 0 && (pdx_hw_rd(h, PDX_CSID(0x1404u)) != (PDX_CAM_IOVA >> 8) || pdx_hw_rd(h, PDX_CSID(0x140cu)) != 0x05e8009eu ||
                    pdx_hw_rd(h, PDX_CSID(0x1414u)) != PDX_CAM_FRAME_STRIDE)) rc = -PDX_CAM_EIO;
    if (rc == 0) { h->st.wm_on = 1u; rc = pdx_hw_wr(h, PDX_CSID(0x1400u), 1u); }    /* line mode */
    return rc;
}

static inline int pdx_rdi_on(PdxCamHw *h) {
    const uint32_t cfg1 = pdx_hw_rd(h, PDX_CSID(0x510u));
    h->st.rdi_on = 1u;
    int rc = pdx_hw_wr(h, PDX_CSID(0x500u), 0x002bf240u);                   /* data type 0x2b, channel 0, no decoding */
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x510u), cfg1 & ~0x99e0u);      /* no crop, drop, packing, plain or alignment change */
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x514u), 9u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0xf0u), 0xffffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0xf4u), 0xffffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x90u), 0xffffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x94u), 0xffffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x14u), 1u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x504u), pdx_hw_rd(h, PDX_CSID(0x504u)) | 1u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x500u), 0x802bf240u);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x18u), 0x00100010u);           /* take the RDI0 and write-master settings over */
    PDX_HW_LOG(h, "rdi0 rc=%d cfg0=%x cfg1=%x->%x ctrl=%x\n", rc, pdx_hw_rd(h, PDX_CSID(0x500u)), cfg1, pdx_hw_rd(h, PDX_CSID(0x510u)),
               pdx_hw_rd(h, PDX_CSID(0x504u)));
    return rc;
}

/* ---------------------------------------------------------------- sensor registers */
/* Exactly the vendor's register/value pairs for this mode, stream on/off, and the test pattern switch. */
static inline int pdx_cam_check_sensor_write(uint8_t slave, uint16_t reg, uint8_t val) {
    static const struct { const PdxCamRegVal *t; size_t n; } ok[] = {
        { kPdxImx663GlobalInit, PDX_IMX663_GLOBAL_INIT_COUNT }, { kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT },
        { kPdxImx663StreamOn, PDX_IMX663_STREAM_ON_COUNT }, { kPdxImx663StreamOff, PDX_IMX663_STREAM_OFF_COUNT },
        { kPdxImx663TpgEnable, 1u }, { kPdxImx663TpgDisable, 1u },
    };
    if (slave != PDX_IMX663_I2C_ADDR_7BIT) return -PDX_CAM_EPERM;
    for (size_t i = 0u; i < sizeof(ok) / sizeof(ok[0]); ++i) for (size_t k = 0u; k < ok[i].n; ++k)
        if (ok[i].t[k].reg == reg && ok[i].t[k].val == val) return 0;
    switch (reg) {      /* c16, exposure: pdx_sensor_exposure also checks the 16-bit values */
    case 0x0104u: return val <= 1u ? 0 : -PDX_CAM_EPERM;                                    /* group hold */
    case PDX_IMX663_REG_CIT_HI: return val <= 0x0du ? 0 : -PDX_CAM_EPERM;
    case PDX_IMX663_REG_ANA_GAIN_HI: return val <= 0x03u ? 0 : -PDX_CAM_EPERM;
    case PDX_IMX663_REG_DIG_GAIN_HI: return val >= 1u && val <= 4u ? 0 : -PDX_CAM_EPERM;
    case PDX_IMX663_REG_CIT_LO: case PDX_IMX663_REG_ANA_GAIN_LO: case PDX_IMX663_REG_DIG_GAIN_LO: return 0;
    default: return -PDX_CAM_EPERM;
    }
}
static inline int pdx_sensor_table(PdxCamHw *h, const PdxCamRegVal *t, size_t n) {
    const PdxCamModuleDesc *m = pdx_cam_get_module_desc(PDX_CAM_MOD_IMX663_FRONT);
    if (!h->cci_open || h->chip_id != m->chip_id_expected) return -PDX_CAM_EAGAIN;      /* never to an unidentified device */
    for (size_t i = 0u; i < n; ++i) {
        int rc = pdx_cam_check_sensor_write(m->i2c_addr_7bit, t[i].reg, t[i].val);
        if (rc != 0) { h->blocked++; return rc; }
        rc = pdx_cci_write8(&h->cci, m->cci_master, m->i2c_addr_7bit, t[i].reg, t[i].val);
        if (rc != 0) { PDX_HW_LOG(h, "sensor wr %04x rc=%d st0=%x\n", t[i].reg, rc, h->cci.last_status); return rc; }
    }
    return 0;
}
static inline int pdx_sensor_rd16(PdxCamHw *h, uint16_t reg, uint16_t *v) {
    const PdxCamModuleDesc *m = pdx_cam_get_module_desc(PDX_CAM_MOD_IMX663_FRONT);
    return pdx_cci_read_reg16_u16_be(&h->cci, m->cci_master, m->i2c_addr_7bit, reg, v);
}
static inline int pdx_sensor_setup(PdxCamHw *h, int bars) {
    uint16_t fmt = 0u, width = 0u, lines = 0u, pattern = 0u;
    int rc = pdx_sensor_table(h, kPdxImx663StreamOff, PDX_IMX663_STREAM_OFF_COUNT);
    if (rc == 0) rc = pdx_sensor_table(h, kPdxImx663GlobalInit, PDX_IMX663_GLOBAL_INIT_COUNT);
    if (rc == 0) rc = pdx_sensor_table(h, kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT);
    if (rc == 0) rc = pdx_sensor_table(h, bars ? kPdxImx663TpgEnable : kPdxImx663TpgDisable, 1u);
    if (rc == 0) rc = pdx_sensor_rd16(h, 0x0112u, &fmt);
    if (rc == 0) rc = pdx_sensor_rd16(h, 0x034cu, &width);
    if (rc == 0) rc = pdx_sensor_rd16(h, 0x034eu, &lines);
    if (rc == 0) rc = pdx_sensor_rd16(h, 0x0600u, &pattern);
    PDX_HW_LOG(h, "sensor setup rc=%d writes=%u fmt=%04x %ux%u pattern=%04x\n", rc, h->cci.tx_count, fmt, width, lines, pattern);
    if (rc == 0 && (fmt != 0x0a0au || width != PDX_CAM_FRAME_WIDTH || lines != PDX_CAM_FRAME_LINES)) rc = -PDX_CAM_EIO;
    return rc;
}
static inline int pdx_sensor_stream(PdxCamHw *h, int on) {
    uint16_t mode = 0u, count = 0u;
    if (!on && !h->st.sensor_on) return 0;
    if (on) h->st.sensor_on = 1u;
    int rc = pdx_sensor_table(h, on ? kPdxImx663StreamOn : kPdxImx663StreamOff, 2u);
    if (rc == 0 && on) {
        (void)pdx_sensor_rd16(h, 0x0100u, &mode);
        (void)pdx_sensor_rd16(h, 0x0005u, &count);
        PDX_HW_LOG(h, "stream on mode=%04x count=%04x\n", mode, count);
    }
    return rc;
}

/* ---------------------------------------------------------------- teardown */
/* Reverse order. Returns the first error; -EBUSY with st.stuck set when the interconnect would not go idle, and then nothing below it is
 * touched. Every flag is only cleared once its step has worked, so all_off tells the truth and the function can be called again. */
static inline int pdx_cam_stream_down(PdxCamHw *h) {
    PdxCamStream *s = &h->st;
    int first = 0;
    const uint32_t capture = s->rdi_on | s->wm_on;
    s->stepping = 0u;                               /* an abandoned walk is taken down like any other mapping */
    if (s->rdi_on) pdx_st_keep(&first, pdx_hw_wr(h, PDX_CSID(0x504u), pdx_hw_rd(h, PDX_CSID(0x504u)) & ~3u));     /* halt at the frame boundary */
    if (s->sensor_on) {
        const int rc = pdx_sensor_stream(h, 0);
        pdx_st_keep(&first, rc);
        pdx_hw_delay(h, 70000u);                    /* two frame times: a frame that had started ends */
        s->sensor_on = 0u;                          /* a failed write is reported; the sensor's reset line and rails follow */
    }
    if (s->wm_on) {
        PDX_HW_LOG(h, "wm0 end addr_st=%x/%x/%x/%x dbg=%x/%x viol=%x/%x/%x\n", pdx_hw_rd(h, PDX_CSID(0x1474u)), pdx_hw_rd(h, PDX_CSID(0x1478u)),
                   pdx_hw_rd(h, PDX_CSID(0x147cu)), pdx_hw_rd(h, PDX_CSID(0x1480u)), pdx_hw_rd(h, PDX_CSID(0x1488u)), pdx_hw_rd(h, PDX_CSID(0x148cu)),
                   pdx_hw_rd(h, PDX_CSID(0x1264u)), pdx_hw_rd(h, PDX_CSID(0x1268u)), pdx_hw_rd(h, PDX_CSID(0x1270u)));
        pdx_st_keep(&first, pdx_hw_wr(h, PDX_CSID(0x1400u), 0u));
    }
    if (pdx_noc_off(h) != 0) {
        s->stuck = 1u;
        PDX_HW_LOG(h, "STUCK: interconnect not idle, everything left on and mapped\n");
        return -PDX_CAM_EBUSY;
    }
    s->stuck = 0u;
    s->wm_on = 0u;
    if (s->rdi_on) {
        int rc = pdx_hw_wr(h, PDX_CSID(0x500u), 0u);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0xf0u), 0u);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x90u), 0u);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x1218u), 0u);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->rdi_on = 0u;
    }
    if (s->rx_on) {
        int rc = pdx_hw_wr(h, PDX_CSID(0xa0u), 0u);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x204u), 0u);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x200u), 0u);
        pdx_st_keep(&first, rc);
        if (rc == 0) s->rx_on = 0u;
    }
    pdx_st_keep(&first, pdx_phy_off(h));
    if (capture) pdx_st_keep(&first, pdx_csid_reset(h));
    if (s->attached) {
        s->fsr = pdx_smmu_fault(h, "at the end");
        const int rc = pdx_smmu_detach(h);
        PDX_HW_LOG(h, "smmu detach rc=%d\n", rc);
        pdx_st_keep(&first, rc);
        pdx_st_keep(&first, pdx_smmu_healthy(h));
        if (s->streams_on) return first;            /* the stream entry could not be cleared: keep its clocks and power */
    }
    pdx_st_keep(&first, pdx_ife_off(h));
    return first;
}

/* Everything down, whatever the level had reached. */
static inline int pdx_cam_stream_finish(PdxCamHw *h) {
    const PdxCamPowerOps p = pdx_hw_power_ops(h);
    const int down = pdx_cam_stream_down(h);
    pdx_hw_note(h, down);
    if (h->st.stuck || h->st.streams_on) return down;
    if (h->cci_open) { pdx_cci_shutdown(&h->cci); h->cci_open = 0u; }
    (void)pdx_cam_power_off(&h->power, &p, PDX_CAM_MOD_IMX663_FRONT);
    pdx_hw_note(h, pdx_cam_power_vreg_release(&h->power, &p, PDX_CAM_VREG_TITAN_TOP_GDSC));     /* the clock-only level's own reference */
    pdx_hw_note(h, pdx_hw_pins_restore(h));
    return down;
}

/* ---------------------------------------------------------------- the frame buffer */
static inline uint32_t pdx_raw10(const uint8_t *row, uint32_t x) {
    const uint8_t *g = row + (x / 4u) * 5u;
    return ((uint32_t)g[x & 3u] << 2) | ((g[4] >> (2u * (x & 3u))) & 3u);
}
static inline int pdx_all_canary(const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0u; i < n; ++i) if (p[i] != PDX_CAM_CANARY) return 0;
    return 1;
}
static inline int pdx_frame_buffer(PdxCamHw *h, uint8_t **frame) {
    uint32_t length = 0u;
    *frame = NULL;
    const int rc = h->ops.mem(h->ops.ctx, PDX_CAM_MEM_FRAME, frame, &length);
    return rc ? rc : (*frame && length >= PDX_CAM_BUF_BYTES) ? 0 : -PDX_CAM_ENOMEM;
}
static inline int pdx_frame_arm(PdxCamHw *h) {
    uint8_t *f;
    const int rc = pdx_frame_buffer(h, &f);
    if (rc != 0) return rc;
    memset(f, PDX_CAM_CANARY, PDX_CAM_BUF_BYTES);
    h->ops.mem_sync(h->ops.ctx, PDX_CAM_MEM_FRAME, 0u, PDX_CAM_BUF_BYTES);
    return 0;
}
/* The last line's last pixels have reached memory. */
static inline int pdx_frame_tail_written(PdxCamHw *h, const uint8_t *f) {
    const uint32_t at = PDX_CAM_FRAME_BYTES - PDX_CAM_FRAME_STRIDE + PDX_CAM_FRAME_PIXBYTES - 32u;
    h->ops.mem_sync(h->ops.ctx, PDX_CAM_MEM_FRAME, at & ~63u, 128u);
    return !pdx_all_canary(f + at, 32u);
}
static inline int pdx_frame_check(PdxCamHw *h) {
    uint8_t *f;
    int rc = pdx_frame_buffer(h, &f);
    if (rc != 0) return rc;
    h->ops.mem_sync(h->ops.ctx, PDX_CAM_MEM_FRAME, 0u, PDX_CAM_BUF_BYTES);
    h->st.guard_ok = 1u;
    for (uint32_t n = 0u; n < PDX_CAM_SLOTS; ++n)
        if (!pdx_all_canary(f + n * PDX_CAM_SLOT_BYTES + PDX_CAM_FRAME_BYTES, PDX_CAM_SLOT_BYTES - PDX_CAM_FRAME_BYTES)) h->st.guard_ok = 0u;
    f += h->st.show * PDX_CAM_SLOT_BYTES;
    uint32_t rows = 0u, low = 1023u, high = 0u, hash = 2166136261u;
    for (uint32_t y = 0u; y < PDX_CAM_FRAME_LINES; ++y) {
        const uint8_t *row = f + y * PDX_CAM_FRAME_STRIDE;
        if (!pdx_all_canary(row, 32u) && !pdx_all_canary(row + PDX_CAM_FRAME_PIXBYTES - 32u, 32u)) ++rows;
        for (uint32_t x = 0u; x < PDX_CAM_FRAME_WIDTH; x += 63u) {
            const uint32_t v = pdx_raw10(row, x);
            if (v < low) low = v;
            if (v > high) high = v;
            hash = (hash ^ v) * 16777619u;
        }
    }
    h->st.rows_ok = rows;
    PDX_HW_LOG(h, "frame rows=%u/%u guard=%u min=%u max=%u hash=%08x\n", rows, PDX_CAM_FRAME_LINES, h->st.guard_ok, low, high, hash);
    for (uint32_t k = 0u; k < 4u; ++k) {            /* two lines each at a quarter and three quarters: bars repeat down the frame */
        const uint8_t *row = f + (k < 2u ? 378u + k : 1132u + k) * PDX_CAM_FRAME_STRIDE;
        for (uint32_t x = 0u; x < 8u; ++x) PDX_HW_LOG(h, "%u%s", pdx_raw10(row, 126u + 252u * x), x == 7u ? "\n" : " ");
    }
    if (!h->st.guard_ok) return -PDX_CAM_EIO;
    return rows == PDX_CAM_FRAME_LINES ? 0 : -PDX_CAM_EIO;
}

/* ---------------------------------------------------------------- the levels */
static inline int pdx_watch_packets(PdxCamHw *h) {
    pdx_hw_delay(h, 100000u);                       /* start-up, looked at but not judged */
    const uint32_t early = pdx_hw_rd(h, PDX_CSID(0x9cu)), before = pdx_hw_rd(h, PDX_CSID(0x240u));
    int rc = pdx_hw_wr(h, PDX_CSID(0xa4u), 0xffffffffu);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x14u), 1u);
    pdx_hw_delay(h, 200000u);                       /* about six frames */
    h->st.rx_status = pdx_hw_rd(h, PDX_CSID(0x9cu));
    const uint32_t packets = pdx_hw_rd(h, PDX_CSID(0x240u)), ecc = pdx_hw_rd(h, PDX_CSID(0x244u)), crc = pdx_hw_rd(h, PDX_CSID(0x248u));
    PDX_HW_LOG(h, "rx early=%x now=%x packets=%u->%u ecc=%u crc=%u phy", early, h->st.rx_status, before, packets, ecc, crc);
    for (uint32_t i = 0u; i < 11u; ++i) PDX_HW_LOG(h, " %x", pdx_hw_rd(h, PDX_PHY3(0x340u + 4u * i)));
    PDX_HW_LOG(h, "\n");
    if (rc != 0) return rc;
    if ((h->st.rx_status & PDX_RX_LANES) != PDX_RX_LANES || packets == before) return -PDX_CAM_ENODEV;
    return ((h->st.rx_status & PDX_RX_ERRORS) || ecc || crc) ? -PDX_CAM_EIO : 0;
}

/* After a failed capture: RDI0 and write master 0, only registers the vendor's tables name (cam_ife_csid_lite_780_rdi_0_reg_info). */
static inline void pdx_frame_report(PdxCamHw *h) {
    PDX_HW_LOG(h, "packets=%u ecc=%u crc=%u top=%x\nrdi0", pdx_hw_rd(h, PDX_CSID(0x240u)), pdx_hw_rd(h, PDX_CSID(0x244u)), pdx_hw_rd(h, PDX_CSID(0x248u)),
               pdx_hw_rd(h, PDX_CSID(0x7cu)));
    for (uint32_t off = 0x500u; off <= 0x5f0u; off += 4u) {
        if (off == 0x56cu || off == 0x5b4u || off == 0x5b8u) continue;
        const uint32_t v = pdx_hw_rd(h, PDX_CSID(off));
        if (v) PDX_HW_LOG(h, " %x=%x", off, v);
    }
    PDX_HW_LOG(h, "\nwm0");
    for (uint32_t off = 0x1400u; off <= 0x1418u; off += 4u) PDX_HW_LOG(h, " %x=%x", off, pdx_hw_rd(h, PDX_CSID(off)));
    PDX_HW_LOG(h, "\n");
}

static inline int pdx_wait_frame(PdxCamHw *h) {
    uint8_t *f;
    int rc = pdx_frame_buffer(h, &f), done = 0;
    uint32_t ms = 0u, fsr = 0u;
    for (; rc == 0 && !done && fsr == 0u && ms < 1000u; ++ms) {
        h->st.buf_done |= pdx_hw_rd(h, PDX_CSID(0x8cu));
        h->st.bus_status |= pdx_hw_rd(h, PDX_CSID(0x1228u));
        if (h->st.buf_done || h->st.bus_status || ms % 16u == 15u) done = pdx_frame_tail_written(h, f);
        fsr = pdx_smmu_rd(h, pdx_smmu_cb(h, h->st.bank) + 0x58u) & PDX_SMMU_FSR_FAULTS;
        if (!done) pdx_hw_delay(h, 1000u);
    }
    /* Stop before the second frame gets far; the halt acts at the frame boundary. */
    pdx_st_keep(&rc, pdx_hw_wr(h, PDX_CSID(0x504u), pdx_hw_rd(h, PDX_CSID(0x504u)) & ~3u));
    h->st.rx_status = pdx_hw_rd(h, PDX_CSID(0x9cu));
    h->st.rdi_status = pdx_hw_rd(h, PDX_CSID(0xecu));
    PDX_HW_LOG(h, "frame wait=%u done=%d csid_done=%x bus=%x rx=%x rdi=%x fsr=%x\n", ms, done, h->st.buf_done, h->st.bus_status, h->st.rx_status,
               h->st.rdi_status, fsr);
    if (fsr) { (void)pdx_smmu_fault(h, "while writing"); pdx_st_keep(&rc, -PDX_CAM_EIO); }
    if (!done) pdx_st_keep(&rc, (h->st.rx_status & PDX_RX_LANES) == PDX_RX_LANES ? -PDX_CAM_ETIMEDOUT : -PDX_CAM_ENODEV);
    if (h->st.rx_status & PDX_RX_ERRORS) pdx_st_keep(&rc, -PDX_CAM_EIO);
    if (rc != 0) pdx_frame_report(h);
    return rc;
}

/* ---------------------------------------------------------------- c16: continuous capture and exposure */
/* Exposure as the vendor's CameraSensorSonyIMX663::onSetExposureSetting writes it: group hold on, integration time and analogue gain, frame
 * length, digital gain, group hold off. The hold makes the sensor take all of it over at one frame boundary. */
#define PDX_AE_BLACK            64u         /* the level seen with nothing on the sensor (c15: minimum 62) */
#define PDX_AE_TARGET           160u        /* wanted mean above black, of 959: a choice, not a hardware value */
#define PDX_AE_MAX_LINES        (PDX_IMX663_MODE4_FLL - PDX_IMX663_CIT_MARGIN_LINES)
#define PDX_AE_MAX_ANA_Q8       4096u       /* code 960 */
#define PDX_AE_MAX_DIG_Q8       1024u
#define PDX_AE_SETTLE           4u          /* frames left alone after a change, longer than any sensor pipeline delay expected */
enum { PDX_AE_SEARCHING = 0, PDX_AE_OK, PDX_AE_AT_LIMIT };
typedef struct PdxCamAe { uint32_t lines, ana_q8, dig_q8, state; } PdxCamAe;

static inline uint32_t pdx_ae_total(const PdxCamAe *a) { return (uint32_t)((uint64_t)a->lines * a->ana_q8 * a->dig_q8 / 256u); }
/* mean above black and clipped pixels per thousand of one frame. Returns 1 when the exposure has to be written. Longest time first, then
 * analogue, then digital gain. */
static inline int pdx_ae_next(PdxCamAe *a, uint32_t mean, uint32_t clipped) {
    const PdxCamAe old = *a;
    uint32_t ratio = PDX_AE_TARGET * 256u / (mean ? mean : 1u);
    if (ratio > 1024u) ratio = 1024u;
    if (ratio < 64u) ratio = 64u;
    if (clipped > 50u && ratio > 205u) ratio = 205u;            /* bright areas win over the mean ... */
    else if (clipped > 20u && ratio > 256u) ratio = 256u;       /* ... and are not pushed back into clipping */
    a->state = PDX_AE_OK;
    if (ratio >= 230u && ratio <= 282u) return 0;
    const uint64_t most = (uint64_t)PDX_AE_MAX_LINES * PDX_AE_MAX_ANA_Q8 * PDX_AE_MAX_DIG_Q8 / 256u, least = PDX_IMX663_CIT_MIN_LINES * 256u;
    uint64_t want = (uint64_t)pdx_ae_total(a) * ratio / 256u;
    if (want > most) want = most;
    if (want < least) want = least;
    uint32_t lines = (uint32_t)(want / 256u);
    if (lines > PDX_AE_MAX_LINES) lines = PDX_AE_MAX_LINES;
    uint32_t ana = (uint32_t)(want / lines);
    if (ana > PDX_AE_MAX_ANA_Q8) ana = PDX_AE_MAX_ANA_Q8;
    if (ana < 256u) ana = 256u;
    ana = 262144u / (262144u / ana);                            /* what the gain code can express */
    uint32_t dig = (uint32_t)(want * 256u / ((uint64_t)lines * ana));
    if (dig < 256u) dig = 256u;
    if (dig > PDX_AE_MAX_DIG_Q8) dig = PDX_AE_MAX_DIG_Q8;
    a->lines = lines; a->ana_q8 = ana; a->dig_q8 = dig;
    if (lines == old.lines && ana == old.ana_q8 && dig == old.dig_q8) { a->state = PDX_AE_AT_LIMIT; return 0; }
    a->state = PDX_AE_SEARCHING;
    return 1;
}

static inline int pdx_sensor_exposure(PdxCamHw *h, const PdxCamAe *a) {
    static const PdxCamRegVal hold[1] = { { 0x0104u, 1u } }, release[1] = { { 0x0104u, 0u } };
    static const PdxCamRegVal frame_length[2] = { { PDX_IMX663_REG_FLL_HI, PDX_IMX663_MODE4_FLL >> 8 }, { PDX_IMX663_REG_FLL_LO, PDX_IMX663_MODE4_FLL & 0xffu } };
    PdxCamRegVal r[6];
    if (pdx_imx663_encode_exposure(a->lines, PDX_IMX663_MODE4_FLL, a->ana_q8, a->dig_q8, r) != 6u) return -PDX_CAM_EINVAL;
    const uint32_t lines = ((uint32_t)r[0].val << 8) | r[1].val, code = ((uint32_t)r[2].val << 8) | r[3].val, dig = ((uint32_t)r[4].val << 8) | r[5].val;
    if (lines != a->lines || lines > PDX_AE_MAX_LINES || code > PDX_IMX663_ANA_GAIN_CODE_MAX || dig != a->dig_q8 || dig > PDX_AE_MAX_DIG_Q8) return -PDX_CAM_EINVAL;
    int rc = pdx_sensor_table(h, hold, 1u);
    if (rc == 0) rc = pdx_sensor_table(h, r, 4u);
    if (rc == 0) rc = pdx_sensor_table(h, frame_length, 2u);
    if (rc == 0) rc = pdx_sensor_table(h, r + 4, 2u);
    const int end = pdx_sensor_table(h, release, 1u);           /* also after a failure */
    return rc ? rc : end;
}

/* Both ends of every line are marked before a slot goes to the hardware again; a finished frame has overwritten all of them. */
#include "PdxCamQuad.h"
static inline void pdx_slot_sync_ends(PdxCamHw *h, uint32_t slot) {
    const uint32_t base = slot * pdxActive(h).slot;
    h->ops.mem_sync(h->ops.ctx, PDX_CAM_MEM_FRAME, base, 32u);
    for (uint32_t y = 0u; y < pdxActive(h).height; ++y)         /* the end of this line and the start of the next */
        h->ops.mem_sync(h->ops.ctx, PDX_CAM_MEM_FRAME, base + y * pdxActive(h).stride + pdxActive(h).width*5u/4u - 32u, 80u);
}
static inline void pdx_slot_mark(PdxCamHw *h, uint8_t *f, uint32_t slot) {
    for (uint32_t y = 0u; y < pdxActive(h).height; ++y) {
        uint8_t *row = f + slot * pdxActive(h).slot + y * pdxActive(h).stride;
        memset(row, PDX_CAM_CANARY, 32u);
        memset(row + pdxActive(h).width*5u/4u - 32u, PDX_CAM_CANARY, 32u);
    }
    pdx_slot_sync_ends(h, slot);
}
static inline uint32_t pdx_slot_rows(PdxCamHw *h, const uint8_t *f, uint32_t slot) {
    uint32_t rows = 0u;
    pdx_slot_sync_ends(h, slot);
    for (uint32_t y = 0u; y < pdxActive(h).height; ++y) {
        const uint8_t *row = f + slot * pdxActive(h).slot + y * pdxActive(h).stride;
        if (!pdx_all_canary(row, 32u) && !pdx_all_canary(row + pdxActive(h).width*5u/4u - 32u, 32u)) ++rows;
    }
    return rows;
}
/* Every 24th pair of lines, four pixels out of 64: all four colours equally often. */
static inline void pdx_slot_light(PdxCamHw *h, const uint8_t *f, uint32_t slot, uint32_t *mean, uint32_t *clipped) {
    uint32_t sum = 0u, high = 0u, near = 0u, n = 0u;
    for (uint32_t y = 0u; y < pdxActive(h).height; y += (y & 1u) ? 23u : 1u) {
        const uint32_t at = slot * pdxActive(h).slot + y * pdxActive(h).stride;
        h->ops.mem_sync(h->ops.ctx, PDX_CAM_MEM_FRAME, at, pdxActive(h).width*5u/4u);
        for (uint32_t x = 0u; x < pdxActive(h).width; x += (x & 3u) == 3u ? 61u : 1u, ++n) {
            const uint32_t v = pdx_raw10(f + at, x);
            sum += v;
            high += v >= 1000u;
            near += v >= 800u;
        }
    }
    if (h->quad) h->quad->near = near * 1000u / n;
    *mean = sum / n > PDX_AE_BLACK ? sum / n - PDX_AE_BLACK : 0u;
    *clipped = high * 1000u / n;
}

static inline int pdx_slot_commit(PdxCamHw *h, uint32_t slot) {
    int rc = pdx_hw_wr(h, PDX_CSID(0x1404u), (PDX_CAM_IOVA + slot*pdxActive(h).slot) >> 8);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x1470u), (PDX_CAM_IOVA + slot*pdxActive(h).slot) & 0xffu);
    if (rc == 0 && pdx_hw_rd(h, PDX_CSID(0x1404u)) != (PDX_CAM_IOVA + slot*pdxActive(h).slot) >> 8) rc = -PDX_CAM_EIO;      /* never commit an address that did not stick */
    return rc ? rc : pdx_hw_wr(h, PDX_CSID(0x18u), 0x00100010u);
}

#define PDX_RDI_RUP_DONE        (1u << 23)
#define PDX_RDI_ERRORS          0x0c086000u     /* pixel count, line count, overflow, height and width violation */
#define PDX_STREAM_DEFAULT      120u
#define PDX_STREAM_MIN          8u
#define PDX_STREAM_MAX          600u
#define PDX_LIVE_METER          3u
#define PDX_LIVE_USABLE_US      2000000u        /* frames that end but are all too late to keep are no stream either */

/* The hardware takes a committed address over at the next start of frame and says so with RUP_DONE; only then is another one written, as the
 * vendor's request state machine does. The finished slot is the one register 0x1474 names (the vendor's "last consumed address"); the marks
 * in memory have to agree. A finished frame is safe to keep if the hardware has already left its slot, or if the next address had been
 * committed before the frame ended. Otherwise the same slot is written again and the frame counts as late. */
static inline int pdx_stream_frames(PdxCamHw *h) {
    PdxCamStream *s = &h->st;
    const uint32_t want = h->want_frames ? h->want_frames : PDX_STREAM_DEFAULT;
    const uint32_t none = PDX_CAM_SLOTS;
    /* slot 0 was committed before the sensor started: nothing is being written yet */
    uint32_t active = none, next = 0u, last = none, too_late = 0u, ended = 0u, settle = 0u, events = 0u, fsr = 0u, rx = 0u;
    uint64_t first = 0u, previous = 0u;
    PdxCamAe ae = { PDX_AE_MAX_LINES, 256u, 256u, PDX_AE_SEARCHING };
    const PdxCamLiveOps *live = h->live;            /* c17: endless, the frames go to a consumer that may keep one buffer */
    uint32_t metered = 0u, mean_sum = 0u, clip_sum = 0u, notes = 0u;
    uint8_t *f;
    int rc = pdx_frame_buffer(h, &f);
    PdxCamDiag *dg = &h->diag;
    uint64_t looked = 0u, from = 0u;                /* from: before the reads of the look before this one */
    pdx_diag_start(dg);
    if (rc == 0 && !live && (want < PDX_STREAM_MIN || want > PDX_STREAM_MAX)) rc = -PDX_CAM_EINVAL;
    const uint64_t start = h->ops.now_us(h->ops.ctx);
    uint64_t limit = 2000000u + 50000u * (uint64_t)want, heard = start, usable = start;
    if (limit > 20000000u) limit = 20000000u;
    while (rc == 0 && (live ? !live->stop(live->ctx) : s->frames < want)) {
        const uint64_t begin = h->ops.now_us(h->ops.ctx);
        const uint32_t lanes = pdx_hw_rd(h, PDX_CSID(0x9cu)), path = pdx_hw_rd(h, PDX_CSID(0xecu)), done = pdx_hw_rd(h, PDX_CSID(0x8cu));
        const uint64_t now = h->ops.now_us(h->ops.ctx);
        rx |= lanes;
        s->rdi_status |= path;
        s->buf_done |= done;
        fsr = pdx_smmu_rd(h, pdx_smmu_cb(h, s->bank) + 0x58u) & PDX_SMMU_FSR_FAULTS;
        if (fsr || (h->quad ? (rearFrameStatus(lanes,path)==-PDX_CAM_EIO || pdx_smmu_healthy(h)) : ((lanes & PDX_RX_ERRORS) || (path & PDX_RDI_ERRORS)))) { rc = -PDX_CAM_EIO; break; }
        if ((path & PDX_RDI_RUP_DONE) || (done & 2u)) {
            /* exactly what was seen, all three together: a clear value left over from before must not take a new event away */
            rc = pdx_hw_wr(h, PDX_CSID(0xa4u), lanes);
            if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0xf4u), path);
            if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x94u), done);
            if (rc == 0) rc = pdx_hw_wr(h, PDX_CSID(0x14u), 1u);
            if (events++ < 8u) PDX_HW_LOG(h, "ev t=%u path=%x done=%x addr=%x/%x/%x/%x write=%u next=%u\n", (uint32_t)(now - start), path, done, pdx_hw_rd(h, PDX_CSID(0x1474u)),
                                          pdx_hw_rd(h, PDX_CSID(0x1478u)), pdx_hw_rd(h, PDX_CSID(0x147cu)), pdx_hw_rd(h, PDX_CSID(0x1480u)), active, next);
        }
        const int sawEnd = (done & 2u) != 0u, freed = (path & PDX_RDI_RUP_DONE) && next != none;
        uint32_t left = none;                       /* the slot the hardware has moved away from since the last look */
        if ((path & PDX_RDI_RUP_DONE) && next != none) { left = active; active = next; next = none; }
        if (rc == 0 && (done & 2u)) {
            const uint32_t at = pdx_hw_rd(h, PDX_CSID(0x1474u));
            uint32_t slot = 0u;
            while (slot < PDX_CAM_SLOTS && (PDX_CAM_IOVA + slot*pdxActive(h).slot) >> 8 != at) ++slot;
            if (slot == PDX_CAM_SLOTS || (slot != active && slot != left && slot != next)) { s->addr_miss++; if(h->quad){rc=-PDX_CAM_EIO;break;} slot = left != none ? left : active; }
            if (left != none && slot != left && !ended) s->skipped++;       /* its end was never seen */
            if (!first) first = now;
            else if (now - previous > s->gap_us) s->gap_us = (uint32_t)(now - previous);
            pdx_diag_end(dg, previous ? (uint32_t)(now - previous) : 0u, (uint32_t)(now - first));
            if (freed) PDX_DIAG_SET(dg->both, dg->both + 1u);
            previous = heard = now;
            const int keep = slot != none && slot != last && (slot == left || (slot == active && next != none && !too_late));
            too_late = 0u;
            ended = slot == active;
            if (!keep) {
                s->late++;
                if (slot == last) PDX_DIAG_SET(dg->late_same, dg->late_same + 1u);
                else if (next == none) PDX_DIAG_SET(dg->late_open, dg->late_open + 1u);
                else PDX_DIAG_SET(dg->late_race, dg->late_race + 1u);
            }
            else {
                uint32_t mean = 0u, clipped = 0u;
                s->rows_ok = pdx_slot_rows(h, f, slot);
                if (s->rows_ok != pdxActive(h).height) { PDX_HW_LOG(h, "\nframe %u slot %u rows=%u\n", s->frames, slot, s->rows_ok); rc = -PDX_CAM_EIO; break; }
                if (h->quad) {
                    const PdxGeometry g=h->quad->g;
                    unsigned off=slot*g.slot+g.bytes;
                    h->ops.mem_sync(h->ops.ctx,PDX_CAM_MEM_FRAME,off,g.slot-g.bytes);
                    if(!pdx_all_canary(f+off,g.slot-g.bytes)){rc=-PDX_CAM_EIO;break;}
                }
                s->show = last = slot;
                usable = now;
                pdx_slot_light(h, f, last, &mean, &clipped);
                s->ae_mean = mean;
                if (s->frames < (live ? 12u : 90u) || (!live && s->frames % 10u == 0u)) PDX_HW_LOG(h, "%u:%u ", s->frames, mean);
                s->frames++;
                if (live) live->ready(live->ctx, slot, now, mean);
                if (settle) --settle;
                /* Lamps on 50 Hz mains flicker with a period of three frames here; an endless stream measures over that. */
                else if (live && (mean_sum += mean, clip_sum += clipped, ++metered < PDX_LIVE_METER)) { }
                else if (h->quad) {
                    const uint64_t t_ = h->ops.now_us(h->ops.ctx);
                    int changed=pdxQuadAE(h->quad,mean_sum/metered,clip_sum/metered);
                    PDX_DIAG_MAX(dg->ae_max, h->ops.now_us(h->ops.ctx) - t_);
                    PDX_DIAG_SET(dg->lines, h->quad->current.lines); PDX_DIAG_SET(dg->fll, h->quad->current.fll); PDX_DIAG_SET(dg->gain, h->quad->current.x);
                    if(changed<0)rc=changed;
                    if(changed>0){s->ae_writes++;settle=PDX_AE_SETTLE;}
                    metered=mean_sum=clip_sum=0;
                }
                else if (pdx_ae_next(&ae, live ? mean_sum / metered : mean, live ? clip_sum / metered : clipped)) {
                    const uint64_t t_ = h->ops.now_us(h->ops.ctx);
                    rc = pdx_sensor_exposure(h, &ae);
                    PDX_DIAG_MAX(dg->ae_max, h->ops.now_us(h->ops.ctx) - t_);
                    PDX_DIAG_SET(dg->lines, ae.lines); PDX_DIAG_SET(dg->fll, PDX_IMX663_MODE4_FLL); PDX_DIAG_SET(dg->gain, ae.ana_q8);
                    s->ae_writes++;
                    settle = PDX_AE_SETTLE;
                    if (!live || notes++ < 24u) PDX_HW_LOG(h, "[lines=%u ana=%u dig=%u clip=%u rc=%d] ", ae.lines, ae.ana_q8, ae.dig_q8, clipped, rc);
                    metered = mean_sum = clip_sum = 0u;
                } else metered = mean_sum = clip_sum = 0u;
            }
        } else if (left != none) ended = 0u;
        if (rc == 0 && next == none) {
            uint32_t slot = 0u;
            if (live) {
                slot = live->pick(live->ctx, active);
                if (slot >= PDX_CAM_SLOTS || slot == active) { rc = -PDX_CAM_EBUSY; break; }    /* cannot happen with one consumer and one buffer */
                if (slot == last) last = none;      /* that frame was never taken; the next one in this buffer is a new one */
            } else while (slot == active || slot == last) ++slot;
            pdx_slot_mark(h, f, slot);
            rc = pdx_slot_commit(h, slot);
            next = slot;
            too_late = pdx_hw_rd(h, PDX_CSID(0x8cu)) & 2u;
            const uint64_t committed = h->ops.now_us(h->ops.ctx);
            if (freed) PDX_DIAG_MAX(dg->mark_max, committed - now);
            if (too_late && freed && pdx_commit_in_time(h->quad != NULL, from, committed)) { too_late = 0u; PDX_DIAG_SET(dg->saved, dg->saved + 1u); }
        }
        if (now - heard > 500000u || (live ? now - usable > PDX_LIVE_USABLE_US : now - start > limit)) pdx_st_keep(&rc, (rx & PDX_RX_LANES) == PDX_RX_LANES ? -PDX_CAM_ETIMEDOUT : -PDX_CAM_ENODEV);
        {
            const uint64_t end_ = h->ops.now_us(h->ops.ctx);
            if (sawEnd) { PDX_DIAG_MAX(dg->work_max, end_ - now); PDX_DIAG_SET(dg->work_sum, dg->work_sum + (uint32_t)(end_ - now)); }
            if (looked) PDX_DIAG_MAX(dg->look_max, now - looked);
            looked = now;
            from = begin;
            PDX_DIAG_SET(dg->looks, dg->looks + 1u);
            PDX_DIAG_SET(dg->frames, s->frames); PDX_DIAG_SET(dg->late, s->late); PDX_DIAG_SET(dg->skipped, s->skipped);
            PDX_DIAG_SET(dg->addr_miss, s->addr_miss); PDX_DIAG_SET(dg->gap_us, s->gap_us); PDX_DIAG_SET(dg->ae_writes, s->ae_writes);
        }
        if (rc == 0) pdx_hw_delay(h, 1000u);
    }
    pdx_st_keep(&rc, pdx_hw_wr(h, PDX_CSID(0x504u), pdx_hw_rd(h, PDX_CSID(0x504u)) & ~3u));     /* halt at the frame boundary */
    s->rx_status = rx;
    s->ae_state = ae.state;
    const uint32_t seen = s->frames + s->late + s->skipped, ecc = pdx_hw_rd(h, PDX_CSID(0x244u)), crc = pdx_hw_rd(h, PDX_CSID(0x248u));
    if (seen > 1u) s->period_us = (uint32_t)((previous - first) / (seen - 1u));
    PDX_HW_LOG(h, "\nstream rc=%d frames=%u/%u late=%u skipped=%u addr_miss=%u period=%u us gap=%u us rx=%x rdi=%x fsr=%x ecc=%u crc=%u\n", rc, s->frames, want, s->late,
               s->skipped, s->addr_miss, s->period_us, s->gap_us, rx, s->rdi_status, fsr, ecc, crc);
    PDX_HW_LOG(h, "exposure %s writes=%u lines=%u ana=%u/256 dig=%u/256 mean=%u target=%u\n", ae.state == PDX_AE_OK ? "settled" : ae.state == PDX_AE_AT_LIMIT ? "at limit" : "searching",
               s->ae_writes, ae.lines, ae.ana_q8, ae.dig_q8, s->ae_mean, PDX_AE_TARGET);
    if (fsr) (void)pdx_smmu_fault(h, "while streaming");
    if (ecc || crc) pdx_st_keep(&rc, -PDX_CAM_EIO);
    if (rc == 0 && !live && (s->late + s->skipped) * 10u > want) rc = -PDX_CAM_EIO;                       /* not a continuous stream */
    if (rc != 0) pdx_frame_report(h);
    return rc;
}

/* CSIPHY3 needs L1E (0.88 V) and L3E (1.2 V). The display keeps both on; this code only looks and never votes for either. */
static inline int pdx_phy_rails_on(PdxCamHw *h) {
    uint32_t mv[2] = { 0u, 0u }, on[2] = { 0u, 0u };
    const int a = h->ops.rail_state(h->ops.ctx, "ldoe1", &mv[0], &on[0]), b = h->ops.rail_state(h->ops.ctx, "ldoe3", &mv[1], &on[1]);
    PDX_HW_LOG(h, "phy rails l1e=%u/%u l3e=%u/%u\n", mv[0], on[0], mv[1], on[1]);
    if (a != 0 || b != 0) return a ? a : b;
    return (on[0] && on[1] && mv[0] >= 875u && mv[0] <= 925u && mv[1] == 1200u) ? 0 : -PDX_CAM_EAGAIN;
}

static inline int pdx_sensor_up(PdxCamHw *h, const PdxCamPowerOps *p) {
    const PdxCamModuleDesc *m = pdx_cam_get_module_desc(PDX_CAM_MOD_IMX663_FRONT);
    h->st.want24 = 1u;
    int rc = pdx_hw_set_gpio(h, m->reset_gpio, 0);
    if (rc == 0) rc = pdx_cam_power_on_steps(&h->power, p, m->id, PDX_CAM_MAX_POWER_STEPS);
    if (rc == 0) rc = pdx_hw_cci_open(h, m);
    if (rc == 0) {
        pdx_hw_delay(h, 10000u);
        rc = pdx_sensor_rd16(h, m->chip_id_reg, &h->chip_id);
        if (rc == 0 && h->chip_id != m->chip_id_expected) rc = -PDX_CAM_ENODEV;
    }
    PDX_HW_LOG(h, "sensor up rc=%d id=%04x at 24 MHz\n", rc, h->chip_id);
    return rc;
}

/* Up to the level, its check, and everything down again. Only called with everything off. */
static inline int pdx_cam_stream_go(PdxCamHw *h, int level) {
    const PdxCamPowerOps p = pdx_hw_power_ops(h);
    const uint32_t errors_before = h->power.undo_error_count;
    const int capture = level >= PDX_CAM_ST_FRAME;
    PdxCamStream *s = &h->st;
    int rc = 0;
    memset(s, 0, sizeof(*s));
    h->chip_id = 0u;
    h->cci_version = 0u;
    if (level >= PDX_CAM_ST_PHY) rc = pdx_phy_rails_on(h);
    if (rc == 0 && level == PDX_CAM_ST_IFRST) rc = pdx_cam_power_vreg_acquire(&h->power, &p, PDX_CAM_VREG_TITAN_TOP_GDSC, 1u);
    else if (rc == 0 && level != PDX_CAM_ST_SMAP) rc = pdx_sensor_up(h, &p);
    if (rc == 0 && level >= PDX_CAM_ST_IFRST) {
        rc = pdx_ife_on(h);
        if (rc == 0) rc = pdx_ife_identify(h);
        if (rc == 0) rc = pdx_csid_reset(h);
    }
    if (rc == 0 && capture) rc = pdx_frame_arm(h);
    if (rc == 0 && (capture || level == PDX_CAM_ST_SMAP)) rc = pdx_smmu_attach(h);
    if (rc == 0 && level == PDX_CAM_ST_SMAP) {
        pdx_hw_delay(h, 200000u);                   /* the display goes on scanning out meanwhile */
        rc = pdx_smmu_healthy(h);
        if (rc == 0 && pdx_smmu_fault(h, "while idle")) rc = -PDX_CAM_EIO;
    }
    if (rc == 0 && (capture || level == PDX_CAM_ST_IFRST)) rc = pdx_noc_on(h);
    if (rc == 0 && level >= PDX_CAM_ST_PHY) {
        rc = pdx_sensor_setup(h, level < PDX_CAM_ST_IMAGE);
        if (rc == 0) rc = pdx_rx_on(h);
        if (rc == 0 && capture) rc = pdx_wm_on(h);
        if (rc == 0 && capture) rc = pdx_rdi_on(h);
        if (rc == 0) rc = pdx_phy_on(h);
        if (rc == 0) rc = pdx_sensor_stream(h, 1);
        if (rc == 0) rc = level == PDX_CAM_ST_STREAM ? pdx_stream_frames(h) : capture ? pdx_wait_frame(h) : pdx_watch_packets(h);
    }
    (void)pdx_cam_stream_finish(h);
    if (rc == 0 && capture && !h->live && !s->stuck) {
        rc = pdx_frame_check(h);
        s->frame_valid = rc == 0;
    }
    const uint32_t errors = h->power.undo_error_count - errors_before;
    PDX_HW_LOG(h, "down errors=%u last=%d all_off=%d stuck=%u blocked=%u\n", errors, h->power.undo_last_error, pdx_cam_hw_all_off(h), s->stuck, h->blocked);
    if (rc == 0 && (errors != 0u || !pdx_cam_hw_all_off(h))) rc = -PDX_CAM_EIO;
    if (rc == 0 && !h->live) h->passed[PDX_CAM_MOD_IMX663_FRONT] |= PDX_CAM_PASS_ST(level);
    return rc;
}

static inline int pdx_cam_stream_run(PdxCamHw *h, int level) {
    const uint32_t front = PDX_CAM_MOD_IMX663_FRONT;
    if (level < 0 || level >= PDX_CAM_ST_COUNT) return -PDX_CAM_EINVAL;
    if ((h->passed[front] & PDX_CAM_NEED_ST(level)) != PDX_CAM_NEED_ST(level)) {
        PDX_HW_LOG(h, "refused: earlier level not passed (have %x need %x)\n", h->passed[front], PDX_CAM_NEED_ST(level));
        return -PDX_CAM_EAGAIN;
    }
    if (!pdx_cam_hw_all_off(h)) return -PDX_CAM_EBUSY;
    return pdx_cam_stream_go(h, level);
}

/* c17: the endless stream an app uses. The levels that change something were passed on this phone with the same writes (c12 to c16), and each
 * of their steps still checks its own result here, so they are not walked again after every boot; the three read-only ones (pin and rail
 * ownership, SMMU streams, the context bank) look at this boot's state and are. Runs until live->stop says so; nothing is left on after it. */
static inline int pdx_cam_live_run(PdxCamHw *h, const PdxCamLiveOps *live) {
    const uint32_t front = PDX_CAM_MOD_IMX663_FRONT;
    int rc = 0;
    if (!live || !live->stop || !live->ready || !live->pick) return -PDX_CAM_EINVAL;
    if (!pdx_cam_hw_all_off(h)) return -PDX_CAM_EBUSY;                      /* also when an earlier run is stuck: only OFF may touch that */
    if (!(h->passed[front] & PDX_CAM_HW_PASS_RO)) rc = pdx_cam_hw_ro(h);
    if (rc == 0 && !(h->passed[front] & PDX_CAM_PASS_SMRO)) rc = pdx_cam_stream_ro(h);
    if (rc == 0 && !(h->passed[front] & PDX_CAM_PASS_SMBANK)) rc = pdx_cam_stream_bank(h, -1);
    if (rc != 0 || live->stop(live->ctx)) return rc;
    h->live = live;
    rc = pdx_cam_stream_go(h, PDX_CAM_ST_STREAM);
    h->live = NULL;
    return rc;
}

/* Tries the teardown again after a run that could not finish it. */
static inline int pdx_cam_stream_off(PdxCamHw *h) {
    const int rc = pdx_cam_stream_finish(h);
    return rc ? rc : pdx_cam_hw_all_off(h) ? 0 : -PDX_CAM_EIO;
}

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_STREAM_CORE_H */
