/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* NM-CAM c10/c12: staged power-up of one camera sensor, just far enough to read its chip ID, then a full power-down.
 * The c12 levels that go on to capture one frame are in PdxCamStreamCore.h.
 *
 * Pure logic: every hardware access goes through PdxCamHwOps, so the whole flow (and every failure point) runs on the host against a
 * software model (tests/PdxCamHwTests.c). Every write is checked against the PdxCamBoard.h whitelists here, before the callback.
 * Everything changed is saved first and put back in reverse order; MMCX is only ever raised.
 *
 * Sources: this phone's camcc-kalama.ko, gcc-kalama.ko, gdsc-regulator.ko, pinctrl-kalama.ko, slg51000-regulator.ko, i2c-msm-geni.ko,
 * camera.ko and live.dts; the numbers and where they come from are listed in runs/nm-cam-c10/offline-check.md.
 */
#ifndef PDX_CAM_HW_CORE_H
#define PDX_CAM_HW_CORE_H

#include "PdxCamBoard.h"
#include "PdxCamPowerCore.h"
#include "PdxCamCciCore.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct PdxCamHwOps {
    void *ctx;
    int  (*rd)(void *ctx, uint64_t pa, uint32_t *value);
    int  (*wr)(void *ctx, uint64_t pa, uint32_t value);
    int  (*gcc_update)(void *ctx, uint32_t offset, uint32_t clear, uint32_t set);
    int  (*vrm_vote)(void *ctx, const char *name, uint32_t microvolts, int enable);
    int  (*arc_raise)(void *ctx, const char *name, uint32_t corner);
    int  (*bcm_vote)(void *ctx, const char *name, int enable);
    int  (*rpmh_peek)(void *ctx, const char *name, uint32_t offset, uint32_t *value);
    int  (*arc_voted)(void *ctx, const char *name, uint32_t *index);     /* this processor's acknowledged level, from the vote table */
    int  (*spmi_find)(void *ctx, uint32_t ppid, int *apid, int *owner);
    int  (*spmi_rd)(void *ctx, uint32_t ppid, uint8_t reg, uint8_t *value);
    int  (*spmi_wr)(void *ctx, uint32_t ppid, uint8_t reg, uint8_t value);
    int  (*i2c_open)(void *ctx);                     /* engine already clocked and timed */
    void (*i2c_close)(void *ctx);
    int  (*i2c_rd)(void *ctx, uint8_t slave, uint16_t reg, uint8_t *value);
    int  (*i2c_wr)(void *ctx, uint8_t slave, uint16_t reg, uint8_t value);
    void (*delay_us)(void *ctx, uint32_t us);
    /* NM-CAM c12 */
    int  (*rail_state)(void *ctx, const char *name, uint32_t *millivolts, uint32_t *enabled);   /* acknowledged vote, no hardware access */
    int  (*vote_room)(void *ctx, uint32_t *arcs_used, uint32_t *bcms_used);                     /* of 8 and 16 */
    int  (*cmd_db)(void *ctx, const char *name, uint32_t *address);
    int  (*smmu_rd)(void *ctx, uint32_t offset, uint32_t *value);
    int  (*smmu_wr)(void *ctx, uint32_t offset, uint32_t value);
    int  (*smmu_lock)(void *ctx, int take);                                                     /* the lock every SMMU user here shares */
    int  (*mem)(void *ctx, unsigned which, uint8_t **bytes, uint32_t *length);                  /* allocated once, kept until reboot */
    int  (*mem_pa)(void *ctx, unsigned which, uint32_t page, uint64_t *pa);
    void (*mem_sync)(void *ctx, unsigned which, uint32_t offset, uint32_t length);              /* clean and invalidate */
    void (*log)(void *ctx, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
    uint64_t (*now_us)(void *ctx);                   /* c16: a clock that never goes back */
    void (*step)(void *ctx, const char *name, uint32_t value);   /* c22, rear only, may be null: about to do this. A name starting with "." must not wait */
} PdxCamHwOps;

/* Clock and CCI are separate levels so that a bus hang can be told apart: CCI is the first access to a camera register block. */
enum { PDX_CAM_HW_LEVEL_POWER = 1, PDX_CAM_HW_LEVEL_CLOCK = 2, PDX_CAM_HW_LEVEL_CCI = 3, PDX_CAM_HW_LEVEL_ID = 4 };
enum { PDX_CAM_HW_PASS_RO = 1u, PDX_CAM_HW_PASS_RO_CAMCC = 2u, PDX_CAM_HW_PASS_POWER = 4u, PDX_CAM_HW_PASS_CLOCK = 8u, PDX_CAM_HW_PASS_CCI = 16u,
       PDX_CAM_HW_PASS_ID = 32u };

#define PDX_CAM_HW_MAX_PINS 8u
#define PDX_CAM_HW_CLOCKS 6u

typedef struct PdxCamHwPin { uint32_t gpio, ctl, io; } PdxCamHwPin;
typedef struct PdxCamHwPmic { uint8_t saved, was_on, r40, r41, r44, r45, r46; } PdxCamHwPmic;

/* What the c12 levels (PdxCamStreamCore.h) have changed and must put back, plus what they saw. */
typedef struct PdxCamStream {
    uint32_t want24;            /* MCLK3 from PLL2 at 24 MHz instead of the crystal */
    uint32_t pll_on;            /* bit 0 PLL0, bit 1 PLL2 */
    uint32_t rcg_moved, branch_on, hf_axi_on, sf_axi_on, icp_on, mm1_on, noc_on, phy_on, sensor_on, rx_on, rdi_on, wm_on;
    /* SMMU: what the scan picked, how far the attach got; stepping: the one-write-per-command walk is under way, step is its next operation */
    uint32_t slot, slot2, bank, pages, banks, groups, oas, attached, streams_on, stepping, step;
    uint32_t want_qos;      /* c20, rear only, 0 for the front camera: the vendor's smart priorities */
    uint64_t root;
    uint32_t stuck;             /* the write master could not be proven idle: everything stays up, no level runs until reboot */
    uint32_t frame_valid;
    /* results */
    uint32_t csid_version, bus_version, rx_status, rdi_status, buf_done, bus_status, fsr, far_lo, rows_ok, guard_ok;
    /* c16: show is the buffer slot holding the last good frame */
    uint32_t show, frames, late, skipped, addr_miss, period_us, gap_us, ae_writes, ae_state, ae_mean;
} PdxCamStream;

/* c30, diagnosis only: written by the frame loop alone, read without a lock by CAMHW LIVE (each word is whole, the set may be one frame apart).
 * Cleared when a frame loop starts and by nothing else, so it stays readable after the session. No decision of the loop depends on it. */
#define PDX_DIAG_BINS 8u
typedef struct PdxCamDiag {
    uint32_t run, frames, late, skipped, addr_miss, gap_us, ae_writes;
    uint32_t late_same;         /* the buffer shown last */
    uint32_t late_open;         /* the end of the frame was seen before another address had been committed */
    uint32_t late_race;         /* it ended while that address was being committed */
    uint32_t saved;             /* c31: ended while the next address was being committed, but that was in time: kept */
    uint32_t both;              /* start and end of one frame in the same look */
    uint32_t ends, span_us;     /* ends of frames seen, first to last */
    uint32_t work_max, work_sum;/* us from the look that saw an end to the end of that pass */
    uint32_t mark_max;          /* us from the look that freed a slot to the next address committed */
    uint32_t ae_max;            /* us of one exposure write */
    uint32_t look_max;          /* us between two looks at the status */
    uint32_t looks;
    uint32_t bin[PDX_DIAG_BINS];/* end to end: < 12, 20, 28, 32, 36, 48, 72 ms, more */
    uint32_t lines, fll, gain;  /* exposure now in the sensor, as the mode counts it */
} PdxCamDiag;
#define PDX_DIAG_SET(f, v) __atomic_store_n(&(f), (uint32_t)(v), __ATOMIC_RELAXED)
#define PDX_DIAG_MAX(f, v) do { const uint32_t pdxV_ = (uint32_t)(v); if (pdxV_ > (f)) PDX_DIAG_SET(f, pdxV_); } while (0)
static inline void pdx_diag_start(PdxCamDiag *d) {
    const uint32_t run = d->run + 1u;
    memset(d, 0, sizeof(*d));
    PDX_DIAG_SET(d->run, run);
}
/* c31. A rear frame is read out in 2 to 8 ms and the next one starts 30 ms or more after it did, so it often ends while the next address is being
 * prepared. That address is still in time if it was committed well before the next start. This frame started after the look before the one that
 * saw it start (from: a time taken before that look's reads); so the next one cannot start earlier than from + 30 ms.
 * Not for the front camera: 16.7 ms a frame, and most of that is read-out. */
#define PDX_COMMIT_SAFE_US 16000u
static inline int pdx_commit_in_time(int rear, uint64_t from, uint64_t committed) {
    return rear && from && committed >= from && committed - from < PDX_COMMIT_SAFE_US;
}
/* us 0: the first end */
static inline void pdx_diag_end(PdxCamDiag *d, uint32_t us, uint32_t span) {
    static const uint32_t most[PDX_DIAG_BINS - 1u] = { 12000u, 20000u, 28000u, 32000u, 36000u, 48000u, 72000u };
    PDX_DIAG_SET(d->ends, d->ends + 1u);
    PDX_DIAG_SET(d->span_us, span);
    if (!us) return;
    uint32_t n = 0u;
    while (n < PDX_DIAG_BINS - 1u && us >= most[n]) ++n;
    PDX_DIAG_SET(d->bin[n], d->bin[n] + 1u);
}

/* c17: who takes the frames of an endless stream. Called from the loop that also feeds the hardware, so none of these may wait. */
typedef struct PdxCamLiveOps {
    void *ctx;
    int  (*stop)(void *ctx);                                                    /* nonzero: end the stream now */
    void (*ready)(void *ctx, uint32_t slot, uint64_t us, uint32_t mean);        /* this buffer holds a complete frame, taken at that time */
    uint32_t (*pick)(void *ctx, uint32_t active);                               /* a buffer nobody is reading, other than the one being written */
    const uint32_t *ev;                                                         /* v36: the wish of PdxCamLiveAbi.h, 0 none */
} PdxCamLiveOps;

typedef struct PdxCamHw {
    PdxCamHwOps ops;
    struct PdxQuad *quad;
    unsigned main60;
    const PdxCamLiveOps *live;  /* set only while the endless stream runs */
    PdxCamPowerState power;
    uint32_t passed[PDX_CAM_MOD_COUNT];
    /* what has to be put back */
    PdxCamHwPin pin[PDX_CAM_HW_MAX_PINS];
    uint32_t pin_count;
    PdxCamHwPmic pmic[2];
    uint32_t hub_votes;         /* bits of GCC 0x52008 this code set */
    uint32_t hub_on, hub_bcm;
    uint32_t slg_enabled;       /* LDO bits this code set */
    uint32_t clocks_on;         /* bit per kPdxCamClocks entry this code enabled */
    uint32_t gdsc_raised;
    uint32_t bus_on;            /* GCC camera clocks this code enabled: bit 0 AHB, bit 1 XO */
    uint32_t mclk_raised;
    uint32_t titan_ready;       /* GDSC on and both CCI clocks running: CCI1 may be touched */
    uint32_t cci_open;
    uint32_t blocked;           /* writes refused by a whitelist: must stay 0 */
    PdxCamCciCtx cci;
    PdxCamStream st;
    PdxCamDiag diag;            /* c30 */
    uint32_t want_frames;       /* for the STREAM level; 0 means the default */
    /* result of the last run */
    uint16_t chip_id;
    uint32_t cci_version;
} PdxCamHw;

/* ---------------------------------------------------------------- guarded access */
static inline uint32_t pdx_hw_rd(PdxCamHw *h, uint64_t pa) {
    uint32_t v = 0u;
    return h->ops.rd(h->ops.ctx, pa, &v) == 0 ? v : 0xffffffffu;
}
static inline int pdx_hw_wr(PdxCamHw *h, uint64_t pa, uint32_t v) {
    if (pdx_cam_check_mmio_write(pa) != 0) { h->blocked++; return -PDX_CAM_EPERM; }
    return h->ops.wr(h->ops.ctx, pa, v);
}
static inline int pdx_hw_gcc(PdxCamHw *h, uint32_t off, uint32_t clear, uint32_t set) {
    if (pdx_cam_check_gcc_update(off, clear | set) != 0) { h->blocked++; return -PDX_CAM_EPERM; }
    return h->ops.gcc_update(h->ops.ctx, off, clear, set);
}
static inline int pdx_hw_spmi_wr(PdxCamHw *h, uint32_t ppid, uint8_t reg, uint8_t v) {
    if (pdx_cam_check_spmi_write(ppid, reg) != 0) { h->blocked++; return -PDX_CAM_EPERM; }
    return h->ops.spmi_wr(h->ops.ctx, ppid, reg, v);
}
static inline int pdx_hw_slg_wr(PdxCamHw *h, uint16_t reg, uint8_t v) {
    if (pdx_cam_check_i2chub_slave(PDX_CAM_SLG51000_I2C_ADDR_7BIT) != 0 || pdx_cam_check_slg_write(reg) != 0) {
        h->blocked++;
        return -PDX_CAM_EPERM;
    }
    return h->ops.i2c_wr(h->ops.ctx, PDX_CAM_SLG51000_I2C_ADDR_7BIT, reg, v);
}
static inline int pdx_hw_slg_rd(PdxCamHw *h, uint16_t reg, uint8_t *v) {
    return h->ops.i2c_rd(h->ops.ctx, PDX_CAM_SLG51000_I2C_ADDR_7BIT, reg, v);
}
/* A clean-up step inside a failed power-up: its error is counted, so the run reports an incomplete power-down. */
static inline void pdx_hw_note(PdxCamHw *h, int rc) {
    if (rc != 0) { h->power.undo_error_count++; h->power.undo_last_error = rc; }
}
static inline void pdx_hw_delay(PdxCamHw *h, uint32_t us) { h->ops.delay_us(h->ops.ctx, us); }
#define PDX_HW_LOG(h, ...) (h)->ops.log((h)->ops.ctx, __VA_ARGS__)
#define PDX_HW_STEP(h, name, value) do { if ((h)->ops.step) (h)->ops.step((h)->ops.ctx, (name), (uint32_t)(value)); } while (0)

/* ---------------------------------------------------------------- TLMM pins */
#define PDX_TLMM_CTL(g)     (PDX_CAM_TLMM_PHYS + 0x1000ull * (g))
#define PDX_TLMM_IO(g)      (PDX_TLMM_CTL(g) + 4ull)
#define PDX_TLMM_PULL_NONE  0u
#define PDX_TLMM_PULL_UP    3u
#define PDX_TLMM_CFG_BITS   0x33ffu     /* pull 1:0, function 5:2, drive 8:6, output 9, eGPIO enable 12, i2c pull 13 */

/* The control word for a pin, keeping every bit this driver does not own. drive_ma is an even number 2..16. */
static inline uint32_t pdx_tlmm_value(uint32_t old, uint32_t func, uint32_t pull, uint32_t drive_ma, uint32_t output, uint32_t i2c_pull) {
    uint32_t v = old & ~PDX_TLMM_CFG_BITS;
    v |= (pull & 3u) | ((func & 0xfu) << 2) | (((drive_ma / 2u - 1u) & 7u) << 6);
    if (output) v |= 1u << 9;
    if (old & (1u << 11)) v |= 1u << 12;        /* an eGPIO pad: give it to the application processor */
    if (i2c_pull) v |= 1u << 13;
    return v;
}

/* Configures a pin; its first configuration in a run saves the old state. level: 0/1 drives it, -1 leaves the output off. */
static inline int pdx_hw_pin(PdxCamHw *h, uint32_t gpio, uint32_t func, uint32_t pull, uint32_t drive_ma, int level, uint32_t i2c_pull) {
    if (pdx_cam_check_gpio_write(gpio) != 0) { h->blocked++; return -PDX_CAM_EPERM; }
    const uint32_t old = pdx_hw_rd(h, PDX_TLMM_CTL(gpio));
    if (old == 0xffffffffu) return -PDX_CAM_EIO;
    uint32_t at = 0u;
    while (at < h->pin_count && h->pin[at].gpio != gpio) ++at;
    if (at == h->pin_count) {
        if (at == PDX_CAM_HW_MAX_PINS) return -PDX_CAM_ENOSPC;
        h->pin[at].gpio = gpio;
        h->pin[at].ctl = old;
        h->pin[at].io = pdx_hw_rd(h, PDX_TLMM_IO(gpio));
        h->pin_count++;
    }
    int rc = 0;
    if (level >= 0) rc = pdx_hw_wr(h, PDX_TLMM_IO(gpio), level ? 2u : 0u);     /* the level first, then the output driver */
    const uint32_t want = pdx_tlmm_value(old, func, pull, drive_ma, level >= 0, i2c_pull);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_TLMM_CTL(gpio), want);
    const uint32_t got = pdx_hw_rd(h, PDX_TLMM_CTL(gpio));
    if (rc == 0 && got != want) rc = -PDX_CAM_EPERM;                            /* write ignored: pad owned by someone else */
    PDX_HW_LOG(h, "pin%u %x->%x%s ", gpio, old, got, rc ? " LOCKED?" : "");
    return rc;
}

static inline int pdx_hw_pins_restore(PdxCamHw *h) {
    int first = 0;
    while (h->pin_count) {
        const PdxCamHwPin *p = &h->pin[--h->pin_count];
        int rc = pdx_hw_wr(h, PDX_TLMM_IO(p->gpio), p->io & 2u);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_TLMM_CTL(p->gpio), p->ctl);
        if (rc == 0 && pdx_hw_rd(h, PDX_TLMM_CTL(p->gpio)) != p->ctl) rc = -PDX_CAM_EIO;
        if (rc != 0 && first == 0) first = rc;
    }
    return first;
}

/* ---------------------------------------------------------------- PMIC GPIO enables (vin7, cs) */
static inline int pdx_hw_pmic_check(PdxCamHw *h, uint32_t ppid) {
    int apid = -1, owner = -1;
    uint8_t type = 0u, sub = 0u;
    int rc = h->ops.spmi_find(h->ops.ctx, ppid, &apid, &owner);
    if (rc != 0) return rc;
    if (owner != 0) return -PDX_CAM_EPERM;
    rc = h->ops.spmi_rd(h->ops.ctx, ppid, 0x04u, &type);
    if (rc == 0) rc = h->ops.spmi_rd(h->ops.ctx, ppid, 0x05u, &sub);
    if (rc != 0) return rc;
    return (type == 0x10u && sub >= 0x10u && sub <= 0x13u) ? 0 : -PDX_CAM_ENODEV;   /* an LV/MV GPIO, the layout used below */
}

static inline int pdx_hw_pmic_off(PdxCamHw *h, unsigned which) {
    const uint32_t ppid = which ? PDX_CAM_PPID_CS : PDX_CAM_PPID_VIN7;
    PdxCamHwPmic *s = &h->pmic[which];
    if (!s->saved) return 0;
    int first = 0;
    /* Low first, then the inherited configuration; a pin that was already driving high is left as it was found. */
    const uint8_t regs[6] = { 0x44u, 0x46u, 0x40u, 0x41u, 0x45u, 0x44u };
    const uint8_t vals[6] = { 0x00u, s->r46, s->r40, s->r41, s->r45, s->r44 };
    for (unsigned i = s->was_on ? 1u : 0u; i < 6u; ++i) {
        const int rc = pdx_hw_spmi_wr(h, ppid, regs[i], vals[i]);
        if (rc != 0 && first == 0) first = rc;
    }
    s->saved = 0u;
    return first;
}

static inline int pdx_hw_pmic_on(PdxCamHw *h, unsigned which) {
    const uint32_t ppid = which ? PDX_CAM_PPID_CS : PDX_CAM_PPID_VIN7;
    PdxCamHwPmic *s = &h->pmic[which];
    void *x = h->ops.ctx;
    int rc = pdx_hw_pmic_check(h, ppid);
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x40u, &s->r40);
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x41u, &s->r41);
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x44u, &s->r44);
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x45u, &s->r45);
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x46u, &s->r46);
    if (rc != 0) return rc;
    s->was_on = (s->r46 & 0x80u) && (s->r40 & 3u) == 1u && (s->r44 & 0x80u);
    s->saved = 1u;
    /* live.dts: normal function, push-pull, drive strength 1, power source 1. The level goes high last. */
    static const uint8_t regs[6] = { 0x44u, 0x41u, 0x45u, 0x40u, 0x46u, 0x44u };
    static const uint8_t vals[6] = { 0x00u, 0x01u, 0x01u, 0x01u, 0x80u, 0x80u };
    for (unsigned i = s->was_on ? 6u : 0u; rc == 0 && i < 6u; ++i) rc = pdx_hw_spmi_wr(h, ppid, regs[i], vals[i]);
    uint8_t r44 = 0u, r46 = 0u, status = 0u;
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x44u, &r44);
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x46u, &r46);
    if (rc == 0) rc = h->ops.spmi_rd(x, ppid, 0x08u, &status);
    if (rc == 0 && (!(r44 & 0x80u) || !(r46 & 0x80u))) rc = -PDX_CAM_EIO;
    PDX_HW_LOG(h, "pmic%03x 40=%x 44=%x 46=%x was_on=%u now44=%x 46=%x st=%x\n", ppid, s->r40, s->r44, s->r46, s->was_on, r44, r46, status);
    if (rc != 0) pdx_hw_note(h, pdx_hw_pmic_off(h, which));
    return rc;
}

/* ---------------------------------------------------------------- i2c@988000 (hub engine 2), the SLG51000 bus */
#define PDX_SE2(off)            (PDX_CAM_I2CHUB0_SE2_PHYS + (off))
#define PDX_GCC(off)            (PDX_CAM_GCC_PHYS + (off))
#define PDX_GCC_HUB_VOTE        0x52008u
#define PDX_GCC_HUB_VOTE_BITS   0x1180u     /* bit 7 hub AHB, bit 8 hub core, bit 12 engine 2 */
#define PDX_RCG_SRC_BITS        0x371fu     /* mode 13:12, source 10:8, divider 4:0 */

/* True when an RCG configuration selects the 19.2 MHz crystal undivided. */
static inline int pdx_rcg_is_xo(uint32_t cfg) { return !(cfg & 0x3700u) && (cfg & 0x1fu) <= 1u; }

/* As clk_branch_wait in clk-qcom.ko: the off bit (31) of a hardware-gated branch (bit 1) says nothing while the block is idle. */
static inline int pdx_hw_branch_running(uint32_t cbcr) { return !(cbcr & 0x80000000u) || (cbcr & 2u); }

static inline int pdx_hw_hub_clocks_running(PdxCamHw *h) {
    if ((pdx_hw_rd(h, PDX_GCC(PDX_GCC_HUB_VOTE)) & PDX_GCC_HUB_VOTE_BITS) != PDX_GCC_HUB_VOTE_BITS) return 0;
    static const uint32_t cbcr[3] = { 0x23140u, 0x23144u, 0x1703cu };
    for (unsigned i = 0u; i < 3u; ++i) {
        const uint32_t v = pdx_hw_rd(h, PDX_GCC(cbcr[i]));
        if (v == 0xffffffffu || !pdx_hw_branch_running(v)) return 0;
    }
    return 1;
}

static inline int pdx_hw_hub_off(PdxCamHw *h) {
    int first = 0, rc;
    if (!h->hub_on) return 0;
    if (h->hub_on > 1u) {
        h->ops.i2c_close(h->ops.ctx);
        (void)pdx_hw_wr(h, PDX_SE2(0x614u), 0u);        /* no interrupt left enabled on a line nobody serves */
        (void)pdx_hw_wr(h, PDX_SE2(0xe1cu), 0u);
    }
    if (h->hub_votes) {
        first = pdx_hw_gcc(h, PDX_GCC_HUB_VOTE, h->hub_votes, 0u);
        h->hub_votes = 0u;
    }
    if (h->hub_bcm) {
        rc = h->ops.bcm_vote(h->ops.ctx, "QUP0", 0);
        if (rc != 0 && first == 0) first = rc;
        h->hub_bcm = 0u;
    }
    h->hub_on = 0u;
    return first;
}

static inline int pdx_hw_hub_on(PdxCamHw *h) {
    if (h->hub_on > 1u) return 0;
    h->hub_on = 1u;
    int rc = pdx_cam_check_rpmh_vote("QUP0", 0u) ? -PDX_CAM_EPERM : h->ops.bcm_vote(h->ops.ctx, "QUP0", 1);
    if (rc == 0) h->hub_bcm = 1u;
    uint32_t cfg = pdx_hw_rd(h, PDX_GCC(0x17044u));
    if (rc == 0 && !pdx_rcg_is_xo(cfg)) {
        rc = pdx_hw_gcc(h, 0x17044u, PDX_RCG_SRC_BITS, 1u);
        /* The update bit clears itself, so the read-back check inside the shared helper may not see it: poll it here instead. */
        if (rc == 0) (void)pdx_hw_gcc(h, 0x17040u, 0u, 1u);
        uint32_t us = 0u;
        while (rc == 0 && (pdx_hw_rd(h, PDX_GCC(0x17040u)) & 1u)) {
            if (us++ >= 500u) rc = -PDX_CAM_ETIMEDOUT;
            pdx_hw_delay(h, 1u);
        }
        cfg = pdx_hw_rd(h, PDX_GCC(0x17044u));
    }
    if (rc == 0) {
        const uint32_t votes = pdx_hw_rd(h, PDX_GCC(PDX_GCC_HUB_VOTE));
        const uint32_t missing = PDX_GCC_HUB_VOTE_BITS & ~votes;
        if (missing) {
            h->hub_votes = missing;                      /* recorded first: a partly failed write is undone too */
            rc = pdx_hw_gcc(h, PDX_GCC_HUB_VOTE, 0u, missing);
        }
    }
    for (uint32_t us = 0u; rc == 0 && !pdx_hw_hub_clocks_running(h); us += 10u) {
        if (us >= 1000u) rc = -PDX_CAM_ETIMEDOUT;
        pdx_hw_delay(h, 10u);
    }
    PDX_HW_LOG(h, "hub rc=%d cfg=%x votes+=%x ", rc, cfg, h->hub_votes);
    if (rc == 0) rc = pdx_hw_pin(h, PDX_CAM_GPIO_I2CHUB_SE2_SDA, 1u, PDX_TLMM_PULL_UP, 2u, -1, 1u);
    if (rc == 0) rc = pdx_hw_pin(h, PDX_CAM_GPIO_I2CHUB_SE2_SCL, 1u, PDX_TLMM_PULL_UP, 2u, -1, 1u);
    if (rc == 0) {
        const uint32_t fw = pdx_hw_rd(h, PDX_SE2(0x68u)), status = pdx_hw_rd(h, PDX_SE2(0x40u));
        PDX_HW_LOG(h, "se fw=%x st=%x clk=%x scl=%x ", fw, status, pdx_hw_rd(h, PDX_SE2(0x48u)), pdx_hw_rd(h, PDX_SE2(0x278u)));
        if (((fw >> 8) & 0xffu) != 3u) rc = -PDX_CAM_ENODEV;            /* the boot loader did not load the I2C firmware */
        else if (status & 0x1001u) rc = -PDX_CAM_EBUSY;
    }
    if (rc == 0) {
        /* The engine's normal start (SonyLxsTouch/GeniInit.c), then 100 kHz from 19.2 MHz: divider 7, high 10, low 11, cycle 26. */
        (void)pdx_hw_wr(h, PDX_SE2(0xe18u), 0u);
        (void)pdx_hw_wr(h, PDX_SE2(0x28u), pdx_hw_rd(h, PDX_SE2(0x28u)) | 0x7fu);
        (void)pdx_hw_wr(h, PDX_SE2(0xe30u), pdx_hw_rd(h, PDX_SE2(0xe30u)) | 0xfu);
        (void)pdx_hw_wr(h, PDX_SE2(0x24u), pdx_hw_rd(h, PDX_SE2(0x24u)) | 0x7fu);
        (void)pdx_hw_wr(h, PDX_SE2(0x20u), 1u);
        (void)pdx_hw_wr(h, PDX_SE2(0x618u), 0xffffffffu);
        (void)pdx_hw_wr(h, PDX_SE2(0x648u), 0xffffffffu);
        (void)pdx_hw_wr(h, PDX_SE2(0x48u), (7u << 4) | 1u);
        (void)pdx_hw_wr(h, PDX_SE2(0x278u), (10u << 20) | (11u << 10) | 26u);
        rc = h->ops.i2c_open(h->ops.ctx);
        if (rc == 0) h->hub_on = 2u;
    }
    PDX_HW_LOG(h, "i2c rc=%d\n", rc);
    if (rc != 0) pdx_hw_note(h, pdx_hw_hub_off(h));
    return rc;
}

/* ---------------------------------------------------------------- SLG51000 outputs */
static inline int pdx_hw_slg_ldo_off(PdxCamHw *h, unsigned ldo) {
    const uint32_t bit = 1u << (ldo - 1u);
    if (!(h->slg_enabled & bit)) return 0;
    h->slg_enabled &= ~bit;
    uint8_t en = 0u;
    int rc = pdx_hw_slg_rd(h, PDX_CAM_SLG_REG_ENABLE, &en);
    if (rc == 0) rc = pdx_hw_slg_wr(h, PDX_CAM_SLG_REG_ENABLE, (uint8_t)(en & ~bit));
    pdx_hw_delay(h, 2000u);     /* live.dts off time */
    return rc;
}

static inline int pdx_hw_slg_ldo_on(PdxCamHw *h, unsigned ldo, uint32_t mv) {
    PdxCamSlgI2cOp op[2];
    const uint16_t status_reg = kPdxSlg51000Ldos[ldo - 1u].stat_reg;
    if (pdx_cam_slg51000_encode_ldo((uint8_t)ldo, mv, 1, op) != 2) return -PDX_CAM_EINVAL;
    uint8_t en = 0u, back = 0u, status = 0u;
    int rc = pdx_hw_slg_rd(h, op[1].reg16, &en);
    if (rc == 0 && (en & op[1].mask)) {                 /* already on (nobody else drives it): use it, leave it */
        rc = pdx_hw_slg_rd(h, op[0].reg16, &back);
        PDX_HW_LOG(h, "ldo%u already on vsel=%x want=%x\n", ldo, back, op[0].val);
        return rc ? rc : back == op[0].val ? 0 : -PDX_CAM_EBUSY;
    }
    if (rc == 0) rc = pdx_hw_slg_wr(h, op[0].reg16, op[0].val);
    if (rc == 0) rc = pdx_hw_slg_rd(h, op[0].reg16, &back);
    if (rc == 0 && back != op[0].val) rc = -PDX_CAM_EIO;
    if (rc == 0) {
        h->slg_enabled |= op[1].mask;
        rc = pdx_hw_slg_wr(h, op[1].reg16, (uint8_t)((en & ~op[1].mask) | op[1].val));
    }
    for (uint32_t ms = 0u; rc == 0; ++ms) {             /* bit 1 output good, bit 0 current limit */
        rc = pdx_hw_slg_rd(h, status_reg, &status);
        if (rc == 0 && (status & 3u) == 2u) break;
        if (rc == 0 && ms >= 100u) rc = -PDX_CAM_ETIMEDOUT;
        pdx_hw_delay(h, 1000u);
    }
    PDX_HW_LOG(h, "ldo%u rc=%d en0=%x vsel=%x st=%x\n", ldo, rc, en, back, status);
    if (rc != 0) pdx_hw_note(h, pdx_hw_slg_ldo_off(h, ldo));
    return rc;
}

/* ---------------------------------------------------------------- camera power domain and clocks */
#define PDX_CAMCC(off)          (PDX_CAM_CAMCC_PHYS + (off))
#define PDX_CAMCC_GDSC          0x14058u
typedef struct PdxCamClock { const char *name; uint32_t cbcr, rcg; uint8_t required, polled; } PdxCamClock;
/* The order cam_cpas_start uses, then cci_1. rcg 0: source is another entry's. polled 0: the vendor table marks the branch as
 * "wait a moment" (its off bit is not meaningful). camnoc_axi and cpas_fast_ahb carry image data only, so they may fail. */
static const PdxCamClock kPdxCamClocks[PDX_CAM_HW_CLOCKS] = {
    { "gdsc",     0x1419cu, 0u,       1u, 0u },
    { "core_ahb", 0x1406cu, 0x10148u, 1u, 0u },
    { "cpas_ahb", 0x13c90u, 0x10148u, 1u, 1u },
    { "fast_ahb", 0x13c9cu, 0x10018u, 0u, 1u },
    { "camnoc",   0x13f0cu, 0x13de0u, 0u, 1u },
    { "cci_1",    0x13b5cu, 0x13a30u, 1u, 1u },
};

/* Source and divider of a clock generator, then the update handshake. The old and the new source must both be running. */
static inline int pdx_hw_rcg_set(PdxCamHw *h, uint32_t rcg, uint32_t want) {
    const uint32_t cmd = pdx_hw_rd(h, PDX_CAMCC(rcg)), cfg = pdx_hw_rd(h, PDX_CAMCC(rcg + 4u));
    if (cmd == 0xffffffffu || cfg == 0xffffffffu) return -PDX_CAM_EIO;
    int rc = pdx_hw_wr(h, PDX_CAMCC(rcg + 4u), (cfg & ~PDX_RCG_SRC_BITS) | want);
    if (rc == 0) rc = pdx_hw_wr(h, PDX_CAMCC(rcg), cmd | 1u);
    for (uint32_t us = 0u; rc == 0 && (pdx_hw_rd(h, PDX_CAMCC(rcg)) & 1u); ++us) {
        if (us >= 500u) rc = -PDX_CAM_ETIMEDOUT;
        pdx_hw_delay(h, 1u);
    }
    if (rc == 0 && (pdx_hw_rd(h, PDX_CAMCC(rcg + 4u)) & PDX_RCG_SRC_BITS) != want) rc = -PDX_CAM_EIO;
    return rc;
}

static inline int pdx_hw_rcg_to_xo(PdxCamHw *h, uint32_t rcg) {
    const uint32_t cmd = pdx_hw_rd(h, PDX_CAMCC(rcg)), cfg = pdx_hw_rd(h, PDX_CAMCC(rcg + 4u));
    if (cmd == 0xffffffffu || cfg == 0xffffffffu) return -PDX_CAM_EIO;
    if (pdx_rcg_is_xo(cfg) && !(cmd & 0xf1u)) return 0;         /* bits 7:4: written but not taken over yet */
    return pdx_hw_rcg_set(h, rcg, 1u);
}

/* The two camcc PLLs c12 needs, with camcc-kalama.ko's settings (cam_cc_pll0_config, cam_cc_pll2_config) and clk-qcom.ko's enable order.
 * Zero settings are skipped, as the vendor's code does. */
typedef struct PdxCamPll {
    const char *name, *corner;
    uint32_t base, user, reset_bits, l_value, count;
    struct { uint32_t off, val; } set[10];
} PdxCamPll;
static const PdxCamPll kPdxCamPlls[2] = {
    { "pll0", "mxc.lvl", 0x0000u, 0x18u, 4u, 0x3eu, 10u,        /* 1200 MHz */
      { { 0x10u, 0x4444003eu }, { 0x14u, 0x8000u }, { 0x20u, 0x20485699u }, { 0x24u, 0x00182261u }, { 0x28u, 0x82aa299cu },
        { 0x18u, 0x8400u }, { 0x1cu, 5u }, { 0x30u, 3u }, { 0x34u, 0x9000u }, { 0x38u, 0x34u } } },
    { "pll2", "mx.lvl", 0x2000u, 0x14u, 6u, 0x32u, 5u,         /* 960 MHz */
      { { 0x1cu, 0x10000030u }, { 0x20u, 0x80890263u }, { 0x24u, 0x217u }, { 0x10u, 0x32u }, { 0x18u, 0x00100000u } } },
};
#define PDX_CAM_PLL_CORNER      0x180u      /* live.dts qcom,init-voltage-level of mxc.lvl and mx.lvl */
#define PDX_CAM_PLL_LOCK_US     2000u

static inline int pdx_hw_pll_off(PdxCamHw *h, unsigned i) {
    const PdxCamPll *p = &kPdxCamPlls[i];
    if (!(h->st.pll_on & (1u << i))) return 0;
    const uint64_t at = PDX_CAMCC(p->base);
    int first = pdx_hw_wr(h, at, pdx_hw_rd(h, at) & ~1u), rc = pdx_hw_wr(h, at + p->user, pdx_hw_rd(h, at + p->user) & ~7u);
    if (first == 0) first = rc;
    rc = pdx_hw_wr(h, at + 4u, 0u);
    if (first == 0) first = rc;
    if (first == 0 && ((pdx_hw_rd(h, at) & 1u) || (pdx_hw_rd(h, at + 4u) & 1u))) first = -PDX_CAM_EIO;
    if (first == 0) h->st.pll_on &= ~(1u << i);
    return first;
}

static inline int pdx_hw_pll_on(PdxCamHw *h, unsigned i) {
    const PdxCamPll *p = &kPdxCamPlls[i];
    const uint64_t at = PDX_CAMCC(p->base);
    if (h->st.pll_on & (1u << i)) return 0;
    uint32_t index = 0u, us = 0u;
    int rc = pdx_cam_check_rpmh_vote(p->corner, 0u) ? -PDX_CAM_EPERM : h->ops.arc_raise(h->ops.ctx, p->corner, PDX_CAM_PLL_CORNER);
    if (rc == 0) rc = h->ops.arc_voted(h->ops.ctx, p->corner, &index);
    if (rc == 0 && index == 0u) rc = -PDX_CAM_EIO;
    const uint32_t mode = pdx_hw_rd(h, at), op = pdx_hw_rd(h, at + 4u);
    if (rc == 0 && (mode == 0xffffffffu || op == 0xffffffffu)) rc = -PDX_CAM_EIO;
    if (rc == 0 && ((mode & 1u) || (op & 1u))) rc = -PDX_CAM_EBUSY;     /* running already: not ours to reprogram */
    if (rc != 0) { PDX_HW_LOG(h, "%s %s=%u rc=%d mode=%x op=%x\n", p->name, p->corner, index, rc, mode, op); return rc; }
    h->st.pll_on |= 1u << i;
    for (uint32_t k = 0u; rc == 0 && k < p->count; ++k) rc = pdx_hw_wr(h, at + p->set[k].off, p->set[k].val);
    if (rc == 0) rc = pdx_hw_wr(h, at + 4u, 0u);
    if (rc == 0) rc = pdx_hw_wr(h, at, mode | p->reset_bits);
    if (rc == 0 && (pdx_hw_rd(h, at + 0x10u) & 0xffffu) != p->l_value) rc = -PDX_CAM_EIO;
    if (rc == 0) rc = pdx_hw_wr(h, at + 4u, 1u);
    while (rc == 0 && !(pdx_hw_rd(h, at) & 0x80000000u)) {
        if (us >= PDX_CAM_PLL_LOCK_US) rc = -PDX_CAM_ETIMEDOUT;
        us += 10u;
        pdx_hw_delay(h, 10u);
    }
    if (rc == 0) rc = pdx_hw_wr(h, at + p->user, pdx_hw_rd(h, at + p->user) | 7u);
    if (rc == 0) rc = pdx_hw_wr(h, at, pdx_hw_rd(h, at) | 1u);
    PDX_HW_LOG(h, "%s %s=%u rc=%d lock_us=%u mode=%x l=%x user=%x\n", p->name, p->corner, index, rc, us, pdx_hw_rd(h, at),
               pdx_hw_rd(h, at + 0x10u), pdx_hw_rd(h, at + p->user));
    if (rc != 0) pdx_hw_note(h, pdx_hw_pll_off(h, i));
    return rc;
}

static inline int pdx_hw_branch(PdxCamHw *h, uint32_t cbcr, int on, int polled) {
    const uint32_t old = pdx_hw_rd(h, PDX_CAMCC(cbcr));
    if (old == 0xffffffffu) return -PDX_CAM_EIO;
    int rc = pdx_hw_wr(h, PDX_CAMCC(cbcr), on ? (old | 1u) : (old & ~1u));
    if (!polled || !on) { pdx_hw_delay(h, 10u); return rc; }
    for (uint32_t us = 0u; rc == 0 && !pdx_hw_branch_running(pdx_hw_rd(h, PDX_CAMCC(cbcr))); ++us) {
        if (us >= 200u) rc = -PDX_CAM_ETIMEDOUT;
        pdx_hw_delay(h, 1u);
    }
    return rc;
}

/* camcc may only be read or written while its bus clock is on and MMCX is up; otherwise the access never completes.
 * MMCX is judged by the acknowledged votes, not by an RPMh read: on the phone that read returned 0 while the display's own
 * level-384 vote was in force (c10, 2026-12-22). */
static inline int pdx_hw_camcc_reachable(PdxCamHw *h) {
    uint32_t mmcx = 0u;
    const uint32_t ahb = pdx_hw_rd(h, PDX_GCC(0x26004u)), xo = pdx_hw_rd(h, PDX_GCC(0x26028u));
    const int rc = h->ops.arc_voted(h->ops.ctx, "mmcx.lvl", &mmcx);
    PDX_HW_LOG(h, "gate gcc_cam_ahb=%x xo=%x mmcx_voted=%x(rc=%d)\n", ahb, xo, mmcx, rc);
    if (rc != 0) return rc;
    return (ahb != 0xffffffffu && (ahb & 1u) && xo != 0xffffffffu && (xo & 1u) && mmcx != 0u) ? 0 : -PDX_CAM_EAGAIN;
}

/* MMCX at the vendor's initial level (live.dts qcom,init-voltage-level 0x180; the display votes the same), then the two GCC branches the
 * vendor's gcc-kalama.ko critical_clk_list turns on at boot and this system does not. */
#define PDX_CAM_MMCX_CORNER     0x180u
static inline int pdx_hw_bus_off(PdxCamHw *h) {
    int first = 0;
    if (h->bus_on & 2u) first = pdx_hw_gcc(h, 0x26028u, 1u, 0u);
    if (h->bus_on & 1u) {
        const int rc = pdx_hw_gcc(h, 0x26004u, 1u, 0u);
        if (rc != 0 && first == 0) first = rc;
    }
    h->bus_on = 0u;
    return first;
}
static inline int pdx_hw_bus_on(PdxCamHw *h) {
    int rc = pdx_cam_check_rpmh_vote("mmcx.lvl", 0u) ? -PDX_CAM_EPERM : h->ops.arc_raise(h->ops.ctx, "mmcx.lvl", PDX_CAM_MMCX_CORNER);
    if (rc == 0 && !(pdx_hw_rd(h, PDX_GCC(0x26004u)) & 1u)) { h->bus_on |= 1u; rc = pdx_hw_gcc(h, 0x26004u, 0u, 1u); }
    if (rc == 0 && !(pdx_hw_rd(h, PDX_GCC(0x26028u)) & 1u)) { h->bus_on |= 2u; rc = pdx_hw_gcc(h, 0x26028u, 0u, 1u); }
    pdx_hw_delay(h, 20u);
    if (rc == 0) rc = pdx_hw_camcc_reachable(h);
    if (rc != 0) pdx_hw_note(h, pdx_hw_bus_off(h));
    return rc;
}

static inline int pdx_hw_titan_off(PdxCamHw *h) {
    int first = 0;
    h->titan_ready = 0u;
    for (unsigned i = PDX_CAM_HW_CLOCKS; i > 1u; --i) {
        if (!(h->clocks_on & (1u << (i - 1u)))) continue;
        const int rc = pdx_hw_branch(h, kPdxCamClocks[i - 1u].cbcr, 0, 0);
        if (rc != 0 && first == 0) first = rc;
    }
    if (h->gdsc_raised) {
        int rc = pdx_hw_wr(h, PDX_CAMCC(PDX_CAMCC_GDSC), pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC)) | 1u);
        for (uint32_t us = 0u; rc == 0 && !(pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC + 4u)) & (1u << 15)); ++us) {
            if (us >= 1500u) rc = -PDX_CAM_ETIMEDOUT;
            pdx_hw_delay(h, 1u);
        }
        PDX_HW_LOG(h, "gdsc off rc=%d %x/%x\n", rc, pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC)), pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC + 4u)));
        if (rc != 0 && first == 0) first = rc;
        h->gdsc_raised = 0u;
    }
    if (h->clocks_on & 1u) {
        const int rc = pdx_hw_branch(h, kPdxCamClocks[0].cbcr, 0, 0);
        if (rc != 0 && first == 0) first = rc;
    }
    h->clocks_on = 0u;
    const int bus = pdx_hw_bus_off(h);      /* last: everything above goes through this clock */
    return first ? first : bus;
}

static inline int pdx_hw_titan_path(PdxCamHw *h, unsigned cci0) {
    int rc = pdx_hw_bus_on(h);
    if (rc != 0) return rc;
    for (unsigned i = 0u; rc == 0 && i < PDX_CAM_HW_CLOCKS - (cci0 ? 1u : 0u); ++i) {
        const PdxCamClock *c = &kPdxCamClocks[i];
        const uint32_t was = pdx_hw_rd(h, PDX_CAMCC(c->cbcr));
        int one = c->rcg ? pdx_hw_rcg_to_xo(h, c->rcg) : 0;
        if (one == 0) {
            if (!(was & 1u)) h->clocks_on |= 1u << i;
            one = pdx_hw_branch(h, c->cbcr, 1, c->polled);
        }
        PDX_HW_LOG(h, "%s rc=%d %x->%x\n", c->name, one, was, pdx_hw_rd(h, PDX_CAMCC(c->cbcr)));
        if (one != 0 && c->required) rc = one;
        else if (one != 0 && (h->clocks_on & (1u << i))) {
            (void)pdx_hw_branch(h, c->cbcr, 0, 0);
            h->clocks_on &= ~(1u << i);
        }
        if (i == 0u && rc == 0) {
            const uint32_t g = pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC));
            if (g & 1u) {
                h->gdsc_raised = 1u;
                rc = pdx_hw_wr(h, PDX_CAMCC(PDX_CAMCC_GDSC), g & ~1u);
                (void)pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC));
                pdx_hw_delay(h, 1u);
            }
            for (uint32_t us = 0u; rc == 0 && !(pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC + 4u)) & (1u << 16)); ++us) {
                if (us >= 1500u) rc = -PDX_CAM_ETIMEDOUT;
                pdx_hw_delay(h, 1u);
            }
            PDX_HW_LOG(h, "gdsc on rc=%d %x->%x/%x\n", rc, g, pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC)),
                       pdx_hw_rd(h, PDX_CAMCC(PDX_CAMCC_GDSC + 4u)));
        }
    }
    if (rc != 0) pdx_hw_note(h, pdx_hw_titan_off(h));
    else h->titan_ready = 1u;
    return rc;
}

/* ---------------------------------------------------------------- PdxCamPowerCore.h callbacks */
static inline int pdx_hw_titan_on(PdxCamHw *h) { return pdx_hw_titan_path(h, 0); }
static inline int pdx_hw_set_vreg(void *ctx, uint32_t id, uint32_t mv, int enable) {
    PdxCamHw *h = (PdxCamHw *)ctx;
    const char *name = NULL;
    uint32_t uv = 0u;
    if (pdx_cam_check_vreg_write(id) != 0) { h->blocked++; return -PDX_CAM_EPERM; }
    switch (id) {
    case PDX_CAM_VREG_PMIC0_VIN7: return enable ? pdx_hw_pmic_on(h, 0u) : pdx_hw_pmic_off(h, 0u);
    case PDX_CAM_VREG_PMIC0_CS:   return enable ? pdx_hw_pmic_on(h, 1u) : pdx_hw_pmic_off(h, 1u);
    case PDX_CAM_VREG_SLG51000_LDO7: {
        if (enable) {
            int rc = pdx_hw_hub_on(h);
            uint8_t en = 0u;
            if (rc == 0 && pdx_hw_slg_rd(h, PDX_CAM_SLG_REG_ENABLE, &en) != 0) {
                /* The first access after a cold start was refused once on the phone (c11), cause unknown: wait, reopen, try once more. */
                pdx_hw_delay(h, 10000u);
                h->ops.i2c_close(h->ops.ctx);
                rc = h->ops.i2c_open(h->ops.ctx);
                if (rc == 0) rc = pdx_hw_slg_rd(h, PDX_CAM_SLG_REG_ENABLE, &en);
                PDX_HW_LOG(h, "slg retry rc=%d en=%x\n", rc, en);
            }
            if (rc == 0) rc = pdx_hw_slg_ldo_on(h, 7u, mv);
            if (rc != 0) pdx_hw_note(h, pdx_hw_hub_off(h));
            return rc;
        }
        const int a = pdx_hw_slg_ldo_off(h, 7u), b = pdx_hw_hub_off(h);
        return a ? a : b;
    }
    case PDX_CAM_VREG_SLG51000_LDO6: return enable ? pdx_hw_slg_ldo_on(h, 6u, mv) : pdx_hw_slg_ldo_off(h, 6u);
    case PDX_CAM_VREG_SLG51000_LDO4: return enable ? pdx_hw_slg_ldo_on(h, 4u, mv) : pdx_hw_slg_ldo_off(h, 4u);
    case PDX_CAM_VREG_TITAN_TOP_GDSC: return enable ? pdx_hw_titan_on(h) : pdx_hw_titan_off(h);
    case PDX_CAM_VREG_PM8010M_L2: name = "ldom2"; uv = 1050000u; break;
    case PDX_CAM_VREG_PM8010M_L3: name = "ldom3"; uv = 2800000u; break;
    case PDX_CAM_VREG_PM8010M_L6: name = "ldom6"; uv = 2800000u; break;
    case PDX_CAM_VREG_PM8010M_L7: name = "ldom7"; uv = 1800000u; break;
    default: return -PDX_CAM_EINVAL;
    }
    if (enable && mv * 1000u != uv) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_rpmh_vote(name, uv) != 0) { h->blocked++; return -PDX_CAM_EPERM; }
    const int rc = h->ops.vrm_vote(h->ops.ctx, name, uv, enable);
    uint32_t back[2] = { 0u, 0u };          /* information only, see pdx_hw_camcc_reachable */
    (void)h->ops.rpmh_peek(h->ops.ctx, name, 0u, &back[0]);
    (void)h->ops.rpmh_peek(h->ops.ctx, name, 4u, &back[1]);
    PDX_HW_LOG(h, "%s %s rc=%d read=%u/%u\n", name, enable ? "on" : "off", rc, back[0], back[1]);
    if (rc == 0 && enable) pdx_hw_delay(h, 1000u);
    return rc;
}

static inline int pdx_hw_set_mclk(void *ctx, uint32_t camcc_idx, uint32_t gpio, uint32_t hz, int enable) {
    PdxCamHw *h = (PdxCamHw *)ctx;
    (void)camcc_idx;
    uint32_t rcg, cbcr;
    if (gpio == PDX_CAM_GPIO_MCLK3_IMX663) { rcg = 0x15390u; cbcr = 0x154bcu; }
    else if (gpio == 100u && camcc_idx == 0x5fu) { rcg = 0x15000u; cbcr = 0x1512cu; }
    else if (gpio == 101u && camcc_idx == 0x61u) { rcg = 0x15130u; cbcr = 0x1525cu; }
    else if (gpio == PDX_CAM_GPIO_MCLK2_IMX563) { rcg = 0x15260u; cbcr = 0x1538cu; }
    else { h->blocked++; return -PDX_CAM_EPERM; }
    if (!enable) {
        if (!h->mclk_raised) return 0;
        h->mclk_raised = 0u;
        const int a = pdx_hw_pin(h, gpio, 0u, PDX_TLMM_PULL_NONE, 2u, 0, 0u);
        int b = pdx_hw_branch(h, cbcr, 0, 0);
        if (h->st.pll_on & 2u) {                        /* back to the crystal before the PLL under it stops */
            int c = pdx_hw_rcg_to_xo(h, rcg);
            if (c != 0) c = pdx_hw_rcg_to_xo(h, rcg);
            const int d = c ? 0 : pdx_hw_pll_off(h, 1u);        /* never under a generator that still selects it */
            if (b == 0) b = c ? c : d;
        }
        return a ? a : b;
    }
    if (hz != PDX_CAM_PROBE_MCLK_HZ) return -PDX_CAM_EINVAL;
    if (!h->titan_ready) return -PDX_CAM_EAGAIN;
    const uint32_t was = pdx_hw_rd(h, PDX_CAMCC(cbcr));
    int rc = pdx_hw_rcg_to_xo(h, rcg);
    if (rc == 0 && h->st.want24) {                      /* 960 MHz / 10 * 1 / 4 = 24 MHz, the table entry live.dts asks for */
        if (gpio != PDX_CAM_GPIO_MCLK3_IMX663 && gpio != 100u && gpio != 101u && gpio != 102u) return -PDX_CAM_EPERM;
        rc = pdx_hw_pll_on(h, 1u);
        if (rc != 0) return rc;
        h->mclk_raised = 1u;
        rc = pdx_hw_wr(h, PDX_CAMCC(rcg + 8u), 1u);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_CAMCC(rcg + 0xcu), 0xfcu);
        if (rc == 0) rc = pdx_hw_wr(h, PDX_CAMCC(rcg + 0x10u), 0xfbu);
        if (rc == 0) rc = pdx_hw_rcg_set(h, rcg, 0x2513u);
    }
    if (rc == 0) { h->mclk_raised = 1u; rc = pdx_hw_branch(h, cbcr, 1, 1); }
    if (rc == 0) rc = pdx_hw_pin(h, gpio, 1u, PDX_TLMM_PULL_NONE, 2u, -1, 0u);
    PDX_HW_LOG(h, "mclk rc=%d %x->%x cfg=%x\n", rc, was, pdx_hw_rd(h, PDX_CAMCC(cbcr)), pdx_hw_rd(h, PDX_CAMCC(rcg + 4u)));
    if (rc != 0) pdx_hw_note(h, pdx_hw_set_mclk(h, camcc_idx, gpio, 0u, 0));
    return rc;
}

static inline int pdx_hw_set_gpio(void *ctx, uint32_t gpio, int level) {
    PdxCamHw *h = (PdxCamHw *)ctx;
    if (gpio != PDX_CAM_GPIO_RST_IMX663 && gpio != PDX_CAM_GPIO_RST_IMX563 && gpio != 116u && gpio != 117u) { h->blocked++; return -PDX_CAM_EPERM; }
    return pdx_hw_pin(h, gpio, 0u, PDX_TLMM_PULL_NONE, level ? 6u : 2u, level ? 1 : 0, 0u);
}

static inline void pdx_hw_power_delay(void *ctx, uint32_t us) { pdx_hw_delay((PdxCamHw *)ctx, us); }

static inline PdxCamPowerOps pdx_hw_power_ops(PdxCamHw *h) {
    PdxCamPowerOps p = { h, pdx_hw_set_vreg, pdx_hw_set_mclk, pdx_hw_set_gpio, pdx_hw_power_delay };
    return p;
}

/* ---------------------------------------------------------------- CCI1 */
static inline uint32_t pdx_hw_cci_rd(void *ctx, uint32_t off) { return pdx_hw_rd((PdxCamHw *)ctx, PDX_CAM_CCI1_PHYS + off); }
static inline void pdx_hw_cci_wr(void *ctx, uint32_t off, uint32_t v) { (void)pdx_hw_wr((PdxCamHw *)ctx, PDX_CAM_CCI1_PHYS + off, v); }
static inline void pdx_hw_cci_delay(void *ctx, uint32_t us) { pdx_hw_delay((PdxCamHw *)ctx, us); }

static inline int pdx_hw_cci_open(PdxCamHw *h, const PdxCamModuleDesc *m) {
    if (m->cci_bus != 1u) return -PDX_CAM_EPERM;
    if (!h->titan_ready) return -PDX_CAM_EAGAIN;        /* clocks proven on, or the first access would hang the bus */
    int rc = pdx_hw_pin(h, m->sda_gpio, 1u, PDX_TLMM_PULL_UP, 2u, -1, 0u);
    if (rc == 0) rc = pdx_hw_pin(h, m->scl_gpio, 1u, PDX_TLMM_PULL_UP, 2u, -1, 0u);
    if (rc != 0) return rc;
    const PdxCamCciIo io = { h, pdx_hw_cci_rd, pdx_hw_cci_wr, pdx_hw_cci_delay };
    rc = pdx_cci_init(&h->cci, m->cci_bus, &io);
    h->cci_version = h->cci.hw_version;
    if (rc == 0) { h->cci_open = 1u; rc = pdx_cci_configure_timing(&h->cci, m->cci_master, PDX_CCI_SPEED_100KHZ); }
    PDX_HW_LOG(h, "cci1 rc=%d ver=%x rst=%x sda_in=%u scl_in=%u\n", rc, h->cci.hw_version, h->cci.last_status,
               pdx_hw_rd(h, PDX_TLMM_IO(m->sda_gpio)) & 1u, pdx_hw_rd(h, PDX_TLMM_IO(m->scl_gpio)) & 1u);
    return rc;
}

/* ---------------------------------------------------------------- read-only levels */
static inline void pdx_cam_hw_init(PdxCamHw *h, const PdxCamHwOps *ops) {
    memset(h, 0, sizeof(*h));
    h->ops = *ops;
    pdx_cam_power_init(&h->power);
}

/* Level 0: PMIC GPIO ownership and state, RPMh votes, GCC clock registers, pin registers. Nothing here depends on a clock that might be
 * off (GCC, TLMM, SPMI and the RSC are always reachable). Nothing is written except SPMI/RPMh read commands. */
static inline int pdx_cam_hw_ro(PdxCamHw *h) {
    static const uint32_t ppids[2] = { PDX_CAM_PPID_VIN7, PDX_CAM_PPID_CS };
    static const uint8_t pregs[8] = { 0x08u, 0x40u, 0x41u, 0x42u, 0x44u, 0x45u, 0x46u, 0x05u };
    static const char *const vrm[4] = { "ldom2", "ldom3", "ldom6", "ldom7" };
    static const char *const other[3] = { "mmcx.lvl", "cx.lvl", "QUP0" };
    static const uint32_t gcc[10] = { 0x26004u, 0x26010u, 0x2601cu, 0x26028u, 0x23140u, 0x23144u, 0x1703cu, 0x17040u, 0x17044u, 0x52008u };
    static const uint32_t pins[10] = { 20u, 21u, 102u, 103u, 114u, 115u, 118u, 119u, 208u, 209u };
    int common = 0, front = 0, wide = 0;
    for (unsigned i = 0u; i < 2u; ++i) {
        int apid = -1, owner = -1;
        const int f = h->ops.spmi_find(h->ops.ctx, ppids[i], &apid, &owner);
        const int c = pdx_hw_pmic_check(h, ppids[i]);
        PDX_HW_LOG(h, "spmi%03x find=%d apid=%d owner=%d usable=%d", ppids[i], f, apid, owner, c);
        for (unsigned k = 0u; f == 0 && k < 8u; ++k) {
            uint8_t v = 0u;
            const int r = h->ops.spmi_rd(h->ops.ctx, ppids[i], pregs[k], &v);
            if (r == 0) PDX_HW_LOG(h, " %02x=%02x", pregs[k], v); else PDX_HW_LOG(h, " %02x=E%d", pregs[k], r);
        }
        PDX_HW_LOG(h, "\n");
        if (c != 0) common = c;
    }
    for (unsigned i = 0u; i < 4u; ++i) {
        uint32_t v[3] = { 0u, 0u, 0u };
        int r = 0;
        for (unsigned k = 0u; r == 0 && k < 3u; ++k) r = h->ops.rpmh_peek(h->ops.ctx, vrm[i], 4u * k, &v[k]);
        PDX_HW_LOG(h, "%s rc=%d mv=%u en=%u mode=%u\n", vrm[i], r, v[0], v[1], v[2]);
        if (r != 0) { if (i < 2u) front = r; else wide = r; }
    }
    for (unsigned i = 0u; i < 3u; ++i) {
        uint32_t v = 0u;
        const int r = h->ops.rpmh_peek(h->ops.ctx, other[i], 0u, &v);
        PDX_HW_LOG(h, "%s rc=%d %x ", other[i], r, v);
        if (r != 0 && i != 1u) common = r;
    }
    uint32_t voted = 0u;
    const int vr = h->ops.arc_voted(h->ops.ctx, "mmcx.lvl", &voted);
    PDX_HW_LOG(h, "mmcx_voted rc=%d %x", vr, voted);
    PDX_HW_LOG(h, "\ngcc");
    for (unsigned i = 0u; i < 10u; ++i) PDX_HW_LOG(h, " %x=%x", gcc[i], pdx_hw_rd(h, PDX_GCC(gcc[i])));
    PDX_HW_LOG(h, "\ntlmm");
    for (unsigned i = 0u; i < 10u; ++i)
        PDX_HW_LOG(h, " %u=%x/%x", pins[i], pdx_hw_rd(h, PDX_TLMM_CTL(pins[i])), pdx_hw_rd(h, PDX_TLMM_IO(pins[i])));
    PDX_HW_LOG(h, "\n");
    if (common == 0 && front == 0) h->passed[PDX_CAM_MOD_IMX663_FRONT] |= PDX_CAM_HW_PASS_RO;
    if (common == 0 && wide == 0) h->passed[PDX_CAM_MOD_IMX563_BACK_UWIDE] |= PDX_CAM_HW_PASS_RO;
    return common ? common : front;
}

/* Level 0b: camcc registers, only once its bus clock and MMCX are known to be on. */
static inline int pdx_cam_hw_ro_camcc(PdxCamHw *h) {
    static const uint32_t regs[] = { 0x14058u, 0x1405cu, 0x1419cu, 0x10148u, 0x1014cu, 0x1406cu, 0x13c90u, 0x13c9cu, 0x13de4u, 0x13f0cu,
                                     0x13a30u, 0x13a34u, 0x13b5cu, 0x15390u, 0x15394u, 0x154bcu, 0x15264u, 0x1538cu };
    const int rc = pdx_hw_camcc_reachable(h);
    if (rc != 0) return rc;
    for (unsigned i = 0u; i < sizeof(regs) / sizeof(regs[0]); ++i) PDX_HW_LOG(h, " %x=%x", regs[i], pdx_hw_rd(h, PDX_CAMCC(regs[i])));
    PDX_HW_LOG(h, "\n");
    for (unsigned i = 0u; i < PDX_CAM_MOD_COUNT; ++i) h->passed[i] |= PDX_CAM_HW_PASS_RO_CAMCC;
    return 0;
}

/* The bus level: turns on what camcc needs to be readable, reads it, and turns that off again. No camcc register is written. */
static inline int pdx_cam_hw_all_off(const PdxCamHw *h);
static inline int pdx_cam_hw_bus(PdxCamHw *h) {
    if (!pdx_cam_hw_all_off(h)) return -PDX_CAM_EBUSY;
    int rc = pdx_hw_bus_on(h);
    if (rc != 0) return rc;
    rc = pdx_cam_hw_ro_camcc(h);
    const int off = pdx_hw_bus_off(h);
    pdx_hw_note(h, off);
    return rc ? rc : off;
}

/* ---------------------------------------------------------------- the staged run */
static inline int pdx_cam_hw_all_off(const PdxCamHw *h) {
    return pdx_cam_power_all_rails_zero(&h->power) && !h->pin_count && !h->pmic[0].saved && !h->pmic[1].saved && !h->hub_on &&
           !h->hub_votes && !h->hub_bcm && !h->slg_enabled && !h->clocks_on && !h->gdsc_raised && !h->bus_on && !h->mclk_raised && !h->titan_ready &&
           !h->cci_open && !h->st.pll_on && !h->st.rcg_moved && !h->st.branch_on && !h->st.hf_axi_on && !h->st.sf_axi_on && !h->st.icp_on && !h->st.mm1_on && !h->st.noc_on &&
           !h->st.phy_on && !h->st.sensor_on && !h->st.rx_on && !h->st.rdi_on && !h->st.wm_on && !h->st.attached && !h->st.stepping && !h->st.stuck;
}

/* Powers the module up to the level, does that level's check, and always powers everything back down. Each level needs the previous one
 * to have passed since boot. Returns the level's result; -EIO when only the power-down reported an error. */
static inline int pdx_cam_hw_run(PdxCamHw *h, uint32_t mod_id, int level) {
    /* RO, camcc RO, power, clock, CCI: each level needs all the bits below its own. */
    static const uint32_t need[5] = { 0u, 0x01u, 0x07u, 0x0fu, 0x1fu };
    const PdxCamPowerStep *seq = NULL;
    size_t count = 0u, limit = 0u;
    if (level < PDX_CAM_HW_LEVEL_POWER || level > PDX_CAM_HW_LEVEL_ID) return -PDX_CAM_EINVAL;
    int rc = pdx_cam_power_get_seq(mod_id, &seq, &count);
    if (rc != 0) return rc;
    if ((h->passed[mod_id] & need[level]) != need[level]) {
        PDX_HW_LOG(h, "refused: earlier level not passed (have %x need %x)\n", h->passed[mod_id], need[level]);
        return -PDX_CAM_EAGAIN;
    }
    if (!pdx_cam_hw_all_off(h)) return -PDX_CAM_EBUSY;
    const PdxCamModuleDesc *m = pdx_cam_get_module_desc(mod_id);
    /* power: the rails; clock: also the camera power domain and MCLK; ID: also the reset line */
    while (limit < count) {
        const PdxCamPowerStep *s = &seq[limit];
        if (level == PDX_CAM_HW_LEVEL_POWER && s->kind == PDX_CAM_PSTEP_VREG && s->target_id == PDX_CAM_VREG_TITAN_TOP_GDSC) break;
        if (level < PDX_CAM_HW_LEVEL_ID && s->kind == PDX_CAM_PSTEP_RESET) break;
        ++limit;
    }
    h->st.want24 = 0u;
    h->chip_id = 0u;
    h->cci_version = 0u;
    const uint32_t errors_before = h->power.undo_error_count;
    const PdxCamPowerOps p = pdx_hw_power_ops(h);
    rc = pdx_hw_set_gpio(h, m->reset_gpio, 0);          /* the sensor stays in reset while its rails come up */
    if (rc == 0) rc = pdx_cam_power_on_steps(&h->power, &p, mod_id, limit);
    PDX_HW_LOG(h, "power rc=%d steps=%u/%u\n", rc, h->power.module_steps[mod_id], (unsigned)limit);
    if (rc == 0 && level >= PDX_CAM_HW_LEVEL_CCI) rc = pdx_hw_cci_open(h, m);
    if (rc == 0 && level == PDX_CAM_HW_LEVEL_ID) {
        pdx_hw_delay(h, 10000u);                        /* well past the sensor's start-up time */
        rc = pdx_cci_read_reg16_u16_be(&h->cci, m->cci_master, m->i2c_addr_7bit, m->chip_id_reg, &h->chip_id);
        PDX_HW_LOG(h, "%s m%u sid=%x reg=%x rc=%d id=%04x want=%04x st0=%x lvl=%u w=%u nack=%u to=%u\n", m->sensor_name, m->cci_master,
                   m->i2c_addr_7bit, m->chip_id_reg, rc, h->chip_id, m->chip_id_expected, h->cci.last_status, h->cci.last_level,
                   h->cci.last_words, h->cci.nack_count, h->cci.timeout_count);
        if (rc == 0 && h->chip_id != m->chip_id_expected) rc = -PDX_CAM_ENODEV;
    }
    /* Down again, whatever happened. */
    if (h->cci_open) { pdx_cci_shutdown(&h->cci); h->cci_open = 0u; }
    (void)pdx_cam_power_off(&h->power, &p, mod_id);
    const int pins = pdx_hw_pins_restore(h);
    const uint32_t errors = h->power.undo_error_count - errors_before;
    PDX_HW_LOG(h, "down errors=%u last=%d pins=%d all_off=%d blocked=%u\n", errors, h->power.undo_last_error, pins, pdx_cam_hw_all_off(h),
               h->blocked);
    if (rc == 0 && (errors != 0u || pins != 0 || !pdx_cam_hw_all_off(h))) rc = -PDX_CAM_EIO;
    if (rc == 0 && level == PDX_CAM_HW_LEVEL_POWER) h->passed[mod_id] |= PDX_CAM_HW_PASS_POWER;
    if (rc == 0 && level == PDX_CAM_HW_LEVEL_CLOCK) h->passed[mod_id] |= PDX_CAM_HW_PASS_CLOCK;
    if (rc == 0 && level == PDX_CAM_HW_LEVEL_CCI) h->passed[mod_id] |= PDX_CAM_HW_PASS_CCI;
    if (rc == 0 && level == PDX_CAM_HW_LEVEL_ID) h->passed[mod_id] |= PDX_CAM_HW_PASS_ID;
    return rc;
}

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_HW_CORE_H */
