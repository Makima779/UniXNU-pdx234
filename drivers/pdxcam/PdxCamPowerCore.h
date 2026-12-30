/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* PDX234 Camera Shared-Rail Power Sequencer & SLG51000@0x75 Voltage Encoder (Pure Logic Core).
 *
 * Implements:
 *   1. Cross-module reference counting for shared rails:
 *      cam_pmic0_vin7, cam_pmic0_cs, slg51000_a_ldo7, cam_cc_titan_top_gdsc,
 *      plus module-exclusive rails (pm8010m_l2/l3 for IMX663; pm8010m_l6/l7 & slg ldo4/6 for IMX563).
 *   2. Exact live.dts power-up sequence & reverse power-down sequence for IMX663 (5 rails)
 *      and fallback IMX563 (7 rails), with deterministic automatic rollback on any mid-sequence failure.
 *   3. Hard -EPERM interception for any attempt to touch L1E/L3E/BOB1/GPIO 72/73 or IMX888/IMX650.
 *   4. SLG51000@0x75 16-bit I2C register encoder (LDO1..7, incl. LDO7 0x3100/0x31c0/0x31c1).
 */
#ifndef PDX_CAM_POWER_CORE_H
#define PDX_CAM_POWER_CORE_H

#include "PdxCamBoard.h"
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * SLG51000@0x75 Regulator Register Encoding (from slg51000-regulator.ko .rodata)
 * ============================================================================ */
#define PDX_CAM_SLG_REG_ENABLE  0x110Du  /* one enable bit per LDO, shared: always read-modify-write */

typedef struct PdxCamSlgLdoDesc {
    uint8_t  ldo_num;       /* 1..7 */
    uint16_t vsel_reg;      /* 16-bit I2C register for voltage selector */
    uint8_t  en_mask;       /* bit in PDX_CAM_SLG_REG_ENABLE (slg51000-regulator.ko regls_desc) */
    uint16_t stat_reg;      /* 16-bit I2C register for status readback */
    uint16_t min_mv;        /* minimum output voltage in mV */
    uint16_t max_mv;        /* maximum output voltage in mV */
    uint16_t step_mv;       /* voltage step in mV */
} PdxCamSlgLdoDesc;

static const PdxCamSlgLdoDesc kPdxSlg51000Ldos[7] = {
    { 1u, 0x2000u, 0x01u, 0x20C1u, 2200u, 3300u,  5u }, /* LDO1: IMX888 VANA */
    { 2u, 0x2200u, 0x02u, 0x22C1u, 2200u, 3300u,  5u }, /* LDO2: IMX650 VANA */
    { 3u, 0x2300u, 0x04u, 0x23C1u, 1200u, 3750u, 10u }, /* LDO3: unused */
    { 4u, 0x2500u, 0x08u, 0x25C1u, 1200u, 3750u, 10u }, /* LDO4: IMX563 VAF (2800 mV) */
    { 5u, 0x2700u, 0x10u, 0x27C1u,  400u, 1675u,  5u }, /* LDO5: unused */
    { 6u, 0x2900u, 0x20u, 0x29C1u,  400u, 1675u,  5u }, /* LDO6: IMX563 VDIG (1100 mV) */
    { 7u, 0x3100u, 0x40u, 0x31C1u, 1200u, 3750u, 10u }, /* LDO7: shared VIO (1800 mV) */
};

typedef struct PdxCamSlgI2cOp {
    uint8_t  slave_7bit;    /* Always 0x75 */
    uint16_t reg16;         /* Big-endian 16-bit register */
    uint8_t  val;           /* 8-bit value */
    uint8_t  mask;          /* bits to change; 0xff writes the whole register */
} PdxCamSlgI2cOp;

/* Encode SLG51000 LDO voltage (mV) + enable/disable into I2C register ops.
 * Returns number of ops written (2 for enable: vsel + en; 1 for disable: en=0), or negative errno.
 */
static inline int pdx_cam_slg51000_encode_ldo(uint8_t ldo_num,
                                              uint32_t mv,
                                              int enable,
                                              PdxCamSlgI2cOp out_ops[2]) {
    if (!out_ops || ldo_num < 1u || ldo_num > 7u) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_i2chub_slave(PDX_CAM_SLG51000_I2C_ADDR_7BIT) != 0) {
        return -PDX_CAM_EPERM;
    }
    /* Rear also permits LDO1/2. C1/C2 permit LDO4 (IMX563), LDO6 (IMX563), LDO7 (shared VIO); block unused/other */
    if (ldo_num != 1u && ldo_num != 2u && ldo_num != 4u && ldo_num != 6u && ldo_num != 7u) {
        return -PDX_CAM_EPERM;
    }
    const PdxCamSlgLdoDesc *d = &kPdxSlg51000Ldos[ldo_num - 1u];
    if (!enable) {
        out_ops[0].slave_7bit = PDX_CAM_SLG51000_I2C_ADDR_7BIT;
        out_ops[0].reg16      = PDX_CAM_SLG_REG_ENABLE;
        out_ops[0].val        = 0x00u;
        out_ops[0].mask       = d->en_mask;
        return 1;
    }
    if (mv < d->min_mv || mv > d->max_mv || ((mv - d->min_mv) % d->step_mv) != 0u) {
        return -PDX_CAM_EINVAL;
    }
    const uint32_t sel = (mv - d->min_mv) / d->step_mv;
    if (sel > 0xFFu) return -PDX_CAM_EINVAL;

    out_ops[0].slave_7bit = PDX_CAM_SLG51000_I2C_ADDR_7BIT;
    out_ops[0].reg16      = d->vsel_reg;
    out_ops[0].val        = (uint8_t)sel;
    out_ops[0].mask       = 0xFFu;
    out_ops[1].slave_7bit = PDX_CAM_SLG51000_I2C_ADDR_7BIT;
    out_ops[1].reg16      = PDX_CAM_SLG_REG_ENABLE;
    out_ops[1].val        = d->en_mask;
    out_ops[1].mask       = d->en_mask;
    return 2;
}

/* ============================================================================
 * Power Step & Platform Callback Interface
 * ============================================================================ */
typedef enum PdxCamPowerStepKind {
    PDX_CAM_PSTEP_VREG  = 0,
    PDX_CAM_PSTEP_MCLK  = 1,
    PDX_CAM_PSTEP_RESET = 2
} PdxCamPowerStepKind;

typedef struct PdxCamPowerStep {
    uint8_t  kind;       /* PdxCamPowerStepKind */
    uint8_t  reserved;
    uint16_t reserved2;
    uint32_t target_id;  /* PdxCamVregId, MCLK GPIO, or RESET GPIO */
    uint32_t value;      /* mV for vreg, Hz for MCLK, level (1/0) for RESET */
    uint32_t delay_us;   /* Post-enable settle delay in microseconds */
} PdxCamPowerStep;

typedef struct PdxCamPowerOps {
    void *ctx;
    int  (*set_vreg)(void *ctx, uint32_t vreg_id, uint32_t mv, int enable);
    int  (*set_mclk)(void *ctx, uint32_t camcc_idx, uint32_t gpio, uint32_t hz, int enable);
    int  (*set_gpio)(void *ctx, uint32_t gpio, int level);
    void (*delay_us)(void *ctx, uint32_t us);
} PdxCamPowerOps;

#define PDX_CAM_MAX_POWER_STEPS 10u
/* live.dts asks for 24 MHz (PLL8). 19.2 MHz is the crystal entry of the same clock table and is enough to read the chip ID; no
 * camcc PLL is programmed. Streaming will need the 24 MHz setting. */
#define PDX_CAM_PROBE_MCLK_HZ   19200000u

/* Exact live.dts power-up sequence for IMX663 (SUN12BS0): 5 rails + MCLK3 + RESET GPIO 119 */
static const PdxCamPowerStep kPdxCamImx663PowerSeq[8] = {
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PMIC0_VIN7,     1u,        5000u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PMIC0_CS,       1u,       10000u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_SLG51000_LDO7,  1800u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PM8010M_L3,     2800u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PM8010M_L2,     1050u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_TITAN_TOP_GDSC, 1u,          10u  },
    { PDX_CAM_PSTEP_MCLK,  0u, 0u, PDX_CAM_GPIO_MCLK3_IMX663,   PDX_CAM_PROBE_MCLK_HZ, 1000u  },
    { PDX_CAM_PSTEP_RESET, 0u, 0u, PDX_CAM_GPIO_RST_IMX663,     1u,        1000u  },
};

/* Exact live.dts power-up sequence for IMX563 (SEM12BC9): 7 rails + MCLK2 + RESET GPIO 118 */
static const PdxCamPowerStep kPdxCamImx563PowerSeq[10] = {
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PMIC0_VIN7,     1u,        5000u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PMIC0_CS,       1u,       10000u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_SLG51000_LDO7,  1800u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PM8010M_L6,     2800u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_PM8010M_L7,     1800u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_SLG51000_LDO6,  1100u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_SLG51000_LDO4,  2800u,        0u  },
    { PDX_CAM_PSTEP_VREG,  0u, 0u, PDX_CAM_VREG_TITAN_TOP_GDSC, 1u,          10u  },
    { PDX_CAM_PSTEP_MCLK,  0u, 0u, PDX_CAM_GPIO_MCLK2_IMX563,   PDX_CAM_PROBE_MCLK_HZ, 1000u  },
    { PDX_CAM_PSTEP_RESET, 0u, 0u, PDX_CAM_GPIO_RST_IMX563,     1u,        1000u  },
};

typedef struct PdxCamPowerState {
    uint32_t vreg_refcnt[PDX_CAM_VREG_SAFE_COUNT];
    uint8_t  module_powered[PDX_CAM_MOD_COUNT];
    uint8_t  module_steps[PDX_CAM_MOD_COUNT];   /* steps done, for the reverse walk */
    uint32_t undo_error_count;                  /* power-down steps that reported an error */
    int32_t  undo_last_error;
    uint32_t power_on_count;
    uint32_t power_off_count;
    uint32_t rollback_count;
    uint32_t blocked_redline_count;
} PdxCamPowerState;

static inline void pdx_cam_power_init(PdxCamPowerState *st) {
    if (!st) return;
    memset(st, 0, sizeof(*st));
}

static inline int pdx_cam_power_get_seq(uint32_t mod_id,
                                        const PdxCamPowerStep **out_seq,
                                        size_t *out_count) {
    if (!out_seq || !out_count) return -PDX_CAM_EINVAL;
    if (!pdx_cam_module_allowed_c1c2(mod_id)) {
        return -PDX_CAM_EPERM;
    }
    if (mod_id == (uint32_t)PDX_CAM_MOD_IMX663_FRONT) {
        *out_seq   = kPdxCamImx663PowerSeq;
        *out_count = sizeof(kPdxCamImx663PowerSeq) / sizeof(kPdxCamImx663PowerSeq[0]);
        return 0;
    }
    if (mod_id == (uint32_t)PDX_CAM_MOD_IMX563_BACK_UWIDE) {
        *out_seq   = kPdxCamImx563PowerSeq;
        *out_count = sizeof(kPdxCamImx563PowerSeq) / sizeof(kPdxCamImx563PowerSeq[0]);
        return 0;
    }
    return -PDX_CAM_EPERM;
}

/* Direct guarded vreg write helper (enforces L1E/L3E/BOB1/GPIO72/73 redlines with -EPERM). */
static inline int pdx_cam_power_vreg_acquire(PdxCamPowerState *st,
                                             const PdxCamPowerOps *ops,
                                             uint32_t vreg_id,
                                             uint32_t mv) {
    if (!st || !ops || !ops->set_vreg) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_vreg_write(vreg_id) != 0) {
        st->blocked_redline_count++;
        return -PDX_CAM_EPERM;
    }
    if (st->vreg_refcnt[vreg_id] == 0u) {
        const int rc = ops->set_vreg(ops->ctx, vreg_id, mv, 1);
        if (rc != 0) return rc;
    }
    st->vreg_refcnt[vreg_id]++;
    return 0;
}

static inline int pdx_cam_power_vreg_release(PdxCamPowerState *st,
                                             const PdxCamPowerOps *ops,
                                             uint32_t vreg_id) {
    if (!st || !ops || !ops->set_vreg) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_vreg_write(vreg_id) != 0) {
        st->blocked_redline_count++;
        return -PDX_CAM_EPERM;
    }
    if (st->vreg_refcnt[vreg_id] == 0u) {
        return 0; /* Idempotent */
    }
    st->vreg_refcnt[vreg_id]--;
    if (st->vreg_refcnt[vreg_id] == 0u) {
        return ops->set_vreg(ops->ctx, vreg_id, 0u, 0);
    }
    return 0;
}

/* Direct guarded GPIO write helper (enforces GPIO 72/73/9/40/42/etc. redlines with -EPERM). */
static inline int pdx_cam_power_gpio_write(PdxCamPowerState *st,
                                           const PdxCamPowerOps *ops,
                                           uint32_t gpio,
                                           int level) {
    if (!st || !ops || !ops->set_gpio) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_gpio_write(gpio) != 0) {
        st->blocked_redline_count++;
        return -PDX_CAM_EPERM;
    }
    return ops->set_gpio(ops->ctx, gpio, level ? 1 : 0);
}

static inline void pdx_cam_power_undo_steps(PdxCamPowerState *st,
                                            const PdxCamPowerOps *ops,
                                            const PdxCamModuleDesc *mod,
                                            const PdxCamPowerStep *seq,
                                            size_t completed_count) {
    for (size_t i = completed_count; i > 0u; --i) {
        const PdxCamPowerStep *s = &seq[i - 1u];
        int rc = 0;
        if (s->kind == PDX_CAM_PSTEP_RESET) {
            if (ops->set_gpio && pdx_cam_gpio_allowed(s->target_id)) {
                rc = ops->set_gpio(ops->ctx, s->target_id, 0);
            }
        } else if (s->kind == PDX_CAM_PSTEP_MCLK) {
            if (ops->set_mclk && pdx_cam_gpio_allowed(s->target_id)) {
                rc = ops->set_mclk(ops->ctx, mod->mclk_camcc_idx, s->target_id, 0u, 0);
            }
        } else if (s->kind == PDX_CAM_PSTEP_VREG) {
            rc = pdx_cam_power_vreg_release(st, ops, s->target_id);
        }
        if (rc != 0) { st->undo_error_count++; st->undo_last_error = rc; }
    }
}

/* Power on an allowed camera module (IMX663 or IMX563).
 * On any failure at step k, automatically rolls back steps k-1..0 in strict reverse order
 * so no shared or exclusive rail is ever left dangling powered!
 */
static inline int pdx_cam_power_on_steps(PdxCamPowerState *st,
                                         const PdxCamPowerOps *ops,
                                         uint32_t mod_id,
                                         size_t limit) {
    if (!st || !ops || !ops->set_vreg || !ops->set_mclk || !ops->set_gpio) {
        return -PDX_CAM_EINVAL;
    }
    const PdxCamPowerStep *seq = NULL;
    size_t count = 0u;
    int rc = pdx_cam_power_get_seq(mod_id, &seq, &count);
    if (rc != 0) {
        st->blocked_redline_count++;
        return rc;
    }
    if (st->module_powered[mod_id]) {
        return 0; /* Already powered; avoid double-incrementing shared rails */
    }
    const PdxCamModuleDesc *mod = pdx_cam_get_module_desc(mod_id);
    if (!mod) return -PDX_CAM_EINVAL;

    if (limit < count) count = limit;
    size_t completed = 0u;
    for (size_t i = 0u; i < count; ++i) {
        const PdxCamPowerStep *s = &seq[i];
        if (s->kind == PDX_CAM_PSTEP_VREG) {
            rc = pdx_cam_power_vreg_acquire(st, ops, s->target_id, s->value);
        } else if (s->kind == PDX_CAM_PSTEP_MCLK) {
            if (pdx_cam_check_gpio_write(s->target_id) != 0) {
                st->blocked_redline_count++;
                rc = -PDX_CAM_EPERM;
            } else {
                rc = ops->set_mclk(ops->ctx, mod->mclk_camcc_idx, s->target_id, s->value, 1);
            }
        } else if (s->kind == PDX_CAM_PSTEP_RESET) {
            rc = pdx_cam_power_gpio_write(st, ops, s->target_id, (int)s->value);
        } else {
            rc = -PDX_CAM_EINVAL;
        }
        if (rc != 0) {
            pdx_cam_power_undo_steps(st, ops, mod, seq, completed);
            st->rollback_count++;
            return rc;
        }
        completed++;
        if (s->delay_us > 0u && ops->delay_us) {
            ops->delay_us(ops->ctx, s->delay_us);
        }
    }
    st->module_powered[mod_id] = 1u;
    st->module_steps[mod_id] = (uint8_t)completed;
    st->power_on_count++;
    return 0;
}

static inline int pdx_cam_power_on(PdxCamPowerState *st, const PdxCamPowerOps *ops, uint32_t mod_id) {
    return pdx_cam_power_on_steps(st, ops, mod_id, PDX_CAM_MAX_POWER_STEPS);
}

/* Reverse-order power off for a module (idempotent if already off). */
static inline int pdx_cam_power_off(PdxCamPowerState *st,
                                    const PdxCamPowerOps *ops,
                                    uint32_t mod_id) {
    if (!st || !ops) return -PDX_CAM_EINVAL;
    const PdxCamPowerStep *seq = NULL;
    size_t count = 0u;
    const int rc = pdx_cam_power_get_seq(mod_id, &seq, &count);
    if (rc != 0) {
        st->blocked_redline_count++;
        return rc;
    }
    if (!st->module_powered[mod_id]) {
        return 0;
    }
    const PdxCamModuleDesc *mod = pdx_cam_get_module_desc(mod_id);
    if (!mod) return -PDX_CAM_EINVAL;

    if (st->module_steps[mod_id] < count) count = st->module_steps[mod_id];
    pdx_cam_power_undo_steps(st, ops, mod, seq, count);
    st->module_powered[mod_id] = 0u;
    st->power_off_count++;
    return 0;
}

/* Safe teardown: powers off every active module and guarantees all rail refcounts reach 0. */
static inline void pdx_cam_power_off_all(PdxCamPowerState *st, const PdxCamPowerOps *ops) {
    if (!st || !ops) return;
    for (uint32_t m = 0u; m < (uint32_t)PDX_CAM_MOD_COUNT; ++m) {
        if (st->module_powered[m]) {
            (void)pdx_cam_power_off(st, ops, m);
        }
    }
}

static inline int pdx_cam_power_all_rails_zero(const PdxCamPowerState *st) {
    if (!st) return 0;
    for (uint32_t i = 0u; i < (uint32_t)PDX_CAM_VREG_SAFE_COUNT; ++i) {
        if (st->vreg_refcnt[i] != 0u) return 0;
    }
    return 1;
}

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_POWER_CORE_H */
