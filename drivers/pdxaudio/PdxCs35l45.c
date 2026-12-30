/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include "PdxCs35l45.h"

typedef struct {Cs35Step *p; unsigned n;} P;
static void w(P *p, uint32_t reg, uint32_t value) {if (p->n < CS35_MAX_STEPS) p->p[p->n++] = (Cs35Step){Cs35Write, reg, 0, value};}
static void u(P *p, uint32_t reg, uint32_t mask, uint32_t value) {if (p->n < CS35_MAX_STEPS) p->p[p->n++] = (Cs35Step){Cs35Update, reg, mask, value & mask};}
static void r(P *p, uint32_t reg) {if (p->n < CS35_MAX_STEPS) p->p[p->n++] = (Cs35Step){Cs35Read, reg, 0, 0};}
static void d(P *p, uint32_t ms) {if (p->n < CS35_MAX_STEPS) p->p[p->n++] = (Cs35Step){Cs35DelayMs, 0, 0, ms};}

unsigned cs35_init_program(Cs35Step *out, unsigned slot)
{
    P p = {out, 0};
    r(&p, CS35_DEVID);                 /* 0x35A450 or 0x35A460 */
    r(&p, CS35_REVID);
    r(&p, CS35_IRQ1_EINT_4);           /* bit 1: OTP boot done (the reset was released at least 2 ms before) */
    w(&p, CS35_IRQ1_EINT_4, 0x3u);
    /* The init patch Linux registers after reset (cs35l45-tables.c cs35l45_patch). */
    w(&p, CS35_TEST_KEY1, 0x55u);
    w(&p, CS35_TEST_KEY1, 0xaau);
    w(&p, CS35_TEST_KEY2, 0x55u);
    w(&p, CS35_TEST_KEY2, 0xaau);
    w(&p, 0x00006480u, 0x0830500Au);
    w(&p, 0x00007C60u, 0x1000850Bu);
    w(&p, CS35_BOOST_OV_CFG, 0x007000D0u);
    w(&p, CS35_LDPM_CONFIG, 0x0001B636u);
    w(&p, 0x00002C08u, 0x00000009u);
    w(&p, 0x00006850u, 0x0A30FFC4u);
    w(&p, 0x00003820u, 0x00040100u);
    w(&p, 0x00003824u, 0x00000000u);
    w(&p, 0x00007CFCu, 0x62870004u);
    w(&p, 0x00007C60u, 0x1001850Bu);
    w(&p, CS35_TEST_KEY1, 0u);
    w(&p, CS35_TEST_KEY2, 0u);
    w(&p, CS35_BOOST_CCM_CFG, 0xF0000003u);
    w(&p, CS35_BOOST_DCM_CFG, 0x08710220u);
    w(&p, CS35_ERROR_RELEASE, 0x00200000u);
    /* Board properties (stock dtbo): SDOUT high impedance when unused (asp-sdout-hiz-ctrl 3), GPIO2 as the interrupt output. */
    u(&p, CS35_ASP_CONTROL3, 0x3u, 0x3u);
    u(&p, CS35_INTB_GPIO2_MCLK_REF, 0x7u << 20, 2u << 20);
    /* Serial port: I2S, normal polarities, 16-bit RX slots and words, 48 kHz. */
    u(&p, CS35_ASP_CONTROL2, 0xff000000u | 0x700u | 0x40u | 0x4u, 16u << 24 | 2u << 8);
    u(&p, CS35_ASP_DATA_CONTROL5, 0x3fu, 16u);
    u(&p, CS35_GLOBAL_SAMPLE_RATE, 0x1fu, 0x03u);
    /* PLL from the bit clock (reference select 0): 48 kHz x 2 x 16 = 1.536 MHz, frequency code 0x1B (cs35l45_set_pll order). */
    u(&p, CS35_REFCLK_INPUT, 0x7u, 0u);
    u(&p, CS35_REFCLK_INPUT, 0x800u, 0x800u);
    u(&p, CS35_REFCLK_INPUT, 0x7e0u, 0x1bu << 5);
    u(&p, CS35_REFCLK_INPUT, 0x10u, 0u);
    u(&p, CS35_REFCLK_INPUT, 0x800u, 0u);
    u(&p, CS35_REFCLK_INPUT, 0x10u, 0x10u);
    /* The amplifier plays ASP RX1 directly; this amplifier's slot; the lowest PCM gain. */
    u(&p, CS35_DACPCM1_INPUT, 0x7fu, 0x08u);
    u(&p, CS35_ASP_FRAME_CONTROL5, 0x3fu, slot);
    u(&p, CS35_AMP_GAIN, 0x300u, CS35_PCM_GAIN << 8);
    /* Serial port block on. */
    u(&p, CS35_BLOCK_ENABLES2, 1u << 27, 1u << 27);
    return p.n;
}

unsigned cs35_power_up_program(Cs35Step *out)
{
    P p = {out, 0};
    u(&p, CS35_ASP_ENABLES1, 1u << 16, 1u << 16);   /* ASP RX1 */
    w(&p, CS35_GLOBAL_ENABLES, 1u);                 /* amplifier and boost per BLOCK_ENABLES (reset value 0x3323) */
    d(&p, 5);                                       /* CS35L45_POST_GLOBAL_EN_US */
    return p.n;
}

unsigned cs35_power_down_program(Cs35Step *out)
{
    P p = {out, 0};
    d(&p, 3);                                       /* CS35L45_PRE_GLOBAL_DIS_US */
    w(&p, CS35_GLOBAL_ENABLES, 0u);
    u(&p, CS35_ASP_ENABLES1, 1u << 16, 0u);
    return p.n;
}

unsigned cs35_status_program(Cs35Step *out)
{
    P p = {out, 0};
    r(&p, CS35_IRQ1_EINT_1);
    r(&p, CS35_IRQ1_EINT_3);
    w(&p, CS35_IRQ1_EINT_1, 0xffffffffu);
    w(&p, CS35_IRQ1_EINT_3, 0xffffffffu);
    return p.n;
}

uint32_t cs35_safe_pcm_ctrl_value(uint32_t cur_reg, int quarter_db, int mute)
{
    const uint32_t base = (cur_reg & ~CS35_PCM_VOL_MASK) | CS35_PCM_CTRL_KEEP_BIT;
    if (mute || quarter_db <= CS35_PCM_VOL_MUTE_QDB) return base | CS35_PCM_VOL_MUTE_CODE;
    if (quarter_db > 0) quarter_db = 0;
    if (quarter_db < -409) quarter_db = -409;
    return base | (((uint32_t)(quarter_db * 2)) & CS35_PCM_VOL_MASK);
}

int cs35_route_amp_vol_qdb(unsigned amp, int receiver_mode)
{
    if (!receiver_mode) return CS35_SPK_VOL_QDB;
    return amp == 0u ? CS35_RCV_AMP0_VOL_QDB : CS35_PCM_VOL_MUTE_QDB;
}


unsigned cs35_route_program(Cs35Step *out, unsigned amp, int receiver_mode)
{
    P p = {out, 0};
    const int qdb = cs35_route_amp_vol_qdb(amp, receiver_mode);
    const uint32_t low = cs35_safe_pcm_ctrl_value(CS35_PCM_CTRL_KEEP_BIT, qdb, qdb <= CS35_PCM_VOL_MUTE_QDB) & CS35_PCM_VOL_MASK;
    u(&p, CS35_AMP_PCM_CONTROL, CS35_PCM_VOL_MASK, low);
    r(&p, CS35_AMP_PCM_CONTROL);
    return p.n;
}

unsigned cs35_pcm_ctrl_read_program(Cs35Step *out)
{
    P p = {out, 0};
    r(&p, CS35_AMP_PCM_CONTROL);
    return p.n;
}

void cs35_run_start(Cs35Run *r, const Cs35Step *steps, unsigned count)
{
    r->steps = steps; r->count = count; r->index = 0; r->phase = 0; r->read_count = 0; r->pending = 0;
    for (unsigned i = 0; i < 4; ++i) r->reads[i] = 0;
}

static void be32(uint8_t *b, uint32_t v) {b[0] = (uint8_t)(v >> 24); b[1] = (uint8_t)(v >> 16); b[2] = (uint8_t)(v >> 8); b[3] = (uint8_t)v;}

int cs35_run_next(Cs35Run *r, Cs35Action *a)
{
    a->length = a->read_length = a->delay_ms = 0;
    if (r->index >= r->count) return Cs35Finished;
    const Cs35Step *s = &r->steps[r->index];
    if (r->phase == 4) {
        be32(a->bytes, s->reg); be32(a->bytes + 4, r->pending); a->length = 8;
        r->phase = 2;
        return Cs35Transfer;
    }
    switch (s->op) {
    case Cs35DelayMs:
        a->delay_ms = s->value;
        r->index++;
        return Cs35Wait;
    case Cs35Write: {
        uint32_t val = s->value;
        /* Hard safety guard: register 0x7000 MUST keep bit 20 set and NEVER be written 0. */
        if (s->reg == CS35_AMP_PCM_CONTROL) {
            val = val == 0u ? CS35_PCM_CTRL_MUTE_VAL : (val | CS35_PCM_CTRL_KEEP_BIT);
        }
        be32(a->bytes, s->reg); be32(a->bytes + 4, val); a->length = 8;
        r->phase = 2;
        return Cs35Transfer;
    }
    case Cs35Update:
    case Cs35Read:
        be32(a->bytes, s->reg); a->length = 4; a->read_length = 4;
        r->phase = s->op == Cs35Update ? 1 : 3;
        return Cs35Transfer;
    default:
        r->index = r->count;
        return Cs35Finished;
    }
}

void cs35_run_result(Cs35Run *r, uint32_t value)
{
    if (r->index >= r->count) return;
    const Cs35Step *s = &r->steps[r->index];
    if (r->phase == 1) {
        r->pending = (value & ~s->mask) | s->value;
        /* Hard safety guard: register 0x7000 MUST keep bit 20 set even if readback lost it. */
        if (s->reg == CS35_AMP_PCM_CONTROL) {
            r->pending |= CS35_PCM_CTRL_KEEP_BIT;
            if (r->pending == 0u) r->pending = CS35_PCM_CTRL_MUTE_VAL;
        }
        if (r->pending == value) {r->phase = 0; r->index++;} else r->phase = 4;
        return;
    }
    if (r->phase == 3 && r->read_count < 4) r->reads[r->read_count++] = value;
    r->phase = 0;
    r->index++;
}
