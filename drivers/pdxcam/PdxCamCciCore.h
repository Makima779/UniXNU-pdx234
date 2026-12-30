/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* SM8550 CCI (Camera Control Interface) read-only I2C core.
 *
 * NM-CAM c10 rewrite. Every offset, bit and command code below was taken from this phone's own camera.ko
 * (cam_cci_init / cam_cci_set_clk_param / cam_cci_read / cam_cci_irq); see runs/nm-cam-c10/cci-dis1.txt.
 * The C0-3 version had wrong master bases, timing packing, reset mask, IRQ bits and command codes.
 *
 * Status is polled; the CCI interrupt line is never enabled at the GIC. CCI2 is refused. c12 adds a one-register write; which
 * registers and values may be written is decided by the caller's whitelist (PdxCamStreamCore.h).
 */
#ifndef PDX_CAM_CCI_CORE_H
#define PDX_CAM_CCI_CORE_H

#include "PdxCamBoard.h"
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PDX_CCI_REG_HW_VERSION          0x0000u
#define PDX_CCI_REG_RESET_CMD           0x0004u
#define PDX_CCI_REG_QUEUE_START         0x0008u
#define PDX_CCI_REG_HALT_REQ            0x0034u

/* Per-master registers: Master 0 at 0x100, Master 1 at 0x200. */
#define PDX_CCI_M_BASE(m)               (0x0100u + (uint32_t)(m) * 0x0100u)
#define PDX_CCI_M_SCL_CTL(m)            (PDX_CCI_M_BASE(m) + 0x00u)
#define PDX_CCI_M_SDA_CTL_0(m)          (PDX_CCI_M_BASE(m) + 0x04u)
#define PDX_CCI_M_SDA_CTL_1(m)          (PDX_CCI_M_BASE(m) + 0x08u)
#define PDX_CCI_M_SDA_CTL_2(m)          (PDX_CCI_M_BASE(m) + 0x0cu)
#define PDX_CCI_M_MISC_CTL(m)           (PDX_CCI_M_BASE(m) + 0x10u)
#define PDX_CCI_M_READ_DATA(m)          (PDX_CCI_M_BASE(m) + 0x18u)
#define PDX_CCI_M_READ_BUF_LEVEL(m)     (PDX_CCI_M_BASE(m) + 0x1cu)
#define PDX_CCI_M_RD_THRESHOLD(m)       (PDX_CCI_M_BASE(m) + 0x20u)

/* Queue registers: 0x300 + 0x200 * master + 0x100 * queue. Reads go through queue 1, as in cam_cci_read. */
#define PDX_CCI_Q_BASE(m, q)            (0x0300u + (uint32_t)(m) * 0x0200u + (uint32_t)(q) * 0x0100u)
#define PDX_CCI_Q_EXEC_WORD_CNT(m, q)   (PDX_CCI_Q_BASE(m, q) + 0x00u)
#define PDX_CCI_Q_CUR_WORD_CNT(m, q)    (PDX_CCI_Q_BASE(m, q) + 0x04u)
#define PDX_CCI_Q_LOAD_DATA(m, q)       (PDX_CCI_Q_BASE(m, q) + 0x10u)
#define PDX_CCI_Q_START_BIT(m, q)       (1u << ((uint32_t)(m) * 2u + (uint32_t)(q)))
#define PDX_CCI_READ_QUEUE              1u

#define PDX_CCI_REG_IRQ_GLOBAL_CLEAR    0x0c00u
#define PDX_CCI_REG_IRQ_MASK_0          0x0c04u
#define PDX_CCI_REG_IRQ_CLEAR_0         0x0c08u
#define PDX_CCI_REG_IRQ_STATUS_0        0x0c0cu
#define PDX_CCI_REG_IRQ_MASK_1          0x0c10u
#define PDX_CCI_REG_IRQ_CLEAR_1         0x0c14u
#define PDX_CCI_REG_IRQ_STATUS_1        0x0c18u

#define PDX_CCI_RESET_ALL_MASK          0x0f73f3f7u
#define PDX_CCI_IRQ_MASK_0_VALUE        0x7fff7ff7u
#define PDX_CCI_IRQ_MASK_1_VALUE        0x00110000u

#define PDX_CCI_IRQ_RST_DONE            (1u << 24)
#define PDX_CCI_IRQ_RD_DONE(m)          ((m) ? (1u << 12) : (1u << 0))
#define PDX_CCI_IRQ_REPORT(m)           ((m) ? (1u << 20) : (1u << 8))   /* queue 1 */
#define PDX_CCI_IRQ_HALT_ACK(m)         ((m) ? (1u << 26) : (1u << 25))
#define PDX_CCI_IRQ_ERRORS(m)           ((m) ? 0x60ee6000u : 0x18000ee6u)
#define PDX_CCI_IRQ_NACK(m)             ((m) ? 0x60000000u : 0x18000000u)

#define PDX_CCI_CMD_SET_PARAM           0x1u
#define PDX_CCI_CMD_LOCK                0x6u
#define PDX_CCI_CMD_UNLOCK              0x7u
#define PDX_CCI_CMD_REPORT              0x308u      /* cam_cci_load_report_cmd, report id 0 */
#define PDX_CCI_CMD_WRITE               0x9u        /* cam_cci_data_queue: byte count at bit 4, then address high, low, data */
#define PDX_CCI_CMD_READ                0xau
#define PDX_CCI_CMD_WRITE_DISABLE_P     0xbu

#define PDX_CCI_MAX_READ_BYTES          4u
#define PDX_CCI_READ_WORDS              5u

/* The only timing used: the live.dts standard-mode (100 kHz) set for a 37.5 MHz cci_clk. c10 runs cci_clk from the 19.2 MHz
 * crystal so no camcc PLL has to be started; the same counts then give about 51 kHz, still a legal I2C speed. */
typedef struct PdxCamCciTiming {
    uint16_t thigh, tlow, tsu_sto, tsu_sta, thd_dat, thd_sta, tbuf;
    uint8_t  scl_stretch_en, trdhld, tsp;
} PdxCamCciTiming;

typedef enum PdxCamCciSpeed {
    PDX_CCI_SPEED_100KHZ  = 0,
    PDX_CCI_SPEED_400KHZ  = 1,
    PDX_CCI_SPEED_1000KHZ = 2,
    PDX_CCI_SPEED_COUNT   = 3
} PdxCamCciSpeed;

static const PdxCamCciTiming kPdxCciTimings[PDX_CCI_SPEED_COUNT] = {
    { 0xC9u, 0xAEu, 0xCCu, 0xE7u, 0x16u, 0xA2u, 0xE3u, 0u, 6u, 3u },
    { 0x26u, 0x38u, 0x28u, 0x28u, 0x16u, 0x23u, 0x3Eu, 0u, 6u, 3u },
    { 0x10u, 0x16u, 0x11u, 0x12u, 0x10u, 0x0Fu, 0x18u, 0u, 3u, 3u },
};

typedef struct PdxCamCciIo {
    void *ctx;
    uint32_t (*rd)(void *ctx, uint32_t offset);
    void     (*wr)(void *ctx, uint32_t offset, uint32_t val);
    void     (*delay_us)(void *ctx, uint32_t us);
} PdxCamCciIo;

typedef struct PdxCamCciCtx {
    uint32_t    bus;
    uint32_t    hw_version;
    PdxCamCciIo io;
    uint32_t    tx_count, rx_count, nack_count, error_count, timeout_count, recover_count;
    uint32_t    last_status;     /* IRQ_STATUS_0 at the end of the last transfer */
    uint32_t    last_level;      /* READ_BUF_LEVEL of the last read */
    uint32_t    last_words;      /* CUR_WORD_CNT after loading the last read */
} PdxCamCciCtx;

static inline uint32_t pdx_cci_pack_set_param(uint8_t slave_7bit) {
    /* retries (bits 17:16) and id_map (bits 25:18) stay zero: one attempt, so a NACK is reported as a NACK. */
    return PDX_CCI_CMD_SET_PARAM | ((uint32_t)(slave_7bit & 0x7fu) << 4);
}

/* The words cam_cci_read loads: SET_PARAM, LOCK, the 16-bit address written without a stop, READ, UNLOCK. */
static inline size_t pdx_cci_pack_read16(uint8_t slave_7bit, uint16_t reg16, size_t read_len,
                                         uint32_t out[PDX_CCI_READ_WORDS]) {
    if (!out || read_len == 0u ||
        read_len > PDX_CCI_MAX_READ_BYTES || slave_7bit > 0x7fu) return 0u;
    out[0] = pdx_cci_pack_set_param(slave_7bit);
    out[1] = PDX_CCI_CMD_LOCK;
    out[2] = PDX_CCI_CMD_WRITE_DISABLE_P | (2u << 4) | ((uint32_t)(reg16 >> 8) << 8) | ((uint32_t)(reg16 & 0xffu) << 16);
    out[3] = PDX_CCI_CMD_READ | ((uint32_t)read_len << 4);
    out[4] = PDX_CCI_CMD_UNLOCK;
    return PDX_CCI_READ_WORDS;
}

static inline void pdx_cci_clear_irqs(PdxCamCciCtx *c) {
    c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_CLEAR_0, c->io.rd(c->io.ctx, PDX_CCI_REG_IRQ_STATUS_0));
    c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_CLEAR_1, c->io.rd(c->io.ctx, PDX_CCI_REG_IRQ_STATUS_1));
    c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_GLOBAL_CLEAR, 1u);
}

/* Waits for any bit of want; returns the status seen, or 0 when none came within limit_us. */
static inline uint32_t pdx_cci_wait(PdxCamCciCtx *c, uint32_t want, uint32_t limit_us) {
    for (uint32_t us = 0u;; us += 20u) {
        const uint32_t st = c->io.rd(c->io.ctx, PDX_CCI_REG_IRQ_STATUS_0);
        if (st & want) return st;
        if (us >= limit_us) return 0u;
        if (c->io.delay_us) c->io.delay_us(c->io.ctx, 20u);
    }
}

static inline int pdx_cci_reset(PdxCamCciCtx *c) {
    pdx_cci_clear_irqs(c);
    c->io.wr(c->io.ctx, PDX_CCI_REG_RESET_CMD, PDX_CCI_RESET_ALL_MASK);
    const uint32_t st = pdx_cci_wait(c, PDX_CCI_IRQ_RST_DONE, 100000u);
    c->last_status = st;
    pdx_cci_clear_irqs(c);
    if (!st) { c->timeout_count++; return -PDX_CAM_ETIMEDOUT; }
    return 0;
}

static inline int pdx_cci_init(PdxCamCciCtx *c, uint32_t bus, const PdxCamCciIo *io) {
    if (!c || !io || !io->rd || !io->wr) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_cci_bus(bus) != 0) return -PDX_CAM_EPERM;
    memset(c, 0, sizeof(*c));
    c->bus = bus;
    c->io  = *io;
    c->hw_version = c->io.rd(c->io.ctx, PDX_CCI_REG_HW_VERSION);
    if (c->hw_version == 0u || c->hw_version == 0xffffffffu) return -PDX_CAM_ENODEV;
    /* The status registers only latch what the masks let through. */
    c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_MASK_0, PDX_CCI_IRQ_MASK_0_VALUE);
    c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_MASK_1, PDX_CCI_IRQ_MASK_1_VALUE);
    const int rc = pdx_cci_reset(c);
    if (rc != 0) {
        c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_MASK_0, 0u);
        c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_MASK_1, 0u);
    }
    return rc;
}

static inline void pdx_cci_shutdown(PdxCamCciCtx *c) {
    if (!c || !c->io.wr) return;
    c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_MASK_0, 0u);
    c->io.wr(c->io.ctx, PDX_CCI_REG_IRQ_MASK_1, 0u);
    pdx_cci_clear_irqs(c);
}

static inline int pdx_cci_configure_timing(PdxCamCciCtx *c, uint32_t master, PdxCamCciSpeed speed) {
    if (!c || master > 1u || (uint32_t)speed >= (uint32_t)PDX_CCI_SPEED_COUNT) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_cci_bus(c->bus) != 0) return -PDX_CAM_EPERM;
    const PdxCamCciTiming *t = &kPdxCciTimings[speed];
    c->io.wr(c->io.ctx, PDX_CCI_M_SCL_CTL(master),   ((uint32_t)t->thigh << 16) | t->tlow);
    c->io.wr(c->io.ctx, PDX_CCI_M_SDA_CTL_0(master), ((uint32_t)t->tsu_sto << 16) | t->tsu_sta);
    c->io.wr(c->io.ctx, PDX_CCI_M_SDA_CTL_1(master), ((uint32_t)t->thd_dat << 16) | t->thd_sta);
    c->io.wr(c->io.ctx, PDX_CCI_M_SDA_CTL_2(master), t->tbuf);
    c->io.wr(c->io.ctx, PDX_CCI_M_MISC_CTL(master),
             ((uint32_t)t->scl_stretch_en << 8) | ((uint32_t)t->trdhld << 4) | t->tsp);
    c->io.wr(c->io.ctx, PDX_CCI_M_RD_THRESHOLD(master), 0x30u);
    return 0;
}

/* After an error or a timeout: halt the master, wait for the acknowledge, reset the block. */
static inline void pdx_cci_recover_master(PdxCamCciCtx *c, uint32_t master) {
    pdx_cci_clear_irqs(c);
    c->io.wr(c->io.ctx, PDX_CCI_REG_HALT_REQ, 1u << master);
    (void)pdx_cci_wait(c, PDX_CCI_IRQ_HALT_ACK(master), 10000u);
    const uint32_t keep = c->last_status;
    (void)pdx_cci_reset(c);
    c->last_status = keep;
    c->recover_count++;
}

static inline int pdx_read_internal(int wideVcm,PdxCamCciCtx *c, uint32_t master, uint8_t slave_7bit, uint16_t reg16,
                                 uint8_t *out_buf, size_t read_len) {
    uint32_t words[PDX_CCI_READ_WORDS];
    if (!c || master > 1u || !out_buf) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_cci_bus(c->bus) != 0) return -PDX_CAM_EPERM;
    const size_t n = pdx_cci_pack_read16(slave_7bit, reg16, read_len, words);
    if (n == 0u) return -PDX_CAM_EINVAL;
    if (wideVcm) {
        if (c->bus != 1 || master || slave_7bit != 12 || reg16 || read_len != 2) return -PDX_CAM_EPERM;
        words[2] = PDX_CCI_CMD_WRITE_DISABLE_P | (1u<<4); /* 8-bit subaddress 0 */
    }

    pdx_cci_clear_irqs(c);
    c->last_level = 0u;
    for (size_t i = 0u; i < n; ++i) c->io.wr(c->io.ctx, PDX_CCI_Q_LOAD_DATA(master, PDX_CCI_READ_QUEUE), words[i]);
    c->last_words = c->io.rd(c->io.ctx, PDX_CCI_Q_CUR_WORD_CNT(master, PDX_CCI_READ_QUEUE));
    c->io.wr(c->io.ctx, PDX_CCI_Q_EXEC_WORD_CNT(master, PDX_CCI_READ_QUEUE), c->last_words);
    c->io.wr(c->io.ctx, PDX_CCI_REG_QUEUE_START, PDX_CCI_Q_START_BIT(master, PDX_CCI_READ_QUEUE));

    const uint32_t st = pdx_cci_wait(c, PDX_CCI_IRQ_RD_DONE(master) | PDX_CCI_IRQ_ERRORS(master), 100000u);
    c->last_status = st ? st : c->io.rd(c->io.ctx, PDX_CCI_REG_IRQ_STATUS_0);
    if (!st) {
        c->timeout_count++;
        pdx_cci_recover_master(c, master);
        return -PDX_CAM_ETIMEDOUT;
    }
    if (st & PDX_CCI_IRQ_ERRORS(master)) {
        if (st & PDX_CCI_IRQ_NACK(master)) c->nack_count++; else c->error_count++;
        pdx_cci_recover_master(c, master);
        return -PDX_CAM_EIO;
    }
    /* The FIFO holds one leading byte (the slave address) before the data: read_len / 4 + 1 words. */
    const uint32_t want_words = (uint32_t)(read_len / 4u) + 1u;
    c->last_level = c->io.rd(c->io.ctx, PDX_CCI_M_READ_BUF_LEVEL(master));
    if (c->last_level != want_words) {
        c->error_count++;
        pdx_cci_recover_master(c, master);
        return -PDX_CAM_EIO;
    }
    size_t at = 0u;
    for (uint32_t w = 0u; w < want_words; ++w) {
        const uint32_t v = c->io.rd(c->io.ctx, PDX_CCI_M_READ_DATA(master));
        for (uint32_t b = (w == 0u) ? 1u : 0u; b < 4u && at < read_len; ++b) out_buf[at++] = (uint8_t)(v >> (8u * b));
    }
    pdx_cci_clear_irqs(c);
    c->rx_count++;
    return 0;
}

static inline int pdx_cci_read16(PdxCamCciCtx *c,uint32_t master,uint8_t slave,uint16_t reg,uint8_t *dst,size_t n){
    return pdx_read_internal(0,c,master,slave,reg,dst,n);
}

static inline int pdx_cci_tx(PdxCamCciCtx *c,unsigned master,const uint32_t *words,unsigned count){
    pdx_cci_clear_irqs(c);
    for (size_t i = 0u; i < count; ++i) c->io.wr(c->io.ctx, PDX_CCI_Q_LOAD_DATA(master, PDX_CCI_READ_QUEUE), words[i]);
    c->last_words = c->io.rd(c->io.ctx, PDX_CCI_Q_CUR_WORD_CNT(master, PDX_CCI_READ_QUEUE));
    c->io.wr(c->io.ctx, PDX_CCI_Q_EXEC_WORD_CNT(master, PDX_CCI_READ_QUEUE), c->last_words);
    c->io.wr(c->io.ctx, PDX_CCI_REG_QUEUE_START, PDX_CCI_Q_START_BIT(master, PDX_CCI_READ_QUEUE));
    const uint32_t st = pdx_cci_wait(c, PDX_CCI_IRQ_REPORT(master) | PDX_CCI_IRQ_ERRORS(master), 100000u);
    c->last_status = st ? st : c->io.rd(c->io.ctx, PDX_CCI_REG_IRQ_STATUS_0);
    if (!st || (st & PDX_CCI_IRQ_ERRORS(master))) {
        if (!st) c->timeout_count++; else if (st & PDX_CCI_IRQ_NACK(master)) c->nack_count++; else c->error_count++;
        pdx_cci_recover_master(c, master);
        return st ? -PDX_CAM_EIO : -PDX_CAM_ETIMEDOUT;
    }
    pdx_cci_clear_irqs(c);
    c->tx_count++;
    return 0;
}

/* Writes one 8-bit register: SET_PARAM, LOCK, WRITE, UNLOCK, REPORT on queue 1; done when the report arrives without an error bit. */
static inline int pdx_cci_write8(PdxCamCciCtx *c, uint32_t master, uint8_t slave_7bit, uint16_t reg16, uint8_t value) {
    if (!c || master > 1u || slave_7bit > 0x7fu) return -PDX_CAM_EINVAL;
    if (pdx_cam_check_cci_bus(c->bus) != 0) return -PDX_CAM_EPERM;
    const uint32_t words[5] = {
        pdx_cci_pack_set_param(slave_7bit), PDX_CCI_CMD_LOCK,
        PDX_CCI_CMD_WRITE | (3u << 4) | ((uint32_t)(reg16 >> 8) << 8) | ((uint32_t)(reg16 & 0xffu) << 16) | ((uint32_t)value << 24),
        PDX_CCI_CMD_UNLOCK, PDX_CCI_CMD_REPORT,
    };
    return pdx_cci_tx(c,master,words,5);
}

static inline int pdx_cci_read_reg16_u16_be(PdxCamCciCtx *c, uint32_t master, uint8_t slave_7bit, uint16_t reg16,
                                            uint16_t *out_val) {
    uint8_t b[2] = {0u, 0u};
    if (!out_val) return -PDX_CAM_EINVAL;
    const int rc = pdx_cci_read16(c, master, slave_7bit, reg16, b, 2u);
    if (rc != 0) return rc;
    *out_val = (uint16_t)(((uint16_t)b[0] << 8) | b[1]);
    return 0;
}

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_CCI_CORE_H */
