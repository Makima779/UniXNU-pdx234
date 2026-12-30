/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* PDX234 (Sony Xperia 1 V / SM8550) Front Camera IMX663 (SUN12BS0) Register Tables.
 * Extracted 100% offline read-only from Sony stock vendor_a:/lib64/libcammw.so
 * (CameraSensorSonyIMX663, VA->file delta 0x1000:
 *   global_init @ VA 0x1ff9f4 / file 0x1fe9f4 [47 entries],
 *   mode4 2016x1512@30fps RAW10 4-Lane D-PHY @ VA 0x1fe7ac / file 0x1fd7ac [64 entries],
 *   mode0 4032x3024@30fps RAW10 4-Lane D-PHY @ VA 0x1fde40 / file 0x1fce40 [64 entries],
 *   stream_on @ VA 0x1ffc58 [2], stream_off @ VA 0x1ffc7c [2], tpg_colorbar @ VA 0x1ffce8 [1]).
 * Pure C11/C++ header: zero platform dependencies, host-tested under Clang 21 -O2 & ASan/UBSan/LSan.
 */
#ifndef PDX_CAM_IMX663_REGS_H
#define PDX_CAM_IMX663_REGS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PDX_IMX663_I2C_ADDR_7BIT          0x10u
#define PDX_IMX663_EEPROM_ADDR_7BIT       0x52u
#define PDX_IMX663_REG_CHIP_ID_HI         0x0016u
#define PDX_IMX663_REG_CHIP_ID_LO         0x0017u
#define PDX_IMX663_CHIP_ID_EXPECTED       0x0663u

#define PDX_IMX663_REG_MODE_SELECT        0x0100u
#define PDX_IMX663_REG_FAST_STANDBY       0x0106u
#define PDX_IMX663_REG_CSI_DATA_FMT_HI    0x0112u
#define PDX_IMX663_REG_CSI_DATA_FMT_LO    0x0113u
#define PDX_IMX663_REG_CSI_LANE_MODE      0x0114u
#define PDX_IMX663_REG_EXCK_FREQ_HI       0x0136u
#define PDX_IMX663_REG_EXCK_FREQ_LO       0x0137u
#define PDX_IMX663_REG_TEMP_SENS_CTL      0x0138u

/* Exposure & Gain registers (Big-Endian 16-bit) */
#define PDX_IMX663_REG_CIT_HI             0x0202u
#define PDX_IMX663_REG_CIT_LO             0x0203u
#define PDX_IMX663_REG_ANA_GAIN_HI        0x0204u
#define PDX_IMX663_REG_ANA_GAIN_LO        0x0205u
#define PDX_IMX663_REG_DIG_GAIN_HI        0x020Eu
#define PDX_IMX663_REG_DIG_GAIN_LO        0x020Fu
#define PDX_IMX663_REG_FLL_HI             0x0340u
#define PDX_IMX663_REG_FLL_LO             0x0341u
#define PDX_IMX663_REG_LLP_HI             0x0342u
#define PDX_IMX663_REG_LLP_LO             0x0343u
#define PDX_IMX663_REG_OUT_W_HI           0x034Cu
#define PDX_IMX663_REG_OUT_W_LO           0x034Du
#define PDX_IMX663_REG_OUT_H_HI           0x034Eu
#define PDX_IMX663_REG_OUT_H_LO           0x034Fu

/* Built-in Test Pattern Generator (0x00=Off, 0x02=100% Color Bars) */
#define PDX_IMX663_REG_TEST_PATTERN_LO    0x0601u
#define PDX_IMX663_TPG_OFF                0x00u
#define PDX_IMX663_TPG_COLOR_BARS         0x02u

/* Mode geometry constants */
#define PDX_IMX663_MODE4_WIDTH            2016u
#define PDX_IMX663_MODE4_HEIGHT           1512u
#define PDX_IMX663_MODE4_FLL              3456u
#define PDX_IMX663_MODE4_LLP              3472u
#define PDX_IMX663_MODE4_FPS              30u
#define PDX_IMX663_MODE4_RAW10_BPR        2560u

#define PDX_IMX663_MODE0_WIDTH            4032u
#define PDX_IMX663_MODE0_HEIGHT           3024u
#define PDX_IMX663_MODE0_FLL              4340u
#define PDX_IMX663_MODE0_LLP              5528u
#define PDX_IMX663_MODE0_FPS              30u
#define PDX_IMX663_MODE0_RAW10_BPR        5056u

#define PDX_IMX663_CIT_MIN_LINES          4u
#define PDX_IMX663_CIT_MARGIN_LINES       8u
#define PDX_IMX663_ANA_GAIN_CODE_MIN      0u
#define PDX_IMX663_ANA_GAIN_CODE_MAX      960u
#define PDX_IMX663_DIG_GAIN_UNITY         0x0100u
#define PDX_IMX663_DIG_GAIN_MAX           0x0FFFu

typedef struct PdxCamRegVal {
    uint16_t reg;
    uint8_t  val;
} PdxCamRegVal;

#define PDX_IMX663_GLOBAL_INIT_COUNT      47u
#define PDX_IMX663_MODE4_COUNT            64u
#define PDX_IMX663_MODE0_COUNT            64u
#define PDX_IMX663_STREAM_ON_COUNT        2u
#define PDX_IMX663_STREAM_OFF_COUNT       2u

static const PdxCamRegVal kPdxImx663GlobalInit[PDX_IMX663_GLOBAL_INIT_COUNT] = {
    {0x0136u, 0x18u}, {0x0137u, 0x00u}, {0x32F0u, 0x01u}, {0x32F1u, 0x02u},
    {0x5DAEu, 0x09u}, {0x5DB0u, 0x09u}, {0x5DB1u, 0x11u}, {0x5F0Au, 0x15u},
    {0x5F0Bu, 0x1Cu}, {0x5F0Cu, 0x15u}, {0x5F0Du, 0x1Eu}, {0x5F0Fu, 0x22u},
    {0x5F10u, 0x2Du}, {0x5F11u, 0x22u}, {0x5F12u, 0x30u}, {0x5F14u, 0x37u},
    {0x5F15u, 0x47u}, {0x5F16u, 0x36u}, {0x5F17u, 0x4Bu}, {0x5F19u, 0x03u},
    {0x5F1Au, 0x04u}, {0x5F1Bu, 0x03u}, {0x5F1Cu, 0x03u}, {0x5F1Eu, 0x04u},
    {0x5F1Fu, 0x04u}, {0x5F20u, 0x04u}, {0x5F21u, 0x03u}, {0x5F23u, 0x04u},
    {0x5F24u, 0x04u}, {0x5F25u, 0x04u}, {0x5F26u, 0x04u}, {0xBC40u, 0x03u},
    {0xBC41u, 0x03u}, {0xBC4Cu, 0x03u}, {0x444Au, 0x00u}, {0x444Bu, 0x00u},
    {0x4427u, 0x00u}, {0x4BD7u, 0x16u}, {0x443Fu, 0xFFu}, {0x4438u, 0x00u},
    {0x4439u, 0x00u}, {0x510Cu, 0x00u}, {0x510Du, 0x07u}, {0x3062u, 0x00u},
    {0x3063u, 0x12u}, {0xE062u, 0x00u}, {0x0106u, 0x01u},
};

static const PdxCamRegVal kPdxImx663Mode4_2016x1512_30fps[PDX_IMX663_MODE4_COUNT] = {
    {0x0112u, 0x0Au}, {0x0113u, 0x0Au}, {0x0114u, 0x03u}, {0x0340u, 0x0Du},
    {0x0341u, 0x80u}, {0x0342u, 0x0Du}, {0x0343u, 0x90u}, {0x0900u, 0x01u},
    {0x0901u, 0x22u}, {0x3004u, 0x02u}, {0x30A8u, 0x02u}, {0x0344u, 0x00u},
    {0x0345u, 0x00u}, {0x0346u, 0x00u}, {0x0347u, 0x00u}, {0x0348u, 0x0Fu},
    {0x0349u, 0xBFu}, {0x034Au, 0x0Bu}, {0x034Bu, 0xCFu}, {0x034Cu, 0x07u},
    {0x034Du, 0xE0u}, {0x034Eu, 0x05u}, {0x034Fu, 0xE8u}, {0x0408u, 0x00u},
    {0x0409u, 0x00u}, {0x040Au, 0x00u}, {0x040Bu, 0x00u}, {0x040Cu, 0x07u},
    {0x040Du, 0xE0u}, {0x040Eu, 0x05u}, {0x040Fu, 0xE8u}, {0x0303u, 0x02u},
    {0x0305u, 0x04u}, {0x0306u, 0x01u}, {0x0307u, 0x2Cu}, {0x030Bu, 0x01u},
    {0x030Du, 0x04u}, {0x030Eu, 0x01u}, {0x030Fu, 0x2Cu}, {0x0310u, 0x01u},
    {0xDF03u, 0x01u}, {0x40B8u, 0x00u}, {0x40B9u, 0x64u}, {0x40BCu, 0x00u},
    {0x40BDu, 0x30u}, {0x40BEu, 0x00u}, {0x40BFu, 0x30u}, {0x5619u, 0x43u},
    {0x565Fu, 0xAAu}, {0x5E63u, 0x43u}, {0x5E6Fu, 0x43u}, {0x5E7Bu, 0x43u},
    {0x5E87u, 0xAAu}, {0x5E93u, 0xAAu}, {0x5E9Fu, 0xAAu}, {0x0202u, 0x0Du},
    {0x0203u, 0x78u}, {0x0204u, 0x00u}, {0x0205u, 0x00u}, {0x020Eu, 0x01u},
    {0x020Fu, 0x00u}, {0x0E00u, 0x00u}, {0x0E01u, 0x01u}, {0x510Du, 0x07u},
};

static const PdxCamRegVal kPdxImx663Mode0_4032x3024_30fps[PDX_IMX663_MODE0_COUNT] = {
    {0x0112u, 0x0Au}, {0x0113u, 0x0Au}, {0x0114u, 0x03u}, {0x0340u, 0x10u},
    {0x0341u, 0xF4u}, {0x0342u, 0x15u}, {0x0343u, 0x98u}, {0x0900u, 0x00u},
    {0x0901u, 0x11u}, {0x3004u, 0x02u}, {0x30A8u, 0x02u}, {0x0344u, 0x00u},
    {0x0345u, 0x00u}, {0x0346u, 0x00u}, {0x0347u, 0x00u}, {0x0348u, 0x0Fu},
    {0x0349u, 0xBFu}, {0x034Au, 0x0Bu}, {0x034Bu, 0xCFu}, {0x034Cu, 0x0Fu},
    {0x034Du, 0xC0u}, {0x034Eu, 0x0Bu}, {0x034Fu, 0xD0u}, {0x0408u, 0x00u},
    {0x0409u, 0x00u}, {0x040Au, 0x00u}, {0x040Bu, 0x00u}, {0x040Cu, 0x0Fu},
    {0x040Du, 0xC0u}, {0x040Eu, 0x0Bu}, {0x040Fu, 0xD0u}, {0x0303u, 0x02u},
    {0x0305u, 0x04u}, {0x0306u, 0x01u}, {0x0307u, 0x2Cu}, {0x030Bu, 0x01u},
    {0x030Du, 0x04u}, {0x030Eu, 0x01u}, {0x030Fu, 0x2Cu}, {0x0310u, 0x01u},
    {0xDF03u, 0x01u}, {0x40B8u, 0x00u}, {0x40B9u, 0x2Cu}, {0x40BCu, 0x00u},
    {0x40BDu, 0x14u}, {0x40BEu, 0x00u}, {0x40BFu, 0x14u}, {0x5619u, 0x43u},
    {0x565Fu, 0xAAu}, {0x5E63u, 0x43u}, {0x5E6Fu, 0x43u}, {0x5E7Bu, 0x43u},
    {0x5E87u, 0xAAu}, {0x5E93u, 0xAAu}, {0x5E9Fu, 0xAAu}, {0x0202u, 0x10u},
    {0x0203u, 0xECu}, {0x0204u, 0x00u}, {0x0205u, 0x00u}, {0x020Eu, 0x01u},
    {0x020Fu, 0x00u}, {0x0E00u, 0x00u}, {0x0E01u, 0x01u}, {0x510Du, 0x07u},
};

static const PdxCamRegVal kPdxImx663StreamOn[PDX_IMX663_STREAM_ON_COUNT] = {
    {0x0100u, 0x01u}, {0x0138u, 0x01u},
};

static const PdxCamRegVal kPdxImx663StreamOff[PDX_IMX663_STREAM_OFF_COUNT] = {
    {0x0100u, 0x00u}, {0x0138u, 0x00u},
};

static const PdxCamRegVal kPdxImx663TpgEnable[1] = {
    {PDX_IMX663_REG_TEST_PATTERN_LO, PDX_IMX663_TPG_COLOR_BARS},
};

static const PdxCamRegVal kPdxImx663TpgDisable[1] = {
    {PDX_IMX663_REG_TEST_PATTERN_LO, PDX_IMX663_TPG_OFF},
};

static inline size_t pdx_imx663_encode_exposure(uint32_t cit_lines,
                                                uint32_t fll_lines,
                                                uint32_t ana_gain_q8,
                                                uint32_t dig_gain_q8,
                                                PdxCamRegVal out_regs[6]) {
    if (!out_regs) return 0u;
    if (fll_lines < PDX_IMX663_CIT_MIN_LINES + PDX_IMX663_CIT_MARGIN_LINES) {
        fll_lines = PDX_IMX663_MODE4_FLL;
    }
    const uint32_t max_cit = fll_lines - PDX_IMX663_CIT_MARGIN_LINES;
    if (cit_lines < PDX_IMX663_CIT_MIN_LINES) cit_lines = PDX_IMX663_CIT_MIN_LINES;
    if (cit_lines > max_cit) cit_lines = max_cit;

    if (ana_gain_q8 < 256u) ana_gain_q8 = 256u;
    uint32_t ana_code = 0u;
    if (ana_gain_q8 > 256u) {
        const uint32_t denom_part = (1024u * 256u) / ana_gain_q8;
        ana_code = (denom_part < 1024u) ? (1024u - denom_part) : 0u;
    }
    if (ana_code > PDX_IMX663_ANA_GAIN_CODE_MAX) ana_code = PDX_IMX663_ANA_GAIN_CODE_MAX;

    if (dig_gain_q8 < PDX_IMX663_DIG_GAIN_UNITY) dig_gain_q8 = PDX_IMX663_DIG_GAIN_UNITY;
    if (dig_gain_q8 > PDX_IMX663_DIG_GAIN_MAX) dig_gain_q8 = PDX_IMX663_DIG_GAIN_MAX;

    out_regs[0].reg = PDX_IMX663_REG_CIT_HI;      out_regs[0].val = (uint8_t)((cit_lines >> 8) & 0xFFu);
    out_regs[1].reg = PDX_IMX663_REG_CIT_LO;      out_regs[1].val = (uint8_t)(cit_lines & 0xFFu);
    out_regs[2].reg = PDX_IMX663_REG_ANA_GAIN_HI; out_regs[2].val = (uint8_t)((ana_code >> 8) & 0xFFu);
    out_regs[3].reg = PDX_IMX663_REG_ANA_GAIN_LO; out_regs[3].val = (uint8_t)(ana_code & 0xFFu);
    out_regs[4].reg = PDX_IMX663_REG_DIG_GAIN_HI; out_regs[4].val = (uint8_t)((dig_gain_q8 >> 8) & 0xFFu);
    out_regs[5].reg = PDX_IMX663_REG_DIG_GAIN_LO; out_regs[5].val = (uint8_t)(dig_gain_q8 & 0xFFu);
    return 6u;
}

static inline int pdx_imx663_find_reg(const PdxCamRegVal *tbl, size_t count,
                                      uint16_t reg, uint8_t *out_val) {
    if (!tbl || !out_val) return 0;
    for (size_t i = 0; i < count; ++i) {
        if (tbl[i].reg == reg) {
            *out_val = tbl[i].val;
            return 1;
        }
    }
    return 0;
}

static inline int pdx_imx663_find_u16_be(const PdxCamRegVal *tbl, size_t count,
                                         uint16_t reg_hi, uint16_t *out_u16) {
    uint8_t hi = 0, lo = 0;
    if (!out_u16) return 0;
    if (!pdx_imx663_find_reg(tbl, count, reg_hi, &hi)) return 0;
    if (!pdx_imx663_find_reg(tbl, count, (uint16_t)(reg_hi + 1u), &lo)) return 0;
    *out_u16 = (uint16_t)(((uint16_t)hi << 8) | (uint16_t)lo);
    return 1;
}

static inline int pdx_imx663_validate_tables(void) {
    uint8_t v = 0;
    uint16_t w = 0, h = 0, fll = 0, llp = 0;

    if (PDX_IMX663_GLOBAL_INIT_COUNT != 47u ||
        PDX_IMX663_MODE4_COUNT != 64u ||
        PDX_IMX663_MODE0_COUNT != 64u ||
        PDX_IMX663_STREAM_ON_COUNT != 2u ||
        PDX_IMX663_STREAM_OFF_COUNT != 2u) {
        return -1;
    }

    if (!pdx_imx663_find_reg(kPdxImx663GlobalInit, PDX_IMX663_GLOBAL_INIT_COUNT,
                             PDX_IMX663_REG_EXCK_FREQ_HI, &v) || v != 0x18u) return -2;
    if (!pdx_imx663_find_reg(kPdxImx663GlobalInit, PDX_IMX663_GLOBAL_INIT_COUNT,
                             PDX_IMX663_REG_EXCK_FREQ_LO, &v) || v != 0x00u) return -3;
    if (!pdx_imx663_find_reg(kPdxImx663GlobalInit, PDX_IMX663_GLOBAL_INIT_COUNT,
                             PDX_IMX663_REG_FAST_STANDBY, &v) || v != 0x01u) return -4;

    if (!pdx_imx663_find_reg(kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT,
                             PDX_IMX663_REG_CSI_DATA_FMT_HI, &v) || v != 0x0Au) return -5;
    if (!pdx_imx663_find_reg(kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT,
                             PDX_IMX663_REG_CSI_LANE_MODE, &v) || v != 0x03u) return -6;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT,
                                PDX_IMX663_REG_OUT_W_HI, &w) || w != PDX_IMX663_MODE4_WIDTH) return -7;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT,
                                PDX_IMX663_REG_OUT_H_HI, &h) || h != PDX_IMX663_MODE4_HEIGHT) return -8;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT,
                                PDX_IMX663_REG_FLL_HI, &fll) || fll != PDX_IMX663_MODE4_FLL) return -9;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode4_2016x1512_30fps, PDX_IMX663_MODE4_COUNT,
                                PDX_IMX663_REG_LLP_HI, &llp) || llp != PDX_IMX663_MODE4_LLP) return -10;

    if (!pdx_imx663_find_reg(kPdxImx663Mode0_4032x3024_30fps, PDX_IMX663_MODE0_COUNT,
                             PDX_IMX663_REG_CSI_DATA_FMT_HI, &v) || v != 0x0Au) return -11;
    if (!pdx_imx663_find_reg(kPdxImx663Mode0_4032x3024_30fps, PDX_IMX663_MODE0_COUNT,
                             PDX_IMX663_REG_CSI_LANE_MODE, &v) || v != 0x03u) return -12;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode0_4032x3024_30fps, PDX_IMX663_MODE0_COUNT,
                                PDX_IMX663_REG_OUT_W_HI, &w) || w != PDX_IMX663_MODE0_WIDTH) return -13;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode0_4032x3024_30fps, PDX_IMX663_MODE0_COUNT,
                                PDX_IMX663_REG_OUT_H_HI, &h) || h != PDX_IMX663_MODE0_HEIGHT) return -14;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode0_4032x3024_30fps, PDX_IMX663_MODE0_COUNT,
                                PDX_IMX663_REG_FLL_HI, &fll) || fll != PDX_IMX663_MODE0_FLL) return -15;
    if (!pdx_imx663_find_u16_be(kPdxImx663Mode0_4032x3024_30fps, PDX_IMX663_MODE0_COUNT,
                                PDX_IMX663_REG_LLP_HI, &llp) || llp != PDX_IMX663_MODE0_LLP) return -16;

    if (kPdxImx663StreamOn[0].reg != PDX_IMX663_REG_MODE_SELECT || kPdxImx663StreamOn[0].val != 0x01u) return -17;
    if (kPdxImx663StreamOff[0].reg != PDX_IMX663_REG_MODE_SELECT || kPdxImx663StreamOff[0].val != 0x00u) return -18;
    if (kPdxImx663TpgEnable[0].reg != PDX_IMX663_REG_TEST_PATTERN_LO || kPdxImx663TpgEnable[0].val != 0x02u) return -19;

    for (size_t i = 0; i < PDX_IMX663_GLOBAL_INIT_COUNT; ++i)
        if (kPdxImx663GlobalInit[i].reg == 0u) return -20;
    for (size_t i = 0; i < PDX_IMX663_MODE4_COUNT; ++i)
        if (kPdxImx663Mode4_2016x1512_30fps[i].reg == 0u) return -21;
    for (size_t i = 0; i < PDX_IMX663_MODE0_COUNT; ++i)
        if (kPdxImx663Mode0_4032x3024_30fps[i].reg == 0u) return -22;

    return 0;
}

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_IMX663_REGS_H */
