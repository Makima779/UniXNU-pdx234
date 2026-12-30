/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* PDX234 (Sony Xperia 1 V / SM8550) Camera Board Constants & Hardware Safety Redline Guards.
 *
 * Source of truth: docs/pdx234-camera-dts-map.md (live.dtb + libcammw.so + camera.ko).
 * Hard Safety Invariants (compile-time & runtime enforced, returning -EPERM on violation):
 *   1. NEVER touch TLMM GPIO 72 (UFS redline / camera0_vana_vreg), GPIO 73, GPIO 74/75 (CCI2/FM),
 *      fingerprint GPIO 9/40/42, audio GPIO 108/183, display GPIO 133, touch GPIO 24/25,
 *      Wi-Fi GPIO 83, or UFS reset GPIO 210.
 *   2. NEVER write/power-down/modify L1E (pm_v6e_l1), L3E (pm_v6e_l3), or BOB1 (pm_humu_bob1).
 *   3. NEVER enable or access CCI2 (0x0AC17000) or non-SLG51000 slaves (e.g., FM RTC6226 @ 0x64) on i2c@988000.
 *   4. ADT stays strictly 14,492 B unmodified; PdxCamService registers dynamically via registerService().
 *   5. Default-off boot-arg gate: pdx-cam=0.
 */
#ifndef PDX_CAM_BOARD_H
#define PDX_CAM_BOARD_H

#include <stddef.h>
#include <stdint.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__cplusplus)
#define PDX_CAM_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#elif defined(__cplusplus)
#define PDX_CAM_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define PDX_CAM_STATIC_ASSERT(cond, msg) typedef char pdx_cam_sa_##__LINE__[(cond) ? 1 : -1]
#endif

#ifndef PDX_CAM_EPERM
#define PDX_CAM_EPERM      1
#define PDX_CAM_EIO        5
#define PDX_CAM_EAGAIN     11
#define PDX_CAM_ENOMEM     12
#define PDX_CAM_EBUSY      16
#define PDX_CAM_ENODEV     19
#define PDX_CAM_EINVAL     22
#define PDX_CAM_ENOSPC     28
#define PDX_CAM_ETIMEDOUT  110
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Physical MMIO Base Addresses & Sizes (SM8550 / PDX234 live.dtb)
 * ============================================================================ */
#define PDX_CAM_TLMM_PHYS               0x0F100000ULL
#define PDX_CAM_TLMM_SIZE               0x01000000ULL

#define PDX_CAM_I2CHUB0_SE2_PHYS        0x00988000ULL
#define PDX_CAM_I2CHUB0_SE2_SIZE        0x00004000ULL
#define PDX_CAM_SLG51000_I2C_ADDR_7BIT  0x75u
#define PDX_CAM_RTC6226_FM_FORBIDDEN    0x64u

#define PDX_CAM_CCI0_PHYS               0x0AC15000ULL
#define PDX_CAM_CCI1_PHYS               0x0AC16000ULL
#define PDX_CAM_CCI2_PHYS_FORBIDDEN     0x0AC17000ULL
#define PDX_CAM_CCI_SIZE                0x00001000ULL

#define PDX_CAM_CPAS_PHYS               0x0AC13000ULL
#define PDX_CAM_CPAS_SIZE               0x00001000ULL
#define PDX_CAM_CAMNOC_PHYS             0x0AC19000ULL
#define PDX_CAM_CAMNOC_SIZE             0x0000A080ULL

#define PDX_CAM_CSIPHY0_PHYS            0x0ACE4000ULL
#define PDX_CAM_CSIPHY1_PHYS            0x0ACE6000ULL
#define PDX_CAM_CSIPHY2_PHYS            0x0ACE8000ULL
#define PDX_CAM_CSIPHY3_PHYS            0x0ACEA000ULL
#define PDX_CAM_CSIPHY_SIZE             0x00002000ULL

#define PDX_CAM_CSID_LITE0_PHYS         0x0ACCA000ULL
#define PDX_CAM_CSID_LITE0_SIZE         0x00000A00ULL
#define PDX_CAM_IFE_LITE0_PHYS          0x0ACCA000ULL
#define PDX_CAM_IFE_LITE0_SIZE          0x00002800ULL
#define PDX_CAM_CSID_LITE1_PHYS         0x0ACCE000ULL
#define PDX_CAM_IFE_LITE1_PHYS          0x0ACCE000ULL

#define PDX_CAM_TPG13_PHYS              0x0ACF6000ULL
#define PDX_CAM_TPG13_SIZE              0x00000400ULL

#define PDX_CAM_CAMCC_PHYS              0x0ADE0000ULL
#define PDX_CAM_CAMCC_SIZE              0x00020000ULL
#define PDX_CAM_TITAN_TOP_GDSC_PHYS     0x0ADF4058ULL

#define PDX_CAM_APPS_SMMU_PHYS          0x15000000ULL
#define PDX_CAM_APPS_SMMU_SIZE          0x00100000ULL
#define PDX_CAM_SMMU_IFE_SID_PRIMARY    0x0800u
#define PDX_CAM_SMMU_IFE_SID_SECONDARY  0x0820u
#define PDX_CAM_SMMU_IOVA_WIDTH_BITS    36u

/* GIC SPIs (INTID = SPI + 32) */
#define PDX_CAM_SPI_CCI0                0x1AAu /* 426 / INTID 458 */
#define PDX_CAM_SPI_CCI1                0x1ABu /* 427 / INTID 459 */
#define PDX_CAM_SPI_CSIPHY3             0x1C0u /* 448 / INTID 480 */
#define PDX_CAM_SPI_CSID_LITE0          0x25Du /* 605 / INTID 637 */
#define PDX_CAM_SPI_IFE_LITE0           0x25Eu /* 606 / INTID 638 */
#define PDX_CAM_SPI_TPG13               0x19Du /* 413 / INTID 445 */
#define PDX_CAM_SPI_CPAS                0x1CBu /* 459 / INTID 491 */

/* SPMI PMIC GPIOs for SLG51000 camera sub-PMIC (camera-exclusive) */
#define PDX_CAM_PM8550VE_F_SPMI_SID     5u
#define PDX_CAM_PM8550VE_F_VIN7_GPIO    8u  /* cam_pmic0_vin7_supply (5 ms delay) */
#define PDX_CAM_PM8550VS_G_SPMI_SID     6u
#define PDX_CAM_PM8550VS_G_CS_GPIO      4u  /* cam_pmic0_cs (10 ms delay) */

/* Explicit Forbidden TLMM GPIOs (hard-blocked with -EPERM) */
#define PDX_CAM_GPIO_FORBIDDEN_WLS_IRQ      9u   /* somc,battchg_ext / FP-adjacent */
#define PDX_CAM_GPIO_FORBIDDEN_TOUCH_SDA    24u  /* sw82907 touch */
#define PDX_CAM_GPIO_FORBIDDEN_TOUCH_SCL    25u  /* sw82907 touch */
#define PDX_CAM_GPIO_FORBIDDEN_FP_IRQ       40u  /* egistec_fp */
#define PDX_CAM_GPIO_FORBIDDEN_FP_RST       42u  /* egistec_fp */
#define PDX_CAM_GPIO_FORBIDDEN_UFS_VANA2    72u  /* RED-0: TLMM GPIO 72 permanently forbidden */
#define PDX_CAM_GPIO_FORBIDDEN_CAM1_VANA2   73u  /* IMX650 excluded from C1/C2 */
#define PDX_CAM_GPIO_FORBIDDEN_CCI2_SDA     74u  /* CCI2 forbidden */
#define PDX_CAM_GPIO_FORBIDDEN_CCI2_FMINT   75u  /* RTC6226 FM IRQ conflict */
#define PDX_CAM_GPIO_FORBIDDEN_WIFI_EN      83u  /* cnss Wi-Fi */
#define PDX_CAM_GPIO_FORBIDDEN_AUDIO_WCD    108u /* wcd938x */
#define PDX_CAM_GPIO_FORBIDDEN_OLED_RST     133u /* OLED panel */
#define PDX_CAM_GPIO_FORBIDDEN_AUDIO_AMP    183u /* cs35l45 */
#define PDX_CAM_GPIO_FORBIDDEN_UFS_RST      210u /* UFS reset */

/* Safe C1/C2 Whitelisted TLMM GPIOs */
#define PDX_CAM_GPIO_I2CHUB_SE2_SDA     20u
#define PDX_CAM_GPIO_I2CHUB_SE2_SCL     21u
#define PDX_CAM_GPIO_MCLK2_IMX563       102u
#define PDX_CAM_GPIO_MCLK3_IMX663       103u
#define PDX_CAM_GPIO_CCI1_M0_SDA        114u
#define PDX_CAM_GPIO_CCI1_M0_SCL        115u
#define PDX_CAM_GPIO_RST_IMX563         118u
#define PDX_CAM_GPIO_RST_IMX663         119u
#define PDX_CAM_GPIO_CCI1_M1_AON_SDA    208u
#define PDX_CAM_GPIO_CCI1_M1_AON_SCL    209u

/* ============================================================================
 * Regulator Identifiers (Safe Whitelist + Explicit Forbidden Sentinel IDs)
 * ============================================================================ */
typedef enum PdxCamVregId {
    /* Safe camera-exclusive / refcounted rails for C1/C2 */
    PDX_CAM_VREG_PMIC0_VIN7         = 0,  /* PM8550VE_F GPIO 8 (YELLOW shared) */
    PDX_CAM_VREG_PMIC0_CS           = 1,  /* PM8550VS_G GPIO 4 (YELLOW shared) */
    PDX_CAM_VREG_SLG51000_LDO7      = 2,  /* 1800 mV VIO (YELLOW shared IMX663/563/888) */
    PDX_CAM_VREG_PM8010M_L2         = 3,  /* 1050 mV IMX663 VDIG */
    PDX_CAM_VREG_PM8010M_L3         = 4,  /* 2800 mV IMX663 VANA */
    PDX_CAM_VREG_PM8010M_L6         = 5,  /* 2800 mV IMX563 VANA */
    PDX_CAM_VREG_PM8010M_L7         = 6,  /* 1800 mV IMX563 VANA2 */
    PDX_CAM_VREG_SLG51000_LDO6      = 7,  /* 1100 mV IMX563 VDIG */
    PDX_CAM_VREG_SLG51000_LDO4      = 8,  /* 2800 mV IMX563 VAF */
    PDX_CAM_VREG_TITAN_TOP_GDSC     = 9,  /* cam_cc_titan_top_gdsc @ 0x0ADF4058 (YELLOW shared) */
    PDX_CAM_VREG_SAFE_COUNT         = 10,

    /* Permanently Forbidden Rails (RED-0: MUST ALWAYS return -EPERM) */
    PDX_CAM_VREG_FORBIDDEN_L1E      = 100, /* pm_v6e_l1 (UFS/OLED/USB/PCIe) */
    PDX_CAM_VREG_FORBIDDEN_L3E      = 101, /* pm_v6e_l3 (UFS/OLED/USB/PCIe) */
    PDX_CAM_VREG_FORBIDDEN_BOB1     = 102, /* pm_humu_bob1 (Audio/FP) */
    PDX_CAM_VREG_FORBIDDEN_GPIO72   = 103, /* camera0_vana_vreg (GPIO 72) */
    PDX_CAM_VREG_FORBIDDEN_GPIO73   = 104, /* camera1_vana_vreg (GPIO 73) */
    PDX_CAM_VREG_FORBIDDEN_MMCX_DROP = 105 /* Never drop MMCX/MXA/MXC ARC levels */
} PdxCamVregId;

/* ============================================================================
 * Camera Module Descriptors (All 4 PDX234 Modules from live.dtb)
 * ============================================================================ */
typedef enum PdxCamModuleId {
    PDX_CAM_MOD_IMX888_BACK_WIDE    = 0, /* Excluded in C1/C2: uses GPIO 72 + C-PHY */
    PDX_CAM_MOD_IMX650_BACK_TELE    = 1, /* Excluded in C1/C2: uses GPIO 73 + 11 rails + C-PHY */
    PDX_CAM_MOD_IMX663_FRONT        = 2, /* C1/C2 PRIMARY: 4-Lane D-PHY, 5 rails, zero redline */
    PDX_CAM_MOD_IMX563_BACK_UWIDE   = 3, /* C1/C2 FALLBACK: CCI1 m0 APPS GPIO 114/115, 7 rails */
    PDX_CAM_MOD_COUNT               = 4
} PdxCamModuleId;

typedef struct PdxCamModuleDesc {
    uint32_t id;
    const char *sensor_name;
    const char *module_name;
    uint8_t  cci_bus;
    uint8_t  cci_master;
    uint8_t  i2c_addr_7bit;
    uint8_t  eeprom_addr_7bit;
    uint16_t chip_id_reg;
    uint16_t chip_id_expected;
    uint32_t mclk_camcc_idx;
    uint32_t mclk_hz;
    uint32_t mclk_gpio;
    uint32_t reset_gpio;
    uint32_t sda_gpio;
    uint32_t scl_gpio;
    uint8_t  csiphy_idx;
    uint8_t  is_cphy;
    uint8_t  num_lanes;
    uint8_t  c1_c2_allowed;
    uint16_t lane_assign;
    uint16_t reserved;
    uint64_t csiphy_phys;
} PdxCamModuleDesc;

static const PdxCamModuleDesc kPdxCamModules[PDX_CAM_MOD_COUNT] = {
    {
        /* 0: IMX888 Back Wide - HARD BLOCKED in C1/C2 (uses GPIO 72) */
        PDX_CAM_MOD_IMX888_BACK_WIDE, "IMX888", "SEM52BC0",
        0u, 1u, 0x1Au, 0x50u, 0x0016u, 0x0888u,
        0x61u, 24000000u, 101u, 117u, 112u, 113u,
        1u, 1u, 3u, 0u, 0x0210u, 0u, PDX_CAM_CSIPHY1_PHYS
    },
    {
        /* 1: IMX650 Back Tele - HARD BLOCKED in C1/C2 (uses GPIO 73 / 11 rails) */
        PDX_CAM_MOD_IMX650_BACK_TELE, "IMX650", "LGI12BC0",
        0u, 0u, 0x20u, 0x53u, 0x0000u, 0x0650u,
        0x5Fu, 24000000u, 100u, 116u, 110u, 111u,
        0u, 1u, 3u, 0u, 0x0210u, 0u, PDX_CAM_CSIPHY0_PHYS
    },
    {
        /* 2: IMX663 Front - C1/C2 PRIMARY TARGET (sole 4-Lane D-PHY sensor on PDX234) */
        PDX_CAM_MOD_IMX663_FRONT, "IMX663", "SUN12BS0",
        1u, 1u, 0x10u, 0x52u, 0x0016u, 0x0663u,
        0x65u, 24000000u, PDX_CAM_GPIO_MCLK3_IMX663, PDX_CAM_GPIO_RST_IMX663,
        PDX_CAM_GPIO_CCI1_M1_AON_SDA, PDX_CAM_GPIO_CCI1_M1_AON_SCL,
        3u, 0u, 4u, 1u, 0x3210u, 0u, PDX_CAM_CSIPHY3_PHYS
    },
    {
        /* 3: IMX563 Back Ultra-Wide - C1/C2 FALLBACK (standard APPS GPIO 114/115) */
        PDX_CAM_MOD_IMX563_BACK_UWIDE, "IMX563", "SEM12BC9",
        1u, 0u, 0x10u, 0x00u, 0x0016u, 0x0563u,
        0x63u, 24000000u, PDX_CAM_GPIO_MCLK2_IMX563, PDX_CAM_GPIO_RST_IMX563,
        PDX_CAM_GPIO_CCI1_M0_SDA, PDX_CAM_GPIO_CCI1_M0_SCL,
        2u, 1u, 3u, 1u, 0x0210u, 0u, PDX_CAM_CSIPHY2_PHYS
    }
};

/* ============================================================================
 * Compile-Time Redline Assertions
 * ============================================================================ */
PDX_CAM_STATIC_ASSERT(PDX_CAM_GPIO_MCLK3_IMX663 != PDX_CAM_GPIO_FORBIDDEN_UFS_VANA2,
                      "IMX663 MCLK must never alias GPIO 72");
PDX_CAM_STATIC_ASSERT(PDX_CAM_GPIO_RST_IMX663 != PDX_CAM_GPIO_FORBIDDEN_UFS_VANA2,
                      "IMX663 RESET must never alias GPIO 72");
PDX_CAM_STATIC_ASSERT(PDX_CAM_GPIO_CCI1_M1_AON_SDA != PDX_CAM_GPIO_FORBIDDEN_UFS_RST &&
                      PDX_CAM_GPIO_CCI1_M1_AON_SCL != PDX_CAM_GPIO_FORBIDDEN_UFS_RST,
                      "IMX663 AON CCI pins must never alias UFS RESET GPIO 210");
PDX_CAM_STATIC_ASSERT(PDX_CAM_CCI1_PHYS != PDX_CAM_CCI2_PHYS_FORBIDDEN,
                      "CCI1 base must never alias forbidden CCI2");
PDX_CAM_STATIC_ASSERT(PDX_CAM_SLG51000_I2C_ADDR_7BIT != PDX_CAM_RTC6226_FM_FORBIDDEN,
                      "SLG51000 slave must never alias FM RTC6226 0x64");

/* ============================================================================
 * Runtime Hard-Redline Guards (Strict Whitelist + Explicit Blacklist)
 * ============================================================================ */

/* Returns 1 ONLY for verified safe C1/C2 camera TLMM GPIOs; 0 for GPIO 72/73/9/40/42/
 * audio/display/touch/wifi/UFS/CCI2 or any unknown GPIO.
 */
static inline int pdx_cam_gpio_allowed(uint32_t gpio) {
    /* Explicit blacklist check (defense in depth) */
    switch (gpio) {
    case PDX_CAM_GPIO_FORBIDDEN_WLS_IRQ:
    case PDX_CAM_GPIO_FORBIDDEN_TOUCH_SDA:
    case PDX_CAM_GPIO_FORBIDDEN_TOUCH_SCL:
    case PDX_CAM_GPIO_FORBIDDEN_FP_IRQ:
    case PDX_CAM_GPIO_FORBIDDEN_FP_RST:
    case PDX_CAM_GPIO_FORBIDDEN_UFS_VANA2:
    case PDX_CAM_GPIO_FORBIDDEN_CAM1_VANA2:
    case PDX_CAM_GPIO_FORBIDDEN_CCI2_SDA:
    case PDX_CAM_GPIO_FORBIDDEN_CCI2_FMINT:
    case PDX_CAM_GPIO_FORBIDDEN_WIFI_EN:
    case PDX_CAM_GPIO_FORBIDDEN_AUDIO_WCD:
    case PDX_CAM_GPIO_FORBIDDEN_OLED_RST:
    case PDX_CAM_GPIO_FORBIDDEN_AUDIO_AMP:
    case PDX_CAM_GPIO_FORBIDDEN_UFS_RST:
        return 0;
    default:
        break;
    }

    /* Strict C1/C2 camera whitelist */
    switch (gpio) {
    case PDX_CAM_GPIO_I2CHUB_SE2_SDA:
    case PDX_CAM_GPIO_I2CHUB_SE2_SCL:
    case 100u: case 101u: case 110u: case 111u: case 112u: case 113u: case 116u: case 117u:
    case PDX_CAM_GPIO_MCLK2_IMX563:
    case PDX_CAM_GPIO_MCLK3_IMX663:
    case PDX_CAM_GPIO_CCI1_M0_SDA:
    case PDX_CAM_GPIO_CCI1_M0_SCL:
    case PDX_CAM_GPIO_RST_IMX563:
    case PDX_CAM_GPIO_RST_IMX663:
    case PDX_CAM_GPIO_CCI1_M1_AON_SDA:
    case PDX_CAM_GPIO_CCI1_M1_AON_SCL:
        return 1;
    default:
        return 0;
    }
}

static inline int pdx_cam_check_gpio_write(uint32_t gpio) {
    return pdx_cam_gpio_allowed(gpio) ? 0 : -PDX_CAM_EPERM;
}

/* Returns 1 ONLY for whitelisted camera-exclusive / refcounted rails;
 * hard-rejects L1E (pm_v6e_l1), L3E (pm_v6e_l3), BOB1 (pm_humu_bob1), GPIO72/73, and unknowns.
 */
static inline int pdx_cam_vreg_allowed(uint32_t id) {
    switch (id) {
    case PDX_CAM_VREG_FORBIDDEN_L1E:
    case PDX_CAM_VREG_FORBIDDEN_L3E:
    case PDX_CAM_VREG_FORBIDDEN_BOB1:
    case PDX_CAM_VREG_FORBIDDEN_GPIO72:
    case PDX_CAM_VREG_FORBIDDEN_GPIO73:
    case PDX_CAM_VREG_FORBIDDEN_MMCX_DROP:
        return 0;
    default:
        break;
    }
    return (id < (uint32_t)PDX_CAM_VREG_SAFE_COUNT) ? 1 : 0;
}

static inline int pdx_cam_check_vreg_write(uint32_t id) {
    return pdx_cam_vreg_allowed(id) ? 0 : -PDX_CAM_EPERM;
}

/* Returns 1 ONLY for safe CCI buses (CCI1 for C1/C2; CCI0 allowed by bus index when non-redline,
 * NEVER CCI2 which conflicts with FM GPIO 75, NEVER bus >= 2).
 */
static inline int pdx_cam_cci_bus_allowed(uint32_t bus) {
    if (bus == 2u) return 0; /* HARD REDLINE: CCI2 permanently forbidden */
    return (bus == 0u || bus == 1u) ? 1 : 0;
}

static inline int pdx_cam_check_cci_bus(uint32_t bus) {
    return pdx_cam_cci_bus_allowed(bus) ? 0 : -PDX_CAM_EPERM;
}

/* On i2c@988000 (shared with FM RTC6226 @ 0x64), ONLY SLG51000 @ 0x75 is permitted! */
static inline int pdx_cam_i2chub_slave_allowed(uint8_t slave_7bit) {
    if (slave_7bit == PDX_CAM_RTC6226_FM_FORBIDDEN) return 0;
    return (slave_7bit == PDX_CAM_SLG51000_I2C_ADDR_7BIT) ? 1 : 0;
}

static inline int pdx_cam_check_i2chub_slave(uint8_t slave_7bit) {
    return pdx_cam_i2chub_slave_allowed(slave_7bit) ? 0 : -PDX_CAM_EPERM;
}

/* Returns module descriptor if valid & allowed in C1/C2; NULL otherwise. */
static inline const PdxCamModuleDesc *pdx_cam_get_module_desc(uint32_t mod_id) {
    if (mod_id >= (uint32_t)PDX_CAM_MOD_COUNT) return NULL;
    return &kPdxCamModules[mod_id];
}

static inline int pdx_cam_module_allowed_c1c2(uint32_t mod_id) {
    const PdxCamModuleDesc *d = pdx_cam_get_module_desc(mod_id);
    if (!d || !d->c1_c2_allowed) return 0;
    if (!pdx_cam_cci_bus_allowed(d->cci_bus)) return 0;
    if (!pdx_cam_gpio_allowed(d->mclk_gpio)) return 0;
    if (!pdx_cam_gpio_allowed(d->reset_gpio)) return 0;
    if (!pdx_cam_gpio_allowed(d->sda_gpio)) return 0;
    if (!pdx_cam_gpio_allowed(d->scl_gpio)) return 0;
    return 1;
}

/* ============================================================================
 * NM-CAM c10: exact write whitelists. Anything not listed is refused with -EPERM.
 * ============================================================================ */
#define PDX_CAM_GCC_PHYS                0x00100000ULL

/* Register writes by physical address: CTL/IO of the ten camera pins, the listed camcc registers, CCI1, the i2c@988000 engine. */
static inline int pdx_cam_check_mmio_write(uint64_t pa) {
    if (pa & 3u) return -PDX_CAM_EPERM;
    if (pa >= PDX_CAM_TLMM_PHYS && pa < PDX_CAM_TLMM_PHYS + PDX_CAM_TLMM_SIZE) {
        const uint32_t off = (uint32_t)(pa - PDX_CAM_TLMM_PHYS);
        return ((off & 0xfffu) <= 4u && pdx_cam_gpio_allowed(off >> 12)) ? 0 : -PDX_CAM_EPERM;
    }
    if (pa >= PDX_CAM_CAMCC_PHYS && pa < PDX_CAM_CAMCC_PHYS + PDX_CAM_CAMCC_SIZE) {
        switch ((uint32_t)(pa - PDX_CAM_CAMCC_PHYS)) {
        case 0x14058u:                                  /* titan_top GDSC */
        case 0x1419cu:                                  /* cam_cc_gdsc_clk */
        case 0x10148u: case 0x1014cu:                   /* slow_ahb_clk_src */
        case 0x10018u: case 0x1001cu:                   /* fast_ahb_clk_src */
        case 0x13de0u: case 0x13de4u:                   /* camnoc_axi_clk_src */
        case 0x1406cu: case 0x13c90u: case 0x13c9cu: case 0x13f0cu: /* core_ahb, cpas_ahb, cpas_fast_ahb, camnoc_axi */
        case 0x13a30u: case 0x13a34u: case 0x13b5cu:    /* cci_1 */
        case 0x15390u: case 0x15394u: case 0x154bcu:    /* mclk3 */
        case 0x15260u: case 0x15264u: case 0x1538cu:    /* mclk2 */
        /* NM-CAM c12 */
        /* camcc-kalama.ko CCI0 @cc8/c34, MCLK0/1 @4350/42bc,44a0/440c */
        case 0x13900u: case 0x13904u: case 0x13a2cu:
        case 0x15000u: case 0x15004u: case 0x15008u: case 0x1500cu: case 0x15010u: case 0x1512cu:
        case 0x15130u: case 0x15134u: case 0x15138u: case 0x1513cu: case 0x15140u: case 0x1525cu:
        /* PHY0/1 timer and branches @1b10/1a7c/271c,1c60/1bcc/27b4 */
        case 0x15980u: case 0x15984u: case 0x15aacu: case 0x15ab0u:
        case 0x15ab8u: case 0x15abcu: case 0x15be4u: case 0x15be8u:
        case 0x15268u: case 0x1526cu: case 0x15270u:
        case 0x15becu: case 0x15bf0u: case 0x15d18u: case 0x15d1cu:
        case 0x15398u: case 0x1539cu: case 0x153a0u:    /* mclk3 M/N/D */
        case 0x0000u: case 0x0004u: case 0x0010u: case 0x0014u: case 0x0018u: case 0x001cu: /* PLL0 */
        case 0x0020u: case 0x0024u: case 0x0028u: case 0x0030u: case 0x0034u: case 0x0038u:
        case 0x2000u: case 0x2004u: case 0x2010u: case 0x2014u: case 0x2018u: case 0x201cu: case 0x2020u: case 0x2024u: /* PLL2 */
        case 0x11290u: case 0x11294u:                   /* cphy_rx_clk_src */
        case 0x1313cu: case 0x13140u:                   /* ife_lite_csid_clk_src */
        case 0x13000u: case 0x13004u:                   /* ife_lite_clk_src */
        case 0x15d20u: case 0x15d24u:                   /* csi3phytimer_clk_src */
        case 0x15e50u: case 0x15e4cu: case 0x1312cu: case 0x13268u: case 0x13274u: case 0x13278u: case 0x13138u: case 0x15ab4u:
        /* NM-CAM c14 */
        case 0x137c4u: case 0x137c8u: case 0x138f0u:    /* icp_clk_src, icp */
        case 0x142d8u: case 0x142d4u:                   /* drv_ahb, drv_xo */
            return 0;
        default:
            return -PDX_CAM_EPERM;
        }
    }
    if (pa >= PDX_CAM_CCI0_PHYS && pa < PDX_CAM_CCI0_PHYS + PDX_CAM_CCI_SIZE) return 0;
    if (pa >= PDX_CAM_CCI1_PHYS && pa < PDX_CAM_CCI1_PHYS + PDX_CAM_CCI_SIZE) return 0;
    if (pa >= PDX_CAM_CSIPHY3_PHYS && pa < PDX_CAM_CSIPHY3_PHYS + PDX_CAM_CSIPHY_SIZE) return 0;
    if (pa == PDX_CAM_CPAS_PHYS + 0x5cu) return 0;      /* cpastop: the CAMNOC power handshake request only */
    if (pa >= PDX_CAM_CAMNOC_PHYS && pa < PDX_CAM_CAMNOC_PHYS + PDX_CAM_CAMNOC_SIZE) {
        switch ((uint32_t)(pa - PDX_CAM_CAMNOC_PHYS)) { /* priority settings of the IFE-lite port (RT3) */
        case 0x7a30u: case 0x7a34u: case 0x7a38u: case 0x7a40u: case 0x7a48u: return 0;
        default: return -PDX_CAM_EPERM;
        }
    }
    if (pa >= PDX_CAM_CSID_LITE0_PHYS && pa < PDX_CAM_CSID_LITE0_PHYS + PDX_CAM_IFE_LITE0_SIZE) {
        switch ((uint32_t)(pa - PDX_CAM_CSID_LITE0_PHYS)) {
        case 0x000cu: case 0x0010u: case 0x0014u: case 0x0018u:                 /* reset, irq command, register update */
        case 0x0080u: case 0x0084u: case 0x0090u: case 0x0094u: case 0x00a0u: case 0x00a4u: case 0x00f0u: case 0x00f4u: /* status masks/clears */
        case 0x0200u: case 0x0204u:                                             /* CSI-2 receiver */
        case 0x0500u: case 0x0504u: case 0x0510u: case 0x0514u:                 /* RDI0 */
        case 0x1218u: case 0x1220u: case 0x1230u:                               /* write-master bus status mask/clear/command */
        case 0x1400u: case 0x1404u: case 0x1408u: case 0x140cu: case 0x1410u: case 0x1414u: case 0x1418u: /* write master 0 */
        case 0x1460u: case 0x1464u: case 0x1470u: case 0x1484u: return 0;
        default: return -PDX_CAM_EPERM;
        }
    }
    /* The firmware area of the engine (0x1000 and up) is out of reach. */
    if (pa >= PDX_CAM_I2CHUB0_SE2_PHYS && pa < PDX_CAM_I2CHUB0_SE2_PHYS + 0x1000u) return 0;
    return -PDX_CAM_EPERM;
}

/* GCC read-modify-write: only the three i2c-hub votes, the hub SE2 source and the camera AHB/XO enables. */
static inline int pdx_cam_check_gcc_update(uint32_t off, uint32_t bits) {
    switch (off) {
    case 0x52008u: return (bits & ~0x1180u) ? -PDX_CAM_EPERM : 0;
    case 0x17040u: return (bits & ~0x1u) ? -PDX_CAM_EPERM : 0;
    case 0x17044u: return (bits & ~0x371fu) ? -PDX_CAM_EPERM : 0;
    case 0x26004u: case 0x26010u: case 0x2601cu: case 0x26028u: return (bits & ~0x1u) ? -PDX_CAM_EPERM : 0;
    default: return -PDX_CAM_EPERM;
    }
}

/* PMIC writes: the two camera GPIO peripherals (SID<<8 | peripheral) and their configuration registers. */
#define PDX_CAM_PPID_VIN7               0x58fu  /* SID 5, GPIO 8 at 0x8f00 */
#define PDX_CAM_PPID_CS                 0x68bu  /* SID 6, GPIO 4 at 0x8b00 */
static inline int pdx_cam_check_spmi_write(uint32_t ppid, uint32_t reg) {
    if (ppid != PDX_CAM_PPID_VIN7 && ppid != PDX_CAM_PPID_CS) return -PDX_CAM_EPERM;
    switch (reg) {
    case 0x40u: case 0x41u: case 0x44u: case 0x45u: case 0x46u: return 0;
    default: return -PDX_CAM_EPERM;
    }
}

/* Regulator, corner and bus votes by RPMh resource name, with the only voltage each may be given. */
static inline int pdx_cam_check_rpmh_vote(const char *name, uint32_t microvolts) {
    static const struct { const char *name; uint32_t uv; } ok[] = {
        { "ldob1", 1800000u }, { "ldom1", 870000u }, { "ldom5", 2900000u },
        { "ldon1", 810000u }, { "ldon2", 900000u }, { "ldon3", 2800000u }, { "ldon4", 2800000u },
        { "ldon5", 1860000u }, { "ldon6", 2800000u }, { "ldon7", 2800000u },
        { "ldom2", 1050000u }, { "ldom3", 2800000u }, { "ldom6", 2800000u }, { "ldom7", 1800000u },
        { "mmcx.lvl", 0u }, { "mxc.lvl", 0u }, { "mx.lvl", 0u }, { "QUP0", 0u }, { "MM1", 0u },
    };
    if (!name) return -PDX_CAM_EPERM;
    for (size_t i = 0u; i < sizeof(ok) / sizeof(ok[0]); ++i) {
        const char *a = name, *b = ok[i].name;
        while (*a && *a == *b) { ++a; ++b; }
        if (*a == *b) return ok[i].uv == microvolts ? 0 : -PDX_CAM_EPERM;
    }
    return -PDX_CAM_EPERM;
}

/* SLG51000 writes: voltage of LDO4/6/7 and the shared enable register. */
static inline int pdx_cam_check_slg_write(uint32_t reg16) {
    return (reg16 == 0x2000u || reg16 == 0x2200u || reg16 == 0x2500u || reg16 == 0x2900u || reg16 == 0x3100u || reg16 == 0x110du) ? 0 : -PDX_CAM_EPERM;
}

/* apps SMMU writes (offsets from 0x15000000): only the stream slot and the context bank the scan picked. Bank 5 is the display's and the
 * last bank is the shared pass-through one (UFS, audio): never either. */
#define PDX_CAM_SMMU_DISPLAY_BANK       5u
static inline int pdx_cam_check_smmu_write(uint32_t off, uint32_t slot, uint32_t bank, uint32_t pages, uint32_t banks) {
    if ((off & 3u) || slot >= 128u || bank == PDX_CAM_SMMU_DISPLAY_BANK || banks < 7u || banks > 128u || bank >= banks - 1u) return -PDX_CAM_EPERM;
    if (pages < 2u || pages > 128u) return -PDX_CAM_EPERM;
    if (off == 0x800u + 4u * slot || off == 0xc00u + 4u * slot || off == 0x1000u + 4u * bank || off == 0x1800u + 4u * bank) return 0;
    const uint32_t cb = (pages + bank) * 0x1000u;
    if (off < cb || off >= cb + 0x1000u) return -PDX_CAM_EPERM;
    switch (off - cb) {
    case 0x00u: case 0x10u: case 0x20u: case 0x24u: case 0x30u: case 0x38u: case 0x58u: case 0x618u: case 0x7f0u: return 0;
    default: return -PDX_CAM_EPERM;
    }
}

#ifdef __cplusplus
}
#endif
#endif /* PDX_CAM_BOARD_H */
